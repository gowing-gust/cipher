"""CIPHER local HTTP API: the application factory.

All endpoints live under /api/v1. They are documented in documentation/API.md
and, while the app is running, interactively at /api/docs.

Every JSON response uses the same envelope:
    success: {"ok": true,  "data": {...}}
    failure: {"ok": false, "error": {"code": "<stable_code>", "message": "<plain language>"}}
"""

from __future__ import annotations

import contextlib
import logging
import shutil
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import __version__
from ..config import Config
from ..core import engine as ce
from ..core.fileops import StorageError, ensure_private_dir, remove_stale_parts
from ..errors import AppError, classify, log_unexpected
from ..services.activity import ActivityLog
from ..services.jobs import Job, JobManager, UploadStore
from ..services.keystore import Keystore, KeystoreError
from ..services.settings import SettingsError, SettingsStore
from . import routes_audit, routes_files, routes_keys, routes_system, routes_text
from .context import AppContext
from .security import LocalSecurityMiddleware

log = logging.getLogger("cipher.api")
ALLOWED_HOSTS = ["127.0.0.1", "localhost", "[::1]"]


def _error(status: int, code: str, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"ok": False, "error": {"code": code, "message": message}},
                        status_code=status, headers=headers)


def _prepare_dirs(data_dir: Path) -> tuple[Path, Path]:
    data_dir = ensure_private_dir(data_dir.resolve())
    tmp_dir = ensure_private_dir(data_dir / "tmp")
    # Remove anything left by a crash or a forced shutdown: interrupted uploads,
    # unfinished work files and results that were never downloaded.
    for p in tmp_dir.iterdir():
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        else:
            with contextlib.suppress(OSError):
                p.unlink()
    # Multipart form data (key-file import) is spooled by the form parser; keep
    # those spool files inside our private directory, not the shared system temp.
    tempfile.tempdir = str(tmp_dir)
    return data_dir, tmp_dir


def create_app(data_dir: Path | str | None = None, frontend_dir: Path | str | None = None,
               access_token: str | None = None, config: Config | None = None,
               log_file: Path | None = None) -> FastAPI:
    """Build the FastAPI application.

    access_token: when set (the launcher always sets one), every request must
    carry the HttpOnly session cookie obtained by opening the one-time launch
    URL. This stops OTHER local user accounts from using the loopback API.
    """
    cfg = config or Config()
    if data_dir is not None:
        cfg = replace(cfg, data_dir=Path(data_dir))
    data_path, tmp_dir = _prepare_dirs(Path(cfg.data_dir))

    settings = SettingsStore(data_path)
    activity = ActivityLog(data_path, settings)
    keystore = Keystore(data_path, kdf_fn=lambda: settings.settings.kdf_params(),
                        autolock_fn=lambda: settings.settings.keystore_autolock_minutes)
    with contextlib.suppress(Exception):
        remove_stale_parts(settings.output_dir())
    uploads = UploadStore(tmp_dir / "uploads", cfg.upload_ttl_minutes * 60, cfg.max_upload_bytes)

    def record(job: Job, state: str) -> None:
        activity.add(op=f"file_{job.kind}", status="ok" if state == "succeeded" else state,
                     mode=job.mode, bytes=job.done or None,
                     detail=job.error.code if job.error else job.destination,
                     duration_ms=int(((job.finished or 0) - (job.started or job.created)) * 1000))

    jobs = JobManager(tmp_dir / "jobs", uploads, cfg.job_workers, cfg.result_ttl_minutes * 60, on_finish=record)
    selftest = ce.self_test()
    if not selftest["passed"]:
        log.error("Cryptographic self-test FAILED: %s", selftest["checks"])

    ctx = AppContext(config=cfg, data_dir=data_path, settings=settings, activity=activity, keystore=keystore,
                     uploads=uploads, jobs=jobs, selftest=selftest, log_file=log_file)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        log.info("CIPHER %s API ready (data directory %s)", __version__, data_path)
        try:
            ctx.audit_service().scheduler.start()  # acts only if monitoring was enabled by the administrator
        except Exception as e:  # noqa: BLE001 - the auditor must never stop CIPHER from starting
            log.warning("Security auditor unavailable: %s", type(e).__name__)
        yield
        if ctx._audit is not None:
            with contextlib.suppress(Exception):
                ctx._audit.close()
        jobs.shutdown()
        keystore.lock()
        log.info("CIPHER stopped; temporary files removed and key store locked")

    app = FastAPI(title="CIPHER Local API", version=__version__, lifespan=lifespan,
                  description="Local-only encryption API. See documentation/API.md.",
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
    app.state.ctx = ctx
    app.add_middleware(LocalSecurityMiddleware, access_token=access_token,
                       max_json_bytes=cfg.max_json_bytes, max_upload_bytes=cfg.max_upload_bytes)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, exc: RequestValidationError) -> JSONResponse:
        # Never echo request bodies back: they may contain passwords or plaintext.
        names = sorted({".".join(str(p) for p in e.get("loc", []) if p not in ("body", "query", "path"))
                        for e in exc.errors()})
        listed = ", ".join(n for n in names if n) or "request body"
        return _error(422, "invalid_request", f"Invalid or missing fields: {listed}.")

    @app.exception_handler(StarletteHTTPException)
    async def _http(req: Request, exc: StarletteHTTPException) -> Any:
        if req.url.path.startswith("/api/"):
            code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
            msg = "Unknown API endpoint." if exc.status_code == 404 else str(exc.detail)
            return _error(exc.status_code, code, msg)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    async def _known(req: Request, exc: Exception) -> JSONResponse:
        info = classify(exc)
        if info.unexpected:
            log_unexpected(exc, req.url.path)
        headers = None
        retry = getattr(exc, "retry_after", None)
        if retry:
            headers = {"Retry-After": str(int(retry) + 1)}
        return _error(info.status, info.code, info.message, headers)

    # Expected failure families are handled inside the middleware stack (so the
    # security headers apply); `Exception` is the last-resort handler.
    for exc_type in (AppError, ce.CipherError, KeystoreError, SettingsError, StorageError, OSError,
                     MemoryError, ValueError, Exception):
        app.add_exception_handler(exc_type, _known)

    for module in (routes_system, routes_text, routes_files, routes_keys, routes_audit):
        app.include_router(module.router)

    if frontend_dir:
        app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")
    return app
