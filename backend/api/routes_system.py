"""Status, about and dependency information, settings, activity, output folder, shutdown."""

from __future__ import annotations

import platform
import sys
import threading
import time
from importlib import metadata
from pathlib import Path
from typing import Any

from cryptography.hazmat.backends.openssl import backend as openssl_backend
from fastapi import APIRouter, Body, Query
from fastapi.responses import FileResponse

from .. import __version__
from ..core import engine as ce
from ..core.fileops import safe_filename
from ..errors import AppError
from .context import Ctx, ok

router = APIRouter(prefix="/api/v1", tags=["system"])
DEPENDENCIES = ("cryptography", "fastapi", "starlette", "pydantic", "uvicorn", "python-multipart", "anyio")


@router.get("/status", summary="Application health and engine configuration")
def status(ctx: Ctx) -> dict[str, Any]:
    s = ctx.settings.settings
    try:
        out_dir: str | None = str(ctx.settings.output_dir())
    except Exception:  # noqa: BLE001 - an unavailable folder is reported, not fatal
        out_dir = None
    return ok({
        "app": "CIPHER", "version": __version__,
        "engine": {"algorithm": ce.ALG_AES256GCM, "kdf": ce.KDF_PBKDF2, "raw_key_kdf": ce.KDF_HKDF,
                   "format_version": ce.FORMAT_VERSION, "readable_versions": list(ce.SUPPORTED_VERSIONS),
                   "iterations": s.pbkdf2_iterations, "chunk_size": s.chunk_size_kib * 1024},
        "self_test": ctx.selftest,
        "keystore": ctx.keystore.status(),
        "local_only": True,
        "session_protected": ctx.config.require_session_token,
        "active_jobs": ctx.jobs.active_count(),
        "uptime_seconds": int(time.time() - ctx.started),
        "onboarding_completed": s.onboarding_completed,
        "output_dir": out_dir,
        "limits": {"max_upload_bytes": ctx.config.max_upload_bytes, "max_text_chars": 10 * 1024 * 1024,
                   "result_ttl_minutes": ctx.config.result_ttl_minutes},
    })


@router.get("/about", summary="Version, platform and dependency information")
def about(ctx: Ctx) -> dict[str, Any]:
    deps: dict[str, str | None] = {}
    for name in DEPENDENCIES:
        try:
            deps[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            deps[name] = None
    return ok({
        "app": "CIPHER", "version": __version__, "license": "MIT",
        "python": platform.python_version(), "platform": f"{platform.system()} {platform.release()}",
        "openssl": openssl_backend.openssl_version_text(), "dependencies": deps,
        "frozen": bool(getattr(sys, "frozen", False)),
        "paths": {"data": str(ctx.data_dir), "log_file": str(ctx.log_file) if ctx.log_file else None},
        "format": {"writes_version": ce.FORMAT_VERSION, "reads_versions": list(ce.SUPPORTED_VERSIONS),
                   "text_prefix": ce.TOKEN_PREFIX},
    })


@router.get("/settings", tags=["settings"], summary="Current preferences")
def settings_get(ctx: Ctx) -> dict[str, Any]:
    return ok(ctx.settings.as_dict())


@router.put("/settings", tags=["settings"], summary="Change one or more preferences")
def settings_put(ctx: Ctx, patch: dict[str, Any] = Body(...)) -> dict[str, Any]:  # noqa: B008
    ctx.settings.update(patch)
    return ok(ctx.settings.as_dict())


@router.get("/activity", tags=["activity"], summary="Recent operations (metadata only)")
def activity_get(ctx: Ctx) -> dict[str, Any]:
    return ok({"entries": ctx.activity.entries(), "enabled": ctx.settings.settings.activity_log_enabled})


@router.delete("/activity", tags=["activity"], summary="Clear the activity log")
def activity_clear(ctx: Ctx) -> dict[str, Any]:
    ctx.activity.clear()
    return ok({"entries": []})


def _stored(ctx: Ctx, name: str) -> Path:
    out = ctx.settings.output_dir()
    if safe_filename(name) != name or name.startswith("."):
        raise AppError(400, "invalid_filename", "Invalid file name.")
    p = out / name
    if p.resolve().parent != out.resolve() or not p.is_file():
        raise AppError(404, "not_found", "That file is not in the output folder.")
    return p


@router.get("/storage", tags=["storage"], summary="List files in the output folder")
def storage_list(ctx: Ctx) -> dict[str, Any]:
    out = ctx.settings.output_dir()
    files: list[dict[str, Any]] = []
    for p in out.iterdir():
        if p.is_file() and not p.name.startswith("."):
            st = p.stat()
            files.append({"name": p.name, "bytes": st.st_size, "modified": int(st.st_mtime),
                          "encrypted": p.name.lower().endswith((".cipher", ".cipherkey"))})
    files.sort(key=lambda f: f["modified"], reverse=True)
    return ok({"directory": str(out), "files": files[:500], "total_bytes": sum(f["bytes"] for f in files)})


@router.post("/storage/files/{name}/link", tags=["storage"], summary="Create a short-lived download link")
def storage_link(name: str, ctx: Ctx) -> dict[str, Any]:
    p = _stored(ctx, name)
    return ok({"url": f"/api/v1/storage/download?ticket={ctx.create_link(p, p.name)}"})


@router.get("/storage/download", tags=["storage"], summary="Download via a one-time link")
def storage_download(ctx: Ctx, ticket: str = Query(min_length=20, max_length=100)) -> FileResponse:
    path, name = ctx.redeem_link(ticket)
    if not path.is_file():
        raise AppError(404, "not_found", "That file no longer exists.")
    return FileResponse(path, filename=name, media_type="application/octet-stream")


@router.delete("/storage/files/{name}", tags=["storage"], summary="Delete a file from the output folder")
def storage_delete(name: str, ctx: Ctx) -> dict[str, Any]:
    _stored(ctx, name).unlink()
    return ok({"deleted": name})


@router.post("/shutdown", summary="Quit CIPHER (stops the local server)")
def shutdown(ctx: Ctx) -> dict[str, Any]:
    if ctx.server is None:
        raise AppError(409, "not_supported", "Shutdown is only available when CIPHER was started with its launcher.")
    if ctx.jobs.active_count():
        raise AppError(409, "jobs_running", "A file operation is still running. Cancel it or wait until it finishes.")
    ctx.keystore.lock()
    threading.Timer(0.3, lambda: setattr(ctx.server, "should_exit", True)).start()
    return ok({"stopping": True})
