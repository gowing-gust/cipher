"""CIPHER local HTTP API (FastAPI).

All endpoints live under /api and are documented in documentation/API.md and
interactively at /api/docs while the app is running.

Security properties of this layer:
  * Binds to 127.0.0.1 only (see run.py); Host header is restricted to
    localhost names to block DNS-rebinding attacks.
  * Every /api request must carry the header `X-Cipher-Client: 1`. Browsers
    cannot add custom headers to cross-origin requests without a CORS
    pre-flight, and no CORS is enabled, so other websites cannot drive the API.
  * Responses never contain passwords, keys or derived keys.
  * Decrypted output is written to a private temporary file and only released
    (downloaded or saved) after EVERY chunk has been authenticated.
  * Output files are created with O_EXCL -- existing files are never overwritten.
"""

from __future__ import annotations

import hmac
import logging
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from . import crypto_engine as ce
from .keystore import Keystore, KeystoreError, KeystoreLocked
from .storage import (ActivityLog, SettingsStore, create_exclusive, decrypted_name,
                      encrypted_name, ensure_private_dir, safe_filename)

log = logging.getLogger("cipher")

MAX_TEXT_CHARS = 10 * 1024 * 1024       # 10 M characters of plaintext
MAX_TOKEN_CHARS = 16 * 1024 * 1024
MAX_KEYFILE_BYTES = 64 * 1024
CLIENT_HEADER = "x-cipher-client"
SESSION_COOKIE = "cipher_session"
LOCKED_PAGE = ("<!doctype html><meta charset=utf-8><title>CIPHER</title>"
               "<body style='background:#0a0f1d;color:#e7ebf4;font-family:system-ui;padding:60px'>"
               "<h1>CIPHER session required</h1><p>For your protection, open the link that was printed "
               "in the terminal when CIPHER started (it contains a one-time access token).</p></body>")


# --------------------------------------------------------------------------- #
# Request models
# --------------------------------------------------------------------------- #

class Credential(BaseModel):
    mode: Literal["password", "key", "raw"] = "password"
    password: Optional[str] = Field(default=None, max_length=ce.MAX_PASSWORD_LEN)
    key_id: Optional[str] = Field(default=None, max_length=32)
    raw_key: Optional[str] = Field(default=None, max_length=200)


class TextEncryptRequest(BaseModel):
    text: str = Field(max_length=MAX_TEXT_CHARS)
    credential: Credential


class TextDecryptRequest(BaseModel):
    token: str = Field(max_length=MAX_TOKEN_CHARS)
    credential: Credential


class TokenRequest(BaseModel):
    token: str = Field(max_length=MAX_TOKEN_CHARS)


class PasswordRequest(BaseModel):
    password: str = Field(max_length=ce.MAX_PASSWORD_LEN)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=ce.MAX_PASSWORD_LEN)
    new_password: str = Field(max_length=ce.MAX_PASSWORD_LEN)


class LabelRequest(BaseModel):
    label: Optional[str] = Field(default=None, max_length=200)


class ImportKeyRequest(BaseModel):
    key: str = Field(max_length=200)
    label: Optional[str] = Field(default=None, max_length=200)


# --------------------------------------------------------------------------- #
# Application factory
# --------------------------------------------------------------------------- #

def create_app(data_dir: Path | str, frontend_dir: Path | str | None = None,
               access_token: Optional[str] = None) -> FastAPI:
    """Build the app.

    access_token: when set (run.py always sets one), every request must carry
    the HttpOnly session cookie obtained by opening the one-time launch URL
    printed in the terminal. This stops OTHER local OS users from reaching the
    loopback API.
    """
    data_dir = ensure_private_dir(Path(data_dir).resolve())
    tmp_dir = ensure_private_dir(data_dir / "tmp")
    # Multipart uploads are spooled to disk by the form parser; keep those
    # spool files inside our private (0700) directory instead of the shared
    # system temp folder.
    tempfile.tempdir = str(tmp_dir)
    # Remove stale temp files left by a crash (they are never plaintext outputs
    # that were "released", but delete them anyway).
    for p in tmp_dir.iterdir():
        try:
            p.unlink()
        except OSError:
            pass

    settings = SettingsStore(data_dir)
    activity = ActivityLog(data_dir, settings)
    keystore = Keystore(data_dir,
                        iterations_fn=lambda: settings.settings.pbkdf2_iterations,
                        autolock_fn=lambda: settings.settings.keystore_autolock_minutes)
    selftest = ce.self_test()
    started = time.time()

    app = FastAPI(title="CIPHER Local API", version=__version__,
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
    app.state.keystore = keystore
    app.state.settings = settings
    app.add_middleware(TrustedHostMiddleware,
                       allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])

    # ---- middleware: client header + security headers ---------------------
    @app.middleware("http")
    async def security_mw(request: Request, call_next):
        path = request.url.path
        if access_token:
            supplied = request.query_params.get("token")
            if supplied is not None and hmac.compare_digest(supplied, access_token):
                r = RedirectResponse("/", status_code=303)
                r.set_cookie(SESSION_COOKIE, access_token, httponly=True, samesite="strict", path="/")
                return r
            cookie = request.cookies.get(SESSION_COOKIE, "")
            if not hmac.compare_digest(cookie.encode(), access_token.encode()):
                if path.startswith("/api/"):
                    return JSONResponse({"error": "unauthorized", "message":
                                         "Session expired. Open the link printed in the terminal."}, status_code=401)
                return HTMLResponse(LOCKED_PAGE, status_code=401)
        is_api = path.startswith("/api/") and not path.startswith(("/api/docs", "/api/openapi.json"))
        if is_api and request.headers.get(CLIENT_HEADER) != "1":
            return JSONResponse({"error": "forbidden",
                                 "message": f"Missing {CLIENT_HEADER} header."}, status_code=403)
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if not path.startswith("/api/docs"):
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
                "frame-ancestors 'none'")
        if is_api:
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---- error mapping (fail closed, never echo inputs) --------------------
    def err(status: int, code: str, message: str):
        return JSONResponse({"error": code, "message": message}, status_code=status)

    @app.exception_handler(RequestValidationError)
    async def _validation(_req, exc: RequestValidationError):
        # Never echo request bodies back (they may contain passwords or plaintext).
        fields = sorted({".".join(str(p) for p in e.get("loc", []) if p != "body") for e in exc.errors()})
        return err(422, "invalid_request", "Invalid or missing fields: " + ", ".join(f for f in fields if f))

    @app.exception_handler(ce.AuthenticationError)
    async def _auth(_r, e):
        return err(403, "authentication_failed", str(e))

    @app.exception_handler(ce.KeyMismatchError)
    async def _mismatch(_r, e):
        return err(409, "key_mismatch", str(e))

    @app.exception_handler(ce.FormatError)
    async def _fmt(_r, e):
        return err(400, "invalid_format", str(e))

    @app.exception_handler(ce.InvalidSecretError)
    async def _secret(_r, e):
        return err(400, "invalid_secret", str(e))

    @app.exception_handler(KeystoreLocked)
    async def _locked(_r, e):
        return err(423, "keystore_locked", str(e))

    @app.exception_handler(KeystoreError)
    async def _ks(_r, e):
        return err(400, "keystore_error", str(e))

    @app.exception_handler(ValueError)
    async def _val(_r, e):
        return err(400, "invalid_request", str(e))

    @app.exception_handler(Exception)
    async def _any(_r, e):
        log.error("Internal error: %s", type(e).__name__)  # no message: may contain data
        return err(500, "internal_error", "An internal error occurred. No output was produced.")

    # ---- helpers -------------------------------------------------------------
    def resolve(cred: Credential, encrypting: bool) -> ce.Secret:
        if cred.mode == "password":
            if encrypting:
                ce.validate_new_password(cred.password or "")
            return ce.PasswordSecret(cred.password or "")
        if cred.mode == "key":
            if not cred.key_id:
                raise ce.InvalidSecretError("Select a key from the key store.")
            return keystore.get(cred.key_id)
        if not cred.raw_key:
            raise ce.InvalidSecretError("Enter a raw 256-bit key.")
        return ce.KeySecret(ce.parse_raw_key(cred.raw_key))

    def enc_kwargs():
        s = settings.settings
        return {"iterations": s.pbkdf2_iterations, "chunk_size": s.chunk_size_kib * 1024}

    def kid_of(secret):
        return secret.key_id if isinstance(secret, ce.KeySecret) else None

    def new_temp():
        fd, path = tempfile.mkstemp(prefix="op-", suffix=".part", dir=tmp_dir)
        return Path(path), os.fdopen(fd, "w+b")

    def unlink(p: Path):
        try:
            p.unlink()
        except FileNotFoundError:
            pass

    def publish(tmp_path: Path, name: str, destination: str, content_type: str):
        """Release a fully-verified temp file to the browser or the output folder."""
        if destination == "folder":
            final, fh = create_exclusive(settings.output_dir(), name)
            try:
                with fh, open(tmp_path, "rb") as src:
                    shutil.copyfileobj(src, fh, 1024 * 1024)
            except BaseException:
                fh.close()
                unlink(final)
                raise
            finally:
                unlink(tmp_path)
            return JSONResponse({"saved": True, "filename": final.name,
                                 "directory": str(final.parent), "bytes": final.stat().st_size})
        return FileResponse(tmp_path, filename=name, media_type=content_type,
                            background=BackgroundTask(unlink, tmp_path))

    def form_credential(mode, password, key_id, raw_key) -> Credential:
        return Credential(mode=mode, password=password, key_id=key_id, raw_key=raw_key)

    # ======================================================================= #
    # Status
    # ======================================================================= #
    @app.get("/api/status", tags=["status"])
    def status():
        s = settings.settings
        return {
            "app": "CIPHER", "version": __version__,
            "engine": {"algorithm": ce.ALG_AES256GCM, "kdf": ce.KDF_PBKDF2,
                       "raw_key_kdf": ce.KDF_HKDF, "format_version": ce.FORMAT_VERSION,
                       "iterations": s.pbkdf2_iterations, "chunk_size": s.chunk_size_kib * 1024},
            "self_test": selftest,
            "keystore": keystore.status(),
            "local_only": True,
            "uptime_seconds": int(time.time() - started),
            "data_dir": str(data_dir),
            "output_dir": str(settings.output_dir()),
        }

    # ======================================================================= #
    # Text
    # ======================================================================= #
    @app.post("/api/text/encrypt", tags=["text"])
    def text_encrypt(req: TextEncryptRequest):
        secret = resolve(req.credential, encrypting=True)
        try:
            token = ce.encrypt_text(req.text, secret, **enc_kwargs())
        except Exception:
            activity.add(op="text_encrypt", status="failed", mode=req.credential.mode)
            raise
        activity.add(op="text_encrypt", status="ok", mode=req.credential.mode,
                     bytes=len(req.text.encode("utf-8")), key_id=kid_of(secret))
        return {"token": token, "length": len(token), "key_id": kid_of(secret)}

    @app.post("/api/text/decrypt", tags=["text"])
    def text_decrypt(req: TextDecryptRequest):
        try:
            secret = resolve(req.credential, encrypting=False)
            text = ce.decrypt_text(req.token, secret)
        except ce.CipherError as e:
            activity.add(op="text_decrypt", status="failed", mode=req.credential.mode,
                         detail=type(e).__name__)
            raise
        activity.add(op="text_decrypt", status="ok", mode=req.credential.mode,
                     bytes=len(text.encode("utf-8")), key_id=kid_of(secret))
        return {"text": text, "verified": True}

    @app.post("/api/text/inspect", tags=["text"])
    def text_inspect(req: TokenRequest):
        return ce.inspect(ce.from_token(req.token))

    # ======================================================================= #
    # Files
    # ======================================================================= #
    @app.post("/api/file/encrypt", tags=["files"])
    def file_encrypt(file: UploadFile = File(...),
                     mode: str = Form("password"), password: Optional[str] = Form(None),
                     key_id: Optional[str] = Form(None), raw_key: Optional[str] = Form(None),
                     destination: Literal["download", "folder"] = Form("download")):
        cred = form_credential(mode, password, key_id, raw_key)
        secret = resolve(cred, encrypting=True)
        tmp_path, fh = new_temp()
        try:
            with fh:
                ce.encrypt_stream(file.file, fh, secret, content="file", **enc_kwargs())
            size = tmp_path.stat().st_size
        except BaseException:
            unlink(tmp_path)
            activity.add(op="file_encrypt", status="failed", mode=cred.mode)
            raise
        activity.add(op="file_encrypt", status="ok", mode=cred.mode, bytes=size,
                     key_id=kid_of(secret), detail=destination)
        return publish(tmp_path, encrypted_name(file.filename or "file"), destination,
                       "application/octet-stream")

    @app.post("/api/file/decrypt", tags=["files"])
    def file_decrypt(file: UploadFile = File(...),
                     mode: str = Form("password"), password: Optional[str] = Form(None),
                     key_id: Optional[str] = Form(None), raw_key: Optional[str] = Form(None),
                     destination: Literal["download", "folder"] = Form("download")):
        cred = form_credential(mode, password, key_id, raw_key)
        tmp_path, fh = new_temp()
        try:
            secret = resolve(cred, encrypting=False)
            with fh:
                header = ce.decrypt_stream(file.file, fh, secret)
            size = tmp_path.stat().st_size
        except BaseException as e:
            unlink(tmp_path)  # fail closed: discard any partially written plaintext
            activity.add(op="file_decrypt", status="failed", mode=cred.mode, detail=type(e).__name__)
            raise
        activity.add(op="file_decrypt", status="ok", mode=cred.mode, bytes=size,
                     key_id=kid_of(secret), detail=destination)
        name = decrypted_name(file.filename or "decrypted")
        if header.content == "text" and not name.endswith(".txt"):
            name += ".txt"
        return publish(tmp_path, name, destination, "application/octet-stream")

    @app.post("/api/file/verify", tags=["files"])
    def file_verify(file: UploadFile = File(...),
                    mode: str = Form("password"), password: Optional[str] = Form(None),
                    key_id: Optional[str] = Form(None), raw_key: Optional[str] = Form(None)):
        cred = form_credential(mode, password, key_id, raw_key)
        try:
            header = ce.verify_stream(file.file, resolve(cred, encrypting=False))
        except ce.CipherError as e:
            activity.add(op="file_verify", status="failed", mode=cred.mode, detail=type(e).__name__)
            raise
        activity.add(op="file_verify", status="ok", mode=cred.mode)
        return {"valid": True, "message": "All data authenticated successfully. The file is intact.",
                **header.public_info()}

    @app.post("/api/file/inspect", tags=["files"])
    def file_inspect(file: UploadFile = File(...)):
        info = ce.inspect(file.file)
        file.file.seek(0, os.SEEK_END)
        info["file_bytes"] = file.file.tell()
        return info

    # ======================================================================= #
    # Key store
    # ======================================================================= #
    @app.get("/api/keystore", tags=["keys"])
    def ks_status():
        return keystore.status()

    @app.post("/api/keystore/create", tags=["keys"])
    def ks_create(req: PasswordRequest):
        keystore.create(req.password)
        activity.add(op="keystore_create", status="ok")
        return keystore.status()

    @app.post("/api/keystore/unlock", tags=["keys"])
    def ks_unlock(req: PasswordRequest):
        try:
            keystore.unlock(req.password)
        except ce.CipherError:
            activity.add(op="keystore_unlock", status="failed")
            raise
        activity.add(op="keystore_unlock", status="ok")
        return keystore.status()

    @app.post("/api/keystore/lock", tags=["keys"])
    def ks_lock():
        keystore.lock()
        return keystore.status()

    @app.post("/api/keystore/password", tags=["keys"])
    def ks_password(req: ChangePasswordRequest):
        keystore.change_password(req.current_password, req.new_password)
        activity.add(op="keystore_password", status="ok")
        return keystore.status()

    @app.get("/api/keys", tags=["keys"])
    def keys_list():
        return {"keys": keystore.list()}

    @app.post("/api/keys/generate", tags=["keys"])
    def keys_generate(req: LabelRequest):
        k = keystore.generate(req.label)
        activity.add(op="key_generate", status="ok", key_id=k["id"])
        return k

    @app.post("/api/keys/import", tags=["keys"])
    def keys_import(req: ImportKeyRequest):
        k = keystore.add(ce.parse_raw_key(req.key), req.label)
        activity.add(op="key_import", status="ok", key_id=k["id"])
        return k

    @app.post("/api/keys/import-file", tags=["keys"])
    def keys_import_file(file: UploadFile = File(...), password: str = Form(...),
                         label: Optional[str] = Form(None)):
        blob = file.file.read(MAX_KEYFILE_BYTES + 1)
        if len(blob) > MAX_KEYFILE_BYTES:
            raise ce.FormatError("Key file is too large.")
        k = keystore.import_key_file(blob, password, label)
        activity.add(op="key_import", status="ok", key_id=k["id"])
        return k

    @app.post("/api/keys/{kid}/export", tags=["keys"])
    def keys_export(kid: str, req: PasswordRequest):
        blob = keystore.export_key(kid, req.password)
        activity.add(op="key_export", status="ok", key_id=kid)
        return Response(blob, media_type="application/octet-stream", headers={
            "Content-Disposition": f'attachment; filename="cipher-key-{safe_filename(kid)}.cipherkey"'})

    @app.patch("/api/keys/{kid}", tags=["keys"])
    def keys_rename(kid: str, req: LabelRequest):
        return keystore.rename(kid, req.label or "")

    @app.delete("/api/keys/{kid}", tags=["keys"])
    def keys_delete(kid: str):
        keystore.delete(kid)
        activity.add(op="key_delete", status="ok", key_id=kid)
        return {"deleted": kid}

    # ======================================================================= #
    # Settings, activity, storage
    # ======================================================================= #
    @app.get("/api/settings", tags=["settings"])
    def settings_get():
        d = settings.as_dict()
        d["limits"] = {k: list(v) for k, v in settings.settings.LIMITS.items()}
        return d

    @app.put("/api/settings", tags=["settings"])
    def settings_put(patch: dict):
        settings.update(patch)
        return settings_get()

    @app.get("/api/activity", tags=["activity"])
    def activity_get():
        return {"entries": activity.entries(), "enabled": settings.settings.activity_log_enabled}

    @app.delete("/api/activity", tags=["activity"])
    def activity_clear():
        activity.clear()
        return {"entries": []}

    def _stored(name: str) -> Path:
        out = settings.output_dir()
        if safe_filename(name) != name:
            raise ValueError("Invalid filename.")
        p = (out / name)
        if p.resolve().parent != out.resolve() or not p.is_file():
            raise KeystoreError("File not found in the output folder.")
        return p

    @app.get("/api/storage", tags=["storage"])
    def storage_list():
        out = settings.output_dir()
        files = []
        for p in sorted(out.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if p.is_file() and not p.name.startswith("."):
                st = p.stat()
                files.append({"name": p.name, "bytes": st.st_size, "modified": int(st.st_mtime)})
        return {"directory": str(out), "files": files[:500],
                "total_bytes": sum(f["bytes"] for f in files)}

    @app.get("/api/storage/files/{name}", tags=["storage"])
    def storage_download(name: str):
        p = _stored(name)
        return FileResponse(p, filename=p.name, media_type="application/octet-stream")

    @app.delete("/api/storage/files/{name}", tags=["storage"])
    def storage_delete(name: str):
        _stored(name).unlink()
        return {"deleted": name}

    # ---- static frontend -----------------------------------------------------
    if frontend_dir:
        app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")
    return app
