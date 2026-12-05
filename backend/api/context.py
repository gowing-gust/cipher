"""Shared application state and helpers used by every router."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, Request

from ..config import Config
from ..core import engine as ce
from ..errors import AppError
from ..services.activity import ActivityLog
from ..services.jobs import JobManager, UploadStore
from ..services.keystore import Keystore
from ..services.settings import SettingsStore

LINK_TTL_SECONDS = 120


@dataclass
class AppContext:
    config: Config
    data_dir: Path
    settings: SettingsStore
    activity: ActivityLog
    keystore: Keystore
    uploads: UploadStore
    jobs: JobManager
    selftest: dict[str, Any]
    log_file: Path | None
    started: float = field(default_factory=time.time)
    server: Any = None  # uvicorn.Server when launched by run.py (enables "Quit CIPHER")
    _audit: Any = None  # backend.audit.service.AuditService, created on first use
    _links: dict[str, tuple[Path, str, float]] = field(default_factory=dict)
    _links_lock: threading.Lock = field(default_factory=threading.Lock)

    # ---- security auditor (separate subsystem; never touches key material) ----
    def audit_service(self) -> Any:
        if self._audit is None:
            from ..audit.service import AuditService
            self._audit = AuditService(self.data_dir, config=self.config, settings_fn=lambda: self.settings.settings)
        return self._audit

    # ---- credentials --------------------------------------------------------
    def resolve_secret(self, cred: Any, encrypting: bool) -> ce.Secret:
        """Turn a Credential request model into an engine secret (validated)."""
        if cred.mode == "password":
            if encrypting:
                ce.validate_new_password(cred.password or "")
            return ce.PasswordSecret(cred.password or "")
        if cred.mode == "key":
            if not cred.key_id:
                raise ce.InvalidSecretError("Select a key from the key store.")
            return self.keystore.get(cred.key_id, for_encryption=encrypting)
        if not cred.raw_key:
            raise ce.InvalidSecretError("Enter a raw 256-bit key.")
        return ce.KeySecret(ce.parse_raw_key(cred.raw_key))

    def encryption_params(self) -> dict[str, Any]:
        s = self.settings.settings
        return {"password_kdf": s.kdf_params(), "chunk_size": s.chunk_size_kib * 1024}

    # ---- one-time download links for files in the output folder --------------
    def create_link(self, path: Path, name: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._links_lock:
            self._links = {k: v for k, v in self._links.items() if v[2] > now}
            self._links[token] = (path, name, now + LINK_TTL_SECONDS)
        return token

    def redeem_link(self, token: str) -> tuple[Path, str]:
        with self._links_lock:
            item = self._links.pop(token, None)
        if item is None or item[2] < time.time():
            raise AppError(404, "not_found", "This download link is invalid or has expired.")
        return item[0], item[1]


def get_ctx(request: Request) -> AppContext:
    ctx: AppContext = request.app.state.ctx
    return ctx


Ctx = Annotated[AppContext, Depends(get_ctx)]


def ok(data: Any) -> dict[str, Any]:
    """Standard success envelope."""
    return {"ok": True, "data": data}


def key_id_of(secret: ce.Secret) -> str | None:
    return secret.key_id if isinstance(secret, ce.KeySecret) else None
