"""Encrypted key store.

Raw 256-bit keys are persisted ONLY inside `data/keystore.cipher`, a normal
CIPHER container (content type "keystore") protected by the key store
password via PBKDF2-HMAC-SHA256 + AES-256-GCM. The password is never stored.

While unlocked, the decrypted keys live only in process memory. They are
dropped on lock, on auto-lock timeout and on shutdown. Python cannot securely
wipe memory; this limitation is documented in SECURITY.md.

Repeated failed unlock attempts trigger a growing delay (in memory, per
process), which slows online guessing on top of the PBKDF2 cost.
"""

from __future__ import annotations

import hmac
import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..core import engine as ce
from ..core.fileops import atomic_write

MAX_LABEL = 80
MAX_DESCRIPTION = 500
MAX_KEYS = 500
PAYLOAD_VERSION = 2
BACKOFF_FREE_ATTEMPTS = 3      # failures allowed before delays start
BACKOFF_MAX_SECONDS = 30.0


class KeystoreError(Exception):
    """A key store operation failed. The message is safe to show."""


class KeystoreLocked(KeystoreError):
    pass


class KeystoreThrottled(KeystoreError):
    def __init__(self, retry_after: float):
        super().__init__(f"Too many failed attempts. Wait {int(retry_after) + 1} seconds and try again.")
        self.retry_after = retry_after


class KeyNotFound(KeystoreError):
    def __init__(self) -> None:
        super().__init__("No key with that identifier exists in the key store.")


def _clean_text(value: str | None, limit: int, what: str, default: str) -> str:
    value = (value or "").strip()
    if len(value) > limit:
        raise KeystoreError(f"{what} must be at most {limit} characters.")
    if any(ord(c) < 32 and c not in "\n\t" for c in value) or (what == "Label" and "\n" in value):
        raise KeystoreError(f"{what} contains control characters.")
    return value or default


def _public(k: dict[str, Any]) -> dict[str, Any]:
    """Key metadata safe to return through the API (never the key itself)."""
    return {"id": k["id"], "label": k["label"], "description": k["description"], "created": k["created"]}


class Keystore:
    def __init__(self, data_dir: Path, iterations_fn: Callable[[], int], autolock_fn: Callable[[], int]):
        self.path = data_dir / "keystore.cipher"
        self._iterations = iterations_fn
        self._autolock = autolock_fn
        self._lock = threading.RLock()
        self._password: ce.PasswordSecret | None = None
        self._keys: list[dict[str, Any]] = []
        self._last_used = 0.0
        self._failures = 0
        self._blocked_until = 0.0

    # ---- state ------------------------------------------------------------
    def exists(self) -> bool:
        return self.path.exists()

    def _check_timeout(self) -> None:
        if self._password and time.monotonic() - self._last_used > self._autolock() * 60:
            self.lock()

    def unlocked(self) -> bool:
        with self._lock:
            self._check_timeout()
            return self._password is not None

    def _require(self) -> ce.PasswordSecret:
        self._check_timeout()
        if self._password is None:
            raise KeystoreLocked("The key store is locked. Unlock it in the Key Manager.")
        self._last_used = time.monotonic()
        return self._password

    def status(self) -> dict[str, Any]:
        with self._lock:
            u = self.unlocked()
            remaining = None
            if u:
                remaining = max(0, int(self._autolock() * 60 - (time.monotonic() - self._last_used)))
            return {"exists": self.exists(), "unlocked": u,
                    "key_count": len(self._keys) if u else None,
                    "autolock_minutes": self._autolock(), "autolock_remaining_seconds": remaining}

    # ---- persistence ------------------------------------------------------
    def _save(self) -> None:
        password = self._require()
        payload = json.dumps({"version": PAYLOAD_VERSION, "keys": [
            {**_public(k), "key": k["key"].hex()} for k in self._keys]}).encode()
        blob = ce.encrypt_bytes(payload, password, content=ce.CONTENT_KEYSTORE,
                                iterations=self._iterations())
        atomic_write(self.path, blob)

    def create(self, password: str) -> None:
        with self._lock:
            if self.exists():
                raise KeystoreError("A key store already exists.")
            ce.validate_new_password(password)
            self._password = ce.PasswordSecret(password)
            self._keys = []
            self._last_used = time.monotonic()
            self._save()

    def _throttle_check(self) -> None:
        wait = self._blocked_until - time.monotonic()
        if wait > 0:
            raise KeystoreThrottled(wait)

    def _register_failure(self) -> None:
        self._failures += 1
        if self._failures > BACKOFF_FREE_ATTEMPTS:
            delay = min(2.0 ** (self._failures - BACKOFF_FREE_ATTEMPTS), BACKOFF_MAX_SECONDS)
            self._blocked_until = time.monotonic() + delay

    def unlock(self, password: str) -> None:
        with self._lock:
            if not self.exists():
                raise KeystoreError("No key store exists yet. Create one first.")
            self._throttle_check()
            secret = ce.PasswordSecret(password)
            blob = self.path.read_bytes()
            try:
                data = ce.decrypt_bytes(blob, secret, expected_content=ce.CONTENT_KEYSTORE)
            except ce.AuthenticationError:
                self._register_failure()
                raise ce.AuthenticationError("The key store password is incorrect "
                                             "(or the key store file is damaged).") from None
            keys = self._parse_payload(data)
            self._password, self._keys = secret, keys
            self._failures, self._blocked_until = 0, 0.0
            self._last_used = time.monotonic()

    @staticmethod
    def _parse_payload(data: bytes) -> list[dict[str, Any]]:
        try:
            obj = json.loads(data)
            keys = [{"id": k["id"], "label": k["label"], "description": k.get("description", ""),
                     "created": int(k["created"]), "key": bytes.fromhex(k["key"])} for k in obj["keys"]]
        except (ValueError, KeyError, TypeError):
            raise ce.FormatError("The key store contents are malformed.") from None
        for k in keys:
            if len(k["key"]) != ce.KEY_LEN or ce.key_id(k["key"]) != k["id"]:
                raise ce.FormatError("The key store contains an invalid key.")
        return keys

    def lock(self) -> None:
        with self._lock:
            self._password = None
            self._keys = []

    def change_password(self, current: str, new: str) -> None:
        with self._lock:
            password = self._require()
            if not hmac.compare_digest(current.encode(), password.password.encode()):
                raise ce.AuthenticationError("The current key store password is incorrect.")
            ce.validate_new_password(new)
            self._password = ce.PasswordSecret(new)
            self._save()

    # ---- keys ---------------------------------------------------------------
    def _find(self, kid: str) -> dict[str, Any]:
        for k in self._keys:
            if k["id"] == kid:
                return k
        raise KeyNotFound()

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            self._require()
            return [_public(k) for k in self._keys]

    def get(self, kid: str) -> ce.KeySecret:
        with self._lock:
            self._require()
            return ce.KeySecret(self._find(kid)["key"])

    def add(self, key: bytes, label: str | None, description: str | None = None) -> dict[str, Any]:
        with self._lock:
            self._require()
            label = _clean_text(label, MAX_LABEL, "Label", "Untitled key")
            description = _clean_text(description, MAX_DESCRIPTION, "Description", "")
            ce.KeySecret(key)
            kid = ce.key_id(key)
            if any(k["id"] == kid for k in self._keys):
                raise KeystoreError(f"This key is already in the key store (ID {kid}).")
            if len(self._keys) >= MAX_KEYS:
                raise KeystoreError("The key store is full.")
            entry = {"id": kid, "label": label, "description": description,
                     "created": int(time.time()), "key": bytes(key)}
            self._keys.append(entry)
            try:
                self._save()
            except BaseException:
                self._keys.remove(entry)  # never report success for a key that was not persisted
                raise
            return _public(entry)

    def generate(self, label: str | None, description: str | None = None) -> dict[str, Any]:
        return self.add(ce.generate_key(), label, description)

    def update(self, kid: str, label: str | None = None, description: str | None = None) -> dict[str, Any]:
        with self._lock:
            self._require()
            k = self._find(kid)
            old = (k["label"], k["description"])
            if label is not None:
                k["label"] = _clean_text(label, MAX_LABEL, "Label", "Untitled key")
            if description is not None:
                k["description"] = _clean_text(description, MAX_DESCRIPTION, "Description", "")
            try:
                self._save()
            except BaseException:
                k["label"], k["description"] = old
                raise
            return _public(k)

    def delete(self, kid: str) -> None:
        with self._lock:
            self._require()
            k = self._find(kid)
            self._keys.remove(k)
            try:
                self._save()
            except BaseException:
                self._keys.append(k)
                raise

    # ---- backup files (.cipherkey) ------------------------------------------
    def export_key(self, kid: str, export_password: str) -> bytes:
        """Return a password-protected key backup (a CIPHER container with content 'key')."""
        with self._lock:
            self._require()
            ce.validate_new_password(export_password)
            k = self._find(kid)
            payload = json.dumps({"version": PAYLOAD_VERSION, **_public(k), "key": k["key"].hex()}).encode()
            return ce.encrypt_bytes(payload, ce.PasswordSecret(export_password), content=ce.CONTENT_KEY,
                                    iterations=self._iterations())

    def import_key_file(self, blob: bytes, password: str, label: str | None) -> dict[str, Any]:
        with self._lock:
            self._require()
            data = ce.decrypt_bytes(blob, ce.PasswordSecret(password), expected_content=ce.CONTENT_KEY)
            try:
                obj = json.loads(data)
                key = bytes.fromhex(obj["key"])
            except (ValueError, KeyError, TypeError):
                raise ce.FormatError("The key file contents are malformed.") from None
            return self.add(key, label or obj.get("label"), obj.get("description"))
