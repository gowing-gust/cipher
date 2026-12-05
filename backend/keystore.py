"""Encrypted key store.

Raw 256-bit keys are persisted ONLY inside `data/keystore.cipher`, a regular
CIPHER container (content type "keystore") protected by the keystore password
via PBKDF2-HMAC-SHA256 + AES-256-GCM. The password itself is never stored.

While unlocked, the decrypted keys live only in process memory and are dropped
on lock, on auto-lock timeout, and on shutdown.
"""

from __future__ import annotations

import hmac
import json
import threading
import time
from pathlib import Path
from typing import Optional

from . import crypto_engine as ce
from .storage import atomic_write

MAX_LABEL = 80
MAX_KEYS = 500


class KeystoreError(Exception):
    pass


class KeystoreLocked(KeystoreError):
    pass


def _clean_label(label: Optional[str]) -> str:
    label = (label or "").strip()
    if len(label) > MAX_LABEL:
        raise KeystoreError(f"Label must be at most {MAX_LABEL} characters.")
    if any(ord(c) < 32 for c in label):
        raise KeystoreError("Label contains control characters.")
    return label or "Untitled key"


class Keystore:
    def __init__(self, data_dir: Path, iterations_fn, autolock_fn):
        self.path = data_dir / "keystore.cipher"
        self._iterations = iterations_fn
        self._autolock = autolock_fn
        self._lock = threading.RLock()
        self._password: Optional[ce.PasswordSecret] = None
        self._keys: list[dict] = []
        self._last_used = 0.0

    # ---- state ------------------------------------------------------------
    def exists(self) -> bool:
        return self.path.exists()

    def _check_timeout(self):
        if self._password and time.monotonic() - self._last_used > self._autolock() * 60:
            self.lock()

    def unlocked(self) -> bool:
        with self._lock:
            self._check_timeout()
            return self._password is not None

    def _require(self):
        self._check_timeout()
        if self._password is None:
            raise KeystoreLocked("The key store is locked. Unlock it in the Key Manager.")
        self._last_used = time.monotonic()

    def status(self) -> dict:
        with self._lock:
            u = self.unlocked()
            return {"exists": self.exists(), "unlocked": u,
                    "key_count": len(self._keys) if u else None,
                    "autolock_minutes": self._autolock()}

    # ---- persistence ------------------------------------------------------
    def _save(self):
        payload = json.dumps({"version": 1, "keys": [
            {"id": k["id"], "label": k["label"], "created": k["created"], "key": k["key"].hex()}
            for k in self._keys]}).encode()
        blob = ce.encrypt_bytes(payload, self._password, content="keystore",
                                iterations=self._iterations())
        atomic_write(self.path, blob)

    def create(self, password: str):
        with self._lock:
            if self.exists():
                raise KeystoreError("A key store already exists.")
            ce.validate_new_password(password)
            self._password = ce.PasswordSecret(password)
            self._keys = []
            self._last_used = time.monotonic()
            self._save()

    def unlock(self, password: str):
        with self._lock:
            if not self.exists():
                raise KeystoreError("No key store exists yet. Create one first.")
            secret = ce.PasswordSecret(password)
            blob = self.path.read_bytes()
            data = ce.decrypt_bytes(blob, secret, expected_content="keystore")
            try:
                obj = json.loads(data)
                keys = [{"id": k["id"], "label": k["label"], "created": int(k["created"]),
                         "key": bytes.fromhex(k["key"])} for k in obj["keys"]]
            except (ValueError, KeyError, TypeError):
                raise ce.FormatError("The key store contents are malformed.") from None
            for k in keys:
                if len(k["key"]) != ce.KEY_LEN or ce.key_id(k["key"]) != k["id"]:
                    raise ce.FormatError("The key store contains an invalid key.")
            self._password, self._keys = secret, keys
            self._last_used = time.monotonic()

    def lock(self):
        with self._lock:
            self._password = None
            self._keys = []

    def change_password(self, current: str, new: str):
        with self._lock:
            self._require()
            if not hmac.compare_digest(current.encode(), self._password.password.encode()):
                raise ce.AuthenticationError("The current key store password is incorrect.")
            ce.validate_new_password(new)
            self._password = ce.PasswordSecret(new)
            self._save()

    # ---- keys ---------------------------------------------------------------
    def list(self) -> list[dict]:
        with self._lock:
            self._require()
            return [{"id": k["id"], "label": k["label"], "created": k["created"]} for k in self._keys]

    def get(self, kid: str) -> ce.KeySecret:
        with self._lock:
            self._require()
            for k in self._keys:
                if k["id"] == kid:
                    return ce.KeySecret(k["key"])
            raise KeystoreError("No key with that identifier exists in the key store.")

    def add(self, key: bytes, label: Optional[str]) -> dict:
        with self._lock:
            self._require()
            label = _clean_label(label)
            ce.KeySecret(key)
            kid = ce.key_id(key)
            if any(k["id"] == kid for k in self._keys):
                raise KeystoreError(f"This key is already in the key store (ID {kid}).")
            if len(self._keys) >= MAX_KEYS:
                raise KeystoreError("The key store is full.")
            entry = {"id": kid, "label": label, "created": int(time.time()), "key": bytes(key)}
            self._keys.append(entry)
            self._save()
            return {"id": kid, "label": label, "created": entry["created"]}

    def generate(self, label: Optional[str]) -> dict:
        return self.add(ce.generate_key(), label)

    def rename(self, kid: str, label: str) -> dict:
        with self._lock:
            self._require()
            for k in self._keys:
                if k["id"] == kid:
                    k["label"] = _clean_label(label)
                    self._save()
                    return {"id": kid, "label": k["label"], "created": k["created"]}
            raise KeystoreError("No key with that identifier exists in the key store.")

    def delete(self, kid: str):
        with self._lock:
            self._require()
            before = len(self._keys)
            self._keys = [k for k in self._keys if k["id"] != kid]
            if len(self._keys) == before:
                raise KeystoreError("No key with that identifier exists in the key store.")
            self._save()

    # ---- backup files (.cipherkey) ------------------------------------------
    def export_key(self, kid: str, export_password: str) -> bytes:
        """Return a password-protected key backup file (CIPHER container, content 'key')."""
        with self._lock:
            self._require()
            ce.validate_new_password(export_password)
            k = next((k for k in self._keys if k["id"] == kid), None)
            if k is None:
                raise KeystoreError("No key with that identifier exists in the key store.")
            payload = json.dumps({"version": 1, "id": k["id"], "label": k["label"],
                                  "created": k["created"], "key": k["key"].hex()}).encode()
            return ce.encrypt_bytes(payload, ce.PasswordSecret(export_password), content="key",
                                    iterations=self._iterations())

    def import_key_file(self, blob: bytes, password: str, label: Optional[str]) -> dict:
        with self._lock:
            self._require()
            data = ce.decrypt_bytes(blob, ce.PasswordSecret(password), expected_content="key")
            try:
                obj = json.loads(data)
                key = bytes.fromhex(obj["key"])
            except (ValueError, KeyError, TypeError):
                raise ce.FormatError("The key file contents are malformed.") from None
            return self.add(key, label or obj.get("label"))
