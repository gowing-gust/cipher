"""Encrypted key store.

Raw 256-bit keys are persisted ONLY inside `data/keystore.cipher`, a normal
CIPHER container (content type "keystore") protected by the key store
password via Argon2id (or PBKDF2 if selected in the settings) + AES-256-GCM. The password is never stored.

While unlocked, the decrypted keys live only in process memory. They are
dropped on lock, on auto-lock timeout and on shutdown. Python cannot securely
wipe memory; this limitation is documented in SECURITY.md.

Key rotation: `rotate()` creates a replacement key and marks the old key
"retired". Retired keys stay in the store so existing files can still be
decrypted (and re-encrypted with the replacement), but they are refused for
any new encryption.

Backups: `export_key()` writes one key, `export_backup()` writes every key
and its rotation history. Both are CIPHER containers with content type "key"
protected by a separate backup password, so a backup never contains the key
store password and the key store file itself is never exported.

Repeated failed unlock attempts trigger a growing delay (in memory, per
process), which slows online guessing on top of the key-derivation cost.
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
PAYLOAD_VERSION = 3   # 3 adds key status / rotation fields; 2 is read as all-active
STATUSES = ("active", "retired")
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
    return {"id": k["id"], "label": k["label"], "description": k["description"], "created": k["created"],
            "status": k.get("status", "active"), "retired_at": k.get("retired_at"),
            "replaced_by": k.get("replaced_by"), "rotated_from": k.get("rotated_from")}


def _entry(obj: dict[str, Any]) -> dict[str, Any]:
    """Parse one stored/backed-up key record (raises ValueError/KeyError/TypeError)."""
    status = obj.get("status", "active")
    if status not in STATUSES:
        raise ValueError("bad status")
    k = {"id": str(obj["id"]), "label": str(obj["label"]), "description": str(obj.get("description", "")),
         "created": int(obj["created"]), "key": bytes.fromhex(obj["key"]), "status": status,
         "retired_at": int(obj["retired_at"]) if obj.get("retired_at") is not None else None,
         "replaced_by": obj.get("replaced_by"), "rotated_from": obj.get("rotated_from")}
    if len(k["key"]) != ce.KEY_LEN or ce.key_id(k["key"]) != k["id"]:
        raise ce.FormatError("The key data contains an invalid key.")
    return k


def _record(k: dict[str, Any]) -> dict[str, Any]:
    return {**_public(k), "key": k["key"].hex()}


class Keystore:
    def __init__(self, data_dir: Path, kdf_fn: Callable[[], ce.PasswordKdf], autolock_fn: Callable[[], int]):
        self.path = data_dir / "keystore.cipher"
        self._kdf = kdf_fn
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
        payload = json.dumps({"version": PAYLOAD_VERSION, "keys": [_record(k) for k in self._keys]}).encode()
        blob = ce.encrypt_bytes(payload, password, content=ce.CONTENT_KEYSTORE,
                                password_kdf=self._kdf())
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
            return [_entry(k) for k in obj["keys"]]
        except ce.FormatError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ce.FormatError("The key store contents are malformed.") from None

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

    def get(self, kid: str, *, for_encryption: bool = False) -> ce.KeySecret:
        """Return a stored key. Retired keys are refused for new encryption."""
        with self._lock:
            self._require()
            k = self._find(kid)
            if for_encryption and k.get("status") == "retired":
                hint = f" Use its replacement (ID {k['replaced_by']})." if k.get("replaced_by") else ""
                raise KeystoreError(f"This key was retired by key rotation and can only decrypt.{hint}")
            return ce.KeySecret(k["key"])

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
            entry = {"id": kid, "label": label, "description": description, "created": int(time.time()),
                     "key": bytes(key), "status": "active", "retired_at": None, "replaced_by": None,
                     "rotated_from": None}
            self._keys.append(entry)
            try:
                self._save()
            except BaseException:
                self._keys.remove(entry)  # never report success for a key that was not persisted
                raise
            return _public(entry)

    def generate(self, label: str | None, description: str | None = None) -> dict[str, Any]:
        return self.add(ce.generate_key(), label, description)

    def rotate(self, kid: str, label: str | None = None) -> dict[str, Any]:
        """Create a replacement for an active key and retire the old one (atomically saved)."""
        with self._lock:
            self._require()
            old = self._find(kid)
            if old.get("status") == "retired":
                raise KeystoreError("This key has already been retired.")
            if len(self._keys) >= MAX_KEYS:
                raise KeystoreError("The key store is full.")
            now = int(time.time())
            key = ce.generate_key()
            new = {"id": ce.key_id(key), "label": _clean_text(label, MAX_LABEL, "Label", old["label"]),
                   "description": old["description"], "created": now, "key": key, "status": "active",
                   "retired_at": None, "replaced_by": None, "rotated_from": kid}
            before = dict(old)
            old.update(status="retired", retired_at=now, replaced_by=new["id"])
            self._keys.append(new)
            try:
                self._save()
            except BaseException:
                self._keys.remove(new)
                old.clear()
                old.update(before)
                raise
            return {"new": _public(new), "retired": _public(old)}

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
            payload = json.dumps({"version": PAYLOAD_VERSION, **_record(k)}).encode()
            return ce.encrypt_bytes(payload, ce.PasswordSecret(export_password), content=ce.CONTENT_KEY,
                                    password_kdf=self._kdf())

    def import_key_file(self, blob: bytes, password: str, label: str | None) -> dict[str, Any]:
        with self._lock:
            self._require()
            data = ce.decrypt_bytes(blob, ce.PasswordSecret(password), expected_content=ce.CONTENT_KEY)
            try:
                obj = json.loads(data)
                if "keys" in obj:
                    raise KeystoreError("This is a full key store backup. Use \"Restore backup\" instead.")
                key = bytes.fromhex(obj["key"])
            except KeystoreError:
                raise
            except (ValueError, KeyError, TypeError, AttributeError):
                raise ce.FormatError("The key file contents are malformed.") from None
            return self.add(key, label or obj.get("label"), obj.get("description"))

    def export_backup(self, backup_password: str) -> bytes:
        """Every key plus rotation history, encrypted with a separate backup password."""
        with self._lock:
            self._require()
            ce.validate_new_password(backup_password)
            payload = json.dumps({"version": PAYLOAD_VERSION, "kind": "backup", "created": int(time.time()),
                                  "keys": [_record(k) for k in self._keys]}).encode()
            return ce.encrypt_bytes(payload, ce.PasswordSecret(backup_password), content=ce.CONTENT_KEY,
                                    password_kdf=self._kdf())

    def restore_backup(self, blob: bytes, password: str) -> dict[str, Any]:
        """Merge keys from a backup (full or single-key). Existing keys are kept, never overwritten.

        The backup is authenticated and fully parsed before anything is added.
        """
        with self._lock:
            self._require()
            data = ce.decrypt_bytes(blob, ce.PasswordSecret(password), expected_content=ce.CONTENT_KEY)
            try:
                obj = json.loads(data)
                records = obj.get("keys", [obj])
                incoming = [_entry(r) for r in records]
            except ce.FormatError:
                raise
            except (ValueError, KeyError, TypeError, AttributeError):
                raise ce.FormatError("The backup contents are malformed.") from None
            existing = {k["id"] for k in self._keys}
            added = [k for k in incoming if k["id"] not in existing]
            if len(self._keys) + len(added) > MAX_KEYS:
                raise KeystoreError("Restoring this backup would exceed the key store limit.")
            self._keys.extend(added)
            try:
                self._save()
            except BaseException:
                for k in added:
                    self._keys.remove(k)
                raise
            return {"restored": [_public(k) for k in added],
                    "skipped": sorted(k["id"] for k in incoming if k["id"] in existing)}
