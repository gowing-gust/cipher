"""Local filesystem storage: settings, activity log, safe output files.

Nothing here ever stores plaintext, passwords or keys. All files are created
with owner-only permissions (0600 / 0700) where the OS supports it.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path

from . import crypto_engine as ce

_lock = threading.RLock()


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:  # pragma: no cover - e.g. Windows / foreign FS
        pass
    return path


def atomic_write(path: Path, data: bytes) -> None:
    """Write via a private temp file in the same directory, then rename."""
    ensure_private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


# --------------------------------------------------------------------------- #
# Filenames
# --------------------------------------------------------------------------- #

_BAD = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')


def safe_filename(name: str | None, default: str = "file") -> str:
    """Reduce an untrusted client-supplied filename to a safe basename."""
    name = unicodedata.normalize("NFC", name or "")
    name = name.replace("\\", "/").split("/")[-1]
    name = _BAD.sub("_", name).strip().strip(".")
    if not name:
        name = default
    if len(name) > 200:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:180] + dot + ext[:16]) if dot else name[:200]
    return name


def encrypted_name(original: str) -> str:
    return safe_filename(original) + ".cipher"


def decrypted_name(encrypted: str) -> str:
    n = safe_filename(encrypted, "decrypted")
    if n.lower().endswith(".cipher") and len(n) > len(".cipher"):
        return n[: -len(".cipher")]
    return n + ".decrypted"


def create_exclusive(directory: Path, name: str):
    """Open a NEW file without ever overwriting: 'a.txt', 'a (1).txt', ..."""
    ensure_private_dir(directory)
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem:
        stem, ext, dot = name, "", ""
    for i in range(0, 10_000):
        cand = name if i == 0 else f"{stem} ({i}){dot}{ext}"
        p = directory / cand
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            return p, os.fdopen(fd, "wb")
        except FileExistsError:
            continue
    raise OSError("Could not find a free filename.")  # pragma: no cover


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #

@dataclass
class Settings:
    pbkdf2_iterations: int = ce.DEFAULT_ITERATIONS
    chunk_size_kib: int = ce.DEFAULT_CHUNK_SIZE // 1024
    activity_log_enabled: bool = True
    activity_log_limit: int = 100
    keystore_autolock_minutes: int = 15
    output_dir: str = ""  # empty -> <data>/output

    LIMITS = {
        "pbkdf2_iterations": (ce.MIN_ENCRYPT_ITERATIONS, 5_000_000),
        "chunk_size_kib": (ce.MIN_CHUNK_SIZE // 1024, ce.MAX_CHUNK_SIZE // 1024),
        "activity_log_limit": (10, 1000),
        "keystore_autolock_minutes": (1, 1440),
    }

    @classmethod
    def validate_update(cls, current: "Settings", patch: dict) -> "Settings":
        data = asdict(current)
        for k, v in patch.items():
            if k not in data:
                raise ValueError(f"Unknown setting '{k}'.")
            if k in cls.LIMITS:
                lo, hi = cls.LIMITS[k]
                if not isinstance(v, int) or isinstance(v, bool) or not (lo <= v <= hi):
                    raise ValueError(f"'{k}' must be an integer between {lo} and {hi}.")
            elif k == "activity_log_enabled":
                if not isinstance(v, bool):
                    raise ValueError("'activity_log_enabled' must be true or false.")
            elif k == "output_dir":
                if not isinstance(v, str) or len(v) > 1024 or "\x00" in v:
                    raise ValueError("'output_dir' must be a path.")
                if v.strip():
                    p = Path(v).expanduser()
                    if not p.is_absolute():
                        raise ValueError("'output_dir' must be an absolute path (or empty for the default).")
                    if p.exists() and not p.is_dir():
                        raise ValueError("'output_dir' exists and is not a directory.")
                v = v.strip()
            data[k] = v
        return cls(**data)


class SettingsStore:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.path = data_dir / "settings.json"
        self.settings = self._load()

    def _load(self) -> Settings:
        try:
            raw = json.loads(self.path.read_text("utf-8"))
            return Settings.validate_update(Settings(), raw if isinstance(raw, dict) else {})
        except (FileNotFoundError, ValueError, json.JSONDecodeError):
            return Settings()

    def update(self, patch: dict) -> Settings:
        with _lock:
            new = Settings.validate_update(self.settings, patch)
            if new.output_dir:
                ensure_private_dir(Path(new.output_dir).expanduser())
            atomic_write(self.path, json.dumps(asdict(new), indent=2).encode())
            self.settings = new
            return new

    def output_dir(self) -> Path:
        s = self.settings.output_dir
        return ensure_private_dir(Path(s).expanduser() if s else self.data_dir / "output")

    def as_dict(self) -> dict:
        d = asdict(self.settings)
        d["effective_output_dir"] = str(self.output_dir())
        return d


# --------------------------------------------------------------------------- #
# Activity log -- metadata only (operation, status, size, key id). Never
# plaintext, never passwords, never keys.
# --------------------------------------------------------------------------- #

class ActivityLog:
    ALLOWED = {"op", "status", "bytes", "mode", "key_id", "detail"}

    def __init__(self, data_dir: Path, settings: SettingsStore):
        self.path = data_dir / "activity.json"
        self.settings = settings

    def entries(self) -> list:
        try:
            v = json.loads(self.path.read_text("utf-8"))
            return v if isinstance(v, list) else []
        except (FileNotFoundError, json.JSONDecodeError):
            return []

    def add(self, **fields) -> None:
        if not self.settings.settings.activity_log_enabled:
            return
        entry = {k: v for k, v in fields.items() if k in self.ALLOWED and v is not None}
        entry["time"] = int(time.time())
        with _lock:
            items = [entry] + self.entries()
            items = items[: self.settings.settings.activity_log_limit]
            atomic_write(self.path, json.dumps(items).encode())

    def clear(self) -> None:
        with _lock:
            atomic_write(self.path, b"[]")
