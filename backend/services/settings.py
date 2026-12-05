"""User preferences stored in `<data>/settings.json` (no secrets, ever)."""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any, ClassVar

from ..core import engine as ce
from ..core.fileops import (
    StorageError,
    atomic_write,
    ensure_private_dir,
    ensure_user_dir,
)


class SettingsError(ValueError):
    """An invalid settings value. The message is safe to show to the user."""


@dataclass
class Settings:
    # Encryption (password key derivation for NEW data; decryption reads the file header)
    password_kdf: str = "argon2id"  # noqa: S105 - algorithm name, not a password
    argon2_memory_mib: int = ce.ARGON2_DEFAULT_MEMORY_KIB // 1024
    argon2_iterations: int = ce.ARGON2_DEFAULT_ITERATIONS
    pbkdf2_iterations: int = ce.DEFAULT_ITERATIONS
    chunk_size_kib: int = ce.DEFAULT_CHUNK_SIZE // 1024
    hide_filenames: bool = False
    # Key store
    keystore_autolock_minutes: int = 15
    # Activity
    activity_log_enabled: bool = True
    activity_log_limit: int = 100
    # Files
    output_dir: str = ""                 # empty -> <data>/output
    default_destination: str = "download"
    # Appearance and interface
    theme: str = "dark"
    accent: str = "blue"
    density: str = "comfortable"
    font_scale: int = 100
    reduce_motion: bool = False
    show_tooltips: bool = True
    onboarding_completed: bool = False

    INT_LIMITS: ClassVar[dict[str, tuple[int, int]]] = {
        "pbkdf2_iterations": (ce.MIN_ENCRYPT_ITERATIONS, 5_000_000),
        "argon2_memory_mib": (ce.ARGON2_MIN_ENCRYPT_MEMORY_KIB // 1024, ce.ARGON2_MAX_MEMORY_KIB // 1024),
        "argon2_iterations": (1, 10),
        "chunk_size_kib": (ce.MIN_CHUNK_SIZE // 1024, ce.MAX_CHUNK_SIZE // 1024),
        "activity_log_limit": (10, 1000),
        "keystore_autolock_minutes": (1, 1440),
        "font_scale": (85, 140),
    }
    CHOICES: ClassVar[dict[str, tuple[str, ...]]] = {
        "default_destination": ("download", "folder"),
        "password_kdf": ("argon2id", "pbkdf2"),
        "theme": ("dark", "light", "system"),
        "accent": ("blue", "violet", "aurora"),
        "density": ("comfortable", "compact"),
    }

    def kdf_params(self) -> ce.PasswordKdf:
        """Password KDF parameters for new encryptions, from these settings."""
        if self.password_kdf == "pbkdf2":  # noqa: S105 - algorithm name
            return ce.PasswordKdf.pbkdf2(self.pbkdf2_iterations)
        return ce.PasswordKdf(ce.KDF_ARGON2ID, self.argon2_iterations, self.argon2_memory_mib * 1024,
                              ce.ARGON2_DEFAULT_LANES)

    @classmethod
    def validate_update(cls, current: Settings, patch: dict[str, Any]) -> Settings:
        """Return a new Settings with `patch` applied, or raise SettingsError."""
        if not isinstance(patch, dict):
            raise SettingsError("Settings must be a JSON object.")
        data = asdict(current)
        bool_fields = {f.name for f in fields(cls) if f.type in ("bool", bool)}
        for k, v in patch.items():
            if k not in data:
                raise SettingsError(f"Unknown setting '{k}'.")
            if k in cls.INT_LIMITS:
                lo, hi = cls.INT_LIMITS[k]
                if not isinstance(v, int) or isinstance(v, bool) or not (lo <= v <= hi):
                    raise SettingsError(f"'{k}' must be a whole number between {lo} and {hi}.")
            elif k in cls.CHOICES:
                if v not in cls.CHOICES[k]:
                    raise SettingsError(f"'{k}' must be one of: {', '.join(cls.CHOICES[k])}.")
            elif k in bool_fields:
                if not isinstance(v, bool):
                    raise SettingsError(f"'{k}' must be true or false.")
            elif k == "output_dir":
                v = _validate_output_dir(v)
            data[k] = v
        return cls(**data)


def _validate_output_dir(v: object) -> str:
    if not isinstance(v, str) or len(v) > 1024 or "\x00" in v:
        raise SettingsError("'output_dir' must be a folder path.")
    v = v.strip()
    if v:
        p = Path(v).expanduser()
        if not p.is_absolute():
            raise SettingsError("The output folder must be an absolute path (or empty for the default).")
        if p.exists() and not p.is_dir():
            raise SettingsError("The output location exists and is not a folder.")
    return v


class SettingsStore:
    """Thread-safe settings persistence with validation on load and on update."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.path = data_dir / "settings.json"
        self._lock = threading.RLock()
        self.settings = self._load()

    def _load(self) -> Settings:
        try:
            raw = json.loads(self.path.read_text("utf-8"))
        except (FileNotFoundError, ValueError):
            return Settings()
        if not isinstance(raw, dict):
            return Settings()
        # Apply each key on its own so one bad or obsolete value cannot reset everything.
        s = Settings()
        for k, v in raw.items():
            try:
                s = Settings.validate_update(s, {k: v})
            except SettingsError:
                continue
        return s

    def update(self, patch: dict[str, Any]) -> Settings:
        with self._lock:
            new = Settings.validate_update(self.settings, patch)
            if new.output_dir and new.output_dir != self.settings.output_dir:
                ensure_user_dir(Path(new.output_dir).expanduser())
            atomic_write(self.path, json.dumps(asdict(new), indent=2).encode())
            self.settings = new
            return new

    def output_dir(self) -> Path:
        """The folder where "save to folder" results go (created if missing)."""
        s = self.settings.output_dir
        if s:
            return ensure_user_dir(Path(s).expanduser())
        return ensure_private_dir(self.data_dir / "output")

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self.settings)
        try:
            d["effective_output_dir"] = str(self.output_dir())
        except StorageError:
            d["effective_output_dir"] = None
        d["limits"] = {k: list(v) for k, v in Settings.INT_LIMITS.items()}
        d["choices"] = {k: list(v) for k, v in Settings.CHOICES.items()}
        return d
