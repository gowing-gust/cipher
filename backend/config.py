"""Application configuration.

Resolution order (later wins): built-in defaults, then the `cipher.toml` file,
then environment variables, then command-line options. See cipher.example.toml.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any

from .platform_integration import PROJECT_ROOT, app_home  # noqa: F401 - PROJECT_ROOT re-exported

APP_HOME = app_home()
DEFAULT_CONFIG_FILE = APP_HOME / "cipher.toml"
LOG_LEVELS = ("debug", "info", "warning", "error")


class ConfigError(ValueError):
    """Invalid configuration. The message names the offending option."""


@dataclass(frozen=True)
class Config:
    port: int = 8765
    open_browser: bool = True
    require_session_token: bool = True
    data_dir: Path = APP_HOME / "data"
    max_upload_mib: int = 16 * 1024
    max_json_mib: int = 64
    job_workers: int = 2
    result_ttl_minutes: int = 15
    upload_ttl_minutes: int = 60
    log_level: str = "info"
    log_to_file: bool = True

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mib * 1024 * 1024

    @property
    def max_json_bytes(self) -> int:
        return self.max_json_mib * 1024 * 1024

    def validated(self) -> Config:
        checks: list[tuple[str, int, int]] = [
            ("port", 1024, 65535), ("max_upload_mib", 1, 1024 * 1024), ("max_json_mib", 1, 1024),
            ("job_workers", 1, 8), ("result_ttl_minutes", 1, 1440), ("upload_ttl_minutes", 1, 1440),
        ]
        for name, lo, hi in checks:
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ConfigError(f"Configuration '{name}' must be a whole number between {lo} and {hi}.")
        if self.log_level not in LOG_LEVELS:
            raise ConfigError(f"Configuration 'log_level' must be one of: {', '.join(LOG_LEVELS)}.")
        for name in ("open_browser", "require_session_token", "log_to_file"):
            if not isinstance(getattr(self, name), bool):
                raise ConfigError(f"Configuration '{name}' must be true or false.")
        return self


# TOML [section] key -> Config field
_TOML_MAP = {
    ("server", "port"): "port",
    ("server", "open_browser"): "open_browser",
    ("server", "require_session_token"): "require_session_token",
    ("storage", "data_dir"): "data_dir",
    ("limits", "max_upload_mib"): "max_upload_mib",
    ("limits", "max_json_mib"): "max_json_mib",
    ("limits", "job_workers"): "job_workers",
    ("limits", "result_ttl_minutes"): "result_ttl_minutes",
    ("limits", "upload_ttl_minutes"): "upload_ttl_minutes",
    ("logging", "level"): "log_level",
    ("logging", "to_file"): "log_to_file",
}
_ENV_MAP = {"CIPHER_PORT": "port", "CIPHER_DATA_DIR": "data_dir", "CIPHER_LOG_LEVEL": "log_level"}


def _from_toml(path: Path) -> dict[str, Any]:
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except FileNotFoundError:
        return {}
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"Could not read {path.name}: {e}") from None
    out: dict[str, Any] = {}
    for section, table in doc.items():
        if not isinstance(table, dict):
            raise ConfigError(f"Unknown top-level option '{section}' in {path.name}.")
        for key, value in table.items():
            name = _TOML_MAP.get((section, key))
            if name is None:
                raise ConfigError(f"Unknown option '[{section}] {key}' in {path.name}.")
            out[name] = value
    return out


def _coerce(name: str, value: Any) -> Any:
    kind = {f.name: f.type for f in fields(Config)}[name]
    if name == "data_dir":
        if not isinstance(value, (str, Path)) or not str(value).strip():
            return Config.data_dir
        p = Path(str(value)).expanduser()
        return p if p.is_absolute() else (APP_HOME / p)
    if kind in (int, "int") and isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            raise ConfigError(f"Configuration '{name}' must be a whole number.") from None
    return value


def load_config(path: Path | None = None, overrides: dict[str, Any] | None = None,
                environ: dict[str, str] | None = None) -> Config:
    """Build the effective configuration. Raises ConfigError with a readable message."""
    env = os.environ if environ is None else environ
    values: dict[str, Any] = {}
    cfg_path = Path(env.get("CIPHER_CONFIG", "")) if env.get("CIPHER_CONFIG") else (path or DEFAULT_CONFIG_FILE)
    values.update(_from_toml(cfg_path))
    for var, name in _ENV_MAP.items():
        if env.get(var):
            values[name] = env[var]
    values.update({k: v for k, v in (overrides or {}).items() if v is not None})
    cfg = replace(Config(), **{k: _coerce(k, v) for k, v in values.items()})
    return cfg.validated()
