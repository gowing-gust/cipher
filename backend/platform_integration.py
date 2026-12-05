"""Operating-system integration: resource and data locations, native dialogs.

Everything that differs between Windows, macOS and Linux (or between a
source checkout and a packaged PyInstaller build) lives here, so the rest of
the application stays platform-neutral.
"""

from __future__ import annotations

import os
import subprocess
import sys
import webbrowser
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FROZEN = bool(getattr(sys, "frozen", False))  # running from a PyInstaller bundle


def resource_root() -> Path:
    """Folder containing the bundled read-only resources (`frontend/`, `documentation/`)."""
    bundle = getattr(sys, "_MEIPASS", None)
    return Path(bundle) if bundle else PROJECT_ROOT


def user_app_dir() -> Path:
    """Per-user application folder used by packaged builds (never needs admin rights)."""
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
        return base / "CIPHER"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "CIPHER"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "cipher"


def app_home() -> Path:
    """Where config and data live: next to the source in a checkout, per-user when packaged.

    A bundle's own folder may be read-only or replaced on upgrade.
    """
    return user_app_dir() if FROZEN else PROJECT_ROOT


def macos_bundle() -> bool:
    return sys.platform == "darwin" and FROZEN


def _applescript_string(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def fatal(message: str, url: str | None = None) -> None:
    """Report a start-up problem. A macOS .app has no terminal, so it also shows a dialog."""
    print(message, file=sys.stderr)
    if not macos_bundle():
        return
    buttons = '{"Open CIPHER", "OK"}' if url else '{"OK"}'
    script = (f'display dialog "{_applescript_string(message)}" with title "CIPHER" '
              f'buttons {buttons} default button "OK"')
    try:
        res = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=600)  # noqa: S603, S607
        if url and "Open CIPHER" in res.stdout:
            webbrowser.open(url)
    except (OSError, subprocess.SubprocessError):
        pass
