#!/usr/bin/env python3
"""Build a standalone CIPHER executable with PyInstaller (experimental).

Usage (inside the project's virtual environment):
    python -m pip install pyinstaller
    python packaging/build_desktop.py

The result is written to packaging/dist/cipher/ (a folder containing the `cipher`
executable and its libraries). It must be built on each target operating system;
PyInstaller does not cross-compile. The bundle is not code-signed.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent


def main() -> int:
    try:
        import PyInstaller.__main__ as pyi
    except ImportError:
        print("PyInstaller is not installed. Run: python -m pip install pyinstaller", file=sys.stderr)
        return 1
    sep = os.pathsep  # ';' on Windows, ':' elsewhere
    pyi.run([
        str(ROOT / "run.py"),
        "--name", "cipher",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--console",  # the console shows the session link and is where Ctrl+C stops the app
        "--distpath", str(HERE / "dist"),
        "--workpath", str(HERE / "build"),
        "--specpath", str(HERE / "build"),
        "--add-data", f"{ROOT / 'frontend'}{sep}frontend",
        "--add-data", f"{ROOT / 'cipher.example.toml'}{sep}.",
        "--collect-submodules", "uvicorn",
        "--hidden-import", "multipart",
        "--paths", str(ROOT),
    ])
    print(f"\nBuilt: {HERE / 'dist' / 'cipher'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
