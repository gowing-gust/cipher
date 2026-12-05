#!/usr/bin/env python3
"""Build a standalone CIPHER package with PyInstaller.

Usage (inside the project's virtual environment):
    python -m pip install -r packaging/requirements-build.txt
    python packaging/build_desktop.py            # build for this OS
    python packaging/build_desktop.py --archive  # ... and create a release .zip

Output (packaging/dist/):
    Windows  cipher/cipher.exe        console app: the window shows the launch link; closing it stops CIPHER
    macOS    CIPHER.app               double-click app: opens the browser automatically; quit from the sidebar
    Linux    cipher/cipher            console app

PyInstaller does not cross-compile: build on each target operating system
(the GitHub Actions workflow .github/workflows/desktop.yml does this).
The packages are not code-signed with a developer certificate.
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
sys.path.insert(0, str(ROOT))

from backend import __version__  # noqa: E402


def platform_tag() -> str:
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    machine = platform.machine().lower()
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine, machine)
    return f"{system}-{arch}"


def pyinstaller_args() -> list[str]:
    sep = os.pathsep  # ';' on Windows, ':' elsewhere
    args = [
        str(ROOT / "run.py"),
        "--name", "CIPHER" if sys.platform == "darwin" else "cipher",
        "--noconfirm", "--clean", "--onedir",
        "--distpath", str(DIST),
        "--workpath", str(HERE / "build"),
        "--specpath", str(HERE / "build"),
        "--add-data", f"{ROOT / 'frontend'}{sep}frontend",
        "--add-data", f"{ROOT / 'cipher.example.toml'}{sep}.",
        "--add-data", f"{ROOT / 'README.md'}{sep}.",
        "--add-data", f"{ROOT / 'LICENSE'}{sep}.",
        "--collect-submodules", "uvicorn",
        "--hidden-import", "multipart",
        "--paths", str(ROOT),
    ]
    # In-app documentation (About & documentation page). Screenshots are not bundled.
    for doc in sorted((ROOT / "documentation").glob("*.md")):
        args += ["--add-data", f"{doc}{sep}documentation"]
    if sys.platform == "darwin":
        # A real .app bundle. The launcher opens the browser itself, and the
        # sidebar's "Quit CIPHER" button stops the server, so no Terminal is needed.
        args += ["--windowed", "--osx-bundle-identifier", "app.cipher.local"]
        icon = HERE / "icons" / "cipher.icns"
    else:
        args += ["--console"]  # Windows/Linux: the console window shows the link; closing it stops CIPHER
        icon = HERE / "icons" / "cipher.ico"
    if icon.exists():
        args += ["--icon", str(icon)]
    return args


def patch_macos_plist(app: Path) -> None:
    """Set the version and a minimum macOS version in Info.plist."""
    import plistlib
    plist = app / "Contents" / "Info.plist"
    with open(plist, "rb") as f:
        info = plistlib.load(f)
    info.update({"CFBundleShortVersionString": __version__, "CFBundleVersion": __version__,
                 "CFBundleDisplayName": "CIPHER", "LSMinimumSystemVersion": "11.0",
                 "NSHumanReadableCopyright": "MIT License",
                 # CIPHER has no native window or menu bar: its interface is the browser tab.
                 # As an agent app it has no Dock icon, so the Dock never reports it as
                 # "not responding"; it is stopped with "Quit CIPHER" in the sidebar.
                 "LSUIElement": True})
    with open(plist, "wb") as f:
        plistlib.dump(info, f)
    # Re-apply the ad-hoc signature after editing the bundle (required on Apple silicon).
    subprocess.run(["codesign", "--force", "--deep", "--sign", "-", str(app)], check=True)  # noqa: S603, S607 - fixed system tool


def make_archive() -> Path:
    name = f"cipher-{__version__}-{platform_tag()}"
    out = DIST / f"{name}.zip"
    out.unlink(missing_ok=True)
    if sys.platform == "darwin":
        # ditto preserves the bundle's symlinks, permissions and signature.
        subprocess.run(["ditto", "-c", "-k", "--keepParent", str(DIST / "CIPHER.app"), str(out)], check=True)  # noqa: S603, S607 - fixed system tool
    else:
        staging = DIST / name
        shutil.rmtree(staging, ignore_errors=True)
        shutil.copytree(DIST / "cipher", staging / "cipher", symlinks=True)
        shutil.copy2(HERE / "PACKAGE_README.txt", staging / "README.txt")
        shutil.make_archive(str(DIST / name), "zip", root_dir=DIST, base_dir=name)
        shutil.rmtree(staging)
    return out


def executable() -> Path:
    if sys.platform == "darwin":
        return DIST / "CIPHER.app" / "Contents" / "MacOS" / "CIPHER"
    return DIST / "cipher" / ("cipher.exe" if sys.platform == "win32" else "cipher")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build a standalone CIPHER package")
    ap.add_argument("--archive", action="store_true", help="also create a release .zip")
    a = ap.parse_args()
    if sys.platform == "win32" and sys.version_info >= (3, 15):
        # Observed in CI: cryptography's abi3.abi3t wheel needs python3t.dll, which PyInstaller
        # 6.22 cannot resolve, so the built executable fails at start-up. See BUILDING.md.
        print("Build with Python 3.11-3.14 on Windows: the package built with Python 3.15 does not start.",
              file=sys.stderr)
        return 2
    try:
        import PyInstaller.__main__ as pyi
    except ImportError:
        print("PyInstaller is not installed. Run: python -m pip install -r packaging/requirements-build.txt",
              file=sys.stderr)
        return 1
    pyi.run(pyinstaller_args())
    if sys.platform == "darwin":
        patch_macos_plist(DIST / "CIPHER.app")
    print(f"\nBuilt: {executable()}")
    if a.archive:
        print(f"Archive: {make_archive()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
