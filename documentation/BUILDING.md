# Building CIPHER Packages

CIPHER is packaged with **PyInstaller** into a self-contained folder that includes Python and every dependency. PyInstaller cannot cross-compile, so **each package must be built on its own operating system**. The GitHub Actions workflow [`.github/workflows/desktop.yml`](../.github/workflows/desktop.yml) does this on GitHub-hosted runners.

| Target | Runner | Output |
|---|---|---|
| Windows x64 | `windows-2025` (also tested on `windows-2022`) | `CIPHER-<v>-windows-x64-setup.exe` (Inno Setup, per-user) and `cipher-<v>-windows-x64.zip` |
| macOS Apple silicon | `macos-15` (arm64) | `CIPHER-<v>-macos-arm64.dmg` and `cipher-<v>-macos-arm64.zip` (`CIPHER.app`) |
| macOS Intel | `macos-15-intel` (x86-64) | `CIPHER-<v>-macos-x64.dmg` and `cipher-<v>-macos-x64.zip` |
| Linux x64 | `ubuntu-24.04` | `cipher-<v>-linux-x64.zip` |

The Apple silicon and Intel builds are separate, not a universal binary. Each runs natively on its own architecture. The Intel build also runs on Apple silicon through Rosetta 2, but this was not tested.

## Build locally

```bash
python3.13 -m venv .buildenv                 # any Python 3.11–3.14
.buildenv/bin/python -m pip install -r requirements.lock -r packaging/requirements-build.txt
.buildenv/bin/python packaging/build_desktop.py --archive
python3 packaging/smoke_test.py packaging/dist/cipher/cipher      # Linux / Windows (cipher.exe)
python3 packaging/smoke_test.py packaging/dist/CIPHER.app/Contents/MacOS/CIPHER   # macOS
```

**Build with Python 3.11–3.14.** CI builds with Python 3.13. On Windows with Python 3.15, pip installs `cryptography`'s new `abi3.abi3t` wheel, and PyInstaller 6.22 cannot resolve its `python3t.dll` dependency. The resulting executable then fails at start-up with "DLL load failed while importing _rust". CI found this, and `smoke_test.py` catches it. Running CIPHER **from source** on Python 3.15 is not affected.

**macOS Intel: link OpenSSL statically.** `cryptography` 51.0.0 publishes no Intel macOS wheel, so pip compiles it from source (this needs a Rust toolchain). By default the build links Homebrew's shared OpenSSL. PyInstaller then bundles another `libssl.3.dylib`, and the app fails at start-up with `Symbol not found: _SSL_get0_group_name`. CI found this. Before you create `.buildenv`, set:

```bash
export OPENSSL_DIR="$(brew --prefix openssl@3)" OPENSSL_STATIC=1 PIP_NO_CACHE_DIR=1
```

CI then checks with `otool -L` that the bundled `_rust` extension does not link a shared libssl or libcrypto.

`build_desktop.py` bundles:

- `run.py` and the `backend` package (with every `uvicorn` submodule and `multipart`)
- `frontend/` (the interface)
- `README.md`, `LICENSE`, `cipher.example.toml`, and every `documentation/*.md` file, so that the **About & documentation** page works offline. Screenshots are not bundled.
- the icon (`packaging/icons/cipher.ico` or `cipher.icns`)

Platform details:

- **Windows:** a console application (`cipher.exe`). Its window shows the launch link, and closing the window stops CIPHER.
- **macOS:** a real `CIPHER.app` (`--windowed`). `Info.plist` gets the version, `LSMinimumSystemVersion` 11.0 and `LSUIElement`. CIPHER has no native window or Dock icon: it opens the browser itself and is stopped with **Quit CIPHER** in the sidebar. The bundle is then **ad-hoc signed** (`codesign --sign -`), which Apple silicon requires for any executable. This is not a Developer ID signature.
- **Linux:** a console application, like Windows.

## Installer and disk image

```powershell
# Windows (Inno Setup 6)
iscc /DAppVersion=2.1.0 /DArch=x64 packaging\windows\cipher.iss
```

The installer is **per-user** (`PrivilegesRequired=lowest`). It never asks for administrator rights and installs to `%LOCALAPPDATA%\Programs\CIPHER`. It creates a Start-menu shortcut, an optional desktop shortcut and an uninstaller. Uninstalling removes the program but **keeps** `%APPDATA%\CIPHER` (key store, settings, output), so keys are never deleted by accident.

```bash
# macOS
packaging/macos/make_dmg.sh 2.1.0 arm64     # or x64 on Intel
```

The disk image contains `CIPHER.app`, a link to `/Applications` and `README.txt`.

## What CI verifies for every platform

1. The shipped setup script installs from source (`setup.bat` or `setup.sh`).
2. The full test suite, backend and browser, passes from source.
3. `pip-audit` finds no known vulnerabilities in `requirements.lock` and the build tools.
4. The package builds. On macOS, the signature, `Info.plist` and architecture are checked.
5. `smoke_test.py` passes against the built executable (real encryption, decryption, tamper and wrong-password refusal, Argon2id defaults).
6. The **entire browser test suite** passes against the packaged executable (`CIPHER_E2E_EXECUTABLE`).
7. Linux: the smoke test passes inside a network namespace that has only a loopback interface (proves offline operation).
8. Windows: the installer is installed silently as the current user, the Start-menu shortcut is checked, the installed copy passes the smoke test with **all outbound traffic blocked by a firewall rule**, and the uninstaller removes it.
9. macOS: the disk image is verified and mounted, the app is copied to `~/Applications`, its signature is checked, and the installed copy passes the smoke test.

The release job runs only when **every** platform job has passed. It publishes the files with `SHA256SUMS.txt`.

## Not done (see LIMITATIONS.md)

- **No code signing with a paid certificate and no Apple notarization.** Windows SmartScreen and macOS Gatekeeper warn on first start. [INSTALLATION.md](INSTALLATION.md) explains how to verify the checksum and open the app.
- **Builds are not bit-for-bit reproducible.**
- **No universal2 macOS binary.**
