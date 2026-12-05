# Installing CIPHER

CIPHER runs on Windows, macOS and Linux. It needs **Python 3.11 or newer** and a current web browser (Chrome, Edge, Firefox or Safari). It never needs administrator or root rights. In fact, it refuses to run as root unless you pass `--allow-root`.

## Quick install (recommended)

1. Install Python 3.11+ from <https://www.python.org/downloads/>. On Windows, tick **"Add python.exe to PATH"**.
2. Download or clone CIPHER and open a terminal in its folder.
3. Run the setup script once:

   | macOS / Linux | Windows |
   |---|---|
   | `./setup.sh` | `setup.bat` |

   The script:
   - creates a private virtual environment in `.venv`,
   - installs the exact tested dependency versions from `requirements.lock`,
   - copies `cipher.example.toml` to `cipher.toml`,
   - runs `run.py --check`, which reports the Python version, the data folder, the self-test result and whether the port is free.
4. Start CIPHER:

   | macOS / Linux | Windows |
   |---|---|
   | `./start.sh` | `start.bat` |

   Your browser opens automatically. If it doesn't, open the link printed in the terminal.

## Manual install

```sh
python3 -m venv .venv
. .venv/bin/activate              # Windows: .venv\Scripts\activate
python -m pip install -r requirements.lock
python run.py
```

`pip install -e .` also works and installs a `cipher` command (entry point `backend.launcher:main`). Install it in **editable** mode: the interface files in `frontend/` are served from the project folder.

## Configuration

Edit `cipher.toml`; you never need to edit source code. Options can also be set with environment variables (`CIPHER_PORT`, `CIPHER_DATA_DIR`, `CIPHER_LOG_LEVEL`) or on the command line. Later sources win: defaults, then the file, then the environment, then the command line.

| Command-line option | Purpose |
|---|---|
| `--port 9000` | Use another local port (default 8765) |
| `--data-dir PATH` | Keep settings, the key store and output elsewhere (default `./data`) |
| `--config FILE` | Use a specific configuration file |
| `--no-browser` | Don't open a browser |
| `--check` | Check the installation and exit |
| `--dev` | Developer mode: debug logging, auto-reload, **no session token**. Use it only on a single-user machine. |
| `--allow-root` | Permit running as root (not recommended) |

`cipher.example.toml` documents every option:
- `[server]` port, open_browser, require_session_token
- `[storage]` data_dir
- `[limits]` max_upload_mib, max_json_mib, job_workers, result_ttl_minutes, upload_ttl_minutes
- `[logging]` level, to_file

## Where data is kept

| Path | Contents |
|---|---|
| `data/keystore.cipher` | Your encrypted key store. **Back this up**, together with `.cipherkey` backups. |
| `data/settings.json`, `data/activity.json` | Preferences and the metadata-only activity log |
| `data/output/` | Default output folder |
| `data/tmp/` | Private temporary uploads and results, cleaned automatically |
| `data/logs/` | Log file (if `to_file = true`). Logs are redacted. |

All of these are created with owner-only permissions (0700/0600 on macOS and Linux).

## Standalone desktop package (experimental)

A PyInstaller build script is included, and it was tested on Linux x86-64:

```sh
./setup.sh
.venv/bin/python -m pip install pyinstaller
.venv/bin/python packaging/build_desktop.py
packaging/dist/cipher/cipher          # run the bundle
```

The bundle (about 61 MB) includes Python and all dependencies, so no Python installation is needed on the target machine. A packaged CIPHER keeps its data in your user folder:
- `~/.local/share/cipher` on Linux,
- `~/Library/Application Support/CIPHER` on macOS,
- `%APPDATA%\CIPHER` on Windows.

Limitations:
- The bundle must be built on each target operating system; there is no cross-compilation.
- It is **not code-signed**, so macOS Gatekeeper and Windows SmartScreen will warn about it.
- It opens a terminal window that shows the launch link. There is no native window.
- Only the Linux build has been tested.

## Development setup

```sh
./setup.sh --dev                       # adds pytest, coverage, ruff, mypy and Playwright, and installs Chromium
.venv/bin/python -m pytest tests       # backend and browser tests
.venv/bin/python -m pytest tests --ignore=tests/e2e   # backend only (fast)
.venv/bin/ruff check backend tests scripts packaging
.venv/bin/mypy backend
.venv/bin/python scripts/benchmark.py
./start.sh --dev                       # auto-reload while editing
```

## Uninstalling

Stop CIPHER and delete its folder. **Back up `data/keystore.cipher` and any keys you need before you delete it.**
