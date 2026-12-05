# Installing CIPHER

CIPHER can be installed in two ways:

- **Desktop package (recommended):** a Windows installer or a macOS disk image. Python is included, so nothing else is needed.
- **From source:** needs **Python 3.11 or newer**. Works on Windows, macOS and Linux.

Either way, CIPHER uses your normal web browser (Chrome, Edge, Firefox or Safari) as its window. It **never needs administrator or root rights** and refuses to run as root unless you pass `--allow-root`. After installation it works **fully offline**: it makes no network connections, has no telemetry and no update check.

## Desktop packages

Download the file for your system from the project's GitHub **Releases** page, together with `SHA256SUMS.txt`.

| System | File |
|---|---|
| Windows 10 / 11, 64-bit | `CIPHER-2.1.0-windows-x64-setup.exe` (or the portable `cipher-2.1.0-windows-x64.zip`) |
| macOS 11+ on Apple silicon (M1 or later) | `CIPHER-2.1.0-macos-arm64.dmg` |
| macOS 11+ on Intel | `CIPHER-2.1.0-macos-x64.dmg` |
| Linux x86-64 | `cipher-2.1.0-linux-x64.zip` |

These packages were built and tested on GitHub-hosted virtual machines: Windows Server 2022/2025, macOS 15 (arm64 and Intel) and Ubuntu 24.04. See [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md) for the results and [LIMITATIONS.md](LIMITATIONS.md) for what was not tested.

### Check the download first

The packages have **no paid code-signing certificate**, so your system cannot vouch for them. Comparing the checksum shows the file is the one that was published.

```powershell
# Windows (PowerShell)
Get-FileHash .\CIPHER-2.1.0-windows-x64-setup.exe -Algorithm SHA256
```
```sh
# macOS / Linux
shasum -a 256 CIPHER-2.1.0-macos-arm64.dmg
```

The result must match the line for that file in `SHA256SUMS.txt`.

### Windows

1. Run `CIPHER-2.1.0-windows-x64-setup.exe`. If **"Windows protected your PC"** (SmartScreen) appears, click **More info**, then **Run anyway**. Do this only after the checksum matched.
2. The installer runs **for your user account only** and does not ask for administrator rights. It installs to `%LOCALAPPDATA%\Programs\CIPHER` and adds a Start-menu entry, plus a desktop shortcut if you choose one.
3. Start **CIPHER** from the Start menu. A console window shows the launch link, and your browser opens CIPHER. **Closing the console window stops CIPHER.** You can also use **Quit CIPHER** in the sidebar.
4. If Windows Firewall asks about network access, you can choose **Cancel**. CIPHER listens only on 127.0.0.1, which the firewall does not block.

Portable alternative: unzip `cipher-2.1.0-windows-x64.zip` and run `cipher\cipher.exe`.

**Uninstall:** go to Settings → Apps → Installed apps → CIPHER → Uninstall. Uninstalling **keeps your data** in `%APPDATA%\CIPHER` (key store, settings, output), so you cannot lose keys by accident. Delete that folder yourself if you want it gone, but **back up your keys first**.

### macOS

1. Open the `.dmg` and drag **CIPHER** onto **Applications**.
2. The first time, macOS Gatekeeper refuses to open it because it is not notarized ("Apple could not verify…"). After checking the checksum:
   - **macOS 15 and later:** try to open CIPHER once and close the message. Then go to System Settings → **Privacy & Security**, scroll down, click **Open Anyway** next to the CIPHER message, and confirm.
   - **macOS 11–14:** Control-click CIPHER in Applications, choose **Open**, then **Open** again.
3. CIPHER opens in your default browser. It has **no Dock icon or window of its own**. To stop it, click **Quit CIPHER** in the sidebar.

If CIPHER cannot start (for example, because the port is busy), it shows a macOS dialog explaining why.

**Uninstall:** drag CIPHER from Applications to the Trash. Your data stays in `~/Library/Application Support/CIPHER` until you delete it.

### Linux

Unzip `cipher-2.1.0-linux-x64.zip` and run `cipher/cipher` from a terminal.

### Where a packaged CIPHER keeps data

| System | Folder |
|---|---|
| Windows | `%APPDATA%\CIPHER` |
| macOS | `~/Library/Application Support/CIPHER` |
| Linux | `$XDG_DATA_HOME/cipher` or `~/.local/share/cipher` |

To use another folder, start CIPHER with `--data-dir PATH`. Updating means installing the new version over the old one; the data folder is kept.

## Install from source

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

## Building the packages yourself

See [BUILDING.md](BUILDING.md).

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

## Uninstalling a source install

Stop CIPHER and delete its folder. **Back up `data/keystore.cipher` and any keys you need before you delete it.**
