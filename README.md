# CIPHER

**CIPHER is a standalone, local encryption application.** It encrypts text and files with AES-256-GCM on your own computer, through a desktop-style dark interface in your browser. The interface is served only to your machine, with no cloud, no account and no telemetry.

![Dashboard](documentation/screenshots/03_dashboard.png)

- **Text encryption and decryption**: copy-pasteable `CIPHER1.` tokens, with `.cipher` file import and export.
- **File encryption and decryption**: any type, any size, streamed in authenticated chunks. It shows real progress, can be cancelled, offers a verify-only mode, and lets you download the result or save it to a folder. **Originals are never modified, and existing files are never overwritten.**
- **Passwords or keys**: password-based encryption with PBKDF2-HMAC-SHA256 (600,000 iterations by default), or raw 256-bit keys. Keys live in an encrypted **key store** with labels, descriptions, password-protected `.cipherkey` backups and auto-lock.
- **Fail-closed by design**: a wrong password or a single modified byte gives "Authentication failed", and no partial output is ever shown or saved.
- **Optional hidden file names**: the original name is stored encrypted inside the file (format v2).
- **Guided onboarding** for people new to encryption, plus a help page, glossary and contextual tips.
- **A documented, versioned file format** and a versioned local API (`/api/v1`) with OpenAPI docs.

> CIPHER has **not** been independently audited. It is built from standard primitives (the `cryptography` library, which uses OpenSSL) and has an extensive test suite, but read [SECURITY.md](documentation/SECURITY.md) before relying on it. No encryption tool can protect data on a computer that is already compromised, or data you have decrypted and left open.

## Quick start

You need Python 3.11 or newer and a current browser.

```sh
./setup.sh        # Windows: setup.bat   (creates .venv and installs pinned dependencies)
./start.sh        # Windows: start.bat   (opens CIPHER in your browser)
```

CIPHER prints a one-time launch link (`http://127.0.0.1:8765/?token=…`) and opens it. To stop, click **Quit CIPHER** in the sidebar, or press **Ctrl+C**. Full instructions, options, configuration (`cipher.toml`) and the experimental standalone executable are covered in [INSTALLATION.md](documentation/INSTALLATION.md).

## Documentation

| Document | Contents |
|---|---|
| [User guide](documentation/USER_GUIDE.md) | Every page, step by step, plus troubleshooting and a glossary |
| [Installation](documentation/INSTALLATION.md) | Setup, configuration, data locations, packaging, development setup |
| [Security](documentation/SECURITY.md) | Cryptographic design, threat model, items needing professional review |
| [Architecture](documentation/ARCHITECTURE.md) | Modules, data flows, how to extend |
| [API](documentation/API.md) | All `/api/v1` endpoints, the response envelope, error codes |
| [File format](documentation/FILE_FORMAT.md) | Container v1/v2 byte layout and decoder rules |
| [Performance](documentation/PERFORMANCE.md) | Measured benchmark results |
| [Limitations](documentation/LIMITATIONS.md) | What CIPHER does not do |
| [Project audit](documentation/PROJECT_AUDIT.md) | v1 audit findings that drove v2 |
| [Changelog](documentation/CHANGELOG.md) | Release history |

## Development

```sh
./setup.sh --dev
.venv/bin/python -m pytest tests                 # 282 backend + 26 browser tests
.venv/bin/ruff check backend tests scripts packaging && .venv/bin/mypy backend
.venv/bin/python scripts/benchmark.py
./start.sh --dev                                 # auto-reload, no session token
```

## Project layout

```
cipher/
├── backend/
│   ├── core/        engine.py (all cryptography, container format) · fileops.py (atomic, non-overwriting I/O)
│   ├── services/    keystore · jobs (uploads, background jobs) · settings · activity
│   ├── api/         app · security middleware · context · schemas · routes_{text,files,keys,system}
│   └── errors.py · config.py · logging_setup.py · launcher.py
├── frontend/        index.html · css/ (design system) · js/ (ES modules: components/, pages/)
├── tests/           engine, API, file, infrastructure tests · e2e/ (Playwright)
├── documentation/   guides, references, screenshots/
├── scripts/         benchmark.py
├── packaging/       build_desktop.py (PyInstaller)
├── setup.sh/.bat · start.sh/.bat · run.py · cipher.example.toml
└── pyproject.toml · requirements.txt · requirements.lock · requirements-dev.txt
```

The engine can also be used without the interface:

```python
from backend.core import engine as ce
pw = ce.PasswordSecret("a long passphrase")
token = ce.encrypt_text("hello", pw)
assert ce.decrypt_text(token, pw) == "hello"
with open("a.pdf", "rb") as s, open("a.pdf.cipher", "wb") as d:
    ce.encrypt_stream(s, d, pw, metadata={"name": "a.pdf"})
```

## Screenshots

| Onboarding | Text encryption |
|---|---|
| ![](documentation/screenshots/02_onboarding_guided.png) | ![](documentation/screenshots/04_text_encrypt.png) |
| **File decryption** | **Key manager** |
| ![](documentation/screenshots/08_file_decrypt.png) | ![](documentation/screenshots/09_key_manager.png) |
| **Wrong password** | **Settings** |
| ![](documentation/screenshots/05_text_decrypt_wrong_password.png) | ![](documentation/screenshots/10_settings.png) |

## License

MIT
