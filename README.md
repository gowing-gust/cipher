# CIPHER

**CIPHER is a standalone, local-first encryption application.** It encrypts text and files with AES-256-GCM, through a polished dark interface that runs in your browser and is served only to your own machine.

![Dashboard](documentation/screenshots/01_dashboard.png)

- **Text encryption and decryption**: produces copy-pasteable `CIPHER1.` tokens, with `.cipher` import and export.
- **File encryption and decryption**: any type and any size. Files are streamed in authenticated chunks, then downloaded or saved to an output folder.
- **Integrity verification**: checks a file without decrypting it to disk.
- **Password-based encryption** with PBKDF2-HMAC-SHA256 (600,000 iterations by default).
- **Raw 256-bit keys** and an **encrypted key store**: generate, import, export (password-protected `.cipherkey` backups), label, delete, auto-lock.
- **A documented, versioned, extensible file format** whose metadata is authenticated.
- **Everything happens locally.** The server listens on 127.0.0.1 behind a per-launch session token. There is no cloud, no accounts and no telemetry.

## Installation

Requirements: Python 3.10 or newer and a modern browser.

```bash
git clone <this repository> cipher
cd cipher
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Running

```bash
python3 run.py
```

CIPHER prints a one-time launch link, such as `http://127.0.0.1:8765/?token=…`, and opens it in your browser. Press **Ctrl+C** to stop.

| Option | Purpose |
|---|---|
| `--port 9000` | Use a different local port |
| `--no-browser` | Don't open a browser automatically |
| `--data-dir PATH` (or `CIPHER_DATA_DIR`) | Keep the key store, settings and output somewhere else |
| `--allow-root` | Override the refusal to run as root (not recommended) |

## Testing

```bash
pytest tests/                     # 123 engine and API tests, about 10 s
python tests/e2e_ui.py            # optional browser test (pip install playwright && python -m playwright install chromium)
```

The suite covers:
- round trips for text, Unicode, empty, binary, large (64 MiB) and chunk-boundary inputs;
- wrong passwords and keys;
- every ciphertext byte flipped, forged tags, edited headers, truncation, reordering and appended data;
- missing or invalid metadata, unsupported versions and algorithms, duplicate JSON keys and garbage input;
- nonce and salt uniqueness;
- no partial output on failure, no overwrites and path traversal;
- secrets absent from disk, logs and API responses;
- host, header and session protections.

## Project layout

```
cipher/
├── backend/
│   ├── crypto_engine.py   # cryptographic engine + file format (no web/UI dependencies)
│   ├── keystore.py        # encrypted key store
│   ├── storage.py         # settings, activity log, safe filesystem helpers
│   └── api.py             # FastAPI local API + static frontend
├── frontend/              # index.html, styles.css, app.js (no external assets)
├── tests/                 # pytest suites + optional Playwright UI test
├── documentation/         # user manual, API, file format, security, limitations
├── data/                  # runtime data (git-ignored)
├── run.py                 # launcher
└── requirements.txt
```

The engine can be used without the GUI:

```python
from backend import crypto_engine as ce
pw = ce.PasswordSecret("a long passphrase")
token = ce.encrypt_text("hello", pw)
assert ce.decrypt_text(token, pw) == "hello"
with open("a.pdf", "rb") as s, open("a.pdf.cipher", "wb") as d:
    ce.encrypt_stream(s, d, pw)
```

## Documentation

- [User manual](documentation/USER_MANUAL.md)
- [API reference](documentation/API.md), plus interactive docs at `/api/docs` while the app is running
- [Encrypted file format](documentation/FILE_FORMAT.md)
- [Security design and threat model](documentation/SECURITY.md)
- [Known limitations](documentation/LIMITATIONS.md)

## Screenshots

| Text encryption | Key manager |
|---|---|
| ![](documentation/screenshots/02_text_encrypt.png) | ![](documentation/screenshots/04_keys.png) |
| **File decryption** | **Mobile** |
| ![](documentation/screenshots/06_file_decrypt.png) | ![](documentation/screenshots/08_mobile.png) |

## License

MIT
