# Changelog

All notable changes to CIPHER. Versions follow semantic versioning. Defect numbers (D1–D14) refer to `PROJECT_AUDIT.md`.

## 2.0.0 — 2026-12-04

### Security and correctness fixes
- **D1** Passwords are now Unicode NFC-normalised (container format v2), so the same visible password always works. Files in format v1 are still decrypted exactly as before.
- **D2** File and text decryption refuse key backups and the key store (`content_not_allowed`), which closes a path that wrote raw keys to disk in plaintext.
- **D3** User-chosen output folders keep their permissions. Only CIPHER's own data folders are made private.
- **D4** Request size limits: JSON 64 MiB and uploads 16 GiB by default, both configurable. Over-limit requests get a clean 413.
- **D5** Output is written atomically. A `.part` file is fsynced and then published with an exclusive link or create, never overwriting an existing file, and stale `.part` files are cleaned at start-up.
- **D6** Disk-full, permission and path errors map to clear messages (`insufficient_storage` 507, `permission_denied` 403, …).
- **D9** The frontend contains no cryptography. One-time key generation and key IDs moved to the backend (`/keys/generate` with `store: false`, and `/keys/inspect`).
- **D10** Growing back-off after failed key store unlocks (429 `too_many_attempts`).
- **D14** mypy is clean.
- The host allow-list no longer contains the test-only name `testserver`. Tests now use `127.0.0.1`.
- Logging gained a redaction filter that catches tokens, `key=`/`password=` pairs and long hex or base64 strings.

### New features
- **Container format v2**:
  - an `NFC` normalisation marker,
  - a `meta` flag,
  - an **encrypted metadata record** that holds the original file name.
  Decryption restores the true name even after renaming, and **Hide file names** gives encrypted files random names. v1 remains readable.
- **Background file jobs** (D7, D8) with real progress, **cancellation**, verify-only mode, and streamed downloads through a token link instead of an in-browser Blob. Results expire after 15 minutes or can be discarded immediately.
- **Format check before decryption.** The upload response includes the header details, so the UI asks for the right kind of secret and the expected key ID.
- **Versioned API** `/api/v1` with a consistent `{ok, data}` / `{ok: false, error: {code, message}}` envelope, strict schemas and OpenAPI docs at `/api/docs` (D12).
- Key descriptions and editing, key ID inspection, `/about`, status `limits`, and graceful **Quit** (`/shutdown`).
- **Configuration file** `cipher.toml`, environment variables, `--config`, `--check`, `--dev` mode, and optional file logging.

### Interface (rebuilt)
- A new desktop-style interface on a documented design system: dark navy and charcoal, blue/violet accents, three accent themes, density and text-size options, and reduce-motion.
- A first-run **onboarding tour** with a required "lost password = lost data" acknowledgement and a **guided real encryption**.
- A Help & glossary page and contextual help bubbles.
- An offline banner when the engine stops, a leave-page guard during operations, and toasts with a short stack.
- Accessibility (D13): ARIA tabs, a modal focus trap, a skip link, visible focus, muted and label text raised to ≥ 5.9:1 contrast (WCAG AA), and keyboard operation of tabs and dialogs covered by browser tests.
- A responsive layout with a mobile navigation drawer.
- Code split into ES modules: `api`, `ui`, `state`, `router`, `main`, `onboarding`, two shared components and eight pages.

### Architecture
- The backend is split into `core/` (engine, fileops), `services/` (keystore, jobs, settings, activity), `api/` (app, security middleware, context, schemas, four routers), and `errors.py`, `config.py`, `logging_setup.py` and `launcher.py`.

### Packaging
- `pyproject.toml` (with a `cipher` entry point), a pinned `requirements.lock`, `requirements-dev.txt`, `setup.sh`/`setup.bat`, `start.sh`/`start.bat`, and `cipher.example.toml`.
- An experimental PyInstaller build (`packaging/build_desktop.py`), tested on Linux. When bundled, data is kept in the per-user application folder.

### Tests and documentation
- 282 backend tests, up from 123, and 26 Playwright browser tests in pytest, which replace the standalone script.
- New documents: `INSTALLATION.md`, `ARCHITECTURE.md`, `PERFORMANCE.md`, this changelog, and `USER_GUIDE.md` (renamed from `USER_MANUAL.md` and rewritten). `SECURITY.md`, `API.md`, `FILE_FORMAT.md` and `LIMITATIONS.md` were updated.
- A benchmark script (`scripts/benchmark.py`).

### Compatibility
- Python 3.11 or newer is now required (previously 3.10).
- The API moved from `/api/...` to `/api/v1/...` with a new response envelope, so v1 API clients must be updated.
- All v1 encrypted files, tokens, key backups and key stores still open.

## 1.0.0 — 2026-12-04
- First release: AES-256-GCM text and file encryption, PBKDF2 passwords, raw keys, an encrypted key store, `.cipherkey` backups, container format v1, and a local web UI with seven pages.
