# Changelog

All notable changes to CIPHER. Versions follow semantic versioning. Defect numbers (D1–D14) refer to `PROJECT_AUDIT.md`.

## 2.2.0 — 2026-12-05

### Security auditing and verification (new)
- **Security auditor** (`python -m backend.audit`, and **Assurance** in the interface). It inventories every tracked file and runs 52 checks: code and secret scanning, configuration, cryptography against the real engine, access control on an isolated in-process instance, dependencies (SBOM, lock, OSV and PyPI when explicitly online), bandit, ruff and pip-audit, the regression suite, documented claims, and a comparison with the previous audit. Results are `pass`, `fail`, `error`, `not_run`, `skipped`, `unverified` and `not_applicable`. Missing evidence is never a pass.
- **Findings** with CVSS 3.1 (where applicable), evidence, reproduce commands and remediation guidance. Triage needs a written justification, and only a verifying audit resolves a finding.
- **Remediation** is proposed, approved (`--approve`, plus `--approve-security-critical` for security-critical files), applied on its own git branch, tested before and after, and verified, or else reverted.
- **Internal assurance levels 0–3** with criteria and evidence. Level 4 (external) is never computed.
- **Framework mapping** to 167 controls (OWASP ASVS 5.0.0, Top 10:2025, NIST CSF 2.0, SSDF, NIST cryptographic guidance, ISO/IEC 27001 Annex A). A mapping is not compliance.
- **Monitoring**: drift in security-critical files and settings, plus notifications.
- **Tamper-evident history**: an append-only SQLite store with hash chaining and Ed25519 signatures, using a separate signing key. It offers signed JSON exports, offline export verification and PDF reports.
- CI runs a blocking self-audit on every push. Packaged builds include a source copy and manifest so the auditor works inside the package.
- New docs: ASSURANCE, EXTERNAL_CERTIFICATION_PREP, SECURITY_ASSESSMENT_2.2 and AUDIT_IMPLEMENTATION_PLAN.

### Defects found and fixed before release
- Separate AI review (same model family, so not independent), findings C1–C7. Secrets could appear unmasked in SAST and bandit excerpts. Triage could unblock critical or high findings. Diff headers could bypass the security-critical approval gate. A verification in which the check errored counted as a fix. A reverted fix could stay resolved. Duplicate JSON keys were accepted in exports. Smaller items: the network opt-in flag, redirects, the policy list and interface filters. Details and regression tests are in [SECURITY_ASSESSMENT_2.2.md](SECURITY_ASSESSMENT_2.2.md).
- Found by the self-audit: bandit scanned build output, the CLI data folder was created world-readable, three `assert`s guarded runtime conditions, and the comparison with the previous audit reported sibling checks as lost coverage.
- Found by the packaged build: the auditor read engine source from the import location, and started the frozen executable as a Python interpreter.

### Not changed (awaiting approval)
- The self-audit reports Argon2id and PBKDF2 setting minimums below OWASP (CF-0021, CF-0022), a missing CSP on 401/403 responses (CF-0024) and a lock file without hashes (CF-0025). The fixes touch security-critical files and need the owner's approval.

## 2.1.0 — 2026-12-04

### Cryptography
- **Argon2id** (RFC 9106, through `cryptography` ≥ 44) is now the default password KDF for new data: 64 MiB memory, 3 passes, 4 lanes, 16-byte salt. The parameters are stored in the authenticated header and have bounds on read (8 MiB–1 GiB, 1–16 passes, 1–16 lanes), so a crafted header cannot exhaust memory. PBKDF2-HMAC-SHA256 (600 000 iterations) can still be chosen in **Security settings**, after a confirmation. Old PBKDF2 files decrypt as before. The start-up self-test gained an RFC 9106 Argon2id known-answer test.
- Each cryptographic decision is documented in the new [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md), and the new [THREAT_MODEL.md](THREAT_MODEL.md) covers the threat model.

### Keys
- **Key rotation.** Rotating creates a new key and marks the old one **retired**. A retired key still decrypts but can no longer encrypt. If saving the store fails, the rotation is rolled back.
- **Full backup and restore.** All keys go into one password-encrypted file (Argon2id). Restoring merges into the current store, never overwrites existing keys, and refuses tampered backups without changing anything.
- **Re-encrypt a file.** Moves a file to a new key or password. The new file is checked by decrypting it again before it is published, and the original is never changed.

### Interface
- New sections: **Home**, **Encrypt files**, **Decrypt files**, **Re-encrypt a file**, **Key management**, **Security settings**, **Application settings**, **Activity history** and **About & documentation**, which renders the bundled documentation offline. The old `#/settings` link redirects.
- A **light theme**, and a "Match the system" theme that follows the operating system live.
- Rotate and Back up all keys controls, and a retired-key badge.

### Packaging and verification
- **Windows installer** (Inno Setup, per-user, no administrator rights) and **macOS disk images** for Apple silicon and Intel, plus portable zips. All are built by GitHub Actions on Windows Server 2022 and 2025, macOS 15 arm64 and Intel, and Ubuntu 24.04.
- `packaging/smoke_test.py` checks a built or installed package through its API: real encryption and decryption, tamper and wrong-password refusal, a 5 MiB file, truncation, Argon2id defaults and bundled docs.
- The whole browser test suite can run against the packaged executable (`CIPHER_E2E_EXECUTABLE`).
- Offline checks: a test that fails on any non-loopback connection during a full workflow, a static check for network client code, no external requests from the interface, and package smoke tests in a network namespace with only loopback (Linux) and behind an outbound firewall block (Windows).
- A test confirms that an interrupted upload leaves no partial file.
- New docs: BUILDING, DEVELOPMENT, TESTING, RELEASE_VERIFICATION and RELEASE_NOTES.

### Defects found by CI and fixed before release
- A failed job could be reported as failed before its `.part` file was removed and before the activity entry was written (seen on Windows). The failed state is now published last. Regression test: `test_failure_is_published_only_after_partial_output_is_removed`.
- Windows: `setup.bat`'s `py -3` picked Python 3.15, and the package built from its `abi3.abi3t` cryptography wheel failed at start-up. Packages are now built in a clean `.buildenv` with Python 3.13, and `build_desktop.py` refuses Windows with Python 3.15.
- macOS Intel: cryptography 51.0.0 has no Intel wheel. Its source build linked a shared OpenSSL that clashed with the bundled one, and the app failed at start-up. OpenSSL is now linked statically, and CI checks the result with `otool -L`.

### Dependencies
- `cryptography>=44.0,<52` (for Argon2id). FastAPI now pulls in `opentelemetry-api`. That package is the API only, with no SDK and no exporter, so it cannot send anything. See SECURITY.md, "Dependencies".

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
