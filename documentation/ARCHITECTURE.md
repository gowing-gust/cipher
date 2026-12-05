# CIPHER Architecture (v2.2)

CIPHER is a single local process. A Python backend owns **all** cryptography, files and state. A browser frontend is purely a user interface: it calls the backend's versioned HTTP API and never performs cryptographic operations itself.

```
 Browser (UI only)                         Python process, 127.0.0.1 only
┌───────────────────────┐   HTTP + cookie   ┌──────────────────────────────────────────────┐
│ frontend/             │ ───────────────▶  │ backend/api/security.py  (ASGI guard)        │
│  index.html, css/     │   /api/v1/...     │   host allow-list · session cookie · client  │
│  js/main, router,     │ ◀───────────────  │   header · body-size limits · CSP headers    │
│  api, ui, state,      │   {ok,data}/      │ backend/api/routes_*.py  (thin HTTP layer)   │
│  onboarding,          │   {ok:false,error}│   schemas.py (strict pydantic models)        │
│  components/, pages/  │                   │ backend/services/  (stateful application)    │
└───────────────────────┘                   │   keystore · jobs/uploads · settings ·       │
                                            │   activity                                   │
                                            │ backend/core/  (pure, no HTTP, no state)     │
                                            │   engine.py  – container format + AEAD       │
                                            │   fileops.py – atomic/exclusive file I/O     │
                                            │ backend/errors.py · config.py · logging_setup│
                                            │ backend/launcher.py  (CLI, checks, uvicorn)  │
                                            │ backend/platform_integration.py (OS paths,   │
                                            │   bundle resources, native start-up dialogs) │
                                            └──────────────────────────────────────────────┘
```

## Modules

### Core engine: `backend/core/`
- **`engine.py`** is the only place cryptography happens. It defines the container format (v1 read, v2 read/write) and strict header validation. It implements the STREAM chunked AES-256-GCM (through `cryptography`'s `AESGCM`), Argon2id, PBKDF2 and HKDF key derivation (`PasswordKdf` describes the password parameters), the key IDs, the encrypted metadata record, text tokens and the start-up self-test. Its secrets are `PasswordSecret` and `KeySecret`, both with redacted `repr`. It works on file-like streams, reports progress through a callback, supports cancellation through `OperationCancelled`, and has no knowledge of HTTP, settings or paths. It is tested directly by `tests/test_engine.py` and `tests/test_engine_v2.py`.
- **`fileops.py`** handles filesystem safety:
  - private directories,
  - atomic writes (`fsync` + `os.replace`),
  - exclusive, non-overwriting publication (`os.link`, with an `O_EXCL` fallback for FAT/exFAT),
  - `.part` work files and stale-part cleanup,
  - safe file names,
  - free-space checks,
  - mapping of `OSError` to user-facing storage errors.

### Services: `backend/services/`
- **`keystore.py`** is the encrypted key store. It handles create, unlock, lock and auto-lock, throttling of failed unlock attempts, password changes, and generating, importing, exporting (`.cipherkey`), editing, deleting and **rotating** keys (the old key is kept as `retired`, decrypt-only). It also makes and restores **full backups** (every key in one password-encrypted file; restore merges and never overwrites). Keys are stored only inside an engine container with `content = "keystore"`.
- **`jobs.py`** contains `UploadStore`, private upload spooling with format sniffing, and `JobManager`, a bounded thread pool for `encrypt`, `decrypt`, `verify` and `reencrypt` jobs with real progress, cancellation at chunk boundaries, results in a private folder, download tokens and TTL cleanup. A job reaches `succeeded` only after the engine call has returned and the output has been published.
- **`settings.py`** holds validated preferences with ranges, including the password KDF choice and Argon2id cost, and the theme. **`activity.py`** is the metadata-only activity log.

### API: `backend/api/`
- **`app.py`** is `create_app()`. It wires the configuration, services, middleware, error handlers and static frontend together.
- **`security.py`** is a pure ASGI middleware. It enforces the session cookie, the `X-Cipher-Client` header, size limits (buffered and replayed JSON bodies; streamed, capped uploads) and the security headers, including the CSP.
- **`context.py`** contains `AppContext`, the per-app dependency container. It resolves a credential into an engine secret and handles single-use storage links. **`schemas.py`** holds the strict request models.
- **`routes_audit.py`** exposes the auditor (`/api/v1/audit/*`): read results, start audits, triage, monitoring settings. It cannot apply code changes.
- **`routes_text.py`, `routes_files.py`, `routes_keys.py` and `routes_system.py`** are thin handlers. `routes_system.py` also serves the bundled documentation from a fixed allow-list. They validate input, call services and engine functions, and wrap results in `{ok, data}`.
- **`backend/errors.py`** is the single mapping from exceptions to `(HTTP status, code, user message)`. Unknown exceptions become `internal_error` and are logged by type and location only, never by message or traceback content.

### Security auditor: `backend/audit/`
A separate package that **checks** CIPHER. It never changes the engine's behaviour: it imports the engine
and services only to test them, in an isolated environment (temporary data folder, in-process copy of the app). The
application reaches it only through `routes_audit.py` and `AppContext.audit_service()`. The service and its
database are created on first use, and a failure to start the monitor is logged and ignored, so it cannot stop
CIPHER from starting. It needs no AI service and no network (except the opt-in OSV/PyPI lookup).

| Module | Responsibility |
|---|---|
| `model.py` | Result, severity and methodology constants; `CheckSpec`, `Outcome`, `FindingDraft` |
| `policy.json`, `frameworks.json` | Exclusions, security-critical paths, declared network egress, documented claims, forbidden terms; 167 framework controls |
| `inventory.py` | Inventory of every tracked file (`git ls-files`, or the bundled source copy and `SOURCE_MANIFEST.json` in a package) |
| `sast.py`, `secrets_scan.py` | Python AST rules, JS/HTML/CSS line rules, network-egress rule; secret patterns with masking |
| `config_audit.py`, `crypto_audit.py`, `access_audit.py`, `asgi_client.py`, `env.py` | Configuration checks; cryptographic tests; access-control tests over real HTTP against an isolated app; the audit environment |
| `dependencies.py`, `netclient.py` | Lock file, SBOM, OSV and PyPI; `netclient` is the only network code and is disabled unless the audit was started online |
| `external_tools.py`, `regression.py` | bandit, ruff and pip-audit as separate processes; the project's pytest suite |
| `verification.py`, `code_audit.py` | Documentation claims, marketing terms, comparison with the previous audit, coverage; inventory and code checks |
| `findings.py`, `cvss.py` | Finding state (rebuilt from the append-only records), triage rules; CVSS 3.1 base score |
| `assurance.py`, `frameworks.py` | Level 0–3 criteria (Level 4 never computed); framework control statuses |
| `runner.py` | Runs the registered checks, records every result, finalises the audit |
| `store.py`, `signing.py` | Append-only SQLite store with a hash chain and Ed25519 signatures; the signing key in its own folder |
| `monitor.py`, `remediation.py` | Scheduled audits, drift detection, notifications; approval-gated, test-verified remediation |
| `service.py`, `export.py`, `report_pdf.py`, `__main__.py` | API-facing service; signed JSON export; PDF writer (no extra dependency); command line |

### Infrastructure
- **`config.py`** resolves defaults, then `cipher.toml`, then the environment, then the command line, with validation. When CIPHER runs as a PyInstaller bundle, the per-user application folder is used.
- **`logging_setup.py`** configures console and file logging with a redaction filter.
- **`platform_integration.py`** contains everything that differs between Windows, macOS, Linux and a packaged build: the resource folder (`sys._MEIPASS` in a bundle), the per-user data folder, and start-up error dialogs for the macOS app, which has no terminal.
- **`launcher.py`** handles the Python and dependency checks, root refusal, `umask 077`, port checks, `--check`, `--dev` (reload, no token), token generation and starting uvicorn.
- **Packaging** consists of `pyproject.toml`, `requirements.lock`, `requirements-dev.txt`, `setup.sh`/`setup.bat`, `start.sh`/`start.bat`, `packaging/build_desktop.py`, the Windows installer script `packaging/windows/cipher.iss`, `packaging/macos/make_dmg.sh` and `packaging/smoke_test.py`. See [BUILDING.md](BUILDING.md).

### Frontend: `frontend/`
These are plain ES modules with no framework and no build step. They load nothing from the network.

| File | Responsibility |
|---|---|
| `css/tokens.css` | Design tokens: dark and light themes, accents (blue/violet/aurora), spacing, density, type scale, radii, motion |
| `css/base.css`, `components.css`, `layout.css`, `pages.css` | Base styles, reusable components (buttons, cards, inputs, tabs, toasts, modals, progress), the app shell, page layouts |
| `js/api.js` | Fetch wrapper (envelope, errors, header), XHR uploads with progress and abort, heartbeat and connectivity |
| `js/ui.js` | Escaping and HTML helpers, the error-explanation map, notices, toasts, an accessible modal with focus trap, confirm dialogs, copy/save helpers |
| `js/state.js`, `router.js`, `main.js` | Shared status and settings store, theme resolution (including "match the system"), hash router with a leave guard and route aliases, boot, navigation, offline banner, Quit |
| `js/markdown.js` | Minimal Markdown renderer for the bundled documentation. It escapes everything first and allows only http(s) and in-app links. |
| `js/activity-format.js` | Labels for activity entries (shared by Home and Activity history) |
| `js/onboarding.js` | First-run tour and guided real encryption |
| `js/components/credential.js` | Password / Stored key / Raw key selector. It is shared by every page and adapts to a container's header (password vs. key, expected key ID). |
| `js/components/filejob.js` | Upload, format check, job start and progress polling, cancel, result and download. Shared by file encrypt, decrypt and re-encrypt. |
| `js/components/settings-form.js` | Binds settings controls to `PUT /settings`; shared by both settings pages |
| `js/pages/*.js` | One module per page: dashboard (Home), text-encrypt, text-decrypt, file-encrypt, file-decrypt, reencrypt, keys, security-settings, app-settings, activity, about, help, and the Assurance pages audit, audit-findings, audit-runs, audit-frameworks, audit-monitor |
| `js/audit/common.js` | Shared Assurance helpers: result and severity chips, audit and finding dialogs, triage, downloads |

The frontend handles only encoding chores, such as reading a file into an upload or base64url-armouring a `.cipher` text file into a token. Every encryption, decryption, key generation and key-ID computation is a backend call.

## Key flows

**File decryption.** The browser uploads a copy of the file (`POST /uploads`). The backend validates the header and returns its public details. The UI asks for the matching credential and calls `POST /decrypt/file`, which returns 202 with a job. The `JobManager` thread streams `decrypt_stream` into `data/tmp/jobs/<id>.part`. Only after the final chunk has been authenticated is the file renamed into the result, or published exclusively into the output folder. The UI polls `GET /jobs/{id}` and shows the download only when `state == "succeeded"` and `result.verified` is true. On any error or cancellation, the `.part` file is deleted and the job ends as `failed` or `cancelled`.

**Re-encryption** (key rotation or password change). `POST /reencrypt/file` starts a `reencrypt` job. It decrypts and verifies the uploaded file into a private work file, encrypts that into a new `.part` file with the new credential (keeping the original file name in the encrypted metadata), then **decrypts the new file again with the new credential**. Only if that check passes is the new copy published. The original encrypted file is never changed.

**Text encryption.** `POST /encrypt` → `AppContext.resolve_secret()` → `engine.encrypt_text()` → `CIPHER1.` token.

## Testing layout

| Suite | What it covers |
|---|---|
| `tests/test_engine.py`, `test_engine_v2.py` | Known answers, round trips, every-byte tamper detection, header fuzzing, v1 compatibility, NFC normalisation, the metadata record, cancellation |
| `tests/test_api.py`, `test_files.py` | Every endpoint, the security middleware, size limits, error envelopes, jobs, atomic output, disk-full and permission faults |
| `tests/test_infrastructure.py` | `fileops`, config resolution, log redaction, launcher checks |
| `tests/test_v21.py` | Argon2id, rotation, re-encryption, full backup and restore, offline guard, interrupted uploads |
| `tests/e2e/test_ui.py` | Playwright and Chromium against a real server **or the packaged executable**: onboarding, all pages, wrong-password handling, file round trips, key management, rotation, re-encryption, backup and restore, settings, themes, documentation, no external requests, mobile layout, the real CSP, keyboard access |
| `tests/test_audit_core.py`, `test_audit_scanners.py` | The auditor: store, tamper evidence, CVSS, fail-safe rules, scanners with planted vulnerabilities, remediation gate, API, CLI |
| `packaging/smoke_test.py` | The built and the installed package, through its API, including an audit inside the package |

## Extending

- **A new algorithm or KDF.** Add an entry to `AEAD_REGISTRY`, or a new `kdf.name` branch in `_validate_header_dict` and `_derive_key`, add tests, and bump `FORMAT_VERSION` if the structure changes.
- **A new endpoint.** Add a schema in `schemas.py`, a thin route in the matching `routes_*.py`, and an error mapping in `errors.py` if needed. Document it in `API.md`.
- **A new page.** Add a module in `js/pages/` exporting `title` and `render(root)`, register it with `register()` in `main.js`, and add a link to the sidebar in `index.html`.
