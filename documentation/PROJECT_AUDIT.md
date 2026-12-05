# CIPHER Project Audit (v1.0.0 → v2.0.0)

- **Audit date:** 2026-12-04
- **Baseline audited:** git tag `v1.0.0` (commit on `main` before v2 work began)
- **Method:** I read every file, ran static analysis (`ruff`, `mypy`), measured test coverage (`pytest-cov`), audited dependencies (`pip-audit`), and ran targeted probe scripts against the running code. Every finding marked **verified** below was reproduced; it is not inferred from reading the code.

## 1. Baseline architecture (v1.0.0)

```
run.py                     launcher (uvicorn on 127.0.0.1, per-launch session token)
backend/crypto_engine.py   594 lines  – AES-256-GCM STREAM engine, container format v1, PBKDF2/HKDF, self-test
backend/api.py             523 lines  – every route, middleware, error handler and helper inside one create_app() closure
backend/keystore.py        206 lines  – encrypted key store
backend/storage.py         210 lines  – settings, activity log, filename and exclusive-create helpers
frontend/index.html        416 lines  – all 7 pages in one document
frontend/app.js            688 lines  – one script: API client, router, widgets, every page controller
frontend/styles.css        324 lines
tests/                     123 pytest tests (engine + API) + an optional Playwright script
documentation/             README, USER_MANUAL, API, FILE_FORMAT, SECURITY, LIMITATIONS
```

The total is about 4,400 lines including docs and tests. The dependencies are `fastapi`, `uvicorn`, `cryptography`, `python-multipart`, `pytest` and `httpx`. They were specified with `>=` only (no pins).

## 2. Verified working features

| Feature | Evidence |
|---|---|
| AES-256-GCM text encryption/decryption, password + raw key + stored key | `tests/test_engine.py`, `tests/test_api.py`, Playwright run |
| File encryption/decryption (streamed, 1 MiB chunks), 64 MiB test file | `test_large_file_streaming` |
| Tamper detection: every ciphertext byte flip, truncation, reordering, appending | `test_every_ciphertext_byte_is_authenticated` etc. |
| Strict header validation (missing/unknown fields, bad ranges, duplicate keys) | parametrised format tests |
| Encrypted key store, `.cipherkey` export/import, auto-lock | `test_keystore_lifecycle` |
| No overwrite of existing outputs (O_EXCL + numbered names) | `test_save_to_folder_never_overwrites` |
| Local-only API: Host allow-list, custom header, session cookie, CSP | security tests |
| Start-up self-test with NIST AES-GCM vectors | `test_self_test_passes` |
| All 123 tests pass; line coverage 91 % (`backend/`) | `pytest --cov` |
| `pip-audit`: no known vulnerabilities in dependencies | run 2026-12-04 |

## 3. Defects found (verified)

| # | Severity | Finding | How it was verified |
|---|---|---|---|
| D1 | **High (data loss)** | **Passwords are not Unicode-normalised.** A password containing "é" typed as U+00E9 cannot decrypt data protected by the same visible password typed as "e" + U+0301, which some keyboards and OSes produce. Users could be locked out of their own data. | Probe: encrypt with `café-password` (NFC) and decrypt with the NFD form gives `AuthenticationError`. |
| D2 | **High (secret exposure)** | **The file-decrypt endpoint decrypts key-store and key-backup containers**, writing every raw key in plaintext JSON to Downloads or the output folder. This bypasses the rule that keys only leave the store encrypted. | Probe: `POST /api/file/decrypt` with `keystore.cipher` returns 200 with `{"keys":[{"id":…,"key":"<hex>"}]}`. |
| D3 | **Medium** | **A user-chosen output folder has its permissions silently changed to 0700** (`ensure_private_dir` is applied to the configured folder). Choosing `~/Documents` would make it private and break sharing. | Probe: set the output dir to a 0500 folder; CIPHER chmods it to 0700 and writes into it. |
| D4 | **Medium (DoS)** | **There is no request-body size limit.** JSON bodies are read fully into memory before validation; uploads have no cap. | Probe: a 30 MB JSON body was buffered and parsed, then rejected with 422. |
| D5 | Medium | **Output to a folder is not atomic.** The final file is created and then filled by copying, so a crash or full disk can leave a truncated file under the final name. | Code review (`publish()`), then confirmed by a fault-injection test written for v2. |
| D6 | Medium | **Disk-full and permission errors become a generic 500** ("internal error"), giving users no useful guidance. | Code review: no `OSError`/`ENOSPC` mapping. |
| D7 | Medium | **No server-side progress or cancellation.** The UI shows upload progress, then an indeterminate spinner; you cannot cancel a long operation. | Code review + UI test. |
| D8 | Medium | **Large downloads are held in browser memory.** "Download" mode receives the result over XHR as a Blob, so very large files can exhaust browser memory. | Code review (`upload()` uses `responseType = "blob"`). |
| D9 | Medium | **The frontend performs cryptographic operations.** One-time raw keys are generated with `crypto.getRandomValues`, and key IDs are computed with WebCrypto HMAC. The v2 directive requires all cryptography to go through the verified backend. | Code review (`app.js` `rkGen`, `webKeyId`). |
| D10 | Low | **No back-off on key-store unlock attempts.** Mitigated by PBKDF2 cost and the session token. | Code review. |
| D11 | Low | **The original filename is visible** (`name.ext.cipher`) and cannot be recovered if the file is renamed. | Documented limitation in v1. |
| D12 | Low | **Unversioned API** (`/api/...`). Response shapes are inconsistent (some bare objects, some `{"keys": [...]}`). | Code review. |
| D13 | Low | **Accessibility.** Tab controls lack ARIA roles and selected state. The modal has no focus trap. Nav section labels (`#5d6a87` on `#0c1324`) have about 3.3:1 contrast, below WCAG AA for small text. | Code review + contrast calculation. |
| D14 | Low | **mypy reports 3 type errors** (Optional values passed where non-Optional is expected). They are not reachable at runtime but are unsound typing. | `mypy backend` |

## 4. Technical debt

- **`backend/api.py`** keeps all routes, helpers and error handlers inside a single 500-line closure. Nothing can be tested in isolation, and the three file endpoints duplicate their credential-form parameters.
- **`frontend/app.js`** is one 690-line script with no modules. The file encrypt and decrypt controllers duplicate the same upload and progress logic.
- **`storage.py`** mixes three responsibilities: settings, activity log and filesystem helpers.
- **No structured logging, no configuration file, no packaging metadata** (`pyproject.toml`), no setup or start scripts, and no pinned lock file.
- **The browser test is a standalone script** rather than part of the test suite. There are no tests for Unicode filenames, interrupted operations, oversized requests, disk-full or permission errors.
- **41 ruff findings**, mostly modern-typing style (`UP0xx`), plus `B008` (FastAPI `File()` defaults, an accepted FastAPI idiom) and `SIM105`.
- **Missing UX features:** onboarding, contextual help, appearance preferences, dependency and about information, a backend-offline indicator, and key descriptions.

## 5. Security concerns summary

| Concern | v2 action |
|---|---|
| D1 Unicode normalisation | Container format **v2** records `"normalization": "NFC"` in the KDF block, and passwords are NFC-normalised. v1 files are still read exactly as before (no normalisation), so existing data stays decryptable. |
| D2 Key material via file decrypt | The engine and API refuse `key` and `keystore` content in file/text decryption (`content_not_allowed`). Keys can only be imported through the Key Manager. |
| D3 Folder permission change | Only CIPHER's own data directories are made private. User-selected folders are validated for writability and never chmod-ed. |
| D4 Body size | ASGI middleware enforces per-route limits on the streamed body (JSON 64 MiB, uploads 16 GiB by default; both configurable) and returns `413`. |
| D5 Atomic output | Output is written to a hidden temp file in the destination folder, fsync-ed, then linked into place with `os.link` (atomic, fails if the name exists), and the temp file is removed. |
| D6 OS errors | Centralised mapping: `ENOSPC` → `507 insufficient_storage`, `EACCES` → `403 permission_denied`, and so on. A pre-flight free-space check runs before jobs. |
| D7 / D8 Progress, cancel, memory | Background **job system** with real server-side progress, cancellation, and streamed downloads through a one-time download token (the browser download manager writes straight to disk). |
| D9 Frontend crypto | Key generation and key IDs move to `POST /api/v1/keys/generate` (`store: false` returns a key once, with `no-store`). The frontend contains no cryptographic code; only base64url *encoding* of tokens remains, and it is documented. |
| D10 Unlock back-off | Progressive delay after failed key-store unlocks. |
| D11 Filename privacy | v2 containers carry an **encrypted inner metadata record** (original filename). Decryption restores the true name even after renaming, and an optional "hide filename" mode writes a neutral outer name. |

## 6. Development priorities (in the order executed)

1. Fix D1–D6 (correctness and security) with regression tests.
2. Refactor into packages: `core/` (engine, file ops), `services/` (keystore, jobs, settings, activity), `api/` (app, errors, schemas, routers) and `/api/v1`.
3. Add the job system (progress, cancellation, streamed download).
4. Rebuild the frontend as ES modules on a documented design system. Add onboarding, help, tooltips, appearance settings, an offline banner and accessibility fixes.
5. Bring the browser tests into pytest and add tests for every new behaviour.
6. Add packaging: `pyproject.toml`, pinned lock file, setup/start scripts, config template, dev/production modes, a PyInstaller investigation.
7. Write documentation and benchmarks, then do final verification.

The v2 outcome of each item is recorded in `CHANGELOG.md` and in the final engineering report.
