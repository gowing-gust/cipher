# CIPHER Local API — v1

The CIPHER interface is a client of this HTTP API, and every cryptographic operation happens behind it. The API listens on **127.0.0.1 only** (port 8765 by default) and is versioned under `/api/v1`. While CIPHER is running, interactive OpenAPI documentation is available at `/api/docs` and the schema at `/api/openapi.json`. Those two paths still require the session cookie.

## Access rules

| Requirement | Details |
|---|---|
| Host | `Host` must be `127.0.0.1`, `localhost` or `[::1]` (protects against DNS rebinding). |
| Session | Every request needs the `cipher_session` cookie. Obtain it by opening the launch link printed in the terminal (`/?token=…`), which answers `303` with the cookie. With `--dev` or `require_session_token = false`, no token is required. |
| Client header | Every `/api/v1` request needs `X-Cipher-Client: 1` (CSRF protection; no CORS is offered). Exceptions: `GET /api/v1/jobs/{id}/download` and `GET /api/v1/storage/download` use their own single-purpose tokens so a browser can open them directly. |
| Size limits | JSON bodies ≤ 64 MiB (`max_json_mib`), uploads ≤ 16 GiB (`max_upload_mib`). Over-limit requests get **413**. Text ≤ 10 million characters; tokens ≤ 16 Mi characters; `.cipherkey` files ≤ 64 KiB. |
| Validation | Request models reject unknown fields. Validation errors never echo submitted values. |

## Response envelope

```json
{"ok": true,  "data": { … }}
{"ok": false, "error": {"code": "authentication_failed", "message": "Authentication failed: …"}}
```

Messages are written for end users. Stack traces and internal paths are never returned. Unexpected exceptions return `internal_error` and are logged by type and location only.

### Error codes

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `invalid_format` | Not a CIPHER container, or a header/token is malformed or unsupported |
| 400 | `invalid_secret` | Password/key missing, too short, or not a valid 256-bit key |
| 400 | `crypto_error` | Other engine error |
| 400 | `keystore_error` | Key store operation not possible (for example, it already exists) |
| 400 | `invalid_setting` | A setting value is out of range |
| 400 | `invalid_path`, `invalid_filename` | Unusable folder or file name |
| 401 | `unauthorized` | Missing or wrong session cookie |
| 403 | `forbidden` | Missing `X-Cipher-Client` header, or untrusted host |
| 403 | `authentication_failed` | Wrong password/key **or** modified/corrupted data. No output is produced. |
| 403 | `permission_denied` | The operating system refused access to a file or folder |
| 404 | `not_found`, `key_not_found`, `upload_not_found`, `job_not_found` | Unknown item, or an expired link |
| 409 | `key_mismatch` | Raw/stored key differs from the one the data was encrypted with (the ID is in the message) |
| 409 | `cancelled` | The operation was cancelled; no output was produced |
| 409 | `name_unavailable` | No free output name could be found |
| 409 | `jobs_running`, `not_supported` | Shutdown refused while jobs run, or not available in this launch mode |
| 413 | `payload_too_large` | Body over the configured limit |
| 422 | `invalid_request` | Request failed schema validation |
| 422 | `content_not_allowed` | A key backup or key store was given to file/text decryption |
| 423 | `keystore_locked` | Unlock the key store first |
| 429 | `too_many_attempts` | Repeated wrong key store passwords; wait as instructed |
| 500 | `internal_error`, `io_error` | Unexpected failure; no output was produced |
| 507 | `insufficient_storage`, `insufficient_memory` | Disk full or out of memory; no output was produced |

## Credentials

Every encrypt and decrypt request includes a `credential` object:

```json
{"mode": "password", "password": "correct horse battery staple"}
{"mode": "key",      "key_id": "289d88b4872fbc83"}      // stored key; the key store must be unlocked
{"mode": "raw",      "raw_key": "<64 hex chars or 43 base64url chars>"}  // used once, never stored
```

The minimum password length for **encryption** is 8 characters. Decryption accepts any non-empty password.

## Text

| Method and path | Body | Result |
|---|---|---|
| `POST /api/v1/encrypt` | `{"text", "credential"}` | `{"token": "CIPHER1.…", "format_version", "key_id", "bytes", "duration_ms"}` |
| `POST /api/v1/decrypt` | `{"token", "credential"}` | `{"text", "verified": true, "format_version", "duration_ms"}`. Returned only after authentication succeeds. |
| `POST /api/v1/inspect` | `{"token"}` | Public header information: version, algorithm, protection (`password`/`raw_key`), iterations, key ID, content type |

## Files

Files go through a three-step flow: upload a copy, start a background job, then poll the job.

| Method and path | Purpose |
|---|---|
| `POST /api/v1/uploads?name=<file name>` | The raw request body (any content type) is streamed into `data/tmp/uploads`. Returns `{"upload_id", "name", "bytes", "is_cipher", "cipher": {header info} \| null, "format_error"}`, so the UI can validate the format before asking for a password. |
| `GET /api/v1/uploads/{id}` / `DELETE …` | Describe or delete an upload. Uploads expire after `upload_ttl_minutes` (60). |
| `POST /api/v1/encrypt/file` | `{"upload_id", "credential", "destination": "download"\|"folder", "hide_filename": bool?}`. Returns **202** with a job. |
| `POST /api/v1/decrypt/file` | `{"upload_id", "credential", "destination"}`. Returns **202**. Refuses non-CIPHER files (400) and key/key store containers (422). |
| `POST /api/v1/reencrypt/file` | `{"upload_id", "credential", "new_credential", "destination"}`. Decrypts and verifies the uploaded file with `credential`, encrypts it with `new_credential` (keeping the original name in the encrypted metadata), then **decrypts the new copy again** before publishing it. Returns **202**. A wrong old credential or a tampered file fails with 403 and produces no output. |
| `POST /api/v1/verify/file` | `{"upload_id", "credential"}`. Authenticates every chunk without writing any plaintext. Returns **202**. |
| `GET /api/v1/jobs`, `GET /api/v1/jobs/{id}` | `{"job_id", "kind", "state": queued\|running\|succeeded\|failed\|cancelled, "percent", "bytes_done", "bytes_total", "elapsed_seconds", "cancellable", "result", "error", "download_url"?}` |
| `POST /api/v1/jobs/{id}/cancel` | Cancel at the next chunk boundary. Partial output is deleted and the job ends as `cancelled`. |
| `DELETE /api/v1/jobs/{id}` | Forget a finished job and delete its temporary result now. |
| `GET /api/v1/jobs/{id}/download?token=…` | Download the result. Appears only when `state == "succeeded"`. |

Notes:
- `result` is filled **only** when a job succeeds. For decryption it includes `"verified": true` and the restored name.
- With `destination: "download"`, the result stays in `data/tmp/jobs` until you `DELETE` the job or the result TTL (`result_ttl_minutes`, 15 minutes) expires. The download URL can be used **repeatedly within that time**; it is not single-use.
- With `destination: "folder"`, the result is published atomically into the output folder without overwriting existing files, and `result.path` names the file.
- The original upload is never changed. CIPHER only reads its own private copy.

## Key store and keys

| Method and path | Body | Notes |
|---|---|---|
| `GET /api/v1/keystore` | – | `{"exists", "unlocked", "key_count", "autolock_minutes", "locks_in_seconds"}` |
| `POST /api/v1/keystore/create` | `{"password"}` | Creates the store and leaves it unlocked |
| `POST /api/v1/keystore/unlock` | `{"password"}` | 403 on a wrong password; 429 after repeated failures |
| `POST /api/v1/keystore/lock` | – | Drops the keys from memory |
| `POST /api/v1/keystore/password` | `{"current_password", "new_password"}` | Re-encrypts the store |
| `POST /api/v1/keystore/backup` | `{"password"}` (a backup password, at least 8 characters) | Returns `cipher-keystore-backup.cipherkey`: **every** key, in one container encrypted with the backup password (`Cache-Control: no-store`). The store must be unlocked. |
| `POST /api/v1/keystore/restore` | multipart: `file`, `password` | Restores a full backup **or** a single-key `.cipherkey`. Merges into the unlocked store and never overwrites: `{"restored": [keys], "skipped": [ids already present]}`. A tampered backup or wrong password gives 403 and changes nothing. |
| `GET /api/v1/keys` | – | Metadata only: `id`, `label`, `description`, `created`, `status` (`active` or `retired`), `retired_at`, `replaced_by`. Never key material. |
| `POST /api/v1/keys/generate` | `{"label"?, "description"?, "store": true}` | `store: true` saves the key and returns its metadata. **`store: false` returns a one-time key** (`{"key", "key_id", "stored": false, "warning"}`) with `Cache-Control: no-store`. The key is not saved anywhere. |
| `POST /api/v1/keys/inspect` | `{"key"}` | Returns the key ID of a raw key without storing it |
| `POST /api/v1/keys/import` | `{"key", "label"?, "description"?}` | Adds a raw key to the store |
| `POST /api/v1/keys/import-file` | multipart: `file`, `password`, `label`? | Imports a `.cipherkey` backup |
| `POST /api/v1/keys/{id}/export` | `{"password"}` | Returns a `.cipherkey` file encrypted with the given backup password |
| `POST /api/v1/keys/{id}/rotate` | `{"label"?}` | Creates a new key and marks this one `retired`: `{"new", "retired"}`. Retired keys still decrypt but are refused for encryption with a key store error that explains this. If the store cannot be saved, the rotation is undone. |
| `PATCH /api/v1/keys/{id}` | `{"label"?, "description"?}` | |
| `DELETE /api/v1/keys/{id}` | – | Permanent |

## System

| Method and path | Purpose |
|---|---|
| `GET /api/v1/status` | Version, self-test result, engine parameters, format versions, key store state, active jobs, `limits` (including `result_ttl_minutes`) and output folder status |
| `GET /api/v1/about` | Version, platform and dependency versions |
| `GET /api/v1/settings` / `PUT /api/v1/settings` | Read or change preferences (partial updates; every value is validated). Security fields: `password_kdf` (`"argon2id"` default, or `"pbkdf2"`), `argon2_memory_mib` (19–1024), `argon2_iterations` (1–10), `pbkdf2_iterations`, `chunk_size_kib`, `hide_filenames`, `keystore_autolock_minutes`. Application fields include `theme` (`"dark"`, `"light"`, `"system"`), `accent`, `density`, `font_scale`, `reduce_motion`, `show_tooltips`, `default_destination`, `output_dir`, `activity_log_enabled` and `activity_log_limit`. |
| `GET /api/v1/docs/index` | The documentation pages bundled with this copy: `[{"slug", "title", "file", "available"}]` |
| `GET /api/v1/docs/page/{slug}` | One page as Markdown text. Only slugs from the fixed list are served, so paths cannot be read; others give 404. |
| `GET /api/v1/activity` / `DELETE …` | Metadata-only activity log |
| `GET /api/v1/storage` | Files in the output folder |
| `POST /api/v1/storage/files/{name}/link` | Creates a **single-use** download link, valid for 120 seconds |
| `GET /api/v1/storage/download?ticket=…` | Redeems that link |
| `DELETE /api/v1/storage/files/{name}` | Deletes a file from the output folder |
| `POST /api/v1/shutdown` | Quits CIPHER (refused while jobs are running) |

## Security assurance (`/api/v1/audit`)

Same access rules as every other endpoint (session cookie and `X-Cipher-Client: 1`). These endpoints read the
audit database and start audits. **None of them changes CIPHER's code**: applying a remediation is possible only
from the command line, with explicit approval flags (see [ASSURANCE.md](ASSURANCE.md)).

| Method and path | Purpose |
|---|---|
| `GET /audit/overview` | Dashboard data. Every value carries the `audit_id` of the record it comes from. |
| `POST /audit/run` | Starts an audit in the background: `{"online": false, "run_test_suite": false, "external_tools": true}`. Returns 202, or 409 if one is already running. |
| `GET /audit/progress` | `{running, done, total, current}`, then `last_audit_id` or `error` |
| `GET /audit/checks` | Every registered check (ID, category, component, methodology, required) |
| `GET /audit/runs/{audit_id}` | One audit: its options, every check result with evidence, and the outcome |
| `GET /audit/findings?status=&severity=` | Findings, unresolved first |
| `GET /audit/findings/{id}` | One finding with its full history |
| `POST /audit/findings/{id}/triage` | `{"status": "false_positive" \| "accepted_risk" \| "open", "justification": "..."}`. A justification of at least 20 characters is required. Triage never resolves a finding. |
| `GET /audit/frameworks` | Framework control statuses from the latest audit |
| `GET /audit/chain` | Verifies the hash chain and every signature: `{valid, records, head_hash, problems}` |
| `GET /audit/export.json?audit_id=` | Signed JSON export (`cipher-audit-export/1`) |
| `GET /audit/report.pdf?audit_id=` | PDF report |
| `GET /audit/monitor` / `PUT /audit/monitor` | Monitoring configuration (`enabled`, `interval_hours` 1–720, `drift_minutes` 1–1440, `online`, `run_test_suite`), drift status and notifications |
| `POST /audit/notifications/{seq}/ack` | Acknowledges a notification (it stays in the history) |
| `GET /audit/remediation` | Remediation proposals and their outcomes (read-only) |
| `GET /audit/external-assessments` / `POST …` | Records an external assessment: `{assessor, scope, date, outcome, reference}`. It is shown as "recorded, not verified" and does not change the computed level. |

## Example (curl)

```sh
# After opening the launch link once, copy the cipher_session cookie value:
C="cipher_session=<value>"; H="X-Cipher-Client: 1"
curl -s -b "$C" -H "$H" -H "Content-Type: application/json" \
  -d '{"text":"hello","credential":{"mode":"password","password":"correct horse battery"}}' \
  http://127.0.0.1:8765/api/v1/encrypt
```
