# CIPHER Local API

Base URL: `http://127.0.0.1:8765` (the default port; change it with `--port`). While the app is running, interactive OpenAPI documentation is available at `/api/docs`, and the machine-readable schema is at `/api/openapi.json`.

## Conventions

- **Session:** `run.py` creates a random access token each time it starts and prints the launch URL `http://127.0.0.1:8765/?token=…`. Opening that URL sets an `HttpOnly; SameSite=Strict` cookie named `cipher_session` and redirects you to `/`. Requests without a valid cookie get `401`. This keeps other local OS accounts away from the loopback API. Scripts can obtain the cookie the same way (`curl -c jar "<launch URL>"`, then `curl -b jar …`).

- **Required header:** every `/api/*` request must include `X-Cipher-Client: 1`. Requests without it get `403`. Browsers cannot add this header to cross-site requests without a CORS pre-flight, and CORS is not enabled, so other websites cannot call the API.
- **Host restriction:** only `127.0.0.1`, `localhost` and `[::1]` are accepted in the `Host` header. This blocks DNS rebinding.
- **Errors** are JSON objects of the form `{"error": "<code>", "message": "<human text>"}`. Validation errors list field names only and never echo the submitted values.

| HTTP | `error` | Meaning |
|---|---|---|
| 400 | `invalid_format` | Not a CIPHER container, or malformed or unsupported metadata |
| 400 | `invalid_secret` | Missing or weak password, or a badly formatted raw key |
| 400 | `invalid_request` / `keystore_error` | Bad parameters |
| 403 | `authentication_failed` | Wrong password or key, **or** the data was modified. No output is produced. |
| 409 | `key_mismatch` | The data was encrypted with a different raw key (the message includes both key IDs) |
| 422 | `invalid_request` | Request body failed schema validation |
| 423 | `keystore_locked` | A stored key is needed but the key store is locked |
| 500 | `internal_error` | Unexpected error. No output is produced. |

### Credential object

Text endpoints take this credential object as JSON. File endpoints take the same values as multipart form fields.

```json
{"mode": "password", "password": "…"}
{"mode": "key",      "key_id": "d2595c85586a6a3e"}
{"mode": "raw",      "raw_key": "<64 hex chars or 43 base64url chars>"}
```

When encrypting, passwords must be at least 8 characters. When decrypting, any non-empty password is accepted.

---

## Status

### `GET /api/status`
Returns the app version, engine parameters, self-test results, key store state, and the data and output folders.

```json
{"app":"CIPHER","version":"1.0.0",
 "engine":{"algorithm":"AES-256-GCM","kdf":"PBKDF2-HMAC-SHA256","raw_key_kdf":"HKDF-SHA256","format_version":1,"iterations":600000,"chunk_size":1048576},
 "self_test":{"passed":true,"checks":{"kat_empty":true,"kat_block":true,"roundtrip":true,"tamper_detected":true,"rng":true}},
 "keystore":{"exists":true,"unlocked":false,"key_count":null,"autolock_minutes":15},
 "local_only":true,"uptime_seconds":42,"data_dir":"…/data","output_dir":"…/data/output"}
```

## Text

### `POST /api/text/encrypt`
Body: `{"text": "<up to 10M chars>", "credential": {…}}`
Response: `{"token": "CIPHER1.…", "length": 312, "key_id": null}`

### `POST /api/text/decrypt`
Body: `{"token": "CIPHER1.…", "credential": {…}}`
Response: `{"text": "…", "verified": true}`

### `POST /api/text/inspect`
Body: `{"token": "CIPHER1.…"}`. Validates the header and returns its non-secret metadata: `format`, `version`, `algorithm`, `kdf`, `iterations`, `key_id`, `chunk_size`, `content` and `header_bytes`.

## Files (multipart/form-data)

| Field | Description |
|---|---|
| `file` | The file to process (required) |
| `mode`, `password`, `key_id`, `raw_key` | Credential fields |
| `destination` | `download` (default) or `folder` |

### `POST /api/file/encrypt`
- `destination=download`: the response body is the encrypted file, sent as `Content-Disposition: attachment; filename="<name>.cipher"`.
- `destination=folder`: the file is saved in the output folder and the response is `{"saved":true,"filename":"report.pdf.cipher","directory":"…","bytes":12345}`. Existing files are **never** overwritten; a numbered copy such as `report.pdf (1).cipher` is created instead.

### `POST /api/file/decrypt`
Works like encrypt. The output name drops the `.cipher` suffix. Plaintext is released only after every chunk has been authenticated.

### `POST /api/file/verify`
Authenticates the whole file without producing output. Response: `{"valid": true, "message": "…", …metadata}`, or an error.

### `POST /api/file/inspect`
Only the `file` field is needed. Returns the header metadata plus `file_bytes`.

## Key store

| Method & path | Body | Result |
|---|---|---|
| `GET /api/keystore` | — | `{"exists","unlocked","key_count","autolock_minutes"}` |
| `POST /api/keystore/create` | `{"password"}` | Creates the key store and unlocks it |
| `POST /api/keystore/unlock` | `{"password"}` | Unlocks it, or returns `403` |
| `POST /api/keystore/lock` | — | Drops the keys from memory |
| `POST /api/keystore/password` | `{"current_password","new_password"}` | Re-encrypts the key store under the new password |
| `GET /api/keys` | — | `{"keys":[{"id","label","created"}]}`. **Key material is never returned.** |
| `POST /api/keys/generate` | `{"label"}` | Creates a new random 256-bit key and returns `{"id","label","created"}` |
| `POST /api/keys/import` | `{"key","label"}` | Imports a raw key given as hex or base64url |
| `POST /api/keys/import-file` | multipart: `file`, `password`, `label?` | Imports a `.cipherkey` backup |
| `POST /api/keys/{id}/export` | `{"password"}` | Downloads a `.cipherkey` backup encrypted with that password (CIPHER container, `content: "key"`) |
| `PATCH /api/keys/{id}` | `{"label"}` | Renames the key |
| `DELETE /api/keys/{id}` | — | Deletes the key permanently |

## Settings, activity, storage

| Method & path | Notes |
|---|---|
| `GET /api/settings` | Current settings, `effective_output_dir` and `limits` |
| `PUT /api/settings` | Partial update. Keys: `pbkdf2_iterations` (210,000–5,000,000), `chunk_size_kib` (1–16384), `keystore_autolock_minutes` (1–1440), `activity_log_enabled` (bool), `activity_log_limit` (10–1000), `output_dir` (absolute path or `""`). Unknown keys are rejected. |
| `GET /api/activity` | `{"entries":[{"op","status","mode","bytes","key_id","detail","time"}],"enabled"}`. Metadata only. |
| `DELETE /api/activity` | Clears the log |
| `GET /api/storage` | Lists the files in the output folder |
| `GET /api/storage/files/{name}` | Downloads a file from the output folder. Path traversal is rejected. |
| `DELETE /api/storage/files/{name}` | Deletes a file from the output folder |

## Example (curl)

```bash
curl -s -c jar -o /dev/null "<launch URL printed by run.py>"   # obtain session cookie
H='X-Cipher-Client: 1'
curl -s -b jar -H "$H" -H 'Content-Type: application/json' \
  -d '{"text":"hello","credential":{"mode":"password","password":"my long password"}}' \
  http://127.0.0.1:8765/api/text/encrypt

curl -s -b jar -H "$H" -F file=@report.pdf -F password='my long password' \
  -o report.pdf.cipher http://127.0.0.1:8765/api/file/encrypt
```
