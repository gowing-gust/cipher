# CIPHER Security Documentation

## Cryptographic design

| Purpose | Primitive | Parameters | Library |
|---|---|---|---|
| Encryption + integrity | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit tag | `cryptography` (OpenSSL) |
| Password → key | PBKDF2-HMAC-SHA256 | 128-bit random salt, 600,000 iterations by default (OWASP 2023), configurable from 210,000 to 5,000,000 | `cryptography` |
| Raw key → per-file key | HKDF-SHA256 | 256-bit random salt, fixed `info` label | `cryptography` |
| Key identifiers | HMAC-SHA256 | truncated to 64 bits | Python `hmac` |
| Randomness | OS CSPRNG | `os.urandom` on the server, `crypto.getRandomValues` in the browser | OS |
| Large data | STREAM chunked AEAD | counter + last-chunk flag in the nonce | composition of the above |

CIPHER contains **no home-made primitives**. Base64 is used only to make binary ciphertext copy-pasteable. It is never treated as encryption.

### Why nonces never repeat
Each encryption creates a fresh random salt, which produces a fresh per-container key through PBKDF2 or HKDF. Inside a container, each chunk's nonce is `random_prefix || counter || last_flag`, which is unique by construction. Reusing a password or raw key therefore never reuses a (key, nonce) pair.

### Integrity and fail-closed behaviour
- The whole header is authenticated as AES-GCM associated data for every chunk.
- Changing, reordering, removing, duplicating or truncating chunks, or appending bytes, causes `AuthenticationError`.
- Wrong passwords and tampered data both produce the same error. Nothing reveals which one occurred.
- **No partial plaintext is ever released.** File decryption writes into a private temp file (`data/tmp`, mode 0600) and copies it to the download or output folder only after the final chunk has been verified. On any error the temp file is deleted. Stale temp files are deleted at start-up.
- Every metadata field is strictly validated before any key derivation or decryption: the magic, version, field set, types, lengths and ranges. Unknown versions, algorithms, KDFs and fields are rejected. Duplicate JSON keys are rejected. An upper bound on PBKDF2 iterations stops denial-of-service files.
- The test suite checks that flipping **every single ciphertext byte** in a sample container is detected.

## Secret handling

- **Passwords** are never written to disk, logged, or returned by the API. The `PasswordSecret` and `KeySecret` objects hide their contents from `repr()`.
- **Raw keys** are stored only inside `data/keystore.cipher`, which is itself an AES-256-GCM container protected by the key store password. On disk, the key store and key backups are indistinguishable from any other CIPHER container.
- **Unlocked keys** live only in server process memory. They are cleared when you lock the key store, after the auto-lock timeout (15 minutes by default), and when the process exits.
- **The API never returns key material.** Keys can leave the key store only as password-encrypted `.cipherkey` backups. One-time raw keys are generated **in the browser**, so they never pass through an API response.
- **The activity log** records only operation, status, mode, size, key ID and timestamp. It never records plaintext, passwords, keys or filenames, and it can be disabled.
- **Request validation errors** are rewritten so that submitted values (which could contain secrets) are never echoed back.
- Uvicorn access logging is disabled. Secrets are never put in URLs.

## Local-only operation and web hardening

- The server binds to `127.0.0.1` only. It is not reachable from the network.
- **A per-launch session token keeps other local accounts out.** At start-up, `run.py` creates 256 bits of randomness and prints a one-time launch URL. Opening it sets an `HttpOnly`, `SameSite=Strict` cookie, which is then required for every request, including the static UI. Other users on the same computer cannot use the loopback API, even while your key store is unlocked.
- Multipart uploads are spooled into the private `data/tmp` folder (mode 0700), not the shared system temp folder.
- `TrustedHostMiddleware` allows only localhost host names, which defeats DNS rebinding.
- A mandatory `X-Cipher-Client: 1` header, combined with no CORS, prevents other websites from driving the API (CSRF).
- A strict Content-Security-Policy is set: `default-src 'self'`, no inline scripts or styles, no `eval`, `frame-ancestors 'none'`, `form-action 'none'`. The responses also carry `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer` and COOP/CORP same-origin. API responses carry `Cache-Control: no-store`.
- The frontend loads no external fonts, scripts or CDNs, and no telemetry exists. The app works with the network unplugged.
- The application refuses to run as root unless you pass `--allow-root`, and it sets `umask 077`. Data directories are created with mode 0700 and files with mode 0600.

## Filesystem safety

- Client-supplied filenames are reduced to a safe base name: path components, control characters and reserved characters are stripped, and the length is capped. `../../etc/passwd` becomes `passwd`.
- Output files are created with `O_CREAT | O_EXCL`, so an existing file is **never overwritten**. A numbered copy is created instead.
- Settings, the activity log and the key store are written atomically (temp file, `fsync`, then `os.replace`).
- Storage endpoints only serve files located directly inside the configured output folder.

## Threat model

**Protects against:** anyone who obtains your `.cipher` files, tokens, key backups or key store file without the password or key. This covers lost USB drives, cloud copies, email interception and stolen backups. It also protects against undetected modification or corruption of encrypted data, and against malicious websites attempting to use the local API.

**Does not protect against:** malware or an attacker with control of your user account while CIPHER is running; keyloggers; weak or reused passwords; screen capture; forensic recovery of the original plaintext files you encrypted (CIPHER does not shred originals); or a compromised operating system or browser.

## Verifying the implementation

- Start-up self-test, shown on the Dashboard: the NIST GCM test vectors (AES-256 test cases 13 and 14), a round trip, tamper detection and an RNG sanity check.
- `pytest tests/` runs more than 120 tests covering correctness, tampering, malformed input and API security behaviour.

## Reporting issues

Please open a private security advisory on the repository rather than a public issue.
