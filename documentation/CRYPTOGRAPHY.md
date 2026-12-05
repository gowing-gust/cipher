# Cryptographic Design (CIPHER 2.1)

This document records **every cryptographic decision** in CIPHER, the reason for it, and where it is implemented. The byte-level format is in [FILE_FORMAT.md](FILE_FORMAT.md). The threat model is in [THREAT_MODEL.md](THREAT_MODEL.md).

> CIPHER has **not** been independently audited or certified. It uses standard primitives from a widely used library, but the way they are combined has been reviewed only by its authors and by the automated tests described in [TESTING.md](TESTING.md).

## Summary

| Purpose | Choice | Library |
|---|---|---|
| Authenticated encryption | AES-256-GCM, 96-bit nonce, 128-bit tag | `cryptography` (OpenSSL) |
| Large data | STREAM chunked AEAD (counter + last-chunk flag in the nonce) | composition |
| Password → key (new data) | **Argon2id**, 64 MiB, 3 passes, 4 lanes, 16-byte salt | `cryptography` (OpenSSL 3.2+ Argon2) |
| Password → key (compatibility) | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt | `cryptography` |
| Raw key → per-container key | HKDF-SHA256, 32-byte salt | `cryptography` |
| Key fingerprint | HMAC-SHA256, truncated to 64 bits | Python `hmac` |
| Randomness | operating-system CSPRNG (`os.urandom`, `secrets`) | OS |
| Header integrity | whole header passed as AAD to every chunk | composition |

All of it is in one module: `backend/core/engine.py`. The browser interface performs **no** cryptography. It only sends requests to the local engine and shows the results.

## Decisions and rationale

### D1. AES-256-GCM as the only AEAD

- **What:** every byte CIPHER encrypts is sealed with AES-256-GCM from `cryptography`, which calls OpenSSL. CIPHER contains no AES implementation of its own.
- **Why:** GCM is a standard AEAD (NIST SP 800-38D) with hardware acceleration (AES-NI, ARMv8 Crypto Extensions) on every supported platform. It gives confidentiality and integrity in one step.
- **Considered:** XChaCha20-Poly1305 has a 192-bit nonce that can be random without any limit concerns. It is not exposed by `cryptography`, and adding a second binding (for example PyNaCl) would add a dependency and a second code path for a benefit that CIPHER's nonce design (D3) already provides. The header's `alg` field and the engine's `AEAD_REGISTRY` allow adding it later as a new value without changing the format version.
- **Limits respected:** a 96-bit nonce must never repeat under one key (D3). Each container has at most 2³² − 1 chunks of at most 16 MiB, far below GCM's per-key data limits.

### D2. STREAM construction for files and text

- **What:** data is cut into chunks (1 MiB by default, 1 KiB to 16 MiB). Each chunk is sealed independently with the nonce `prefix(7) ‖ counter(4, big-endian) ‖ last_flag(1)`.
- **Why:** files of any size are encrypted and decrypted with constant memory. The counter stops chunks from being reordered, duplicated or dropped. The last-chunk flag stops truncation at a chunk boundary and appending. This is the STREAM online-AEAD construction (Hoang, Reyhanitabar, Rogaway, Vizar, CRYPTO 2015).
- **Release rule:** decrypted chunks are written to a private temporary file. That file is published **only after the final chunk has been authenticated**. Any failure deletes it (see D9).

### D3. Nonce uniqueness by construction

- **What:** every encryption generates a fresh random salt and therefore a fresh per-container key (D4–D6). Inside a container, the nonce prefix is 7 random bytes and the counter is unique per chunk.
- **Why:** a (key, nonce) pair can only repeat if a 128-bit (password) or 256-bit (raw key) random salt repeats. Nonce reuse does not depend on keeping a counter on disk, so a crash, a restored backup or two computers using the same password cannot cause it.
- **Tested:** `test_engine.py` checks that repeated encryptions of the same input use different salts and prefixes and produce different ciphertexts. The engine refuses to go beyond 2³² − 1 chunks.

### D4. Argon2id for passwords (new in 2.1)

- **What:** password-protected data created by CIPHER 2.1 derives its 256-bit key as
  `Argon2id(password = UTF-8(NFC(password)), salt = 16 random bytes, t = 3, m = 65536 KiB, p = 4, length = 32)`.
  Users can choose 19–1024 MiB and 1–10 passes in **Security settings**. Lanes are fixed at 4.
- **Why:** Argon2id is memory-hard. Every guess needs the full memory budget, which makes GPU and ASIC password cracking much more expensive than with PBKDF2. The defaults are the second recommended option of RFC 9106 §4 (64 MiB, t = 3, p = 4). The settings minimum, 19 MiB, follows the OWASP Password Storage Cheat Sheet's Argon2id minimum.
- **Cost:** about 0.12 s per derivation for the default settings on the development machine (see [PERFORMANCE.md](PERFORMANCE.md)). The cost is paid once per encryption or decryption, not per chunk.
- **Implementation:** `cryptography.hazmat.primitives.kdf.argon2.Argon2id`, available from `cryptography` 44.0. The minimum version is therefore 44.0. If a build's OpenSSL lacks Argon2, CIPHER reports a clear error and does not fall back silently. The start-up self-test fails in that case (D10).
- **Decoder bounds (CPU and memory exhaustion):** a file may request 8 MiB to 1 GiB of memory, 1–16 passes and 1–16 lanes, and memory must be at least 8 × lanes KiB. Values outside these bounds are rejected **before** any derivation, so a crafted file cannot make CIPHER allocate unlimited memory.
- **Normalisation:** passwords are NFC-normalised before encoding (format v2 rule), so "é" typed as one or two code points gives the same key.

### D5. PBKDF2 kept for compatibility, never chosen silently

- **What:** PBKDF2-HMAC-SHA256 remains readable (all CIPHER 1.x and 2.0 data uses it) and can be **explicitly** chosen in Security settings so that new data opens in CIPHER 2.0. The interface asks for confirmation and states that it is weaker against hardware guessing.
- **No silent downgrade:** the default is Argon2id. Settings, API and engine never switch to PBKDF2 on their own. The engine uses PBKDF2 only when the caller passes an explicit PBKDF2 parameter set. Decryption uses whatever the file's authenticated header says (D7), so an attacker cannot switch the KDF without breaking authentication.
- **Bounds:** 100,000–10,000,000 iterations are accepted when decrypting. Settings allow 210,000–5,000,000. The default is 600,000 (OWASP).

### D6. HKDF for raw keys

- **What:** a stored or pasted 256-bit key is never used directly. Each container derives `HKDF-SHA256(IKM = key, salt = 32 random bytes, info = "CIPHER v1 AES-256-GCM file key", L = 32)`.
- **Why:** the raw key already has full entropy, so a slow KDF is unnecessary. Per-container derivation keeps D3 true for keys used on many files.
- **Key ID:** `hex(HMAC-SHA256(key, "CIPHER key identifier v1")[:8])`. This one-way fingerprint lets CIPHER report "this file needs key X" without trying to decrypt, and it is compared in constant time.
- **Raw keys only with HKDF:** a header that combines a raw key with Argon2id or PBKDF2 (or the reverse) is rejected.

### D7. The entire header is authenticated

- **What:** the preamble (magic, version, header length and header JSON) is the AAD of **every** chunk.
- **Why:** changing the algorithm, KDF name, salt, memory, passes, iterations, chunk size, content type or metadata flag makes authentication fail. Downgrade and parameter-substitution attacks are therefore detected.
- **Strict parsing:** exact field sets per version and KDF, no unknown fields, no duplicate JSON keys, fixed-length base64 fields, integer bounds. Parsing happens before any key derivation.

### D8. Format version kept at 2

- **What:** Argon2id is a new `kdf.name` value inside format v2. The version byte did not change.
- **Why:** v2 already rejects unknown KDF names. CIPHER 2.0 therefore **refuses** Argon2id data with a clear "unsupported" error instead of misreading it. Raising the version would have made every 2.1 file unreadable by 2.0, including PBKDF2 files that 2.0 can read. Format v1 cannot carry Argon2id: the decoder rejects it there.

### D9. Fail closed: no unauthenticated plaintext reaches the user

- Text: decrypted text is returned only after the final chunk verifies.
- Files: plaintext goes to a private `.part` file (mode 0600). It is renamed into place, or offered for download, only after full authentication. On any error or cancellation it is deleted and the job is reported as failed. API success responses come only from the code path after `decrypt_stream` returns. `verified: true` is set only there.
- Re-encryption: CIPHER decrypts and fully verifies the old file into a private work file. It then encrypts with the new secret and **decrypts the new file again with the new secret**. The new copy is published only if that check passes. The original encrypted file is never modified.
- A wrong password and tampered data give the same error (`authentication_failed`), so the response does not reveal which one happened.

### D10. Self-test at every start

Known-answer tests for AES-256-GCM (NIST test cases 13 and 14), PBKDF2-HMAC-SHA256, **Argon2id (RFC 9106 §5.3 test vector)** and HKDF-SHA256 (RFC 5869 case 1), plus a round trip, tamper detection and an RNG sanity check. If any of them fails, the interface and the console say not to use CIPHER.

### D11. Key store and backups

- The key store (`keystore.cipher`) is a normal CIPHER container with `content = "keystore"`, encrypted with the key store password. New key stores, and existing ones re-saved by 2.1, use Argon2id with the current Security settings.
- Single-key backups (`content = "key"`) and full backups (`content = "key"`, payload kind `backup`) are encrypted with a separate **backup password**. Neither contains the key store password.
- File and text decryption refuse `key` and `keystore` containers, so keys cannot be extracted through those endpoints.
- **Rotation:** a new random key replaces the old one. The old key is marked `retired` and kept: it can still decrypt, but the engine refuses to encrypt with it. If saving fails, the rotation is rolled back.
- Repeated wrong unlock attempts are slowed down: after 3 failures, waits double up to 30 seconds.
- Keys leave memory when the store is locked (manually, by the auto-lock timer, or on quit). Python cannot guarantee that memory is wiped (see [LIMITATIONS.md](LIMITATIONS.md)).

### D12. Randomness

Salts, nonce prefixes, keys, session tokens and identifiers all come from `os.urandom` or `secrets`, which use the OS CSPRNG (`BCryptGenRandom` on Windows, `getentropy`/`arc4random` on macOS, `getrandom` on Linux). CIPHER has no user-space random number generator of its own.

### D13. What CIPHER deliberately does not do

- No custom primitives, no AES implementation, and no "encryption" by encoding: Base64url appears only in the `CIPHER1.` text armour.
- No hard-coded keys or default passwords.
- No password recovery or escrow. Lost passwords cannot be recovered.
- No public-key cryptography or signatures (out of scope for 2.1).

## Where each decision is tested

| Decision | Tests |
|---|---|
| D1–D3 | `test_engine.py` (NIST vectors, round trips, nonce/salt freshness), `test_engine_v2.py` |
| D4 | `test_v21.py` (RFC 9106 KAT, defaults, round trip, header bounds, v1 refusal, weak parameters refused) |
| D5 | `test_v21.py` (explicit PBKDF2 only, legacy data readable), `test_engine_v2.py` (v1 compatibility fixtures) |
| D6 | `test_engine.py` (HKDF KAT, key-ID mismatch), `test_v21.py` (raw key + Argon2id rejected) |
| D7 | `test_engine.py` (every byte of a container flipped → refused) |
| D9 | `test_files.py` (no output on failure, cancellation, truncation), `test_v21.py` (re-encryption verification) |
| D10 | `test_engine.py`, `packaging/smoke_test.py` |
| D11 | `test_api.py`, `test_v21.py` (rotation, rollback, backup/restore, refusals) |
