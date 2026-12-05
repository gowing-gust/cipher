# CIPHER Container Format — Versions 1 and 2

Everything CIPHER produces uses one container format: encrypted files (`.cipher`), encrypted text tokens, key backups (`.cipherkey`) and the key store (`data/keystore.cipher`). CIPHER 2.0 writes **version 2** and can still read **version 1** files made by CIPHER 1.x.

## Layout

```
offset  size        field
0       6           magic            ASCII "CIPHER"
6       1           version          unsigned byte: 1 or 2
7       2           header_len       unsigned 16-bit big-endian, 1..4096
9       header_len  header           UTF-8 JSON object (see below)
9+hl    ...         chunk_0 … chunk_n   each = AES-GCM ciphertext || 16-byte tag
```

The bytes from offset 0 through the end of the header are the **preamble**. The whole preamble is passed to AES-256-GCM as **associated data (AAD) for every chunk**. Changing any header byte (algorithm, salt, iteration count, chunk size, content type, `meta` flag and so on) makes authentication fail.

## Header (JSON)

The encoder writes the header with sorted keys and no whitespace. A version 2 password-mode example:

```json
{"alg":"AES-256-GCM","chunk_size":1048576,"content":"file","meta":true,
 "kdf":{"iterations":600000,"name":"PBKDF2-HMAC-SHA256","normalization":"NFC","salt":"q8m4…"},
 "nonce_prefix":"Hn3c…","tag_len":16}
```

| Field | Type | Meaning and validation |
|---|---|---|
| `alg` | string | Only `"AES-256-GCM"` is defined. Other values are rejected as unsupported. |
| `tag_len` | int | Must be `16`. |
| `chunk_size` | int | Plaintext bytes per chunk, from 1 KiB to 16 MiB. |
| `content` | string | `"file"`, `"text"`, `"key"` (key backup) or `"keystore"`. |
| `nonce_prefix` | base64 | Exactly 7 random bytes. |
| `kdf` | object | Key-derivation parameters (see below). |
| `meta` | bool | **v2 only, required.** `true` means an encrypted metadata record comes before the payload. |

Required fields are exactly those listed for each version. Missing fields, **unknown fields** and duplicate JSON keys are rejected.

### `kdf` for passwords: `Argon2id` (v2 only; the default since CIPHER 2.1)

| Field | Validation |
|---|---|
| `name` | `"Argon2id"` (accepted only in version-2 containers) |
| `salt` | base64, exactly 16 random bytes |
| `iterations` | integer, number of passes, 1–16. New files use 3 by default; Security settings allows 1–10. |
| `memory_kib` | integer, memory in KiB, from 8 MiB (8192) to 1 GiB (1048576), and at least 8 × `lanes`. New files use 65536 (64 MiB); Security settings allows 19–1024 MiB. |
| `lanes` | integer, parallelism, 1–16. New files use 4. |
| `normalization` | required: `"NFC"` |

Exactly these six fields are allowed. The bounds are checked **before** any memory is allocated, so a crafted header cannot make CIPHER use more than 1 GiB.

```
file_key = Argon2id(password = UTF-8(NFC(password)), salt, t = iterations, m = memory_kib, p = lanes, length = 32)
```

No Argon2 secret or associated-data input is used. The header, which includes these parameters, is authenticated as AES-GCM associated data, so changing a parameter makes decryption fail.

Example: `"kdf":{"iterations":3,"lanes":4,"memory_kib":65536,"name":"Argon2id","normalization":"NFC","salt":"…"}`

### `kdf` for passwords: `PBKDF2-HMAC-SHA256`

| Field | Validation |
|---|---|
| `name` | `"PBKDF2-HMAC-SHA256"` |
| `salt` | base64, exactly 16 random bytes |
| `iterations` | integer from 100,000 to 10,000,000. New files use 600,000 by default; Settings allows 210,000 to 5,000,000. |
| `normalization` | **v2 only, required:** `"NFC"` |

The file key is derived as:

```
v2: file_key = PBKDF2-HMAC-SHA256(UTF-8(NFC(password)), salt, iterations, 32)
v1: file_key = PBKDF2-HMAC-SHA256(UTF-8(password),      salt, iterations, 32)
```

Version 2 applies Unicode NFC normalisation, so a password containing "é" works whether the keyboard sends U+00E9 or "e" + U+0301. (CIPHER 1.x had a lock-out bug here; see `PROJECT_AUDIT.md`, D1.) Version 1 files are still derived without normalisation, exactly as they were written.

### `kdf` for raw keys: `HKDF-SHA256`

| Field | Validation |
|---|---|
| `name` | `"HKDF-SHA256"` |
| `salt` | base64, exactly 32 random bytes |
| `key_id` | 16 lower-case hex characters |

```
file_key = HKDF-SHA256(IKM = raw_key, salt, info = "CIPHER v1 AES-256-GCM file key", L = 32)
key_id   = hex(first 8 bytes of HMAC-SHA256(raw_key, "CIPHER key identifier v1"))
```

The `info` label stays the same in v2. The container version is still bound into every chunk, because the version byte is part of the AAD. The key ID is a one-way fingerprint. It lets CIPHER report "this file needs key X" before trying to decrypt.

## Chunks (STREAM construction)

```
nonce_i = nonce_prefix (7 bytes) || i as uint32 big-endian (4 bytes) || last_flag (0x01 for the final chunk, else 0x00)
chunk_i = AES-256-GCM-Encrypt(file_key, nonce_i, plaintext_i, AAD = preamble)
```

- Every chunk except the last is exactly `chunk_size + 16` bytes. An empty payload produces one final chunk that contains only a tag.
- The counter and final flag mean that reordering, duplicating, removing or truncating chunks, or appending data, all cause authentication to fail. This is the STREAM online-AEAD construction of Hoang, Reyhanitabar, Rogaway and Vizar (2015).
- A container holds at most 2³² − 1 chunks.

### Encrypted metadata record (v2, when `meta` is true)

The plaintext that is chunked and sealed is:

```
u32 big-endian length L (≤ 4096) || L bytes of canonical UTF-8 JSON || payload bytes
```

The JSON object may contain only `{"name": "<original file name>"}`, where `name` is a string of 1 to 255 characters. The record is encrypted and authenticated together with the payload, so the original file name is as confidential as the content. This is what makes **Hide file names** possible: the outer file gets a random name, and the real one is restored on decryption. A malformed record (bad length, invalid JSON, unknown keys, an over-long name) is reported as a format error.

### Nonce uniqueness

Every encryption draws a **new random salt**, so every container has its own `file_key`. Within a container the nonces are distinct by construction. No (key, nonce) pair is ever reused, even when the same password or raw key protects many files.

## Decoder rules (in order)

1. Read 9 bytes. Reject the container if the magic is wrong, the version is not 1 or 2, or `header_len` is 0 or more than 4096.
2. Parse the header as strict UTF-8 JSON; duplicate keys are rejected.
3. Validate every field for that version. **No key derivation or decryption happens before validation passes.** The upper bounds on PBKDF2 iterations and on Argon2id passes, memory and lanes stop files that try to exhaust CPU or memory.
4. Derive the key. In raw-key mode, compare `key_id` first and report a key mismatch.
5. Decrypt the chunks in order. Any tag failure raises an authentication error.
6. If `meta` is true, split off and validate the metadata record.
7. The application writes plaintext only to a private temporary file. That file is published (renamed into place or offered for download) **only after the final chunk has been authenticated**, and it is deleted on any failure or cancellation.
8. The application also checks `content`. File and text decryption refuse `key` and `keystore` containers, so raw keys can never be extracted through them.

## Text tokens

```
CIPHER1.<base64url(container) without padding>
```

The `CIPHER1.` prefix names the text armour, not the container version. A token can wrap a v1 or a v2 container. Base64url is **only an encoding**; all the security comes from AES-256-GCM. Decoders ignore whitespace and line breaks.

## Extensibility

- New algorithms (for example ChaCha20-Poly1305) or KDFs are added as new `alg` or `kdf.name` values. Argon2id was added this way in 2.1 without a format version change: older CIPHER versions reject such files with "unsupported KDF" and never misread them. The engine already selects the AEAD through a registry (`AEAD_REGISTRY`), so adding one needs no structural change.
- Incompatible changes increase the `version` byte. Every reader rejects unknown versions and unknown fields, so a newer file is never misread silently.
- Compatibility tests in `tests/test_engine_v2.py` keep version 1 files decryptable.
