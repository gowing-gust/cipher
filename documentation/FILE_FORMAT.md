# CIPHER Encrypted File Format — Version 1

All CIPHER output — encrypted files (`.cipher`), encrypted text tokens, key backups (`.cipherkey`) and the key store (`data/keystore.cipher`) — uses one container format.

## Layout

```
offset  size        field
0       6           magic            ASCII "CIPHER"  (format identifier)
6       1           version          unsigned byte, currently 1
7       2           header_len       unsigned 16-bit big-endian, 1..4096
9       header_len  header           UTF-8 JSON object (see below)
9+hl    ...         chunk_0 ... chunk_n   each = AES-GCM ciphertext || 16-byte tag
```

The bytes from offset 0 through the end of the header are the **preamble**. The full preamble is passed to AES-256-GCM as **associated data (AAD) for every chunk**. Changing any metadata byte (algorithm, salt, iteration count, chunk size, content type…) therefore makes authentication fail.

## Header (JSON)

The encoder writes the header with sorted keys and no whitespace. Example for password mode:

```json
{"alg":"AES-256-GCM","chunk_size":1048576,"content":"file",
 "kdf":{"iterations":600000,"name":"PBKDF2-HMAC-SHA256","salt":"q8m4…=="},
 "nonce_prefix":"Hn3c…","tag_len":16}
```

| Field | Type | Meaning / validation |
|---|---|---|
| `alg` | string | Encryption algorithm. v1 supports only `"AES-256-GCM"`. |
| `tag_len` | int | Authentication tag length in bytes. Must be `16`. |
| `chunk_size` | int | Plaintext bytes per chunk, 1 KiB – 16 MiB. |
| `content` | string | `"file"`, `"text"`, `"key"` (key backup) or `"keystore"`. |
| `nonce_prefix` | base64 | 7 random bytes, exactly. |
| `kdf` | object | Key derivation parameters (see below). |

### `kdf` for passwords: `PBKDF2-HMAC-SHA256`

| Field | Validation |
|---|---|
| `name` | `"PBKDF2-HMAC-SHA256"` |
| `salt` | base64, exactly 16 random bytes |
| `iterations` | integer, 100,000 – 10,000,000 (the encoder default is 600,000) |

`file_key = PBKDF2-HMAC-SHA256(password_utf8, salt, iterations, dkLen = 32)`

### `kdf` for raw keys: `HKDF-SHA256`

| Field | Validation |
|---|---|
| `name` | `"HKDF-SHA256"` |
| `salt` | base64, exactly 32 random bytes |
| `key_id` | 16 lower-case hex characters |

`file_key = HKDF-SHA256(IKM = raw_key, salt, info = "CIPHER v1 AES-256-GCM file key", L = 32)`

`key_id = first 8 bytes of HMAC-SHA256(raw_key, "CIPHER key identifier v1")`, written as hex. The key ID is a one-way fingerprint. It reveals nothing useful about the key, and it lets the application report "this file needs key X" before trying to decrypt.

## Chunks (STREAM construction)

The plaintext is split into `chunk_size` pieces. Every chunk is sealed independently:

```
nonce_i  = nonce_prefix (7 bytes) || i as uint32 big-endian (4 bytes) || last_flag (1 byte: 0x01 if final, else 0x00)
chunk_i  = AES-256-GCM-Encrypt(file_key, nonce_i, plaintext_i, AAD = preamble)   -> ciphertext_i || tag_i
```

- Every chunk except the last is exactly `chunk_size + 16` bytes. The last chunk is 16 to `chunk_size + 16` bytes long. An empty plaintext produces one final chunk that contains only a tag.
- If the plaintext length is an exact multiple of `chunk_size`, the last full chunk carries the final flag.
- The counter and the final flag in the nonce mean that reordering, duplicating, removing or truncating chunks, or appending data, all cause an authentication failure. This is the STREAM online-AEAD construction of Hoang, Reyhanitabar, Rogaway and Vizar (2015), which Google Tink and `age` also use.
- A container can hold at most 2³² − 1 chunks (≈ 4 PiB at 1 MiB chunks).

### Nonce uniqueness

Every encryption draws a **new random salt**, so every container has its own `file_key`. Within one container the nonces are distinct by construction (counter + flag). So no (key, nonce) pair is ever reused, even when the same password or raw key protects millions of files.

## Decoder rules (in order)

1. Read 9 bytes. Reject if the magic is wrong, the version is unsupported, or `header_len` is 0 or larger than 4096.
2. Read the header. It must be valid UTF-8 JSON. Duplicate keys are rejected.
3. Validate every field: required fields must be present, unknown fields are rejected in v1, and types, lengths and ranges must be valid. **No key derivation and no decryption happens before validation passes.** The iteration upper bound stops "CPU-exhaustion" files.
4. Derive the key. In raw-key mode, compare the `key_id` first and fail with a clear "different key" message.
5. Decrypt the chunks in order. Any tag failure raises an authentication error.
6. Release the plaintext only after the final chunk has been authenticated. The application writes to a private temp file and deletes it on any failure.

## Text tokens

Encrypted text is the same binary container wrapped for copy and paste:

```
CIPHER1.<base64url(container) without padding>
```

Base64url is **only an encoding**; the security comes entirely from AES-256-GCM. Decoders ignore whitespace and line breaks. In the Text Decryption page, a binary `.cipher` file with `content = "text"` can be imported in place of a token.

## Extensibility

- New algorithms (for example `ChaCha20-Poly1305`) or KDFs (for example `Argon2id`) get new `alg` / `kdf.name` values. Old readers reject them cleanly with "Unsupported …".
- Incompatible structural changes increase the `version` byte. Readers reject versions they do not know.
- Because v1 decoders reject unknown fields, a newer file can never be silently misread by an older version.
