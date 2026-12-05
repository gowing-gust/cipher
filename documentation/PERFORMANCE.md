# CIPHER Performance

These are real measurements, recorded on 2026-12-04. They are not estimates. Reproduce them with `python scripts/benchmark.py`, which takes about 30 seconds, or with `--quick`.

## Test machine

| | |
|---|---|
| CPU | 2 vCPUs, x86-64 (cloud sandbox VM) |
| OS | Linux 6.1, glibc 2.43 |
| Python | 3.14.8 |
| cryptography | 51.0.0 (OpenSSL 4.1.1) |

Expect different numbers on other hardware. AES-GCM speed depends heavily on AES-NI/ARMv8 crypto support. PBKDF2 time scales linearly with the iteration count and with single-core speed. Argon2id time scales with memory × passes and with memory bandwidth.

## Engine benchmark (`scripts/benchmark.py`, median of 3 runs)

| Operation | Time | Throughput |
|---|---|---|
| Password text encrypt, PBKDF2 210,000 iterations | 35.8 ms | – |
| Password text encrypt, **PBKDF2 600,000 iterations (default)** | **101.5 ms** | – |
| Password text encrypt, PBKDF2 1,000,000 iterations | 168.4 ms | – |
| Password text decrypt (PBKDF2 600,000 iterations), 5 bytes | 100.9 ms | – |
| Password text encrypt, Argon2id 19 MiB, 2 passes, 4 lanes (lowest setting) | 34.2 ms ¹ | – |
| Password text encrypt, **Argon2id 64 MiB, 3 passes, 4 lanes (default since 2.1)** | **150.9 ms** ¹ | – |
| Password text encrypt, Argon2id 256 MiB, 3 passes, 4 lanes | 566.4 ms ¹ | – |
| Password text decrypt (Argon2id default), 5 bytes | 106.0 ms ¹ | – |
| Raw-key text encrypt, 1 KiB | < 0.1 ms | – |
| Raw-key text decrypt, 1 KiB | 0.1 ms | – |
| Raw-key text encrypt, 1 MiB | 3.5 ms | – |
| Raw-key text decrypt, 1 MiB | 18.2 ms | – |
| File encrypt, 64 MiB | 0.112 s | 569 MiB/s |
| File decrypt, 64 MiB | 0.105 s | 612 MiB/s |
| File verify, 64 MiB | 0.033 s | 1,948 MiB/s |
| File encrypt, 512 MiB | 0.847 s | 604 MiB/s |
| File decrypt, 512 MiB | 0.964 s | 531 MiB/s |
| File verify, 512 MiB | 0.200 s | 2,563 MiB/s |

¹ Argon2id rows: `scripts/benchmark.py --quick` (one run each), the same machine, CIPHER 2.1.0. Separate runs during development measured 0.12 s (64 MiB) and 0.48 s (256 MiB), so expect ±25 % variation on this shared VM.

| Size overhead | Bytes |
|---|---|
| 64 MiB file (header + metadata record + 16-byte tag per 1 MiB chunk) | 1,298 |
| 512 MiB file | 8,466 |

Observations:
- **Password operations are dominated by key derivation. This is intentional:** about 0.1–0.15 s and 64 MiB of memory per guess at the default Argon2id setting is what slows an attacker down. Argon2id costs about the same time as PBKDF2 at 600,000 iterations, but it also needs 64 MiB of memory per guess, which makes large-scale GPU guessing far more expensive. Raising memory or passes in Security settings increases the cost proportionally.
- File throughput includes disk writes. The source file was in the OS page cache, so reads were essentially free; cold reads from a slow disk will be slower.
- Verification writes nothing, so it is faster than decryption.
- Text decryption of 1 MiB takes longer than encryption because the token is parsed and base64url-decoded from a 1.4-million-character string.

## End-to-end API measurement (real server, 256 MiB random file, raw key)

The measurement ran against `run.py` on 127.0.0.1 with httpx as the client. Job times include the 50 ms polling interval.

| Step | Time |
|---|---|
| Upload 256 MiB | 0.55 s |
| Encrypt job (queued → succeeded) | 0.58 s |
| Download encrypted result | 0.60 s |
| Upload the `.cipher` file | 0.88 s |
| Decrypt job (queued → succeeded, fully authenticated) | 0.96 s |
| Round trip byte-identical | yes |

## Memory and disk

- Files are streamed in 1 MiB chunks, so backend memory stays roughly constant regardless of file size. Uploads are written to disk in 4 MiB buffers.
- During an operation, CIPHER needs free disk space of about **twice the file size**: the uploaded copy plus the result. It checks this before starting and reports `insufficient_storage` instead of failing midway.
- Text is processed in memory and limited to 10 million characters.

## Test-suite timing

From the final verification run: about 12 s for the backend suite and about 38 s for the browser suite.
