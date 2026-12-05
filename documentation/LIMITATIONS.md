# Known Limitations (v2.0)

This is an honest list of what CIPHER does **not** do, or does only partially.

## Assurance
- **No independent security audit or certification.** The design uses standard primitives and is covered by an extensive automated test suite, but no third party has reviewed it. See `SECURITY.md` → "Items needing professional review".

## Cryptography
- **The password KDF is PBKDF2, not a memory-hard function.** PBKDF2-HMAC-SHA256 at 600,000 iterations follows current OWASP guidance, but Argon2id or scrypt would resist GPU and ASIC cracking better. The format can add them as a new `kdf.name`. Until then, long passphrases matter.
- **Weak passwords stay weak.** The strength meter is only an estimate, and the minimum length is 8 characters.
- **No public-key encryption or signatures.** Sharing encrypted data means sharing a password or raw key over a separate secure channel.
- **No re-encryption tool.** To change a file's password, decrypt it and encrypt it again. The key store password *can* be changed.

## Metadata that is not hidden
- **File names.** By default an encrypted file is named `original.ext.cipher`. Turn on **Hide file names** for a random outer name; the real name is then stored only inside the encrypted metadata record (format v2).
- **Approximate size.** Ciphertext = plaintext + about 0.3–1 KB of header and metadata + 16 bytes per 1 MiB chunk.
- **Header fields** are authenticated but readable: the KDF type, iteration count, chunk size, content type (`file`/`text`/`key`/`keystore`) and the raw-key ID.

## Memory and the operating system
- **Secrets in memory cannot be reliably wiped.** Python and JavaScript strings cannot be securely zeroed. Passwords, unlocked keys and decrypted content can remain in memory or swap. Lock the key store and quit CIPHER when you are done.
- **No secure deletion.** Originals are never touched, and CIPHER does not shred them. Temporary uploads and results are deleted with an ordinary unlink, not overwritten. On SSDs and copy-on-write file systems, deleted data may still be recoverable. Use full-disk encryption as well.
- **Browser artefacts.** Downloads appear in browser history. Copied text stays in the clipboard (CIPHER does not clear it), and clipboard managers may keep it. The launch link with the session token may be stored in browser history; it is useless after CIPHER restarts.
- **Plain HTTP on loopback.** Browser–server traffic never leaves the machine, but it is not TLS-encrypted.
- **Browser extensions** that can read `127.0.0.1` pages can read decrypted text shown in the UI.

## Size and performance
- **Text** is processed in memory and limited to 10 million characters.
- **Files** are streamed with constant memory. The browser uploads a copy to the local server, so about **twice the file size** in free disk space is needed during an operation. Uploads are limited to 16 GiB by default (`max_upload_mib`).
- **Cancellation** takes effect at the next chunk boundary. Uploads in progress can be aborted from the UI. There is no pause or resume; partial output is always discarded.
- Download-mode results are kept for 15 minutes (`result_ttl_minutes`). The download link can be reused within that window.

## Application scope
- **Single user, single machine.** There is no sync, sharing, accounts or multi-device key store, by design.
- **One key store per data directory.** Use `--data-dir` for separate profiles.
- **No folder encryption.** Zip a folder first.
- **Requires a modern browser** with JavaScript (current Chrome, Edge, Firefox or Safari). Automated browser tests run only in Chromium. Firefox and Safari were not tested.
- **No native window.** The interface runs in your browser. The PyInstaller bundle is experimental, tested only on Linux, not code-signed, and still opens a terminal window.
- **Windows scripts (`setup.bat`, `start.bat`) were written but not executed** in the development environment, which was Linux.
