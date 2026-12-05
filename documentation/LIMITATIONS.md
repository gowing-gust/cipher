# Known Limitations

This document is an honest list of what CIPHER does **not** do, or does only partially.

## Cryptography
- **The password KDF is PBKDF2, not a memory-hard function.** PBKDF2-HMAC-SHA256 with 600,000 iterations follows current OWASP guidance and was required by the specification. Argon2id or scrypt would resist GPU and ASIC cracking better. The format can add them later as a new `kdf.name`. Until then, long passphrases matter.
- **Weak passwords stay weak.** The strength meter is only an estimate, and the minimum length is 8 characters. No KDF can save a guessable password.
- **There is no public-key encryption or digital signatures.** Sharing encrypted data means sharing a password or raw key through a separate secure channel.
- **There is no key rotation or re-encryption tool.** Changing the password of an encrypted file means decrypting it and encrypting it again. (The key store password *can* be changed.)

## Metadata that is not hidden
- **File names.** Encrypted files are named `original.ext.cipher`, so the original name is visible from the outside. Rename the `.cipher` file before sharing if the name is sensitive. Decryption strips the `.cipher` suffix from whatever the file is currently called.
- **Approximate size.** The ciphertext size equals the plaintext size plus about 220 bytes of header plus 16 bytes per 1 MiB chunk.
- **Header fields.** The KDF type, iteration count, chunk size, content type (`file` or `text`) and the raw-key ID are stored in readable form. They are authenticated, but not encrypted.

## Memory and the operating system
- **Secrets in memory cannot be reliably wiped.** Python strings and bytes, and JavaScript strings in the browser, cannot be securely zeroed. Passwords, unlocked keys and decrypted content can remain in process memory or swap until it is reused. Lock the key store and close CIPHER when you are finished.
- **Originals are not shredded.** After encrypting a file, CIPHER leaves the original untouched. Deleting it securely is up to you, and secure deletion is unreliable on SSDs and copy-on-write file systems anyway. Use full-disk encryption as well.
- **Browser artefacts.** Downloaded files appear in the browser's download history. Copied text sits in the system clipboard; auto-clear is best-effort and cannot reach clipboard-history managers. The launch URL, which contains the per-launch token, may be stored in the browser history. It is useless once CIPHER restarts.
- **Plain HTTP on loopback.** Traffic between the browser and the local server is not TLS-encrypted. It never leaves the machine, but a local administrator or root user can observe it. CIPHER does not defend against an attacker who controls your account or the OS.

## Size and performance
- **Text** operations are limited to 10 million characters, because text is handled in memory.
- **Files** are streamed in chunks on the server, so memory use stays constant regardless of size. However, the browser has to upload the file to the local server. With the **Download** destination, the browser also holds the result as a Blob until it is saved. For multi-gigabyte files, choose the **Output folder** destination. Uploads are spooled to `data/tmp`, so you need free disk space of about twice the file size during an operation.
- There is no pause or resume for interrupted operations. Partial output is always discarded, so you can simply start again.

## Application scope
- **Single user, single machine.** There is no sync, sharing, multi-device key store or account system. This is by design.
- **One key store.** Only one key store exists per data directory. Use `--data-dir` for separate profiles.
- **No folder encryption.** Encrypt folders by zipping them first.
- **The UI needs a modern browser** with JavaScript enabled: a current Chrome, Edge, Firefox or Safari. Clipboard features need the browser's permission.
- **No native window.** The interface runs in your web browser and is served by the local Python process. No Electron or Tauri shell is included.
- **No independent audit.** The design uses standard, reviewed primitives and constructions and is covered by an extensive test suite, but it has not undergone a professional third-party security audit. Evaluate CIPHER accordingly before you rely on it for high-stakes secrets.
