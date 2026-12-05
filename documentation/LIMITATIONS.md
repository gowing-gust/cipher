# Known Limitations (v2.2)

This is an honest list of what CIPHER does **not** do, or does only partially.

## Assurance
- **No independent security audit or certification.** The design uses standard primitives and is covered by an extensive automated test suite, but no third party has reviewed it. See `SECURITY.md` → "Items needing professional review".

- **The security self-audit is not independent.** The auditor was written by the same authors, with the same tools, as the application it checks. Passing checks show only that those specific checks passed; they do not show that no vulnerabilities exist. Its internal levels are not certifications. See [SECURITY_ASSESSMENT_2.2.md](SECURITY_ASSESSMENT_2.2.md).
- **Audit history:** truncation of the newest records cannot be detected without an external copy of the last hash. The audit signing key is protected by file permissions only (not encrypted, no hardware storage), and the auditor does not inspect Windows ACLs.
- **Audits in a packaged build** cannot run the test suite or pip-audit, and run bandit only if it is installed on the system. Offline audits are always incomplete, because no vulnerability data is checked. The bundled source copy is compared with its build manifest, but that does not prove the executable was built from it.
- **The auditor's scanners are heuristics.** The JavaScript, HTML and CSS rules are line patterns, not a parser. Constant-time behaviour, memory erasure and random-number quality are always reported as unverified.
- **Monitoring** runs only while CIPHER is running, and notifications appear only in CIPHER (no e-mail or webhooks).

## Cryptography
- **Argon2id slows guessing but does not stop it.** At the default 64 MiB and 3 passes, each guess costs about 0.1 s on a desktop CPU. A short or common password can still be guessed offline. Files encrypted with PBKDF2 (versions before 2.1, or when PBKDF2 is chosen) are not memory-hard; re-encrypt them to move them to Argon2id.
- **Weak passwords stay weak.** The strength meter is only an estimate, and the minimum length is 8 characters.
- **No public-key encryption or signatures.** Sharing encrypted data means sharing a password or raw key over a separate secure channel.
- **Key rotation does not re-encrypt existing files automatically.** After rotating, existing files still use the retired key (which keeps decrypting them). Use **Re-encrypt a file** one file at a time; there is no batch re-encryption.
- **The key store password itself is protected by Argon2id only after it is next saved**, for example after a change or a new key. Older stores stay readable.

## Metadata that is not hidden
- **File names.** By default an encrypted file is named `original.ext.cipher`. Turn on **Hide file names** for a random outer name; the real name is then stored only inside the encrypted metadata record (format v2).
- **Approximate size.** Ciphertext = plaintext + about 0.3–1 KB of header and metadata + 16 bytes per 1 MiB chunk.
- **Header fields** are authenticated but readable: the KDF type and its cost parameters, chunk size, content type (`file`/`text`/`key`/`keystore`) and the raw-key ID.

## Memory and the operating system
- **Secrets in memory cannot be reliably wiped.** Python and JavaScript strings cannot be securely zeroed. Passwords, unlocked keys and decrypted content can remain in memory or swap. Lock the key store and quit CIPHER when you are done.
- **No secure deletion.** Originals are never touched, and CIPHER does not shred them. Temporary uploads and results are deleted with an ordinary unlink, not overwritten. On SSDs and copy-on-write file systems, deleted data may still be recoverable. Use full-disk encryption as well.
- **Browser artefacts.** Downloads appear in browser history. Copied text stays in the clipboard (CIPHER does not clear it), and clipboard managers may keep it. The launch link with the session token may be stored in browser history; it is useless after CIPHER restarts.
- **Windows file permissions** come from the user profile's access control list. CIPHER does not tighten them itself, so administrators on that PC can read the key store file, which is still encrypted.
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
- **No native window.** The interface runs in your default browser. On Windows and Linux a console window shows the launch link, and closing it stops CIPHER. On macOS there is no window or Dock icon; use **Quit CIPHER** in the sidebar.

## Platforms and packages
- **Testing was done on GitHub-hosted virtual machines only:** Windows Server 2022 and 2025 (the same Windows 10/11 code base, but server editions), macOS 15 on Apple silicon and on Intel, and Ubuntu 24.04. **Consumer Windows 10 and Windows 11, physical Macs and other macOS versions were not tested.** Windows 10 reached end of support in October 2025; CIPHER is expected to run on it, but this was not tested.
- **Minimum macOS 11** is declared in the app. Only macOS 15 was tested.
- **No paid code signing and no notarization.** Windows SmartScreen shows "Windows protected your PC", and macOS Gatekeeper says the app "cannot be opened" or is from an unidentified developer. [INSTALLATION.md](INSTALLATION.md) shows how to verify the SHA-256 checksum and open it anyway. The macOS app carries an ad-hoc signature only.
- **Separate Apple silicon and Intel builds**; no universal binary. The Intel build was not tested under Rosetta.
- **No automatic updates.** Download the new version and install it over the old one. Your data folder is kept.
- **Windows on ARM** and 32-bit Windows have no native build.
- **Builds are not reproducible** bit for bit.
