# Threat Model (CIPHER 2.1)

This document describes what CIPHER protects, from whom, and what it does not protect. The mechanisms are in [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) and [SECURITY.md](SECURITY.md). Remaining weaknesses are listed in [LIMITATIONS.md](LIMITATIONS.md).

## Assets

| Asset | Where it exists |
|---|---|
| Plaintext files and text | the user's own files; briefly in CIPHER's private temporary folder while being processed; in the browser tab when text is shown |
| Passwords (data, key store, backup) | typed into the browser tab and sent to the local engine, only in memory |
| Raw 256-bit keys | inside the encrypted key store; in memory while it is unlocked; in password-encrypted backups |
| Encrypted containers (`.cipher`, `CIPHER1.` text, `.cipherkey`, `keystore.cipher`) | anywhere the user puts them |
| Session token | console output, launch URL, an HttpOnly cookie |
| Activity log and settings | CIPHER's data folder (no secrets, no content, no file names) |

## Trust boundaries

1. **The user's operating-system account.** CIPHER trusts the account it runs under, its operating system and its browser.
2. **Loopback HTTP** between the browser tab and the engine (127.0.0.1).
3. **Everything outside the computer**: storage media, cloud services, email, other people. Only encrypted containers cross this boundary.

## Adversaries and what CIPHER does about them

| Adversary | Capability | Protection | Result |
|---|---|---|---|
| **A1. Holder of encrypted data** (lost USB drive, cloud breach, intercepted mail, stolen backup) | Reads, copies and stores containers indefinitely | AES-256-GCM; Argon2id makes offline password guessing expensive; raw keys give 256-bit security | Confidentiality holds **if the password is strong** or a raw key is used. Visible: approximate size, KDF parameters, chunk size, content type, key ID, and the file name unless "Hide file names" is on. |
| **A2. Active modifier** (tampers with stored or transmitted containers) | Flips, truncates, reorders, appends, swaps headers or chunks, changes parameters | Header as AAD; STREAM counter and last flag; strict header parsing; verify before release | Every modification is detected. **No partial or unverified plaintext is released.** Tested exhaustively for a sample container. |
| **A3. Malicious file author** (sends a crafted `.cipher`) | Extreme parameters, malformed JSON, huge headers | Header length ≤ 4 KiB; exact field sets; Argon2 memory ≤ 1 GiB and passes ≤ 16; PBKDF2 ≤ 10 M; validation before derivation | Cannot make CIPHER use unlimited CPU or memory, or write outside its folders. |
| **A4. Malicious website** visited in the same browser | Sends cross-origin requests to 127.0.0.1; DNS rebinding | Session cookie (`SameSite=Strict`); required `X-Cipher-Client` header with no CORS; host allow-list; strict CSP | Cannot use the local API. |
| **A5. Another non-admin user** on the same computer | Connects to the loopback port | Per-launch 256-bit session token; private folders (0700/0600) | Cannot use your CIPHER or read your key store file. |
| **A6. Password guesser against the key store** | Repeated unlock attempts through the API | Argon2id cost, plus a growing delay after 3 failures (up to 30 s) | Online guessing is slow. Offline guessing on a stolen `keystore.cipher` is limited only by Argon2id and password strength (A1). |
| **A7. Network observer** | Watches the network | CIPHER opens no network connections (tested) and listens only on 127.0.0.1 | Nothing to observe. |
| **A8. Supply chain** (compromised dependency or build) | Malicious library or build | Pinned `requirements.lock`; `pip-audit` in CI; builds from a public workflow | **Partly mitigated.** Packages are not code-signed or reproducible, and dependencies are trusted. |

## Out of scope: CIPHER does not protect against

- **A compromised computer**: malware, keyloggers, screen capture, malicious browser extensions, or an attacker with administrator/root rights or your unlocked user session. These can read passwords as they are typed and plaintext as it is shown.
- **Data after it has been decrypted**: a decrypted file is an ordinary file again.
- **The original plaintext files** you encrypted: CIPHER never deletes or shreds them, and reliable secure deletion is not possible on SSDs and copy-on-write file systems.
- **Weak or reused passwords** (see A1): Argon2id raises the cost of each guess but cannot make a guessable password safe.
- **Lost passwords or keys**: there is no recovery or back door, by design.
- **Memory forensics**: Python cannot reliably wipe secrets from memory or swap.
- **Coercion**: anyone who can force you to reveal a password.
- **Side channels** from a co-resident attacker (timing, cache). CIPHER relies on OpenSSL's implementations and has not been analysed for these.

## Security properties claimed

1. Without the password or key, the contents of a container are confidential. Its length and the header fields listed under A1 are not.
2. Any change to a container is detected before any plaintext is released.
3. A (key, nonce) pair is never reused.
4. Secret values are never written to logs, the activity history, settings or API responses. The one exception is a requested one-time key, which is returned once with `Cache-Control: no-store`.
5. CIPHER opens no outbound network connections and runs fully offline.

These properties are backed by automated tests ([TESTING.md](TESTING.md)), not by an independent audit.
