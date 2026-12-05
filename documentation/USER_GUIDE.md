# CIPHER User Guide

CIPHER encrypts text and files on your own computer. Nothing is uploaded to the internet, and there is no account. This guide assumes no knowledge of cryptography. The words in **bold** are explained in the [glossary](#glossary) and on the in-app **Help & glossary** page.

> **The one rule to remember:** CIPHER cannot recover a forgotten password or a lost key. Nobody can, including the people who made CIPHER. If you lose them, the encrypted data is gone for good.

## Starting and stopping

1. **Desktop package:** start **CIPHER** from the Start menu (Windows) or Applications (macOS). **From source:** run `./start.sh` (macOS/Linux) or `start.bat` (Windows). See [INSTALLATION.md](INSTALLATION.md) for first-time setup.
2. Your browser opens CIPHER. If it doesn't, copy the link printed in the console window or terminal; it looks like `http://127.0.0.1:8765/?token=…`. The link works only for this launch.
3. To stop, click **Quit CIPHER** at the bottom of the sidebar, close the console window (Windows), or press **Ctrl+C** in the terminal. On macOS the app has no window of its own, so use **Quit CIPHER**. Quitting is refused while a file operation is still running.

If the interface shows **"The CIPHER engine is not responding"**, the background program has stopped. Start it again and open the new link.

## First run: the guided tour

The first time you open CIPHER, a six-step tour explains:
- what encryption is,
- the difference between a **password** and a **key**,
- that a lost password means lost data. You must tick a box confirming you understand before you can continue.

Then it walks you through a real first encryption. You type a message, choose a practice password, encrypt it, decrypt it again, and see what happens with a wrong password. You can replay the tour at any time with **Guided tour** (top right) or from **Application settings**.

## Home

The Home page shows only real information:
- the result of the start-up self-test,
- the engine status and format version,
- the key store state,
- running file operations,
- the output folder,
- your recent activity (if the log is enabled).

The cards at the top take you to each task. CIPHER does not display invented "security scores".

## Choosing how to protect something

Every encrypt and decrypt screen asks **"How is it protected?"** and offers three choices:

| Choice | Use it when | Needs |
|---|---|---|
| **Password** | You want to remember the secret yourself, or share it by voice | A password of at least 8 characters. Long passphrases (four or more random words) are best. |
| **Stored key** | You use keys from your key store | The key store must be unlocked |
| **Raw key** | Someone gave you a 64-character key, or you want a one-time key | Paste the key; it is used once and never stored |

The strength meter under the password field is only a rough estimate. For Raw key, **Generate a one-time key** creates a new key and shows it **once**. Copy it to a safe place before continuing; CIPHER does not keep it.

## Encrypt text

1. Open **Encrypt text** and type or paste your message.
2. Choose Password, Stored key or Raw key, and enter it.
3. Click **Encrypt**. The result starts with `CIPHER1.`. Copy it, or save it as a `.cipher` file.

The encrypted text is safe to store or send. It reveals nothing without the password or key. **Never send the password through the same channel as the encrypted text** (for example, in the same email).

## Decrypt text

1. Open **Decrypt text** and paste a `CIPHER1.` message, or open a text `.cipher` file.
2. CIPHER reads the message's label and tells you whether it needs a **password** or a **key**. For a key, it also shows the key ID.
3. Enter the secret and click **Decrypt**.

If the password is wrong **or** the message was changed in any way, CIPHER shows **"Authentication failed"** and displays nothing. It never shows partially decrypted or unverified text.

## Encrypt a file

1. Open **Encrypt files**, then drag a file onto the drop area or click to browse.
2. CIPHER copies the file into its private temporary folder on this computer. **Your original file is never changed or deleted.**
3. Choose how it is protected, and where the result should go:
   - **Download through the browser**: you save it like any download.
   - **Save to the CIPHER output folder**: the file is written there directly. An existing file is never overwritten; a numbered name such as `report (1).pdf.cipher` is used instead.
4. Optional: **Hide the file name**. The encrypted file gets a random name. The real name is stored encrypted inside and restored on decryption.
5. Click **Encrypt file**. A progress bar shows real progress, and **Cancel** stops the operation and discards everything.

After encrypting, your original file still exists. If you want it gone, delete it yourself. Note that deleted files can sometimes be recovered (see `SECURITY.md`).

## Decrypt a file

1. Open **Decrypt files** and choose a `.cipher` file.
2. CIPHER checks the format first. It shows **Valid CIPHER format**, whether it is **Password-protected** or needs a **key** (and which key ID), and whether the name is stored encrypted. Files that are not CIPHER files are rejected before you type anything.
3. Enter the password or choose the key, then click **Decrypt file**.
4. Every chunk is authenticated. The decrypted file is offered **only after the whole file has been verified**. If any part fails, nothing is kept and you see a clear error.

**Verify only** checks that a file is intact and that your password or key is correct, without producing the decrypted file.

**Discard temporary copy** deletes CIPHER's temporary result immediately. Otherwise it is deleted automatically after 15 minutes. The download link keeps working until then.

## Re-encrypt a file

Use this page to move an encrypted file to a **new password** or a **new key**, for example after rotating a key.

1. Open **Re-encrypt a file** and choose the `.cipher` file.
2. Enter how it is protected **now** (the current password or key).
3. Choose the **new** protection.
4. Click **Re-encrypt file**. CIPHER decrypts and verifies the file, encrypts it with the new protection, and then **decrypts the new copy again** to prove it works. Only then is the new file offered.

Your original encrypted file is not changed. Once you have checked the new copy, you can delete the old one yourself. A wrong current password, or a file that was modified, stops the process, and no output is kept.

## Key management

A **key** is a random 256-bit secret. It cannot be guessed, but it also cannot be remembered, so CIPHER keeps keys in an encrypted **key store** protected by one password. This password is separate from the passwords you use for individual files.

- **Create the key store** (first time), choosing a strong password. This password protects every stored key.
- **Generate key** creates a new key, which you can give a label and a description.
- **Back up** exports one key as a password-protected `.cipherkey` file.
- **Back up all keys** exports **every** key, including retired ones, into one password-protected file. Do this after creating or rotating keys, and keep the file somewhere other than this computer, such as a USB drive kept safe.
- **Restore backup** brings keys back from either kind of backup. It adds only keys you don't already have and never overwrites one. A wrong backup password or a damaged backup changes nothing.
- **Import key** adds a raw key you received.
- **Rotate** replaces a key with a new one. The old key is marked **Retired**: it still decrypts your existing files, but it can no longer be used to encrypt. Rotate a key if you think it may have been exposed, or on a regular schedule. Existing files are not changed automatically; move them with **Re-encrypt a file**, then make a new full backup.
- **Edit** changes the label or description. **Delete** removes a key permanently. Data encrypted with a deleted key cannot be decrypted unless you have a backup.
- **Lock now** forgets the keys from memory. The store also locks automatically after inactivity (15 minutes by default).
- **Change password** re-encrypts the key store with a new password.

Keys are never shown on screen. Only their IDs are, for example `289d88b4872fbc83`. The panel **"Password or key?"** lists exactly which actions need which.

### Backup and recovery

1. After creating or rotating keys, choose **Back up all keys** and pick a backup password you will remember (it can differ from the key store password).
2. Store the backup file away from this computer.
3. **To recover** on a new computer or after reinstalling: install CIPHER, create a new key store, and choose **Restore backup** with that file and its password. Every key is restored with its label and status.
4. Password-protected files need no backup in CIPHER. Only the password matters.

There is no other way to recover. Without the password and without a backup, encrypted data cannot be restored.

## Security settings

| Option | Meaning |
|---|---|
| Password key derivation | **Argon2id (recommended)** or **PBKDF2-HMAC-SHA256 (compatible with CIPHER 2.0)**. Argon2id is memory-hard, which makes guessing much more expensive on graphics cards. Choosing PBKDF2 asks you to confirm. Only files encrypted from now on are affected. |
| Argon2id memory | 19–1024 MiB (default 64 MiB). More memory resists guessing better, but each encryption and decryption needs that much RAM for a moment. |
| Argon2id passes | 1–10 (default 3) |
| PBKDF2 iterations | 210,000–5,000,000 (default 600,000); used only if PBKDF2 is selected |
| Chunk size, Hide file names by default, Key store auto-lock | File and key store behaviour |
| Current protection | What CIPHER will use for the next encryption, and the self-test result |

Changing these never breaks existing files, because each file records its own parameters, which are authenticated.

## Application settings

| Section | Options |
|---|---|
| Appearance | **Theme** (Dark, Light, or Match the system, which follows your OS live), accent colour (blue, violet, aurora), density, text size (85–140 %), reduce motion, show help bubbles |
| Files | Default destination, output folder |
| Privacy and activity | Activity history on or off, and how many entries to keep |
| Application | Replay the guided tour, Quit CIPHER |

Settings are saved immediately and validated.

## Activity history

Lists recent operations with their result, mode, size, key ID and time. It never shows content, file names, passwords or keys. Failed attempts are listed too. **Clear history** deletes the list. You can turn the history off in Application settings.

## About & documentation

Shows the version, the self-test result, platform and library versions. It also contains this guide and all other documentation (security, cryptographic design, threat model, limitations, file format, and more), read from the copy bundled with the application, so it works offline.

## Assurance (security self-audit)

The **Assurance** group in the sidebar runs CIPHER's built-in security auditor and shows its results. Everything
on these pages comes from a recorded audit. Click an audit ID to see the exact check results and evidence. The
auditor is described in full in [ASSURANCE.md](ASSURANCE.md).

- **Security assurance** shows the latest audit, the internal assurance level and the criteria behind it,
  unresolved findings by severity, and each area (encryption, authentication, dependencies, configuration, code,
  independent tools). It also shows remediation progress, the audit history, and whether an external assessment
  has been recorded. **Start audit** runs a new one. Tick **Query online vulnerability databases** only if you agree
  to send package names and versions to api.osv.dev and pypi.org; nothing else is sent. Tick **Run the regression
  test suite** to also run the project's tests (only in a source checkout). **Use independent tools if installed**
  runs bandit and ruff when they are available.
- **Findings** lists every finding, with filters. Open a finding to see its evidence, impact, how to reproduce
  it, remediation guidance and history. You can mark a finding as a false positive or an accepted risk only with
  a written justification. Neither status resolves it; only a later audit in which the check passes does.
- **Audit reports** lists every audit, downloads the signed JSON or PDF report, and verifies the audit database.
- **Framework mapping** shows how the latest results map to OWASP ASVS, OWASP Top 10, NIST CSF 2.0, NIST SSDF,
  ISO/IEC 27001 Annex A and NIST crypto guidance. A mapping is not compliance.
- **Monitoring** turns scheduled audits and change detection on or off, lists notifications, and records external
  assessments.

A packaged installation can run the code, cryptography, access-control and configuration checks. It cannot run
the project test suite or pip-audit, and it can run bandit only if bandit is installed on your system. Without
the online option the audit is shown as **incomplete**, because no vulnerability data was checked. That is
expected, and it is not an error.

**The assurance level is an internal self-assessment. It is not a certification**, and Level 4 ("External") can
never be awarded by CIPHER itself.

## Troubleshooting

| Message | What to do |
|---|---|
| Authentication failed | Check the password (Caps Lock, keyboard layout) or key. If it is definitely right, the file was modified or damaged. |
| This file needs a different key | Choose the key whose ID matches the one shown |
| Key store locked | Unlock it in Key management |
| This key was retired | Rotation retired it. Encrypt with the new key; the retired key still decrypts. |
| SmartScreen / Gatekeeper warning on first start | Expected: the packages are not commercially signed. See INSTALLATION.md. |
| Too many attempts | Wait the number of seconds shown, then try again |
| Not enough disk space | Free space; CIPHER needs about twice the file size during an operation |
| Audit shown as incomplete | A required check did not run (usually: online vulnerability lookup not enabled). Open the audit to see which check, and why. |
| Your session has expired | CIPHER was restarted. Open the new link from the console window or terminal. |

## Glossary

- **Encryption**: scrambling data so that only someone with the right secret can read it.
- **Decryption**: turning encrypted data back into the original.
- **Password**: a secret you choose and remember. CIPHER slows down password guessing with **Argon2id** (or **PBKDF2**, if chosen).
- **Key**: a long random secret generated by the computer. It is stronger than any password, but must be stored safely.
- **Key store**: CIPHER's encrypted file that holds your keys, protected by one password.
- **Argon2id**: a password-hashing method that needs a lot of memory for each guess, which makes guessing slow and expensive.
- **Key rotation**: replacing a key with a new one. The old key is retired and only decrypts.
- **Key ID**: a short fingerprint that identifies a key without revealing it.
- **Authentication**: the check that proves encrypted data has not been changed and the secret is right.
- **AES-256-GCM**: the standard encryption method CIPHER uses. It encrypts and authenticates at the same time.
- **Ciphertext / token**: the encrypted result. A text token starts with `CIPHER1.`.

## Screenshots

Screenshots of every page are in `documentation/screenshots/`. They are produced automatically by the browser test suite (`CIPHER_SCREENSHOTS=1 pytest tests/e2e`).
