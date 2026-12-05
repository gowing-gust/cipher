# CIPHER User Manual

CIPHER encrypts text and files on your own computer. Nothing is uploaded anywhere. You open it in your web browser, but the "server" runs only on your machine, at `http://127.0.0.1:8765`.

## Starting and stopping

```bash
cd cipher
python3 run.py            # opens your browser automatically
python3 run.py --no-browser --port 9000
```
To stop CIPHER, press **Ctrl+C** in the terminal. Stopping it also locks the key store.

## Choosing how to protect your data

Every tool offers three kinds of protection:

| Option | When to use it |
|---|---|
| **Password** | The simplest choice. Pick a long passphrase (four or more random words, or 12+ characters). The strength meter helps. You must type the same password to decrypt. |
| **Stored key** | A random 256-bit key kept in your encrypted key store. It is stronger than any password, and you do not have to remember it. You do need to back it up. |
| **Raw key** | Paste a 64-character hex key, for example one shared with you by another CIPHER user. Click **New** to generate one in the browser. CIPHER does not save raw keys for you. |

> **There is no password reset and no recovery.** If you forget the password or lose the key, the data cannot be decrypted by anyone, including you.

## Dashboard
This page shows the engine self-test (it must read **Passed**), the cipher in use, the key store status and the network exposure (always **Local only**). It also has quick links to every tool and your recent activity. The activity list records only what kind of operation happened, never your content.

## Encrypt text
1. Type or paste your message.
2. Choose **Password**, **Stored key** or **Raw key**. If you use a password, enter it twice.
3. Click **Encrypt text**. The output token begins with `CIPHER1.`.
4. Then do one of the following:
   - **Copy** the token. With the default settings, the clipboard is cleared after 1 minute.
   - **Export .cipher file** to save it as a binary file.
   - **Save as .txt** to save the token as text.

You can send the token by email or chat. It cannot be read or changed without detection.

## Decrypt text
1. Paste the token, or click **Import file** to load a `.cipher` or `.txt` file. CIPHER shows how the token was protected and selects the right credential type for you.
2. Enter the password or choose the key, then click **Decrypt text**.
3. If decryption succeeds, a green **Integrity verified** badge appears. If it fails, you see "Decryption failed", which means the password or key is wrong or the data was altered. In either case no text is shown.
4. When you leave the page, the decrypted text is cleared automatically. You can turn this off in Settings.

## Encrypt a file
1. Drag a file onto the drop zone, or click **browse**. Any file type and size works.
2. Choose the protection.
3. Choose the destination:
   - **Download**: your browser saves `name.ext.cipher`.
   - **Output folder**: the file is saved directly to the folder shown, which is `data/output` by default.

   CIPHER never overwrites an existing file. It creates `name (1).ext.cipher` instead.
4. Click **Encrypt file**. A progress bar shows the upload, then the encryption.

## Decrypt a file
1. Import a `.cipher` file. CIPHER reads its header and shows the format, algorithm, key derivation and key ID. If the file needs a stored key that is in your unlocked key store, that key is selected automatically.
2. Enter the credentials.
3. Choose one of these:
   - **Verify integrity only**: checks every byte without writing any output. Use it to test backups.
   - **Decrypt file**: restores the original file (`name.ext`) to Downloads or to the output folder.

CIPHER releases the restored file only after the whole file has been verified. A wrong password or a corrupted file produces no output at all.

## Key Manager
- **Create a key store** the first time you open this page. Choose a strong password; the key store is encrypted with it.
- **Unlock** the key store to use stored keys. It locks itself after 15 minutes of inactivity; you can change this in Settings. Click **Lock now** to lock it immediately.
- **Generate a stored key** with an optional label. Each key gets a 16-character **Key ID**, such as `d2595c85586a6a3e`. Files encrypted with the key record this ID, so you can always tell which key a file needs.
- **Import a key** in either of two ways:
  - Paste a raw key (64 hex or 43 base64url characters).
  - Load a `.cipherkey` backup file and enter its backup password.
- **Export** creates a `.cipherkey` backup file protected by a password you choose.
- **Rename** changes a key's label. **Delete** removes the key permanently. Anything encrypted with a deleted key is unrecoverable unless you have a backup.
- **One-time raw key**: generates a random key in your browser. Copy it, or add it to the key store.

### Backup procedure (recommended)
1. Export every important key to a `.cipherkey` file with a strong, unique backup password.
2. Copy the backup files to offline media, such as a USB drive or external disk, and keep it somewhere physically separate.
3. Store the backup password separately, for example in a password manager or a sealed envelope.
4. Also back up `data/keystore.cipher`. It is useless without the key store password.
5. Test the backup: import it into another installation and decrypt a sample file.

## Settings
- **Encryption configuration**:
  - PBKDF2 iterations: the default is 600,000. Higher values are stronger but slower.
  - Chunk size: the default is 1 MiB.
  - Key store auto-lock time.

  These settings apply to new encryptions only. Old files always store their own parameters, so they keep decrypting.
- **Application preferences** (saved in this browser):
  - Clipboard auto-clear time.
  - Default file destination.
  - Require password confirmation.
  - Clear decrypted text when leaving the page.
- **Storage**:
  - Change the output folder (absolute path; leave it empty for the default).
  - Enable or disable the activity log and set how many entries it keeps; clear the log.
  - Download or delete the files in the output folder.
- **Security information**: a summary of the protections, version and self-test result, and a place to **change the key store password**.

## Troubleshooting

| Message | Meaning / fix |
|---|---|
| *Decryption failed. The password or key is incorrect, or the data has been modified…* | Check the password (it is case-sensitive) or the key. If you are sure it is correct, the file is damaged or was tampered with. |
| *This data was encrypted with a different key (key ID …)* | Use the key with the ID shown. Unlock the key store or import that key. |
| *This data is protected with a password, not a key* (or the reverse) | Switch the credential type. |
| *Not a CIPHER encrypted file* | The file was not made by CIPHER, or its beginning is corrupted. |
| *The key store is locked* | Unlock it in the Key Manager. |
| *Cannot reach the CIPHER service* | The `run.py` process has stopped. Start it again. |

## Where things are stored

| Path | Contents |
|---|---|
| `data/keystore.cipher` | Encrypted key store |
| `data/settings.json` | Settings (no secrets) |
| `data/activity.json` | Activity metadata (no secrets) |
| `data/output/` | Files saved with the "Output folder" destination |
| `data/tmp/` | Short-lived private work files, emptied automatically |

Use `--data-dir` or the `CIPHER_DATA_DIR` environment variable to keep data somewhere else.
