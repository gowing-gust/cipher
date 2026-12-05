# CIPHER 2.1.0

CIPHER is a local, offline encryption application. This release adds desktop packages for Windows and macOS, uses Argon2id for passwords, and adds key rotation, full key backups and file re-encryption.

## Downloads

| File | For |
|---|---|
| `CIPHER-2.1.0-windows-x64-setup.exe` | Windows 10 / 11, 64-bit. Per-user installer; no administrator rights needed. |
| `cipher-2.1.0-windows-x64.zip` | Windows, portable (no installation) |
| `CIPHER-2.1.0-macos-arm64.dmg` / `cipher-2.1.0-macos-arm64.zip` | macOS 11+ on Apple silicon |
| `CIPHER-2.1.0-macos-x64.dmg` / `cipher-2.1.0-macos-x64.zip` | macOS 11+ on Intel |
| `cipher-2.1.0-linux-x64.zip` | Linux x86-64 (glibc) |
| `SHA256SUMS.txt` | Checksums of all of the above |

**Check the checksum before running anything.** The packages are **not** signed with a paid certificate, and the macOS apps are not notarized, so Windows SmartScreen and macOS Gatekeeper warn on first start. INSTALLATION.md (also inside the app, under About & documentation) shows how to proceed.

## What's new

- **Argon2id** (64 MiB, 3 passes, 4 lanes) is the default for new password-protected data. PBKDF2 remains available, and old files still open.
- **Key rotation**, **Back up all keys**, and **Restore backup**, which merges and never overwrites.
- **Re-encrypt a file** with a new key or password. The new copy is verified before it is kept.
- New **Home**, **Security settings**, **Application settings**, **Activity history** and **About & documentation** pages. A **light theme** and a "Match the system" theme.
- Documentation is bundled and readable offline.

See CHANGELOG.md for the full list, and RELEASE_VERIFICATION.md for exactly what was tested, on which systems, and what was not.

## Not included

- No independent security audit or certification.
- Testing was done on GitHub-hosted Windows Server 2022/2025 and macOS 15 VMs, not on consumer Windows 10/11 or physical Macs.
- No automatic updates, no universal macOS binary, no Windows on ARM build.
