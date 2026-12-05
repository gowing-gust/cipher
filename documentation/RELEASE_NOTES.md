# CIPHER 2.2.0

CIPHER is a local, offline encryption application. This release adds a security auditor. It inspects the whole
project, runs real checks, records every result with evidence in a signed, append-only history, and computes an
internal assurance level. It never claims certification.

## Downloads

| File | For |
|---|---|
| `CIPHER-2.2.0-windows-x64-setup.exe` | Windows 10 / 11, 64-bit. Per-user installer; no administrator rights needed. |
| `cipher-2.2.0-windows-x64.zip` | Windows, portable (no installation) |
| `CIPHER-2.2.0-macos-arm64.dmg` / `cipher-2.2.0-macos-arm64.zip` | macOS 11+ on Apple silicon |
| `CIPHER-2.2.0-macos-x64.dmg` / `cipher-2.2.0-macos-x64.zip` | macOS 11+ on Intel |
| `cipher-2.2.0-linux-x64.zip` | Linux x86-64 (glibc) |
| `SHA256SUMS.txt` | Checksums of all of the above |

**Check the checksum before running anything.** The packages are **not** signed with a paid certificate, and the
macOS apps are not notarized, so Windows SmartScreen and macOS Gatekeeper warn on first start. INSTALLATION.md
(also inside the app, under About & documentation) shows how to proceed.

## What's new

- **Assurance** pages, and `python -m backend.audit`. These offer audits, findings, framework mapping, monitoring,
  signed JSON exports and PDF reports.
- **52 checks**, among them cryptographic tests against the real engine, isolated access-control tests,
  dependency checks and the independent tools bandit, ruff and pip-audit. Missing evidence is never a pass.
- **Approval-gated remediation.** Every change goes on its own git branch and is tested before and after. A
  change counts as fixed only after a verifying audit.
- The auditor works fully offline. The online dependency lookup is opt-in for each audit and sends package names
  and versions only.

## The project's own result

CIPHER's self-audit of this release is at internal **Level 1 (BASIC)**: 44 checks passed, 5 failed and 3 are
unverified. The open items are listed in SECURITY_ASSESSMENT_2.2.md, together with what a professional needs to
assess. The fixes for the open items touch security-critical settings and were deliberately not applied without
the owner's approval.

## Not included

- No independent security audit or certification. The self-assessment and an AI review of the same model family
  are not independent.
- Testing was done on GitHub-hosted virtual machines, not on consumer Windows 10/11 or physical Macs.
- No automatic updates, no universal macOS binary, no Windows on ARM build.
