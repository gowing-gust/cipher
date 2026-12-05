# Release Verification — CIPHER 2.1.0

This report contains only results that were actually observed. Raw reports (JUnit XML, smoke-test output, pip-audit output, build environment, installer log, `otool` output) are attached to the CI run as artifacts.

- **Commit verified:** `38dc11cdc319f8538922155c3eaefcf43ab155d4`
- **CI run:** [47475029431](https://github.com/gowing-gust/cipher/actions/runs/47475029431), 2026-12-05 (UTC). All 5 build jobs succeeded.
- **Tag `v2.1.0`:** placed on the commit that adds this report. It changes documentation only. The tag build re-runs the same five jobs, and the release job (`needs: build`) publishes only if all of them pass.

## Systems

| Job | Runner image | OS reported by Python | Build Python |
|---|---|---|---|
| Windows Server 2022 x64 | windows-2022 20261129.381.1 | Windows-2022Server-10.0.20348 AMD64 | 3.13.17 |
| Windows Server 2025 x64 (published) | windows-2025-vs2026 20261129.326.1 | Windows-2025Server-10.0.26100 AMD64 | 3.13.17 |
| macOS 15 Apple silicon | macos-15-arm64 20261130.0572.1 | macOS-15.8.2 arm64 | 3.13.17 |
| macOS 15 Intel | macos-15 (Intel) 20260824.0482.1 | macOS-15.7.9 x86_64 | 3.13.15 |
| Ubuntu 24.04 x64 | ubuntu-24.04 20261129.29.1 | Linux 7.0.0-1020-azure x86_64, glibc 2.39 | 3.13.18 |

These are GitHub-hosted virtual machines. **No testing was done on consumer Windows 10 or Windows 11, or on physical Macs.** Windows Server 2022 shares its kernel line with Windows 10 21H2, and Server 2025 with Windows 11 24H2. That is a similarity, not a verification.

## Results

| Check | Win 2022 | Win 2025 | macOS arm64 | macOS Intel | Ubuntu |
|---|---|---|---|---|---|
| Full test suite from source (364 tests) | 362 passed, 2 skipped | 362 passed, 2 skipped | 364 passed | 364 passed | 364 passed |
| Browser suite against the **packaged** executable (37 tests) | 37 passed | 37 passed | 37 passed | 37 passed | 37 passed |
| Smoke test of the built package | passed | passed | passed | passed | passed |
| Installer / disk image built, installed, smoke-tested | Inno Setup per-user install, smoke test, uninstall passed | same | DMG `hdiutil verify`, copy to ~/Applications, `codesign --verify`, smoke test passed | same | n/a (zip only) |
| Smoke test with network blocked | outbound firewall rule for the installed exe: passed (see note) | same | not run | not run | network namespace with loopback only: passed |
| `pip-audit` runtime lock and build requirements | no known vulnerabilities | no known vulnerabilities | no known vulnerabilities | no known vulnerabilities | no known vulnerabilities |
| `_rust` extension links no shared OpenSSL (`otool -L`) | n/a | n/a | passed | passed | n/a |

The 2 Windows skips are POSIX permission-bit tests (`test_output_dir_permissions_are_not_changed`, `test_read_only_output_dir_is_rejected`). Windows has no mode bits, and Windows ACLs are not tested (see LIMITATIONS.md).

Each smoke test checks the following through the package's own API: the start-up self-test (including the RFC 9106 Argon2id known answer), Argon2id defaults (64 MiB, t=3, p=4) read back from a real token header, a text round trip, wrong-password refusal (403, no plaintext), modified-ciphertext refusal (403), a 5,243,003-byte file encrypted, downloaded, recognised, decrypted and compared byte for byte, a truncated file refused with `authentication_failed`, all 16 documentation pages bundled, the GUI served, and a clean exit (status 0).

**Note on the Windows offline check:** the job adds a Windows Firewall rule that blocks all outbound traffic from the installed `cipher.exe`, and the smoke test passed with it. The firewall profile state on the hosted runner was not recorded, so this check is weaker than the Linux one. On Linux, the namespace had no interface other than loopback, so any outbound connection would have failed. On all five systems the test suite also ran `test_no_outbound_network_during_full_workflow`, which fails on any non-loopback connection during a full encrypt, decrypt and key workflow, and `test_interface_makes_no_external_requests` (browser suite).

## Release-blocking defects found by CI and fixed

1. A failed job was published before its partial output was removed and before the activity entry was written (Windows test failures). Fixed in `jobs.py`. Regression test added.
2. Windows package built with Python 3.15 failed at start-up (`DLL load failed while importing _rust`). The smoke test caught it. The build now uses a pinned clean environment and refuses this combination.
3. macOS Intel package failed at start-up (`Symbol not found: _SSL_get0_group_name`). The smoke test caught it. OpenSSL is now linked statically, and the result is checked.

After these fixes, no security test fails on any of the five systems.

## Status by category

### IMPLEMENTED AND VERIFIED
(on the systems above, by automated tests)
- AES-256-GCM file and text encryption via `cryptography` (OpenSSL). Argon2id (default) and PBKDF2-HMAC-SHA256 key derivation. HKDF-SHA256 per-container sub-keys from raw 256-bit keys. OS CSPRNG (`os.urandom`). Streaming chunked format with authenticated header, truncation and reordering detection.
- Refusal of wrong passwords, wrong keys, modified ciphertext, corrupted, truncated, invalid-header and empty containers. No plaintext is released before authentication. No partial output is left on failure or cancellation. Overwrite protection.
- Key generation, password-protected key store, import/export, rotation with retired keys, full backup and merge-only restore. Re-encryption with verification.
- Every GUI section (Home, Encrypt, Decrypt, Re-encrypt, Key management, Security settings, Application settings, Activity, About & documentation), dark and light themes, progress and cancellation. Exercised by the browser suite against the packaged executables.
- Path-traversal and invalid-input rejection, request size limits, host allow-list, log redaction.
- Windows per-user installer and uninstaller. macOS disk images for arm64 and x64. Portable zips for all three platforms.
- Offline operation on Linux (network namespace). No known vulnerabilities in pinned dependencies (pip-audit, at the date above).

### IMPLEMENTED BUT NOT VERIFIED
- Operation on consumer Windows 10 and 11, and on physical Macs (only hosted VMs were tested).
- Offline behaviour on Windows beyond the firewall-rule test, and on macOS (not tested).
- Windows ACL behaviour on the data folder (POSIX permission tests are skipped on Windows).
- First-launch experience with SmartScreen and Gatekeeper warnings. It is documented in INSTALLATION.md but was not exercised, because the CI runs the binaries directly.
- `LSMinimumSystemVersion` is 11.0, but only macOS 15 was tested.
- Browsers other than Chromium (the browser suite uses Playwright Chromium).

### NOT IMPLEMENTED
- XChaCha20-Poly1305. The requirement is AES-256-GCM **or** XChaCha20-Poly1305, and CIPHER uses AES-256-GCM. The reasons are in CRYPTOGRAPHY.md. The format has an `alg` field for adding it later.
- Code signing with a paid certificate (Windows Authenticode, Apple Developer ID) and notarization. The macOS app is ad-hoc signed only.
- Automatic updates, a universal macOS binary, Windows on ARM builds.
- Independent security audit or certification. **None has been obtained.**
