# Release Verification — CIPHER 2.2.0

This report contains only results that were actually observed. Raw reports (JUnit XML, smoke-test output, pip-audit output, the CIPHER self-audit JSON, PDF and text output, build environment, installer log, `otool` output) are attached to the CI run as artifacts.

- **Commit verified:** `a686722` (full hash in the CI run)
- **CI run:** [47486448814](https://github.com/gowing-gust/cipher/actions/runs/47486448814), 2026-12-05 (UTC). All 5 build jobs succeeded.
- **Tag `v2.2.0`:** placed on the commit that adds this report. It changes documentation only. The tag build re-runs the same five jobs, including the blocking self-audit, and the release job (`needs: build`) publishes only if all of them pass.

## Systems

| Job | Runner image | Test Python (source) | Build Python (package) |
|---|---|---|---|
| Windows Server 2022 x64 | windows-2022 20261129.381.1 | 3.15.2 | 3.13 (`.buildenv`) |
| Windows Server 2025 x64 (published) | windows-2025-vs2026 20261129.326.1 | 3.15.2 | 3.13 (`.buildenv`) |
| macOS 15 Apple silicon | macos-15-arm64 20261130.0572.1 | 3.13.17 | 3.13 (`.buildenv`) |
| macOS 15 Intel | macos-15 (Intel) 20260824.0482.1 | 3.13.15 | 3.13 (`.buildenv`) |
| Ubuntu 24.04 x64 | ubuntu-24.04 20261129.29.1 | 3.13.18 | 3.13 (`.buildenv`) |

These are GitHub-hosted virtual machines. **No testing was done on consumer Windows 10 or Windows 11, or on physical Macs.**

## Results

| Check | Win 2022 | Win 2025 | macOS arm64 | macOS Intel | Ubuntu |
|---|---|---|---|---|---|
| Full test suite from source (426 tests) | 423 passed, 3 skipped | 423 passed, 3 skipped | 426 passed | 426 passed | 426 passed |
| CIPHER security self-audit (blocking) | complete, Level 1; 42 pass, 5 fail, 3 unverified, 1 n/a, 1 not run | same | complete, Level 1; 43 pass, 5 fail, 3 unverified, 1 not run | same as arm64 | same as arm64 |
| Browser suite against the **packaged** executable (38 tests) | 38 passed | 38 passed | 38 passed | 38 passed | 38 passed |
| Smoke test of the built package (now includes an offline audit inside the package) | passed | passed | passed | passed | passed |
| Installer / disk image built, installed, smoke-tested | passed | passed | passed | passed | n/a (zip only) |
| `pip-audit` runtime lock and build requirements | no known vulnerabilities | no known vulnerabilities | no known vulnerabilities | no known vulnerabilities | no known vulnerabilities |

The self-audit passes the CI gate because it is complete and has no unresolved critical or high finding. **It is not a clean result.** The 5 failing checks (KDF setting minimums, CSP on 401/403 responses, lock file without hashes, the Argon2id documentation claim that depends on the first, and bandit's triaged findings) are explained in SECURITY_ASSESSMENT_2.2.md. "Not run" is the comparison with a previous audit, because CI starts from an empty audit folder. On Windows, `config.data_permissions` is not applicable, because POSIX mode bits do not exist and ACLs are not inspected.

The 3 Windows skips are POSIX permission-bit tests (`test_output_dir_permissions_are_not_changed`, `test_read_only_output_dir_is_rejected`, `test_cli_creates_a_private_data_folder`). Windows ACLs are not tested (see LIMITATIONS.md). The git-based remediation tests ran and passed on Windows.


Each smoke test checks the following through the package's own API: the start-up self-test (including the RFC 9106 Argon2id known answer), Argon2id defaults (64 MiB, t=3, p=4) read back from a real token header, a text round trip, wrong-password refusal (403, no plaintext), modified-ciphertext refusal (403), a 5,243,003-byte file encrypted, downloaded, recognised, decrypted and compared byte for byte, a truncated file refused with `authentication_failed`, all 19 documentation pages bundled, the GUI served, an offline audit inside the package (inventory matches the build manifest, the every-byte tamper test passes, the audit is reported as incomplete because it is offline, the record chain is valid, a PDF is produced), and a clean exit (status 0).

**Note on the Windows offline check:** the job adds a Windows Firewall rule that blocks all outbound traffic from the installed `cipher.exe`, and the smoke test passed with it. The firewall profile state on the hosted runner was not recorded, so this check is weaker than the Linux one. On Linux, the namespace had no interface other than loopback, so any outbound connection would have failed. On all five systems the test suite also ran `test_no_outbound_network_during_full_workflow`, which fails on any non-loopback connection during a full encrypt, decrypt and key workflow, and `test_interface_makes_no_external_requests` (browser suite).

## Release-blocking defects

The first CI run of 2.2.0 passed on all five systems. The defects found before it (by tests, by CIPHER's self-audit, by the packaged build and by a separate review) are listed in SECURITY_ASSESSMENT_2.2.md.

## Status by category

### IMPLEMENTED AND VERIFIED
(on the systems above, by automated tests)
- AES-256-GCM file and text encryption via `cryptography` (OpenSSL). Argon2id (default) and PBKDF2-HMAC-SHA256 key derivation. HKDF-SHA256 per-container sub-keys from raw 256-bit keys. OS CSPRNG (`os.urandom`). Streaming chunked format with authenticated header, truncation and reordering detection.
- Refusal of wrong passwords, wrong keys, modified ciphertext, corrupted, truncated, invalid-header and empty containers. No plaintext is released before authentication. No partial output is left on failure or cancellation. Overwrite protection.
- Key generation, password-protected key store, import/export, rotation with retired keys, full backup and merge-only restore. Re-encryption with verification.
- Every GUI section (Home, Encrypt, Decrypt, Re-encrypt, Key management, Security settings, Application settings, Activity, About & documentation), dark and light themes, progress and cancellation. Exercised by the browser suite against the packaged executables.
- Path-traversal and invalid-input rejection, request size limits, host allow-list, log redaction.
- Windows per-user installer and uninstaller. macOS disk images for arm64 and x64. Portable zips for all three platforms.
- Security auditor (2.2): 52 checks, signed tamper-evident history, approval-gated remediation, internal assurance levels, export verification. It ran as a blocking CI step on all five systems and inside each package (smoke test).
- Offline operation on Linux (network namespace). No known vulnerabilities in pinned dependencies (pip-audit, at the date above).

### IMPLEMENTED BUT NOT VERIFIED
- Severity ratings and framework mapping of the security auditor (see SECURITY_ASSESSMENT_2.2.md).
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
