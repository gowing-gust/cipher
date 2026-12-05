# CIPHER

**CIPHER is a standalone, local encryption application for Windows, macOS and Linux.** It encrypts text and files with AES-256-GCM on your own computer. Passwords are protected with Argon2id. The interface opens in your browser but is served only to your own machine. There is no cloud, no account, no telemetry and no network access. (The one exception is opt-in: the security self-audit can look up known vulnerabilities for CIPHER's dependencies on OSV when you explicitly tick "online"; it sends package names and versions only.)

![Home](documentation/screenshots/03_dashboard.png)

- **File encryption and decryption** for any type and size, streamed in authenticated chunks. You get real progress, cancellation and a verify-only mode, and can download the result or save it to a folder. **Originals are never modified, and existing files are never overwritten.**
- **Text encryption**: copy-pasteable `CIPHER1.` tokens and `.cipher` files.
- **Passwords or keys.** Passwords go through **Argon2id** (64 MiB, 3 passes by default); PBKDF2-HMAC-SHA256 is available for compatibility. Random 256-bit keys live in an encrypted **key store** with labels, auto-lock, **key rotation**, single-key and **full backups**, and **restore**.
- **Re-encrypt a file** with a new key or password. The new copy is verified before it is kept.
- **Fail-closed by design**: a wrong password or a single modified, truncated or appended byte gives "Authentication failed", and no partial output is ever shown or saved.
- Optional **hidden file names**, stored encrypted inside the file.
- **Home**, **Encrypt files**, **Decrypt files**, **Key management**, **Security settings**, **Application settings**, **Activity history**, **About & documentation** and **Assurance** pages; dark and light themes; guided onboarding; keyboard and screen-reader support.
- **Security assurance** (new in 2.2): a built-in auditor scans the whole project (code, secrets, configuration, cryptography, access control, dependencies, documentation claims), records every result with evidence in a signed, hash-chained audit database, tracks findings until a verification test resolves them, maps results to OWASP ASVS, OWASP Top 10, NIST CSF 2.0, NIST SSDF, ISO/IEC 27001 Annex A and NIST crypto guidance, and exports signed JSON and PDF reports. It is an internal self-assessment, **not a certification**. See [ASSURANCE.md](documentation/ASSURANCE.md).
- **Desktop packages**: a Windows installer (per-user, no administrator rights) and macOS disk images for Apple silicon and Intel. They are built and tested by CI. See [RELEASE_VERIFICATION.md](documentation/RELEASE_VERIFICATION.md).

> CIPHER has **not** been independently audited or certified, and its built-in self-audit is not a substitute for that. It is built from standard primitives (the `cryptography` library, which uses OpenSSL) and has an extensive test suite, but read [SECURITY.md](documentation/SECURITY.md) and [LIMITATIONS.md](documentation/LIMITATIONS.md) before relying on it. No encryption tool can protect data on a computer that is already compromised, or data you have decrypted and left open.

## Install

**Desktop package:** download the installer for your system from the Releases page and check it against `SHA256SUMS.txt`. The packages are not commercially code-signed, so Windows SmartScreen and macOS Gatekeeper warn the first time. [INSTALLATION.md](documentation/INSTALLATION.md) explains how to proceed safely.

**From source** (Python 3.11+):

```sh
./setup.sh        # Windows: setup.bat   (creates .venv and installs pinned dependencies)
./start.sh        # Windows: start.bat   (opens CIPHER in your browser)
```

CIPHER prints a one-time launch link (`http://127.0.0.1:8765/?token=…`) and opens it. To stop, click **Quit CIPHER** in the sidebar.

## Documentation

All of these are also readable inside the app, under **About & documentation**.

| Document | Contents |
|---|---|
| [User guide](documentation/USER_GUIDE.md) | Every page, step by step, plus backup and recovery, troubleshooting and a glossary |
| [Installation](documentation/INSTALLATION.md) | Installers, first-start warnings, data locations, source install, configuration |
| [Security](documentation/SECURITY.md) | Security properties, secret handling, dependencies, items needing review |
| [Cryptographic design](documentation/CRYPTOGRAPHY.md) | Every cryptographic decision and its reasons |
| [Threat model](documentation/THREAT_MODEL.md) | Assets, adversaries, what is and is not protected |
| [Limitations](documentation/LIMITATIONS.md) | What CIPHER does not do, or what was not tested |
| [File format](documentation/FILE_FORMAT.md) | Container v1/v2 byte layout and decoder rules |
| [Architecture](documentation/ARCHITECTURE.md) | Modules, data flows, how to extend |
| [API](documentation/API.md) | All `/api/v1` endpoints |
| [Testing](documentation/TESTING.md) | Test layers and requirement-to-test mapping |
| [Building](documentation/BUILDING.md) | How the Windows and macOS packages are built and verified |
| [Developer guide](documentation/DEVELOPMENT.md) | Setup, checks, contribution rules, releasing |
| [Performance](documentation/PERFORMANCE.md) | Measured benchmark results |
| [Release verification](documentation/RELEASE_VERIFICATION.md) | What was verified for this release, and how |
| [Security assurance](documentation/ASSURANCE.md) | The built-in auditor: checks, findings, levels, remediation, monitoring, audit database |
| [Security assessment 2.2](documentation/SECURITY_ASSESSMENT_2.2.md) | Honest results of auditing the auditor and CIPHER 2.2: verified, unverified, needs professional review |
| [External assessment preparation](documentation/EXTERNAL_CERTIFICATION_PREP.md) | What an independent assessor needs, and what CIPHER cannot provide itself |
| [Changelog](documentation/CHANGELOG.md) · [Release notes](documentation/RELEASE_NOTES.md) | Release history |
| [Project audit](documentation/PROJECT_AUDIT.md) | v1 audit findings that drove v2 |

## Development

```sh
./setup.sh --dev
.venv/bin/python -m pytest tests                 # backend + browser tests
.venv/bin/python packaging/build_desktop.py --archive && .venv/bin/python packaging/smoke_test.py packaging/dist/cipher/cipher
```

See [DEVELOPMENT.md](documentation/DEVELOPMENT.md).

## Project layout

```
cipher/
├── backend/
│   ├── core/        engine.py (all cryptography, container format) · fileops.py (atomic, non-overwriting I/O)
│   ├── services/    keystore (rotation, backup) · jobs (uploads, background jobs) · settings · activity
│   ├── api/         app · security middleware · context · schemas · routes_{text,files,keys,system,audit}
│   ├── audit/       security auditor (separate from the engine): scanners, crypto/access tests, store, CLI
│   └── errors.py · config.py · logging_setup.py · launcher.py · platform_integration.py
├── frontend/        index.html · css/ (design system, dark/light) · js/ (ES modules: components/, pages/)
├── tests/           engine, API, file, infrastructure, v2.1 tests · e2e/ (Playwright)
├── documentation/   guides, references, screenshots/
├── packaging/       build_desktop.py · smoke_test.py · windows/cipher.iss · macos/make_dmg.sh · icons/
├── .github/workflows/desktop.yml   build + test on Windows, macOS (arm64, Intel), Linux; release
├── scripts/         benchmark.py
└── setup.sh/.bat · start.sh/.bat · run.py · pyproject.toml · requirements*.txt · requirements.lock
```

## Screenshots

| Encrypt files | Key management |
|---|---|
| ![](documentation/screenshots/07_file_encrypt.png) | ![](documentation/screenshots/09_key_manager.png) |
| **Security settings** | **Light theme** |
| ![](documentation/screenshots/12_security_settings.png) | ![](documentation/screenshots/13_light_home.png) |
| **Wrong password** | **About & documentation** |
| ![](documentation/screenshots/05_text_decrypt_wrong_password.png) | ![](documentation/screenshots/20_docs.png) |
| **Security assurance** | **A finding** |
| ![](documentation/screenshots/20_assurance_dashboard.png) | ![](documentation/screenshots/22_assurance_finding.png) |

## License

MIT
