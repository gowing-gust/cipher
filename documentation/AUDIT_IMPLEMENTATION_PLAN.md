# Security Assurance Subsystem: Implementation Plan (CIPHER 2.2.0)

I wrote this plan before writing any code for the subsystem. It records what already existed in 2.1.0, what was missing, how the new subsystem is built, and the integration risks. Status of each item after implementation is in [ASSURANCE.md](ASSURANCE.md) and [SECURITY_ASSESSMENT_2.2.md](SECURITY_ASSESSMENT_2.2.md).

## 1. Existing architecture (inspected)

| Layer | Files | Security functions already present |
|---|---|---|
| Crypto engine | `backend/core/engine.py` | AES-256-GCM via `cryptography`, STREAM chunking with counter + last flag, header as AAD, Argon2id / PBKDF2 / HKDF, `os.urandom`, strict header parser, start-up self-test with known answers |
| File operations | `backend/core/fileops.py` | Atomic `.part` publish, no overwrite, private directories, safe file names |
| Services | `backend/services/{keystore,jobs,settings,activity}.py` | Encrypted key store with back-off, rotation, backup/restore; job manager; settings with bounds; secret-free activity log |
| API | `backend/api/*.py` | Session token → HttpOnly SameSite=Strict cookie, `X-Cipher-Client` header, TrustedHost, CSP and security headers, body limits, one-time download tokens, generic error envelope |
| Logging | `backend/logging_setup.py` | Redaction filter |
| Frontend | `frontend/` | No cryptography; hash router; pages per section |
| Tests | `tests/` | 364 tests incl. tamper, truncation, wrong key, path traversal, offline guard, 37 browser tests |
| CI | `.github/workflows/desktop.yml` | Five OS builds, pip-audit, smoke tests, offline check |

## 2. Missing components (gap analysis against the directive)

All of the following were absent in 2.1.0. Security checking existed only as pytest tests run by developers and CI, not as an in-product capability with records.

1. An auditing engine that inventories and scans the whole project and records what it inspected.
2. A cryptographic auditor that produces recorded, reproducible evidence (the self-test only returns pass/fail).
3. A per-check evidence model (ID, time, component, method, result, evidence, failure, versions).
4. A finding model with CVSS and a lifecycle that requires verification.
5. A remediation engine.
6. Assurance levels.
7. Framework mapping.
8. Monitoring and scheduling.
9. A security dashboard.
10. A persistent, tamper-evident audit database with signatures.
11. JSON and PDF export.
12. Self-challenge / independent verification.

## 3. Design

A new package, `backend/audit/`, is kept **separate from the encryption engine**. It imports the engine only to test it. The engine never imports the audit package. A test enforces this direction.

| Module | Responsibility |
|---|---|
| `model.py` | Data classes: `CheckResult`, `Finding`, statuses, severities |
| `cvss.py` | CVSS v3.1 base-score calculation (FIRST specification formula), vector parsing, qualitative rating |
| `inventory.py` | Enumerates **every** file under the source root (no sampling). It records size, SHA-256 and component, and lists exclusions with reasons. It compares against the build's `SOURCE_MANIFEST.json` to detect missing or modified files. |
| `sast.py` | Python AST rules and JavaScript/HTML token rules (dangerous calls, weak primitives, shell use, deserialisation, non-CSPRNG in security code, DOM sinks, external resources, debug flags…) |
| `secrets_scan.py` | Private-key blocks, cloud/API token formats, credential assignments, high-entropy literals. Matches are **masked** in evidence. |
| `config_audit.py` | Static and live configuration: loopback binding, session token required, host allow-list, CSP/headers, CORS absent, size limits, docs exposure, data-folder permissions, KDF settings vs. minimums, log redaction installed |
| `dependencies.py` | SCA: lock file vs installed versions, SBOM (CycloneDX-style JSON). Vulnerability lookup through (a) a user-supplied offline OSV advisory file, (b) the OSV API **only if the administrator explicitly enables it** (sends package names and versions, nothing else), or (c) `pip-audit` if installed. If none ran, the check is recorded as **not run**, never as passed. Outdated-package detection uses the same opt-in. |
| `crypto_audit.py` | Executes real tests against the engine in a temporary directory: known answers, round trips at boundary sizes, every-byte tamper, tag/header modification, truncation, appending, wrong key/password, seeded header fuzzing, nonce/salt uniqueness, parameter minimums, downgrade attempts, encoding-vs-encryption check, key-store-at-rest check, rotation semantics, library versions, RNG source. Properties that cannot be tested (constant time, memory zeroisation) are reported as **unverified**, not passed. |
| `access_audit.py` | Authentication, authorisation and session tests against a **fresh, isolated in-process app** (temporary data folder, ASGI calls without network): no cookie, wrong cookie, cookie flags, header requirement, host rebinding, download-token single use, body limits, traversal in destinations, CORS preflight, error genericity |
| `external_tools.py` | Runs independent tools if they are installed (Bandit, Ruff security rules, pip-audit) and records their versions and output. Missing tools are recorded as **skipped**. |
| `runner.py` | Orchestrates an audit. Every check is wrapped: an exception becomes `error`, never `pass`. It records completeness. |
| `findings.py` | Fingerprinting and de-duplication across runs. Event-sourced lifecycle: `open → fix_proposed → fix_applied → resolved` (only after the detecting check no longer reproduces it **and** regression tests pass), plus `false_positive` / `accepted_risk` (justification required, still listed). Nothing is deleted. |
| `remediation.py` | Proposes changes: unified diffs for a small set of mechanical rules, guidance text otherwise. It applies changes only in a git checkout, on a new branch, after explicit approval. **Security-critical paths need a second, explicit approval.** It runs tests before and after, re-runs the detecting check and writes a remediation record. Disabled in packaged builds, where the source is read-only. |
| `assurance.py` | Levels 0–3 from explicit, evidence-based criteria (fail-safe). Level 4 is never computed. An external assessment can only be **recorded**, and it is labelled as recorded by the administrator and not verified by CIPHER. |
| `frameworks.py` + `frameworks.json` | Control catalog: OWASP ASVS 5.0.0, OWASP Top 10:2025, NIST CSF 2.0, NIST SP 800-218 (SSDF), ISO/IEC 27001:2022 Annex A (titles only), NIST crypto guidance (SP 800-38D, 800-132, 800-90A, 800-57, 800-131A, FIPS 197). Statuses come from mapped check results, with methodology and deficiencies. |
| `verification.py` | Challenge pass: re-runs failed checks, re-verifies resolved findings, detects incomplete scans and skipped checks, finds files no rule applies to, compares with previous audits (regressions), and checks documentation claims against evidence (including flagging marketing words such as "certified" and "military-grade"). |
| `store.py` | SQLite (standard library) database in `<data>/audit/`. Append-only tables are enforced by triggers. A SHA-256 hash chain covers every record. Each completed audit is signed with Ed25519. |
| `signing.py` | Ed25519 signing key in `<data>/audit-signing/`, separate from the key store and application credentials, with private permissions. It is never exposed by the API; only the public key and fingerprint are. |
| `monitor.py` | Scheduler thread (off by default; daily/weekly). It compares security-critical file hashes, configuration and settings with the last audit, finds newly introduced secrets, regressions and unresolved findings, and creates in-app notifications for critical/high results. It makes no network calls unless the online dependency check is enabled. |
| `report_pdf.py` | Minimal PDF 1.4 writer (standard Helvetica, text only; no new dependency) |
| `export.py` | JSON export with chain proof and signature, and an offline `verify-export` command |
| `__main__.py` | CLI: `run`, `status`, `findings`, `verify-chain`, `export`, `verify-export`, `propose`, `remediate`, `triage` |
| `backend/api/routes_audit.py` | `/api/v1/audit/*` endpoints for the GUI (read-mostly; no code remediation over HTTP) |
| `frontend/js/pages/audit-*.js` | Security dashboard, findings, audit reports, framework mapping, history and monitoring |

## 4. Fail-safe rules (enforced in code, each with a test)

- Missing evidence, an `error`, `skipped` or `not_run` result is never counted as a pass.
- An audit with any required check not run is `incomplete`, and its assessment level is at most what its *complete* parts justify. The full criteria are in ASSURANCE.md.
- An open critical finding blocks Levels 2 and 3. An open high finding blocks Level 3.
- Failed checks stay visible in every report. Findings are never deleted: the database refuses `DELETE` and `UPDATE` on records.
- Resolving a finding requires a recorded verification run.
- Level 4 is never self-awarded.
- Every report states that it is a self-assessment.

## 5. Integration risks and mitigations

| Risk | Mitigation |
|---|---|
| Audit code weakens the main app (new endpoints, new attack surface) | Same session/header middleware. Endpoints never return secrets or file contents. Remediation is CLI only. Tests cover the new routes. |
| Packaged builds have no `.py` sources to scan | The build bundles a copy of the source tree and `SOURCE_MANIFEST.json`. The audit scans that copy and states that it did **not** verify that the compiled code matches it. |
| Crypto audit touches user data | Runs only in a fresh temporary directory with generated test keys. It never reads the user's key store contents (only file-level checks on its existence and permissions). |
| Long audits block the UI | Run in a background thread; progress polled |
| Online dependency check leaks information | Off by default. Explicit confirmation is required. Only package names and versions are sent. The setting and every use are recorded in the audit. |
| Signing key stolen by malware running as the same user | Documented limitation. The fingerprint is exported in reports so it can be pinned out of band. |
| False positives inflate or deflate assessment | Rule severities are documented defaults, labelled as such. Triage needs a justification and is recorded. |
| Existing tests break | The full suite runs after each module |

## 6. Order of implementation

1. Model, CVSS, store, signing (foundation), with tests.
2. Inventory, SAST, secrets, configuration audit, with tests on a deliberately vulnerable fixture project.
3. Crypto audit, access audit, with tests.
4. Dependencies, external tools.
5. Runner, findings lifecycle, assurance, frameworks.
6. Verification, monitoring.
7. Remediation (git), with tests.
8. Export JSON/PDF, CLI, API, GUI.
9. Property-based and fuzz tests (Hypothesis, dev dependency only).
10. Documentation, CI integration, packaging.
11. Self-audit of the subsystem, plus an independent review, then the honest assessment.
