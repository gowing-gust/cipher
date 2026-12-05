# Security assurance (administrator guide)

CIPHER 2.2 includes a security auditor, a separate subsystem (`backend/audit/`) that checks CIPHER's own code,
configuration, cryptography, access control and dependencies. It records every result, with its evidence, in a
signed and hash-chained audit database.

> **This is an internal self-assessment, not a certification.** It is an automated check that CIPHER runs on
> itself. It is not an independent audit, and it is not ISO/IEC 27001, SOC 2, NIST or any other third-party
> certification. Passing checks do not prove that no vulnerabilities exist. Most of the auditor was written with
> the same tools and by the same authors as the application it checks. Self-assessment cannot establish
> independent security. See [EXTERNAL_CERTIFICATION_PREP.md](EXTERNAL_CERTIFICATION_PREP.md).

## Quick start

| Task | Interface | Command line (source checkout) |
| --- | --- | --- |
| Run an audit | Assurance → Security assurance → Start audit | `python -m backend.audit run` |
| Full audit (online vulnerability data and tests) | tick both options | `python -m backend.audit run --online --tests` |
| Latest status | Security assurance | `python -m backend.audit status` |
| Findings | Assurance → Findings | `python -m backend.audit findings [--all]` |
| One finding | click its ID | `python -m backend.audit show CF-0001` |
| Triage | finding dialog | `python -m backend.audit triage CF-0001 false_positive --reason "..."` |
| Propose a fix | — | `python -m backend.audit propose CF-0001 [--patch file.diff] [--explain "..."]` |
| Apply a fix | — (never from the interface) | `python -m backend.audit remediate P-xxxxxxxx --approve [--approve-security-critical]` |
| JSON / PDF report | Audit reports → JSON / PDF | `python -m backend.audit export --json out.json --pdf out.pdf [--audit A-...] [--full]` |
| Verify an export | — | `python -m backend.audit verify-export out.json [--fingerprint XX:..]` |
| Verify the database | Audit reports → Verify now | `python -m backend.audit verify-chain` |
| Monitoring | Assurance → Monitoring | `python -m backend.audit monitor --enable --interval-hours 24` |
| Record an external assessment | Monitoring → External assessments | `python -m backend.audit external-assessment --assessor ... --scope ... --date ... --outcome ...` |

`run` exits with status 1 in two cases: the audit is incomplete, or critical or high findings are unresolved.
CI uses this exit status to block a release. Use `--data-dir` to select a data folder; it defaults to the one
CIPHER itself uses.

## What an audit does

`python -m backend.audit checks` lists every check. Each check has an ID, a category, a component, a
methodology, and a flag that says whether it is required. Each one records the following:

- the check ID, start and end time, and duration;
- the component and the methodology (static analysis, dynamic test, configuration inspection, external tool,
  document review or cross-check);
- the result, the evidence, any failure reason, and the versions involved;
- the IDs of the findings it produced.

| Area | Checks | How |
| --- | --- | --- |
| Inventory | `inventory.files` | Every tracked file (or, in a package, every bundled source file) is hashed and typed. Every exclusion is listed with a reason. Packages compare the copy with `SOURCE_MANIFEST.json`. |
| Code | `sast.code`, `sast.network_egress` | AST analysis of all Python: eval/exec, pickle, shell, weak hashes and ciphers, insecure random, TLS verification off, dynamic SQL, sensitive logging, asserts and swallowed exceptions in security code. Line patterns for JS, HTML and CSS: HTML sinks without `esc()`, eval, document.write, browser cryptography, secrets in storage, remote resources, inline handlers. Network-client code is allowed only in the files declared in `policy.json`. |
| Secrets | `secrets.scan` | Private keys, cloud and service tokens, hard-coded credentials and key files. Values are masked; the secret itself is never stored. |
| Configuration | `config.*` | Loopback binding, session-token generation, host allow-list and CORS, security headers, data-folder permissions (POSIX), log redaction (with synthetic secrets), active settings. |
| Cryptography | `crypto.*` | NIST GCM and RFC known-answer vectors; round trips at chunk boundaries; every single modified byte rejected; truncation, reordering and extension rejected; wrong keys and passwords; seeded fuzzing of malformed input; header-downgrade attempts; nonce and salt uniqueness; reviewed primitives only; encoding is not encryption; key separation; key store; password policy; library; KDF minimums; v1 fixtures. |
| Access control | `access.*` | An isolated in-process copy of CIPHER with a temporary data folder. It is sent real HTTP requests: no cookie, wrong or malformed cookie, CSRF header, DNS rebinding and CORS, headers on success **and** error responses, size limits, single-use downloads, path traversal, fail-closed decryption, unlock back-off. |
| Dependencies | `deps.*` | The lock file against the installed packages; a CycloneDX 1.5 SBOM; known vulnerabilities from OSV (online, opt-in) or from an OSV export file you supply (`--advisories`); outdated versions (online). |
| Independent tools | `external.*` | bandit, ruff (flake8-bandit rules) and pip-audit, if installed. These are third-party tools written by other people. |
| Regression | `regression.test_suite` | The project's pytest suite (`--tests`). Each failed test becomes a finding. |
| Verification | `verify.*` | Documented claims (`policy.json → documentation_claims`) must be backed by a passing check. A forbidden marketing term check. A comparison with the previous complete audit (regressions, lost coverage). Coverage: checks that did not run, and files that were not inspected. |

The isolated tests never touch your real data folder or key store. The auditor never runs destructive tests
against other systems. With `--online` it sends **package names and versions only**, over HTTPS, to `api.osv.dev`
and `pypi.org`. No source code, keys, settings or data are sent. All network code lives in
`backend/audit/netclient.py`, refuses to run unless the audit was started with the online option, and refuses
HTTP redirects (which could lead to another host). With `--online`, the third-party pip-audit tool (if installed)
also queries its own vulnerability service directly; that traffic does not pass through `netclient.py` and likewise
contains package names and versions only.

## Results and fail-safe rules

Results are `pass`, `fail`, `error`, `not_run`, `skipped`, `unverified` and `not_applicable`.

- **Missing evidence is never a pass.** `not_run`, `skipped` and `error` count as not executed. An audit with a
  required check that did not execute is **incomplete**.
- An audit restricted with `--only` is **partial** and never passes any level.
- An audit that never finished (for example, CIPHER was closed) has an `audit_started` record without a
  completion record. It is listed as "never finished".
- Properties that automated tests cannot establish are always `unverified`: constant-time behaviour, erasure of
  secrets from memory, and the quality of the OS random generator. They are listed on every report.
- Failed checks and findings are never deleted. History is append-only.
- A successful build, or a scan that found nothing, is not proof of security, and no report says it is.

## Findings

A finding has the following fields:

- ID (`CF-0001`…), title, description, component, file and line;
- severity, CVSS 3.1 vector and score where one applies, and the basis for the severity;
- evidence, impact, the reproduce command and remediation guidance;
- status, the date discovered and the date resolved, plus its full history.

**Severity** follows these rules:

- A CVSS 3.1 base score is calculated (from the FIRST specification) only where the finding is a vulnerability
  that can be scored.
- Other findings use a recorded qualitative basis, for example "only after an explicit administrator change".
- Severities are not inflated to make a report look thorough.
- Line-pattern review aids (for example, HTML sinks) are informational, not vulnerabilities.

**Statuses** are `open`, `fix_proposed`, `fix_applied` (not yet verified), `resolved`, `false_positive` and
`accepted_risk`.

- **Only a verifying audit resolves a finding.** The check that found it must run to completion again and no
  longer find it. A code change alone never resolves anything. A resolved finding that appears again is reopened.
- `false_positive` and `accepted_risk` need a written justification of at least 20 characters. The justification
  is stored permanently. Triage is never automatic.
- **Triage never unblocks a critical or high finding.** For the Level 1 (critical) and Level 2 (critical or high)
  criteria, every status other than `resolved` counts as unresolved, including `false_positive` and
  `accepted_risk`. A critical or high false positive therefore keeps blocking until the check that found it no
  longer reports it (for example, because the code was changed). Critical and high findings accepted as a risk
  also block Level 3.

**Secrets in evidence.** Every secret-pattern match is masked before it is stored, wherever it appears: in the
secret scanner, in SAST code excerpts and in bandit and ruff output. A mask shows at most a short prefix (none for
values under 12 characters, 2 characters under 24, otherwise 4) and the length. Secret fingerprints use the rule,
the shown prefix and the length, never the value.

**Known limitation of the secret scan.** Files containing a NUL byte are treated as binary and are not scanned for
secrets (they are still listed in the inventory with their hash). A secret stored in such a file is not detected.

### Recommended remediation time frames

These are the project's internal targets, not contractual commitments. Each finding shows its discovery date, so
you can see how old it is.

| Severity | Target |
| --- | --- |
| Critical | fix or mitigate within 7 days; release blocked |
| High | 30 days; release blocked |
| Medium | 90 days, or triage with a justification |
| Low | 180 days, or triage with a justification |
| Informational | review at the next release |

## Remediation workflow (approval required)

1. `propose CF-…` records a proposal and marks the finding `fix_proposed`. The proposal is either a built-in fix
   template, a patch you supply with `--patch`, or written guidance only. It contains the diff, an explanation,
   and the files it touches.
2. `remediate P-… --approve` applies it. Changes to **security-critical paths** also need
   `--approve-security-critical`. These paths are the encryption engine, key management, authentication and
   session handling, security headers, settings limits, the audit policy and the dependency lock files; see
   `policy.json → security_critical_paths`. Refusals are recorded.
3. The auditor then works through these steps:
   - it requires a git checkout and clean affected files;
   - it works out the touched files from git's own reading of the diff (`git apply --numstat`, plus rename and
     copy headers), not from the proposal's stored list, so deletions (`+++ /dev/null`), unusual path prefixes,
     renames and extra files cannot slip past the security-critical gate;
   - it creates the branch `audit-fix/<finding>-<time>` and runs the test suite **before** the change;
   - it applies the diff and runs the tests **after** the change;
   - it runs a verification audit of the originating check.
4. If any test newly fails, the verifying check does not run to completion, or the check still reproduces the
   finding, the change is reverted and the branch is deleted. Only the files the patch touched are restored (other
   uncommitted work is left alone), and files the patch created are removed. The finding returns to `open` even if
   the verification audit had meanwhile recorded it as resolved, and the failure is recorded.
5. On success, the change is committed on the branch. Merging the branch is your decision. The before and after
   test results and the verification audit ID are stored with the remediation.

The interface never changes code. The auditor never applies a change without these flags, and never suppresses a
finding to improve a result.

## Internal assurance levels

| Level | Name | Awarded when (all lower levels also met) |
| --- | --- | --- |
| 0 | UNASSESSED | No audit, or the level 1 criteria are not met |
| 1 | BASIC | Not a partial run. Every required inventory, code, secret, configuration and dependency check executed. No critical finding other than one resolved by a verification test (triage does not count). |
| 2 | VERIFIED TESTING | Every required crypto and access-control test passed; the regression suite ran and passed; no critical or high finding other than one resolved by a verification test (triage does not count); every failure documented; no regression against the previous complete audit |
| 3 | COMPREHENSIVE INTERNAL | Complete audit; at least one independent tool ran; every medium-or-higher finding resolved or triaged with a justification; no accepted critical or high risk; documented claims backed by checks; every applicable framework control assessed |
| 4 | EXTERNAL | **Never computed by CIPHER.** Only an accredited independent assessor can establish it. You can record an external assessment, but CIPHER shows it as "recorded, not verified" and the computed level does not change. |

The dashboard shows each criterion, whether it is met, and the evidence it is based on.

## Framework mapping

`backend/audit/frameworks.json` maps controls (167 at the time of writing) from these frameworks:

- OWASP ASVS 5.0.0 (requirement texts quoted under CC BY-SA 4.0);
- the OWASP Top 10:2025;
- NIST CSF 2.0;
- NIST SSDF (SP 800-218);
- ISO/IEC 27001:2022 Annex A (titles only);
- NIST cryptographic guidance.

Each control has the following:

- an ID and the requirement;
- applicability, and a status computed from the latest audit;
- the evidence (the check results it is based on), the methodology and any deficiencies;
- a verification date.

The statuses are: Not assessed, Not applicable, Not implemented, Partially implemented, Implemented but
unverified, and Verified. "Verified" means only that the mapped automated checks passed in that audit. **A mapping
is not compliance**, and no report claims compliance with any framework.

## Monitoring

Monitoring is off by default. When it is enabled (in the interface or with `monitor --enable`) and CIPHER is
running, a background thread does the following:

- runs scheduled audits (every N hours, with or without the online and test-suite options);
- checks every N minutes whether security-critical files or the settings changed since the last complete audit;
- after every audit, raises notifications for incomplete audits, new critical or high findings, regressions, new
  secrets, and newly reported dependency vulnerabilities.

Notifications appear on the Monitoring page and stay in the history after they are acknowledged. **Nothing is
sent anywhere else**: CIPHER has no e-mail or webhook integration. The monitor runs only while CIPHER runs. It is
not a system service. The auditor and monitor need no AI service and work fully offline (except for the online
vulnerability data you opt into).

## Audit database and signing key

| Path (inside the data folder) | Contents | Protection |
| --- | --- | --- |
| `audit/audit.db` | SQLite, append-only records | SQLite triggers refuse UPDATE and DELETE. Each record holds the SHA-256 of the previous one (a hash chain) and an Ed25519 signature. |
| `audit-signing/audit-signing-ed25519.pem` | The audit signing key | A separate folder (mode 0700, key 0600 on POSIX), not stored with the encryption key store. It is created once with `O_EXCL` and never overwritten. |

The database has no update or delete API, so administrators cannot accidentally overwrite history. `verify-chain`
recomputes every hash, every link and every signature.

**Limitations (honest):**

- Someone with write access to the data folder can drop the triggers. Edits, insertions and deletions in the
  middle of the chain are then detected, but **removing the newest records (tail truncation) cannot be detected**
  without an external copy of the last hash. Keep the `head_hash` from `verify-chain`, or the exported JSON,
  somewhere else.
- The signing key is protected only by file permissions. It is not encrypted and not held in hardware. Anyone who
  can read it can sign forged records. On Windows, ACLs are not inspected by the auditor.
- Exports (JSON) contain the audit's records, their hashes and signatures, and the public key. `verify-export`
  checks them offline and rejects files with duplicate JSON keys (two readers could otherwise see different
  content under the same valid signature). Compare the fingerprint with one you obtained separately, otherwise a forger could simply
  include their own key.

## Packaged builds

The desktop packages include a copy of the tracked source files and `SOURCE_MANIFEST.json`, so the auditor in a
package inspects that copy. It reports whether the copy still matches the manifest written at build time. This
does **not** prove that the compiled program was built from that copy; see RELEASE_VERIFICATION.md.

The packages do not contain pytest, bandit or pip-audit. In a package, those checks show as skipped, and an
offline audit is incomplete. Use a source checkout (or the CI reports attached to each release) for complete
audits.
