# CIPHER 2.2.0 — Security assessment of the auditing subsystem

This is an **internal self-assessment**. It was written by the same AI-assisted process that wrote the code. It is
not an independent audit, not a penetration test and not a certification (ISO/IEC 27001, SOC 2, NIST or any
other). Every number below comes from a recorded run; the commands to reproduce each one are given.

## How this assessment was produced

1. **Automated tests.** The full pytest suite, including the browser end-to-end tests, passed: 426 tests
   (`python -m pytest -q`). 61 of them test the auditor itself (`tests/test_audit_core.py`,
   `tests/test_audit_scanners.py`).
2. **Static analysis of the new code.** `ruff check backend --select E,F,W,B,S,UP,SIM,I` and
   `mypy backend` were clean.
3. **CIPHER audited itself.** It ran three complete audits in a fresh data folder (`/tmp/selfaudit3`) with
   `python -m backend.audit run --online --tests`. The last one, `A-20261205-cf056f3b`, is the basis for the
   numbers below. A further self-audit runs in CI on every push and blocks the build if the audit is incomplete
   or has an unresolved critical or high finding.
4. **A separate reviewer.** A separate AI agent, with no access to the author's reasoning, reviewed the
   auditing subsystem adversarially. It was **the same model family** as the author (the intended
   different-vendor model was unavailable), so it is **not independent** in any meaningful sense. Its findings
   (C1–C7) and the fixes are listed below.
5. **The packaged build.** A real PyInstaller build ran an offline audit inside the package through its API
   (`packaging/smoke_test.py`), and the browser suite ran against the packaged executable (38 passed).

## Result of the final self-audit (A-20261205-cf056f3b)

| Item | Value |
| --- | --- |
| Complete / partial | complete, not partial |
| Files inspected | 292 (16 excluded directories, each with a recorded reason in `policy.json`) |
| Checks | 52: 44 pass, 5 fail, 3 unverified, 0 not run |
| Internal assurance level | **Level 1 (BASIC)**. Level 2 is blocked by `L2.crypto_access_tests` (two failing checks, below). |
| Findings (all, history kept) | 79: 5 open low/medium, 26 open informational, 39 false positive, 6 accepted risk, 3 resolved |
| Regression suite inside the audit | 388 passed (end-to-end browser tests excluded there; they run separately) |
| pip-audit / OSV | 19 packages, 0 known vulnerabilities (an empty result does not prove there are none) |
| Audit record chain | valid (390+ signed records) |
| Framework mapping | 167 mapped controls; 5 applicable controls not assessed. A mapping is not compliance. |

The 5 failing checks and their open findings:

| Check | Finding | Severity | What it means |
| --- | --- | --- | --- |
| `crypto.kdf_parameters` | CF-0021 | medium | Security settings accept Argon2id parameters below the OWASP minimum (the default, 64 MiB / 3 passes, is above it). |
| `crypto.kdf_parameters` | CF-0022 | low | Settings accept PBKDF2 iteration counts below 600 000 (the default is 600 000). |
| `access.live_headers` | CF-0024 | low | The 401/403 responses lack the Content-Security-Policy header that other responses carry. |
| `deps.lock` | CF-0025 | low | `requirements.lock` pins versions but has no integrity hashes. |
| `verify.doc_claims` | CF-0076 | medium | The documented Argon2id claim is tied to `crypto.kdf_parameters`, which fails (because of CF-0021). |
| `external.bandit` | — | — | bandit still reports its findings; all were triaged individually (see below). Triage never changes a check result to pass. |

The fixes for CF-0021, CF-0022, CF-0024 and CF-0025 change **security-critical files** (settings limits, security
headers, the dependency lock). Under the rules of this project they need the owner's explicit approval, so they
were **not applied**.

**Triage.** 45 bandit findings were triaged by hand, each with its own written justification (for example, B105
"hard-coded password" on the result label `PASS = "pass"`, or B603 on subprocess calls with fixed argument
lists). 6 B607 findings (tools found through PATH) were accepted as a risk, with reasons. The triage decisions are
stored permanently in the signed history. **Triage does not unblock a critical or high finding** for Level 1 or 2.

## IMPLEMENTED AND VERIFIED

Each item was demonstrated by a test that passed or by the recorded self-audit:

- Every tracked file is inventoried with its hash. Exclusions are listed with reasons, and the report states what
  was inspected (`inventory.files`, `test_real_tree_audit_inspects_every_tracked_file`).
- The built-in SAST and secret scanners find planted vulnerabilities and report nothing on clean code
  (`test_sast_and_secret_scanner_find_planted_vulnerabilities`, `test_clean_code_produces_no_findings`).
- Secret values are masked in all evidence, including SAST and bandit code excerpts (reviewer C1;
  `test_secret_on_a_line_flagged_by_another_rule_is_masked_everywhere`). The final export contains no
  unmasked key-shaped strings (checked by pattern search of `audit5.json`).
- The cryptographic tests run against the real engine: known-answer tests, round trips, tampering with every byte
  of a container (1 347 positions plus 106 for the password container), truncation, wrong secrets, 433 malformed
  inputs (seeded, reproducible), downgrade refusal, nonce and salt uniqueness, and v1 fixtures.
- Missing evidence is never a pass; partial and incomplete audits never pass a level; Level 4 is never computed
  (`test_missing_evidence_is_never_a_pass`, `test_partial_audit_never_passes_any_level`,
  `test_unresolved_critical_blocks_and_level_4_is_never_awarded`).
- Triage cannot unblock critical or high findings (reviewer C2; `test_triage_never_unblocks_a_critical_or_high_finding`).
- The audit history is append-only, hash-chained and signed with a separate Ed25519 key. Modifying, deleting or
  reordering records is detected (`test_store_detects_tampering`, `test_store_has_no_update_or_delete_api`).
- Exports are signed and verified offline. Tampering, a wrong signer and duplicate JSON keys are rejected
  (reviewer C6; `test_export_is_signed_and_tampering_is_detected`, `test_export_with_duplicate_keys_is_rejected`).
- Remediation needs `--approve`, plus `--approve-security-critical` for security-critical files. The touched
  files are derived from git's reading of the patch, so deletions, odd prefixes, renames and hidden extra files
  are caught (reviewer C3; `test_diff_header_tricks_cannot_bypass_the_security_critical_gate`, 4 cases).
- A fix is resolved only by a verifying audit in which the originating check ran. Otherwise it is reverted (only
  the patched files), and the finding is reopened (reviewer C4, C5;
  `test_fix_is_reverted_and_reopened_when_the_verifying_check_does_not_run`, `test_remediation_gate_and_verified_fix`).
- Network use is opt-in per audit, HTTPS only, limited to two hosts, and refuses redirects (reviewer C7;
  `test_network_client_is_disabled_unless_explicitly_enabled`). Offline audits are reported as incomplete
  instead of passing (`test_cli_offline_audit_is_incomplete_and_exit_code_signals_it`).
- The audit works without any AI component. It is plain Python plus optional third-party tools.
- The comparison with the previous audit reports regressions and lost coverage (`test_comparison_with_previous_audit_ignores_same_phase_checks`).
- The PDF report is a valid PDF, and the packaged build runs the auditor against its own bundled source copy.

## IMPLEMENTED BUT NOT VERIFIED

- **Severity ratings.** These are the rule defaults or CVSS 3.1 base scores (CVSS is tested against reference
  vectors). They are not a contextual risk analysis by a qualified person.
- **Framework mapping.** The 167 mapped controls (OWASP ASVS 5.0.0, Top 10:2025, NIST CSF 2.0, SSDF, ISO/IEC
  27001 Annex A) were written by the same process that wrote the code. Nobody qualified has checked that the
  mapping is correct. "Verified" only means the mapped automated checks passed.
- **Windows file permissions.** On Windows, the auditor does not inspect ACLs on the data folder or signing key.
- **Signing key protection.** The audit signing key is protected only by file permissions. Its separation from
  application credentials is tested, but a same-user attacker can read it.
- **The JavaScript HTML-sink review.** 18 files are listed for manual review (informational). They have not all
  been reviewed by hand.
- **pip-audit and OSV.** These were run and found nothing; their databases may be incomplete.

## NOT IMPLEMENTED

- **Constant-time behaviour, erasure of secrets from memory, and the quality of the OS random generator.** These
  are always reported as `unverified`. Automated tests cannot establish them.
- **Coverage-guided fuzzing.** The fuzz test is seeded mutation with a fixed budget.
- **Secret scanning of files that contain a NUL byte.** These are treated as binary and skipped (they are still
  inventoried).
- **Hash-pinned dependencies (CF-0025) and the stricter KDF and header settings (CF-0021, CF-0022, CF-0024).**
  These await the owner's approval.
- **Level 4 and any external certification.** These are not computed and never claimed.

## Defects found during this work, all fixed and covered by tests

From the separate reviewer:

| ID | Defect | Fix |
| --- | --- | --- |
| C1 (critical) | A secret on a line that SAST or bandit flagged was stored unmasked in the code excerpt. | All excerpts pass through `secrets_scan.redact`. Fingerprints no longer contain values. |
| C2 (high) | Marking a critical or high finding as a false positive unblocked Level 1 or 2. | Only `resolved` counts for those criteria. |
| C3 (high) | The security-critical gate read only `+++ b/` lines, so `+++ /dev/null`, other prefixes and renames bypassed it. | Files come from `git apply --numstat` plus the rename and copy headers, and are re-derived when applying. |
| C4 (medium) | A verification audit in which the originating check errored counted as "fixed". | The check must have executed; otherwise the change is reverted. |
| C5 (medium) | After a revert, a finding could stay `resolved`. | Every revert reopens the finding. |
| C6 (medium) | Duplicate JSON keys in an export could show different content under a valid signature. | Strict parsing rejects duplicates; malformed exports are reported as invalid instead of crashing. |
| C7 (low) | Smaller issues: the network flag was hard-coded at call sites; no redirect refusal; inaccurate docstring; audit modules missing from the security-critical list; three interface status filters. | All fixed. |

From CIPHER's own self-audits and the packaged build:

- bandit scanned generated build output (1 263 spurious findings). It now scans only inventoried files.
- The command line created its data folder with mode 0755. It is now private (0700).
- Three `assert` statements guarded runtime conditions and would vanish under `python -O`. They are now explicit
  checks.
- In packaged builds, the auditor read the engine's source from the import location and started itself as a
  Python interpreter. Both are fixed.
- The comparison with the previous audit reported its own sibling checks as "coverage lost" (3 spurious low
  findings). These were resolved by the next audit after the fix.

## What requires an independent professional assessment

- A cryptographic design and implementation review of the engine, the file format and key management, by a
  qualified cryptographer.
- A penetration test of the local API and the desktop packages on real consumer systems.
- Side-channel and memory-handling analysis (constant time, secret erasure).
- Review of the framework mapping and of the severity ratings by a qualified assessor.
- Supply-chain review (dependencies, the build pipeline, unsigned packages).
- Any ISO/IEC 27001, SOC 2 or NIST attestation. Only an accredited external party can provide these; see
  [EXTERNAL_CERTIFICATION_PREP.md](EXTERNAL_CERTIFICATION_PREP.md).

## Reproduce

```
python -m backend.audit --data-dir /tmp/cipher-audit run --online --tests --json audit.json --pdf audit.pdf
python -m backend.audit --data-dir /tmp/cipher-audit verify-chain
python -m backend.audit verify-export audit.json --fingerprint <fingerprint printed by verify-chain>
```

Without `--online`, the dependency vulnerability checks do not run, and the audit is reported as incomplete. This
is intended.
