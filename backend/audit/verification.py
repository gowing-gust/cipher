"""Independent-verification checks. They run after every other check and examine the audit itself.

  verify.doc_claims        each documented security claim is backed by a check that passed in THIS audit
  verify.marketing_terms   documentation and UI do not use prohibited marketing language
  verify.against_previous  regressions, lost coverage and fixed checks compared with the previous complete audit
  verify.coverage          required checks that did not execute; inventory files no scanner inspected

These are still automated self-checks written by the same author as the
application; they cannot establish independent security (see SELF_ASSESSMENT_NOTICE).
"""

from __future__ import annotations

import re
from typing import Any

from .env import AuditEnv
from .model import (
    EXECUTED,
    FAIL,
    HIGH,
    INFO,
    LOW,
    M_CROSSCHECK,
    M_DOCS,
    MEDIUM,
    NOT_RUN,
    PASS,
    SATISFIED,
    CheckSpec,
    FindingDraft,
    Outcome,
)

NEGATIONS = re.compile(r"(?i)\b(not|never|no|nor|isn't|is not|without|cannot|does not|doesn't|neither|claims?|avoid|prohibit\w*|forbid\w*|must not)\b")
DOC_TYPES = {"markdown", "html", "javascript", "text"}


def _results(env: AuditEnv) -> dict[str, Any]:
    return env.cache.get("results", {})


def check_doc_claims(env: AuditEnv) -> Outcome:
    results = _results(env)
    rows, findings = [], []
    for claim in env.policy.get("documentation_claims", []):
        doc, pattern, req = claim["doc"], claim["pattern"], claim["requires_check"]
        present = env.exists(doc) and pattern.lower() in env.read(doc).lower()
        r = results.get(req)
        status = r.result if r else "not_registered"
        rows.append({"doc": doc, "claim_pattern": pattern, "present_in_doc": present, "backing_check": req, "check_result": status})
        if present and status != PASS:
            findings.append(FindingDraft(
                rule_id="DOC-UNSUPPORTED-CLAIM", title=f"Documented claim '{pattern}' is not backed by a passing check", component="documentation",
                severity=MEDIUM if status == FAIL else LOW, file=doc,
                description=f"{doc} mentions '{pattern}', but its backing check {req} is '{status}' in this audit.",
                impact="Users may rely on a property that was not demonstrated.", remediation="Fix the failing check or correct the documentation.",
                evidence=rows[-1], fingerprint_material=f"{pattern}:{req}"))
        if not present:
            findings.append(FindingDraft(
                rule_id="DOC-CLAIM-MISSING", title=f"Expected statement '{pattern}' not found in {doc}", component="documentation", severity=INFO,
                file=doc, description="The audit policy expects this statement; the documents and the policy have drifted apart.",
                impact="Audit policy and documentation disagree.", remediation="Update the policy or the document.", evidence=rows[-1],
                fingerprint_material=f"missing:{pattern}"))
    return Outcome(PASS, {"claims": rows}, findings)


def check_marketing_terms(env: AuditEnv) -> Outcome:
    terms = [t.lower() for t in env.policy.get("forbidden_marketing_terms", [])]
    hits, inspected = [], []
    for entry in env.inventory.files:
        if not entry.text or entry.type not in DOC_TYPES or entry.path.startswith(("tests/", "backend/audit/")):
            continue
        inspected.append(entry.path)
        for no, line in enumerate(entry.read_text(env.root).splitlines(), start=1):
            low = line.lower()
            for t in terms:
                i = low.find(t)
                if i < 0:
                    continue
                # Disclaimers such as "is NOT certified" or "never claims to be unbreakable" are what we want to see.
                window = line[max(0, i - 80):i]
                quoted = i > 0 and line[i - 1] in "\"'“`"
                if NEGATIONS.search(window) or quoted or re.search(r"(?i)\bun" + re.escape(t), low):
                    continue  # a disclaimer, or the word quoted as a word ("certified")
                hits.append({"file": entry.path, "line": no, "term": t, "text": line.strip()[:200]})
    findings = [FindingDraft(rule_id="DOC-MARKETING-CLAIM", title=f"Prohibited claim '{h['term']}'", component="documentation", severity=MEDIUM,
                             file=h["file"], line=h["line"], description=h["text"], impact="Overstates the security that has been demonstrated.",
                             remediation="Remove the claim or state the limitation precisely.", evidence=h,
                             fingerprint_material=f"{h['term']}:{h['text']}") for h in hits]
    return Outcome(PASS, {"inspected": inspected, "terms": terms, "hits": hits,
                          "method": "case-insensitive substring match; matches preceded by a negation within 80 characters, or quoted as a word, are treated as disclaimers or mentions"},
                   findings)


def check_against_previous(env: AuditEnv) -> Outcome:
    prev: dict[str, str] | None = env.cache.get("previous_results")
    if prev is None:
        return Outcome(NOT_RUN, {"reason": "No previous complete audit to compare with (first audit)."}, failure="no baseline")
    # The verify.* checks run in the same final phase as this one, so their current results are not available
    # yet; exclude them from BOTH sides (comparing only one side reported them as "coverage lost").
    prev = {k: v for k, v in prev.items() if not k.startswith("verify.")}
    cur = {k: r.result for k, r in _results(env).items() if not k.startswith("verify.")}
    regressions = sorted(k for k, v in prev.items() if v == PASS and cur.get(k) == FAIL)
    lost = sorted(k for k, v in prev.items() if v in EXECUTED and cur.get(k) not in EXECUTED)
    fixed = sorted(k for k, v in prev.items() if v == FAIL and cur.get(k) == PASS)
    new = sorted(set(cur) - set(prev))
    ev = {"baseline_audit": env.cache.get("previous_audit_id"), "regressions": regressions, "coverage_lost": lost,
          "now_passing": fixed, "new_checks": new, "changes": {k: {"before": prev.get(k), "now": cur.get(k)} for k in sorted(set(prev) | set(cur)) if prev.get(k) != cur.get(k)}}
    findings = [FindingDraft(rule_id="VER-REGRESSION", title=f"Regression: {k} passed previously and now fails", component="audit", severity=HIGH,
                             description=f"{k} passed in audit {ev['baseline_audit']} and fails now.", impact="A previously demonstrated property no longer holds.",
                             remediation="Investigate the change that caused the regression.", evidence={"check": k},
                             severity_basis="high: regressions block release (fail-safe rule)", fingerprint_material=k) for k in regressions]
    findings += [FindingDraft(rule_id="VER-COVERAGE-LOST", title=f"Coverage lost: {k} no longer executes", component="audit", severity=LOW,
                              description=f"{k} executed in the baseline but is '{cur.get(k, 'absent')}' now.", impact="Less evidence than before.",
                              remediation="Restore the tool, data source or option the check needs.", evidence={"check": k, "now": cur.get(k)},
                              fingerprint_material=k) for k in lost]
    return Outcome(PASS, ev, findings)


def check_coverage(env: AuditEnv) -> Outcome:
    results = _results(env)
    required_missing = sorted(k for k, r in results.items() if r.required and r.result not in SATISFIED and not k.startswith("verify."))
    optional_missing = sorted(f"{k}: {r.result}" for k, r in results.items() if not r.required and r.result not in EXECUTED)
    inspected: set[str] = set()
    for key in ("sast.code", "secrets.scan"):
        r = results.get(key)
        if r and r.result in EXECUTED:
            inspected |= set(r.evidence.get("inspected_files", []))
    inv = env.inventory
    hashed_only = [{"path": f.path, "reason": f.note or f"type '{f.type}' has no content rules"} for f in inv.files if f.path not in inspected]
    ev = {"required_not_executed": required_missing, "optional_not_executed": optional_missing,
          "files_total": len(inv.files), "files_content_inspected": len(inspected), "files_hashed_only": hashed_only,
          "excluded": inv.excluded}
    findings = [FindingDraft(rule_id="VER-REQUIRED-NOT-EXECUTED", title=f"Required check did not execute: {k}", component="audit", severity=MEDIUM,
                             description=f"{k} ended '{results[k].result}': {results[k].failure or results[k].evidence.get('reason', '')}"[:300],
                             impact="Missing evidence. The audit is incomplete and cannot support an assurance level that needs this check.",
                             remediation="Provide the missing input (tool, data source) and re-run.", evidence={"check": k, "result": results[k].result},
                             severity_basis="medium: missing evidence is never treated as a pass", fingerprint_material=k) for k in required_missing]
    return Outcome(PASS, ev, findings)


CHECKS = [
    CheckSpec("verify.doc_claims", "Documented security claims backed by passing checks", "verification", "documentation", M_DOCS, check_doc_claims),
    CheckSpec("verify.marketing_terms", "No prohibited marketing claims in docs or UI", "verification", "documentation", M_DOCS, check_marketing_terms),
    CheckSpec("verify.against_previous", "Comparison with the previous complete audit", "verification", "audit", M_CROSSCHECK, check_against_previous, required=False),
    CheckSpec("verify.coverage", "Coverage: skipped checks and uninspected files", "verification", "audit", M_CROSSCHECK, check_coverage),
]
