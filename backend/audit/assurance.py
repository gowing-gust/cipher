"""Internal assurance levels, computed from evidence with fail-safe criteria.

  Level 0  UNASSESSED                     default; also the result when any Level 1 criterion is unmet
  Level 1  BASIC                          code, configuration, dependency and secret checks executed
  Level 2  VERIFIED TESTING               Level 1 + crypto and access tests executed and passed,
                                          regression suite passed, no unresolved critical/high finding
  Level 3  COMPREHENSIVE INTERNAL         Level 2 + complete audit, independent tool executed,
                                          every medium+ finding resolved or triaged in writing,
                                          documentation claims verified, framework controls assessed
  Level 4  EXTERNALLY ASSESSED            NEVER computed by CIPHER. An administrator can record an
                                          external assessment; it is shown as "recorded, not verified
                                          by CIPHER" and does not change the computed level.

Each criterion lists the evidence it used. A level is reached only if all of its
criteria AND all criteria of lower levels are met. Missing evidence = unmet.
Even Level 3 is a self-assessment and is not a certification of any kind.
"""

from __future__ import annotations

from typing import Any

from .model import (
    CRITICAL,
    EXECUTED,
    HIGH,
    INFO,
    LOW,
    PASS,
    S_ACCEPTED,
    S_FALSE_POSITIVE,
    S_RESOLVED,
    SATISFIED,
    UNRESOLVED,
)
from .model import UNVERIFIED as R_UNVERIFIED

LEVEL_NAMES = {0: "UNASSESSED", 1: "BASIC", 2: "VERIFIED TESTING", 3: "COMPREHENSIVE INTERNAL", 4: "EXTERNALLY ASSESSED"}
MAX_COMPUTED_LEVEL = 3  # Level 4 can never be awarded by CIPHER itself.

L1_CATEGORIES = ("inventory", "sast", "secrets", "config", "dependencies")
L2_CATEGORIES = ("crypto", "access")


def _crit(cid: str, level: int, text: str, met: bool, evidence: Any) -> dict[str, Any]:
    return {"id": cid, "level": level, "requirement": text, "met": bool(met), "evidence": evidence}


def _required_in(results: dict[str, dict[str, Any]], cats: tuple[str, ...]) -> dict[str, str]:
    return {k: r["result"] for k, r in results.items() if r["category"] in cats and r["required"]}


def compute(results: dict[str, dict[str, Any]], *, complete: bool, partial: bool, findings_state: dict[str, dict[str, Any]],
            frameworks_summary: dict[str, Any] | None = None) -> dict[str, Any]:
    unresolved = [f for f in findings_state.values() if f["status"] in UNRESOLVED]
    def ids(pred: Any) -> list[str]:
        return sorted(f["id"] for f in findings_state.values() if pred(f))

    crit: list[dict[str, Any]] = []
    l1 = _required_in(results, L1_CATEGORIES)
    l1_missing = sorted(k for k, v in l1.items() if v not in SATISFIED)
    crit.append(_crit("L1.checks_executed", 1, "Every required code, configuration, dependency and secret check executed to completion",
                      bool(l1) and not l1_missing, {"checks": l1, "not_executed": l1_missing}))
    # Fail-safe: a run restricted with --only never passes any level, whatever its subset of checks found.
    crit.append(_crit("L1.not_partial", 1, "The audit ran every registered check (not restricted to a subset)", not partial, {"partial": partial}))
    # Triage never unblocks a critical or high finding at levels 1-2: only a verifying audit (status resolved)
    # does. A genuine false positive at that severity must be fixed in the scanner rule, so that it stops
    # being reproduced (independent review finding: triage alone could raise the level).
    open_critical = ids(lambda f: f["status"] != S_RESOLVED and f.get("severity") == CRITICAL)
    crit.append(_crit("L1.no_open_critical", 1, "No critical finding other than resolved by a verification test (triage does not count)",
                      not open_critical, {"findings": open_critical}))

    l2 = _required_in(results, L2_CATEGORIES)
    l2_not_pass = sorted(k for k, v in l2.items() if v != PASS)
    crit.append(_crit("L2.crypto_access_tests", 2, "Every required cryptographic and access-control test executed and passed",
                      bool(l2) and not l2_not_pass, {"checks": l2, "not_passed": l2_not_pass}))
    reg = results.get("regression.test_suite", {}).get("result", "absent")
    crit.append(_crit("L2.regression_suite", 2, "The project regression test suite ran and passed", reg == PASS, {"regression.test_suite": reg}))
    open_high = ids(lambda f: f["status"] != S_RESOLVED and f.get("severity") in (CRITICAL, HIGH))
    crit.append(_crit("L2.no_open_high", 2, "No critical or high finding other than resolved by a verification test (triage does not count)",
                      not open_high, {"findings": open_high}))
    undocumented = sorted(k for k, r in results.items() if r["result"] == "fail" and not r.get("finding_ids") and not r.get("failure"))
    crit.append(_crit("L2.failures_documented", 2, "Every failed check produced a documented finding or failure reason", not undocumented,
                      {"undocumented_failures": undocumented}))
    regress = results.get("verify.against_previous", {}).get("evidence", {}).get("regressions", [])
    crit.append(_crit("L2.no_regressions", 2, "No check that passed in the previous complete audit fails now", not regress, {"regressions": regress}))

    req_missing = sorted(k for k, r in results.items() if r["required"] and r["result"] not in SATISFIED)
    crit.append(_crit("L3.complete", 3, "Complete audit: not partial, and every required check executed", complete and not partial and not req_missing,
                      {"partial": partial, "required_not_executed": req_missing}))
    indep = {k: r["result"] for k, r in results.items() if r["category"] == "external"}
    crit.append(_crit("L3.independent_tool", 3, "At least one independent third-party analyser executed (e.g. bandit)",
                      any(v in EXECUTED for v in indep.values()), {"external_checks": indep}))
    untriaged = ids(lambda f: f["status"] in UNRESOLVED and f.get("severity") not in (LOW, INFO))
    crit.append(_crit("L3.medium_plus_handled", 3, "Every medium-or-higher finding is resolved, or triaged with a written justification",
                      not untriaged, {"untriaged": untriaged}))
    accepted_high = ids(lambda f: f["status"] == S_ACCEPTED and f.get("severity") in (CRITICAL, HIGH))
    crit.append(_crit("L3.no_accepted_high", 3, "No critical or high finding is merely accepted as a risk", not accepted_high, {"findings": accepted_high}))
    fp_no_reason = ids(lambda f: f["status"] in (S_FALSE_POSITIVE, S_ACCEPTED) and not (f.get("triage") or {}).get("justification"))
    crit.append(_crit("L3.triage_justified", 3, "Every triage decision has a recorded justification", not fp_no_reason, {"findings": fp_no_reason}))
    docs = results.get("verify.doc_claims", {})
    doc_bad = [f for f in docs.get("finding_rules", []) if f == "DOC-UNSUPPORTED-CLAIM"]
    crit.append(_crit("L3.doc_claims", 3, "Documented security claims are backed by passing checks",
                      docs.get("result") in EXECUTED and not doc_bad and results.get("verify.marketing_terms", {}).get("result") == PASS,
                      {"verify.doc_claims": docs.get("result", "absent"), "verify.marketing_terms": results.get("verify.marketing_terms", {}).get("result", "absent")}))
    fw = frameworks_summary or {}
    not_assessed = fw.get("not_assessed_applicable", None)
    crit.append(_crit("L3.frameworks_assessed", 3, "Every applicable mapped framework control has an assessment (none 'Not assessed')",
                      not_assessed == 0, {"not_assessed_applicable": not_assessed}))

    level = 0
    for lv in (1, 2, 3):
        if all(c["met"] for c in crit if c["level"] <= lv):
            level = lv
        else:
            break
    if level > MAX_COMPUTED_LEVEL:  # explicit, not assert: must hold under python -O as well
        raise RuntimeError("internal error: computed assurance level above the self-assessment maximum")
    unverified = sorted(k for k, r in results.items() if r["result"] == R_UNVERIFIED)
    blockers = [c["id"] for c in crit if not c["met"] and c["level"] == level + 1]
    return {"level": level, "name": LEVEL_NAMES[level], "criteria": crit, "next_level_blockers": blockers,
            "unresolved_findings": len(unresolved),
            "unverified_properties": unverified,
            "statement": (f"Internal self-assessment: Level {level} ({LEVEL_NAMES[level]}). This is not a certification and not an independent "
                          "assessment. CIPHER never awards Level 4; ISO 27001, SOC 2, NIST or any other third-party certification can only "
                          "be issued by an accredited external party."
                          + (f" Properties that automated testing cannot establish and that remain UNVERIFIED: {', '.join(unverified)}." if unverified else ""))}


def external_assessments(store: Any) -> list[dict[str, Any]]:
    out = []
    for r in store.query(kind="external_assessment"):
        out.append({**r["payload"], "recorded_at": r["created_at"], "seq": r["seq"],
                    "verification": "Recorded by an administrator. CIPHER has NOT verified this assessment or its scope."})
    return out


def record_external(store: Any, *, assessor: str, scope: str, date: str, reference: str, outcome: str, actor: str) -> dict[str, Any]:
    for name, v in (("assessor", assessor), ("scope", scope), ("date", date), ("outcome", outcome)):
        if not (v or "").strip():
            raise ValueError(f"{name} is required")
    payload = {"assessor": assessor[:200], "scope": scope[:2000], "assessment_date": date[:40], "report_reference": (reference or "")[:400],
               "outcome": outcome[:2000], "actor": (actor or "administrator")[:80]}
    return store.append("external_assessment", None, None, payload)
