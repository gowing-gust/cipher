"""Framework control mapping with statuses computed from audit evidence.

Status rules (fail-safe; a mapping alone never yields compliance):
  Not applicable           control marked inapplicable, with a written reason
  Not implemented          the project declares the control is not implemented (a deficiency)
  Verified                 declared implemented AND every evidence check passed in this audit
  Partially implemented    declared partial, OR any evidence check failed (deficiencies = its findings)
  Implemented but unverified  declared implemented, but there is no evidence check, or some evidence
                           check did not execute in this audit
  Not assessed             declared partial/implemented with evidence checks of which none executed
                           and no declaration-only basis, or the audit did not include them

"Verified" means "the mapped automated checks passed", not "an auditor confirmed compliance".
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

from .model import EXECUTED, FAIL, PASS, UNRESOLVED

NOT_ASSESSED = "Not assessed"
NOT_APPLICABLE = "Not applicable"
NOT_IMPLEMENTED = "Not implemented"
PARTIAL = "Partially implemented"
UNVERIFIED = "Implemented but unverified"
VERIFIED = "Verified"
STATUSES = (NOT_ASSESSED, NOT_APPLICABLE, NOT_IMPLEMENTED, PARTIAL, UNVERIFIED, VERIFIED)


@cache
def load() -> dict[str, Any]:
    return json.loads((Path(__file__).with_name("frameworks.json")).read_text("utf-8"))


def assess(results: dict[str, dict[str, Any]], findings_state: dict[str, dict[str, Any]], audit_id: str, verified_at: str) -> dict[str, Any]:
    open_by_check: dict[str, list[str]] = {}
    for f in findings_state.values():
        if f["status"] in UNRESOLVED and f.get("check_id"):
            open_by_check.setdefault(f["check_id"], []).append(f["id"])
    rows = []
    for c in load()["controls"]:
        checks = c["checks"]
        res = {k: results.get(k, {}).get("result", "absent") for k in checks}
        deficiencies: list[str] = []
        if not c["applicable"]:
            status = NOT_APPLICABLE
        elif c["declared"] == "not_implemented":
            status, deficiencies = NOT_IMPLEMENTED, [c.get("note") or "declared not implemented"]
        elif not checks:
            status = PARTIAL if c["declared"] == "partial" else UNVERIFIED
        else:
            failed = [k for k, v in res.items() if v == FAIL]
            executed = [k for k, v in res.items() if v in EXECUTED]
            for k in failed:
                deficiencies += sorted(open_by_check.get(k, [])) or [f"{k} failed"]
            if failed or (c["declared"] == "partial" and executed):
                status = PARTIAL
            elif len(executed) == len(checks) and all(v == PASS for v in res.values()):
                status = VERIFIED
            elif executed:
                status = UNVERIFIED if c["declared"] == "implemented" else PARTIAL
            else:
                status = NOT_ASSESSED
        if c["declared"] == "partial" and status == PARTIAL and not deficiencies and c.get("note"):
            deficiencies = [c["note"]]
        methodology = "automated checks: " + ", ".join(checks) if checks else "declaration by the project (no automated evidence)"
        rows.append({"framework": c["framework"], "id": c["id"], "requirement": c["requirement"], "applicable": c["applicable"],
                     "applicability": "applicable" if c["applicable"] else f"not applicable: {c.get('na_reason')}",
                     "status": status, "evidence": {"audit_id": audit_id, "checks": res}, "methodology": methodology,
                     "deficiencies": deficiencies, "note": c.get("note"),
                     "verification_date": verified_at if status == VERIFIED else None})
    summary: dict[str, Any] = {"by_framework": {}, "not_assessed_applicable": 0, "total": len(rows)}
    for r in rows:
        fw = summary["by_framework"].setdefault(r["framework"], {s: 0 for s in STATUSES})
        fw[r["status"]] += 1
        if r["applicable"] and r["status"] == NOT_ASSESSED:
            summary["not_assessed_applicable"] += 1
    summary["disclaimer"] = ("A mapping is not compliance. 'Verified' means the mapped automated checks passed in this audit. "
                             "No framework compliance or certification is claimed.")
    return {"controls": rows, "summary": summary}
