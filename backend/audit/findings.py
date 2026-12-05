"""Finding lifecycle, derived entirely from append-only records.

Records used:
  finding_created   first time a fingerprint is observed (assigns the ID CF-0001, CF-0002, ...)
  finding_observed  the finding was reproduced by a check in an audit
  finding_event     a status change: reopened, resolved, false_positive, accepted_risk, open,
                    fix_proposed, fix_applied

Rules (enforced here, not just documented):
  * A finding is never deleted. Its history is the list of its records.
  * `resolved` is only ever written by the runner, when the check that reported
    the finding executed to completion in a later audit and did not reproduce it.
    Changing code, applying a fix or an administrator's opinion cannot resolve it.
  * `false_positive` and `accepted_risk` need a written justification (>= 20
    characters) and stay visible. They never change the severity.
  * A resolved finding that is observed again is `reopened`.
"""

from __future__ import annotations

from typing import Any

from .model import (
    S_ACCEPTED,
    S_FALSE_POSITIVE,
    S_FIX_APPLIED,
    S_FIX_PROPOSED,
    S_OPEN,
    S_REOPENED,
    S_RESOLVED,
    SEVERITY_RANK,
    UNRESOLVED,
)
from .store import AuditStore

TRIAGE_STATUSES = {S_FALSE_POSITIVE, S_ACCEPTED, S_OPEN}
MIN_JUSTIFICATION = 20


class FindingError(ValueError):
    pass


def build_state(store: AuditStore) -> dict[str, dict[str, Any]]:
    state: dict[str, dict[str, Any]] = {}
    for r in store.query():
        kind, fid, p = r["kind"], r["subject"], r["payload"]
        if kind == "finding_created":
            state[fid] = {"id": fid, "fingerprint": p["fingerprint"], "status": S_OPEN, "discovered_at": r["created_at"],
                          "discovered_in": r["audit_id"], "resolved_at": None, "resolved_in": None, "resolution": None,
                          "observations": 0, "history": [], **{k: p.get(k) for k in DETAIL_KEYS}}
            state[fid]["history"].append({"seq": r["seq"], "at": r["created_at"], "event": "created", "audit_id": r["audit_id"]})
        elif kind == "finding_observed" and fid in state:
            f = state[fid]
            f.update({k: p.get(k) for k in DETAIL_KEYS})
            f["observations"] += 1
            f["last_seen_in"], f["last_seen_at"] = r["audit_id"], r["created_at"]
        elif kind == "finding_event" and fid in state:
            f = state[fid]
            f["status"] = p["status"]
            if p["status"] == S_RESOLVED:
                f["resolved_at"], f["resolved_in"], f["resolution"] = r["created_at"], r["audit_id"], p.get("verification")
            elif p["status"] == S_REOPENED:
                f["resolved_at"] = f["resolved_in"] = f["resolution"] = None
            if p["status"] in (S_FALSE_POSITIVE, S_ACCEPTED):
                f["triage"] = {"status": p["status"], "justification": p.get("reason"), "actor": p.get("actor"), "at": r["created_at"]}
            f["history"].append({"seq": r["seq"], "at": r["created_at"], "event": p["status"], "audit_id": r["audit_id"],
                                 "reason": p.get("reason"), "actor": p.get("actor"), "verification": p.get("verification"),
                                 "reference": p.get("reference")})
    return state


DETAIL_KEYS = ("rule_id", "title", "description", "component", "severity", "impact", "remediation", "evidence", "file", "line",
               "cvss_vector", "cvss_score", "severity_basis", "reproduce", "cwe", "check_id")


def by_fingerprint(state: dict[str, dict[str, Any]]) -> dict[str, str]:
    return {f["fingerprint"]: fid for fid, f in state.items()}


def next_id(state: dict[str, dict[str, Any]]) -> str:
    return f"CF-{len(state) + 1:04d}"


def sort_key(f: dict[str, Any]) -> tuple[int, int, str]:
    return (0 if f["status"] in UNRESOLVED else 1, SEVERITY_RANK.get(f.get("severity") or "informational", 9), f["id"])


def listing(store: AuditStore, *, status: str | None = None, severity: str | None = None, unresolved_only: bool = False) -> list[dict[str, Any]]:
    out = []
    for f in build_state(store).values():
        if status and f["status"] != status:
            continue
        if severity and f.get("severity") != severity:
            continue
        if unresolved_only and f["status"] not in UNRESOLVED:
            continue
        out.append(f)
    return sorted(out, key=sort_key)


def triage(store: AuditStore, finding_id: str, status: str, justification: str, actor: str) -> dict[str, Any]:
    state = build_state(store)
    f = state.get(finding_id)
    if f is None:
        raise FindingError("Unknown finding.")
    if status not in TRIAGE_STATUSES:
        raise FindingError("Triage can set: open, false_positive or accepted_risk. 'resolved' is set only by a verifying audit.")
    if f["status"] == S_RESOLVED:
        raise FindingError("A resolved finding cannot be triaged; it reopens automatically if observed again.")
    justification = (justification or "").strip()
    if status != S_OPEN and len(justification) < MIN_JUSTIFICATION:
        raise FindingError(f"A written justification of at least {MIN_JUSTIFICATION} characters is required.")
    store.append("finding_event", None, finding_id, {"status": status, "reason": justification[:4000], "actor": (actor or "administrator")[:80]})
    return build_state(store)[finding_id]


def mark_fix(store: AuditStore, finding_id: str, status: str, reference: dict[str, Any], actor: str) -> None:
    """Used by the remediation workflow. fix_applied is NOT resolution."""
    if status not in (S_FIX_PROPOSED, S_FIX_APPLIED):
        raise FindingError("invalid fix status")
    if finding_id not in build_state(store):
        raise FindingError("Unknown finding.")
    store.append("finding_event", None, finding_id, {"status": status, "reason": reference.get("summary", ""), "actor": actor, "reference": reference})


def counts(state: dict[str, dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"total": len(state), "by_status": {}, "unresolved_by_severity": {}, "triaged_by_severity": {}}
    for f in state.values():
        out["by_status"][f["status"]] = out["by_status"].get(f["status"], 0) + 1
        sev = f.get("severity") or "informational"
        if f["status"] in UNRESOLVED:
            out["unresolved_by_severity"][sev] = out["unresolved_by_severity"].get(sev, 0) + 1
        elif f["status"] in (S_ACCEPTED, S_FALSE_POSITIVE):
            out["triaged_by_severity"][sev] = out["triaged_by_severity"].get(sev, 0) + 1
    out["unresolved"] = sum(out["unresolved_by_severity"].values())
    return out
