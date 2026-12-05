"""Runs an audit and records it in the tamper-evident store.

Sequence:
  1. `audit_started` is written immediately (so an interrupted audit stays visible as incomplete).
  2. Every registered check runs. An exception becomes result `error` (never `pass`).
  3. Verification checks run last and examine the other results.
  4. In ONE transaction: `check_result` per check, finding records, finding resolutions
     (only for findings whose originating check executed and did not reproduce them),
     and `audit_completed` with completeness, framework statuses and the assurance level.
"""

from __future__ import annotations

import platform
import shutil
import sys
import traceback
import uuid
from typing import Any

from .. import __version__
from . import (
    access_audit,
    assurance,
    code_audit,
    config_audit,
    crypto_audit,
    dependencies,
    external_tools,
    findings,
    frameworks,
    regression,
    verification,
)
from .env import AuditEnv
from .model import (
    ERROR,
    EXECUTED,
    S_REOPENED,
    S_RESOLVED,
    SATISFIED,
    UNRESOLVED,
    CheckResult,
    CheckSpec,
    Outcome,
    Stopwatch,
    utc_now,
)
from .store import AuditStore

MAIN_CHECKS: list[CheckSpec] = [*code_audit.CHECKS, *config_audit.CHECKS, *crypto_audit.CHECKS, *access_audit.CHECKS,
                                *dependencies.CHECKS, *external_tools.CHECKS, *regression.CHECKS]
POST_CHECKS: list[CheckSpec] = list(verification.CHECKS)
ALL_CHECKS = MAIN_CHECKS + POST_CHECKS
_ids = [c.check_id for c in ALL_CHECKS]
if len(_ids) != len(set(_ids)):  # explicit (not assert): must hold even under python -O
    raise RuntimeError("duplicate check ids: " + ", ".join(sorted({i for i in _ids if _ids.count(i) > 1})))


def registry() -> list[dict[str, Any]]:
    return [{"check_id": c.check_id, "title": c.title, "category": c.category, "component": c.component, "methodology": c.methodology,
             "required": c.required} for c in ALL_CHECKS]


def reproduce_command(check_id: str, hint: str) -> str:
    """The exact command that re-runs the originating check (plus any detail the check gave, e.g. a seed or file)."""
    flags = " --online" if check_id in ONLINE_CHECKS else ""
    flags += " --tests" if check_id == "regression.test_suite" else ""
    extra = hint.split("  ", 1)[1].strip() if "  " in hint else ""
    return f"python -m backend.audit run --only {check_id}{flags}" + (f"  {extra}" if extra else "")


ONLINE_CHECKS = frozenset({"deps.vulnerabilities", "deps.outdated", "external.pip_audit"})


def _selected(spec: CheckSpec, only: list[str] | None) -> bool:
    return not only or any(spec.check_id == o or spec.check_id.startswith(o.rstrip(".") + ".") or spec.category == o for o in only)


def run_check(spec: CheckSpec, env: AuditEnv) -> CheckResult:
    sw = Stopwatch()
    try:
        out = spec.fn(env)
        if not isinstance(out, Outcome):
            raise TypeError("check did not return an Outcome")
    except Exception as e:  # noqa: BLE001 - any failure of a check is recorded as an error, never as a pass
        tb = traceback.extract_tb(e.__traceback__)
        where = f"{tb[-1].filename.rsplit('/', 1)[-1]}:{tb[-1].lineno}" if tb else ""
        out = Outcome(ERROR, {"exception": type(e).__name__, "where": where}, failure=f"{type(e).__name__} at {where}")
    return CheckResult(check_id=spec.check_id, title=spec.title, category=spec.category, component=spec.component,
                       methodology=spec.methodology, result=out.result, started_at=sw.started_at, finished_at=utc_now(),
                       duration_ms=sw.elapsed_ms(), evidence=out.evidence, failure=out.failure, findings=out.findings,
                       required=spec.required, versions={"cipher": __version__})


def _previous_complete(store: AuditStore) -> tuple[str | None, dict[str, str] | None]:
    for r in store.query(kind="audit_completed", newest_first=True, limit=50):
        if r["payload"].get("complete") and not r["payload"].get("partial"):
            return r["audit_id"], {k: v["result"] for k, v in r["payload"]["results"].items()}
    return None, None


def run_audit(store: AuditStore, env: AuditEnv, *, actor: str = "administrator", progress: Any = None) -> dict[str, Any]:
    audit_id = f"A-{utc_now()[:10].replace('-', '')}-{uuid.uuid4().hex[:8]}"
    opts = env.options
    selected_main = [c for c in MAIN_CHECKS if _selected(c, opts.only)]
    partial = bool(opts.only)
    inv = env.inventory
    store.append("audit_started", audit_id, None, {
        "version": __version__, "revision": inv.git.get("revision"), "dirty_worktree": inv.git.get("dirty"), "trigger": opts.trigger,
        "actor": actor[:80], "options": {"online": opts.online, "advisory_file": bool(opts.advisory_file), "external_tools": opts.external_tools,
                                         "run_test_suite": opts.run_test_suite, "only": opts.only, "seed": opts.seed},
        "planned_checks": [c.check_id for c in selected_main] + [c.check_id for c in POST_CHECKS],
        "platform": {"system": platform.system(), "python": sys.version.split()[0], "frozen": bool(getattr(sys, "frozen", False))},
        "source_root": str(env.root)})
    prev_id, prev = _previous_complete(store)
    env.cache["previous_audit_id"], env.cache["previous_results"] = prev_id, prev
    results: dict[str, CheckResult] = {}
    try:
        for i, spec in enumerate(selected_main + POST_CHECKS):
            if progress:
                progress(i, len(selected_main) + len(POST_CHECKS), spec.check_id)
            env.cache["results"] = results
            results[spec.check_id] = run_check(spec, env)
    finally:
        env.cleanup()
        shutil.rmtree(env.workdir, ignore_errors=True)
    return _record(store, env, audit_id, results, partial, actor)


def _record(store: AuditStore, env: AuditEnv, audit_id: str, results: dict[str, CheckResult], partial: bool, actor: str) -> dict[str, Any]:
    finished = utc_now()
    with store.transaction():
        state = findings.build_state(store)
        fp_index = findings.by_fingerprint(state)
        observed: set[str] = set()
        result_rows: dict[str, dict[str, Any]] = {}
        for cid, r in results.items():
            ids = []
            for d in r.findings:
                fp = d.fingerprint()
                fid = fp_index.get(fp)
                detail = {**d.to_dict(), "check_id": cid, "reproduce": reproduce_command(cid, d.reproduce)}
                if fid is None:
                    fid = findings.next_id(state)
                    store.append("finding_created", audit_id, fid, detail)
                    state[fid] = {"id": fid, "status": "open", "fingerprint": fp}
                    fp_index[fp] = fid
                elif state[fid]["status"] == S_RESOLVED:
                    store.append("finding_event", audit_id, fid, {"status": S_REOPENED, "actor": "auditor",
                                                                   "reason": f"Observed again by {cid} in audit {audit_id} after being resolved."})
                store.append("finding_observed", audit_id, fid, detail)
                observed.add(fid)
                ids.append(fid)
            row = r.to_dict()
            row.pop("findings")
            row["finding_ids"] = ids
            row["finding_rules"] = sorted({d.rule_id for d in r.findings})
            result_rows[cid] = row
            store.append("check_result", audit_id, cid, row)
        # Resolution by verification: only if the originating check executed completely in this audit.
        resolved_now = []
        for fid, f in findings.build_state(store).items():
            chk = f.get("check_id")
            if fid in observed or f["status"] == S_RESOLVED or chk not in results:
                continue
            if results[chk].result in EXECUTED:
                store.append("finding_event", audit_id, fid, {
                    "status": S_RESOLVED, "actor": "auditor",
                    "reason": f"Not reproduced: {chk} executed to completion ({results[chk].result}) in audit {audit_id}.",
                    "verification": {"audit_id": audit_id, "check_id": chk, "check_result": results[chk].result, "previous_status": f["status"]}})
                resolved_now.append(fid)
        state = findings.build_state(store)
        required_missing = sorted(k for k, r in results.items() if r.required and r.result not in SATISFIED)
        complete = not partial and not required_missing
        fw = frameworks.assess(result_rows, state, audit_id, finished)
        level = assurance.compute(result_rows, complete=complete, partial=partial, findings_state=state, frameworks_summary=fw["summary"])
        tally: dict[str, int] = {}
        for r in results.values():
            tally[r.result] = tally.get(r.result, 0) + 1
        payload = {
            "finished_at": finished, "partial": partial, "complete": complete, "required_not_executed": required_missing,
            "result_counts": tally, "checks_total": len(results),
            "results": {k: {"result": v["result"], "category": v["category"], "required": v["required"], "title": v["title"],
                            "finding_ids": v["finding_ids"], "failure": v["failure"], "methodology": v["methodology"],
                            "component": v["component"], "duration_ms": v["duration_ms"]} for k, v in result_rows.items()},
            "findings": {"observed": sorted(observed), "resolved_by_this_audit": resolved_now, "counts": findings.counts(state)},
            "assurance": level, "frameworks": fw,
            "inventory": {"files": len(env.inventory.files), "excluded": len(env.inventory.excluded), "git": env.inventory.git,
                          "tree_digest": _tree_digest(env)},
            "fail_safe": "Missing evidence is never a pass. A passing scan or a successful build is not proof of security.",
            "actor": actor[:80],
        }
        store.append("audit_completed", audit_id, None, payload)
    return {"audit_id": audit_id, **payload}


def _tree_digest(env: AuditEnv) -> str:
    import hashlib
    h = hashlib.sha256()
    for f in sorted(env.inventory.files, key=lambda x: x.path):
        h.update(f"{f.path}\0{f.sha256}\n".encode())
    return h.hexdigest()


def incomplete_audits(store: AuditStore) -> list[dict[str, Any]]:
    done = {r["audit_id"] for r in store.query(kind="audit_completed")}
    return [{"audit_id": r["audit_id"], "started_at": r["created_at"], "status": "interrupted (no completion record)"}
            for r in store.query(kind="audit_started") if r["audit_id"] not in done]


def latest(store: AuditStore) -> dict[str, Any] | None:
    rows = store.query(kind="audit_completed", newest_first=True, limit=1)
    return {"audit_id": rows[0]["audit_id"], "recorded_at": rows[0]["created_at"], **rows[0]["payload"]} if rows else None


def unresolved(store: AuditStore) -> list[dict[str, Any]]:
    return [f for f in findings.listing(store) if f["status"] in UNRESOLVED]
