"""Facade used by the API and the CLI. One audit at a time; audits run in a background thread.

The audit subsystem is independent of the encryption engine's state: it works
with the key store locked, never reads key material, and does not depend on any
AI component or network service.
"""

from __future__ import annotations

import contextlib
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import SELF_ASSESSMENT_NOTICE, assurance, findings, monitor, runner
from .env import AuditOptions, make_env
from .inventory import load_policy, source_root
from .model import utc_now
from .store import AuditStore


class AuditBusy(RuntimeError):
    pass


def audit_paths(data_dir: Path) -> tuple[Path, Path]:
    """The audit database and the audit signing key live in separate folders, apart from the key store."""
    return data_dir / "audit", data_dir / "audit-signing"


class AuditService:
    def __init__(self, data_dir: Path, *, config: Any = None, settings_fn: Any = None, root: Path | None = None):
        self.data_dir = data_dir
        a, s = audit_paths(data_dir)
        self.store = AuditStore(a, s)
        self.config = config
        self.settings_fn = settings_fn or (lambda: None)
        self.root = root or source_root()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.progress: dict[str, Any] = {"running": False}
        self.scheduler = monitor.Scheduler(self)

    # ---- running ------------------------------------------------------------------- #
    def start_audit(self, *, online: bool = False, run_test_suite: bool = False, external_tools: bool = True,
                    advisory_file: Path | None = None, only: list[str] | None = None, trigger: str = "manual",
                    actor: str = "administrator") -> dict[str, Any]:
        if not self._lock.acquire(blocking=False):
            raise AuditBusy("An audit is already running.")
        opts = AuditOptions(online=online, run_test_suite=run_test_suite, external_tools=external_tools, advisory_file=advisory_file,
                            only=only, trigger=trigger)
        self.progress = {"running": True, "started_at": utc_now(), "trigger": trigger, "done": 0, "total": None, "current": None}

        def work() -> None:
            try:
                env = make_env(config=self.config, data_dir=self.data_dir, settings=self.settings_fn(), options=opts, root=self.root)
                res = runner.run_audit(self.store, env, actor=actor, progress=self._on_progress)
                monitor.after_audit(self.store, res)
                self.progress = {"running": False, "last_audit_id": res["audit_id"], "finished_at": utc_now()}
            except Exception as e:  # noqa: BLE001 - recorded; the audit_started record without completion stays visible
                self.progress = {"running": False, "error": type(e).__name__, "finished_at": utc_now()}
                with contextlib.suppress(Exception):  # the store itself may be unavailable
                    monitor.notify(self.store, "high", "Audit failed to complete", f"{type(e).__name__}", "audit")
            finally:
                self._lock.release()

        self._thread = threading.Thread(target=work, name="cipher-audit", daemon=True)
        self._thread.start()
        return self.progress

    def _on_progress(self, i: int, total: int, check_id: str) -> None:
        self.progress.update({"done": i, "total": total, "current": check_id})

    def wait(self, timeout: float | None = None) -> None:
        if self._thread:
            self._thread.join(timeout)

    def scheduled_audit_due(self, cfg: dict[str, Any]) -> bool:
        if self.progress.get("running"):
            return False
        last = self.store.query(kind="audit_started", newest_first=True, limit=1)
        if not last:
            return True
        started = datetime.fromisoformat(last[0]["created_at"].replace("Z", "+00:00"))
        return datetime.now(UTC) - started >= timedelta(hours=cfg["interval_hours"])

    def drift_check(self) -> dict[str, Any]:
        return monitor.check_drift_and_notify(self.store, self.root, load_policy(), self.data_dir / "settings.json")

    # ---- reading ------------------------------------------------------------------- #
    def overview(self) -> dict[str, Any]:
        """Dashboard data. Every number is taken from a stored record (audit id given), never computed from defaults."""
        latest = runner.latest(self.store)
        state = findings.build_state(self.store)
        counts = findings.counts(state)
        last_crypto = None
        for r in self.store.query(kind="audit_completed", newest_first=True, limit=200):
            res = r["payload"]["results"]
            crypto = {k: v["result"] for k, v in res.items() if v["category"] == "crypto"}
            if crypto and any(v in ("pass", "fail") for v in crypto.values()):
                last_crypto = {"audit_id": r["audit_id"], "at": r["created_at"], "results": crypto}
                break
        history = [{"audit_id": r["audit_id"], "at": r["created_at"], "complete": r["payload"]["complete"], "partial": r["payload"]["partial"],
                    "level": r["payload"]["assurance"]["level"], "result_counts": r["payload"]["result_counts"],
                    "unresolved": r["payload"]["findings"]["counts"]["unresolved"],
                    "trigger": next((s["payload"]["trigger"] for s in self.store.query(kind="audit_started", audit_id=r["audit_id"])), None)}
                   for r in self.store.query(kind="audit_completed", newest_first=True, limit=30)]
        ov: dict[str, Any] = {
            "status": "unassessed" if latest is None else ("complete" if latest["complete"] else "incomplete"),
            "latest": None, "last_crypto_audit": last_crypto, "findings": counts, "history": history,
            "incomplete_audits": runner.incomplete_audits(self.store), "running": self.progress,
            "external_assessments": assurance.external_assessments(self.store),
            "notifications": monitor.notifications(self.store, limit=20), "monitor": monitor.get_config(self.store),
            "chain": None, "remediation": self._remediation_progress(state),
            "notice": SELF_ASSESSMENT_NOTICE,
        }
        if latest:
            res = latest["results"]

            def area(cat: str | tuple[str, ...]) -> dict[str, Any]:
                cats = (cat,) if isinstance(cat, str) else cat
                rows = {k: v["result"] for k, v in res.items() if v["category"] in cats}
                return {"results": rows, "audit_id": latest["audit_id"], "passed": sum(v == "pass" for v in rows.values()),
                        "failed": sum(v == "fail" for v in rows.values()),
                        "not_executed": sorted(k for k, v in rows.items() if v not in ("pass", "fail"))}
            ov["latest"] = {"audit_id": latest["audit_id"], "at": latest["recorded_at"], "complete": latest["complete"],
                            "partial": latest["partial"], "result_counts": latest["result_counts"],
                            "required_not_executed": latest["required_not_executed"], "assurance": latest["assurance"],
                            "frameworks": latest["frameworks"]["summary"],
                            "areas": {"dependencies": area("dependencies"), "authentication": area("access"),
                                      "encryption": area("crypto"), "configuration": area("config"),
                                      "code": area(("sast", "secrets", "inventory")), "independent_tools": area("external"),
                                      "regression": area("regression"), "verification": area("verification")}}
        return ov

    @staticmethod
    def _remediation_progress(state: dict[str, dict[str, Any]]) -> dict[str, Any]:
        total = len(state)
        by = findings.counts(state)["by_status"]
        return {"findings_total": total, "resolved_by_verification": by.get("resolved", 0), "fix_applied_unverified": by.get("fix_applied", 0),
                "fix_proposed": by.get("fix_proposed", 0), "open": by.get("open", 0) + by.get("reopened", 0),
                "triaged": by.get("false_positive", 0) + by.get("accepted_risk", 0)}

    def audit(self, audit_id: str) -> dict[str, Any] | None:
        done = self.store.query(kind="audit_completed", audit_id=audit_id)
        started = self.store.query(kind="audit_started", audit_id=audit_id)
        if not started:
            return None
        checks = {r["subject"]: r["payload"] for r in self.store.query(kind="check_result", audit_id=audit_id)}
        return {"audit_id": audit_id, "started": {"at": started[0]["created_at"], **started[0]["payload"]},
                "completed": ({"at": done[0]["created_at"], **done[0]["payload"]} if done else None), "checks": checks}

    def close(self) -> None:
        self.scheduler.stop()
        self.wait(timeout=30)
        self.store.close()
