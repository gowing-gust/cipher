"""Continuous monitoring: scheduled audits, drift detection and administrator notifications.

OFF by default. When enabled (Assurance > Monitoring, or `python -m backend.audit monitor --enable`):
  * a scheduled audit runs when the last audit is older than `interval_hours`
  * every `drift_minutes`, the security-critical files listed in policy.json and the
    settings file are hashed and compared with the last complete audit
  * notifications are created for: new or reopened critical/high findings, regressions,
    new secrets, new dependency vulnerabilities, critical-file or configuration drift,
    a broken audit chain, and audits that failed to complete

Notifications are records in the audit database, shown in the app and in the CLI.
Nothing is sent to any external service (no e-mail, no webhooks). Scheduled audits
use the online dependency lookup only if the administrator enabled it for scheduled runs.
"""

from __future__ import annotations

import contextlib
import threading
from pathlib import Path
from typing import Any

from .inventory import sha256_file
from .model import CRITICAL, HIGH, UNRESOLVED, utc_now
from .store import AuditStore

DEFAULTS = {"enabled": False, "interval_hours": 24, "drift_minutes": 15, "online": False, "run_test_suite": False}
LIMITS = {"interval_hours": (1, 720), "drift_minutes": (1, 1440)}


def get_config(store: AuditStore) -> dict[str, Any]:
    rows = store.query(kind="monitor_config", newest_first=True, limit=1)
    return {**DEFAULTS, **(rows[0]["payload"]["config"] if rows else {})}


def set_config(store: AuditStore, patch: dict[str, Any], actor: str) -> dict[str, Any]:
    cfg = get_config(store)
    for k, v in patch.items():
        if k not in DEFAULTS:
            raise ValueError(f"Unknown monitoring option '{k}'.")
        if isinstance(DEFAULTS[k], bool):
            if not isinstance(v, bool):
                raise ValueError(f"'{k}' must be true or false.")
        else:
            lo, hi = LIMITS[k]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ValueError(f"'{k}' must be a whole number between {lo} and {hi}.")
        cfg[k] = v
    store.append("monitor_config", None, None, {"config": cfg, "actor": actor[:80]})
    return cfg


# ---- notifications ----------------------------------------------------------------- #
def notify(store: AuditStore, severity: str, title: str, detail: str, source: str, audit_id: str | None = None) -> None:
    store.append("notification", audit_id, source, {"severity": severity, "title": title[:200], "detail": detail[:2000]})


def notifications(store: AuditStore, include_acknowledged: bool = False, limit: int = 200) -> list[dict[str, Any]]:
    acked = {r["payload"]["notification_seq"]: r for r in store.query(kind="notification_ack")}
    out = []
    for r in store.query(kind="notification", newest_first=True, limit=limit):
        ack = acked.get(r["seq"])
        if ack and not include_acknowledged:
            continue
        out.append({"seq": r["seq"], "at": r["created_at"], "audit_id": r["audit_id"], "source": r["subject"], **r["payload"],
                    "acknowledged": bool(ack), "acknowledged_at": ack["created_at"] if ack else None})
    return out


def acknowledge(store: AuditStore, seq: int, actor: str) -> None:
    if not any(r["seq"] == seq for r in store.query(kind="notification")):
        raise ValueError("Unknown notification.")
    store.append("notification_ack", None, str(seq), {"notification_seq": seq, "actor": actor[:80]})


def after_audit(store: AuditStore, summary: dict[str, Any]) -> list[str]:
    """Create notifications from a completed audit. Returns their titles."""
    from . import findings as fmod
    aid = summary["audit_id"]
    state = fmod.build_state(store)
    titles = []

    def add(sev: str, title: str, detail: str, source: str) -> None:
        notify(store, sev, title, detail, source, aid)
        titles.append(title)

    observed = set(summary["findings"]["observed"])
    new_ids = {r["subject"] for r in store.query(kind="finding_created", audit_id=aid)}
    reopened = {r["subject"] for r in store.query(kind="finding_event", audit_id=aid) if r["payload"]["status"] == "reopened"}
    for fid in sorted(observed):
        f = state.get(fid, {})
        if f.get("status") not in UNRESOLVED:
            continue
        sev = f.get("severity")
        rule = f.get("rule_id") or ""
        if fid in reopened:
            add("high", f"Finding reopened: {fid}", f"{f.get('title')} was resolved earlier and is observed again.", "regression")
        elif fid in new_ids and sev in (CRITICAL, HIGH):
            add(sev, f"New {sev} finding: {fid}", f.get("title") or "", "finding")
        elif fid in new_ids and rule.startswith("SEC-") and sev != "informational":
            add("high", f"New secret detected: {fid}", f.get("title") or "", "secrets")
        elif fid in new_ids and rule in ("SCA-VULN", "PIPAUDIT-VULN"):
            add(sev or "medium", f"New dependency vulnerability: {fid}", f.get("title") or "", "dependencies")
    regress = summary["results"].get("verify.against_previous", {})
    for fid in regress.get("finding_ids", []):
        f = state.get(fid, {})
        if (f.get("rule_id") or "") == "VER-REGRESSION":
            add("high", f.get("title") or "Regression", "A check that passed in the previous complete audit fails now.", "regression")
    if not summary.get("complete"):
        add("medium", f"Audit {aid} is incomplete", "Required checks did not execute: " + ", ".join(summary.get("required_not_executed", [])),
            "audit")
    return titles


# ---- drift ------------------------------------------------------------------------- #
def drift(store: AuditStore, root: Path, policy: dict[str, Any], settings_path: Path | None) -> dict[str, Any]:
    """Compare security-critical files and the settings file with the last complete audit."""
    base = next((r for r in store.query(kind="audit_completed", newest_first=True, limit=50) if r["payload"].get("complete")), None)
    if base is None:
        return {"baseline": None, "changed": [], "note": "no complete audit to compare with"}
    inv_rows = store.query(kind="check_result", audit_id=base["audit_id"], subject="inventory.files")
    recorded = {f["path"]: f["sha256"] for f in (inv_rows[0]["payload"]["evidence"].get("files", []) if inv_rows else [])}
    changed = []
    for rel in policy.get("security_critical_paths", []):
        p = root / rel
        now = sha256_file(p) if p.is_file() else None
        if recorded.get(rel) != now:
            changed.append({"path": rel, "before": recorded.get(rel), "now": now})
    cfg_row = store.query(kind="check_result", audit_id=base["audit_id"], subject="config.runtime")
    before_cfg = (cfg_row[0]["payload"]["evidence"].get("settings_sha256") if cfg_row else None)
    now_cfg = sha256_file(settings_path) if settings_path and settings_path.is_file() else None
    config_changed = bool(before_cfg and now_cfg and before_cfg != now_cfg)
    return {"baseline": base["audit_id"], "baseline_at": base["created_at"], "changed": changed, "config_changed": config_changed,
            "checked_at": utc_now()}


def check_drift_and_notify(store: AuditStore, root: Path, policy: dict[str, Any], settings_path: Path | None) -> dict[str, Any]:
    d = drift(store, root, policy, settings_path)
    if not d.get("baseline"):
        return d
    key = ",".join(f"{c['path']}:{c['now']}" for c in d["changed"]) + f"|cfg:{d['config_changed']}"
    last = store.query(kind="drift_state", newest_first=True, limit=1)
    if last and last[0]["payload"]["key"] == key:
        return d  # already reported this exact state
    store.append("drift_state", None, None, {"key": key, "baseline": d["baseline"]})
    if d["changed"]:
        notify(store, "medium", f"{len(d['changed'])} security-critical file(s) changed since audit {d['baseline']}",
               ", ".join(c["path"] for c in d["changed"]), "drift")
    if d["config_changed"]:
        notify(store, "low", "Settings changed since the last complete audit", "Run an audit to re-assess the configuration.", "drift")
    return d


class Scheduler:
    """Background thread. Checks once a minute whether a scheduled audit or a drift check is due."""

    def __init__(self, service: Any, tick_seconds: float = 60.0):
        self.service = service
        self.tick = tick_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_drift = 0.0
        self.last_error: str | None = None

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="cipher-audit-monitor", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        import time
        while not self._stop.wait(self.tick):
            try:
                cfg = get_config(self.service.store)
                if not cfg["enabled"]:
                    continue
                now = time.monotonic()
                if now - self._last_drift >= cfg["drift_minutes"] * 60:
                    self._last_drift = now
                    self.service.drift_check()
                if self.service.scheduled_audit_due(cfg):
                    self.service.start_audit(trigger="scheduled", online=cfg["online"], run_test_suite=cfg["run_test_suite"],
                                             actor="scheduler")
            except Exception as e:  # noqa: BLE001 - the monitor must keep running; the error is recorded
                self.last_error = type(e).__name__
                with contextlib.suppress(Exception):  # store unavailable; nothing else can be done here
                    notify(self.service.store, "medium", "Monitoring error", f"{type(e).__name__} in the monitor loop.", "monitor")
