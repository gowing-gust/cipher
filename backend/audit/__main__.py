"""Command-line interface to the CIPHER security auditor.

    python -m backend.audit run [--online] [--advisories FILE] [--tests] [--no-external] [--only PREFIX ...] [--data-dir DIR]
    python -m backend.audit status | findings [--all] | show CF-0001 | checks
    python -m backend.audit triage CF-0001 false_positive|accepted_risk|open --reason "..."
    python -m backend.audit propose CF-0001 [--patch FILE --explain "..."]
    python -m backend.audit remediate P-xxxxxxxx --approve [--approve-security-critical]
    python -m backend.audit verify-chain
    python -m backend.audit export [--audit A-...] [--json FILE] [--pdf FILE]
    python -m backend.audit verify-export FILE [--fingerprint HEX]
    python -m backend.audit external-assessment --assessor ... --scope ... --date ... --outcome ... [--reference ...]
    python -m backend.audit monitor [--enable|--disable] [--interval-hours N] [--online-scheduled|--offline-scheduled] | notifications

Exit codes: 0 success; 1 the audit ran but required checks did not execute or
unresolved critical/high findings exist (use in CI); 2 usage or integrity error.
The audit database is in <data dir>/audit (default: the normal CIPHER data folder).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import SELF_ASSESSMENT_NOTICE, assurance, findings, monitor, remediation, runner
from .export import build_export, dumps, verify_export
from .inventory import load_policy
from .model import CRITICAL, HIGH, UNRESOLVED


def _data_dir(arg: str | None) -> Path:
    if arg:
        return Path(arg).expanduser().resolve()
    from ..config import load_config
    return Path(load_config(None).data_dir).expanduser()


def _service(args: argparse.Namespace) -> Any:
    from .service import AuditService
    data = _data_dir(args.data_dir)
    if not data.exists():
        from ..core.fileops import ensure_private_dir
        ensure_private_dir(data)  # a new data folder is private (0700), as when CIPHER itself creates it
    settings = None
    if (data / "settings.json").exists():
        from ..services.settings import SettingsStore
        settings = SettingsStore(data).settings
    return AuditService(data, settings_fn=lambda: settings)


def _print_summary(res: dict[str, Any]) -> None:
    a = res["assurance"]
    print(f"Audit {res['audit_id']}  complete={res['complete']}  partial={res['partial']}")
    print("Results: " + ", ".join(f"{k}={v}" for k, v in sorted(res["result_counts"].items())))
    for cid, r in res["results"].items():
        if r["result"] != "pass":
            print(f"  {r['result']:<15} {cid:<28} {', '.join(r['finding_ids'][:8])}{' ...' if len(r['finding_ids']) > 8 else ''} {r['failure'] or ''}")
    c = res["findings"]["counts"]
    print(f"Unresolved findings: {c['unresolved']} {c['unresolved_by_severity']}")
    print(f"Assurance: Level {a['level']} {a['name']}. Next-level blockers: {', '.join(a['next_level_blockers']) or 'none'}")
    print(SELF_ASSESSMENT_NOTICE)


def cmd_run(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        last = {"n": -1}

        def prog(i: int, total: int, cid: str) -> None:
            if not args.quiet and i != last["n"]:
                last["n"] = i
                print(f"[{i + 1}/{total}] {cid}", file=sys.stderr)
        from .env import AuditOptions, make_env
        opts = AuditOptions(online=args.online, advisory_file=Path(args.advisories) if args.advisories else None,
                            external_tools=not args.no_external, run_test_suite=args.tests, only=args.only or None, trigger=args.trigger)
        env = make_env(data_dir=svc.data_dir, settings=svc.settings_fn(), options=opts, root=svc.root)
        res = runner.run_audit(svc.store, env, actor=args.actor, progress=prog)
        monitor.after_audit(svc.store, res)
        if args.json:
            Path(args.json).write_bytes(dumps(build_export(svc.store, res["audit_id"])))
        if args.pdf:
            from .report_pdf import render
            Path(args.pdf).write_bytes(render(build_export(svc.store, res["audit_id"]), svc.store.verify_chain()))
        _print_summary(res)
        blocking = [f for f in findings.build_state(svc.store).values() if f["status"] in UNRESOLVED and f.get("severity") in (CRITICAL, HIGH)]
        return 0 if res["complete"] and not blocking else 1
    finally:
        svc.close()


def cmd_status(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        ov = svc.overview()
        if args.json_out:
            print(json.dumps(ov, indent=1, default=str))
            return 0
        lt = ov["latest"]
        if not lt:
            print("No audit has been run. Status: UNASSESSED (Level 0).")
            return 0
        print(f"Latest audit {lt['audit_id']} at {lt['at']} complete={lt['complete']}")
        print(f"Assurance: Level {lt['assurance']['level']} {lt['assurance']['name']}")
        for name, ar in lt["areas"].items():
            print(f"  {name:<18} passed {ar['passed']}, failed {ar['failed']}, not executed {len(ar['not_executed'])}")
        print(f"Unresolved findings: {ov['findings']['unresolved']} {ov['findings']['unresolved_by_severity']}")
        for n in ov["notifications"][:10]:
            print(f"  ! [{n['severity']}] {n['title']}")
        return 0
    finally:
        svc.close()


def cmd_findings(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        rows = findings.listing(svc.store, unresolved_only=not args.all)
        for f in rows:
            loc = f"{f.get('file') or ''}{':' + str(f['line']) if f.get('line') else ''}"
            print(f"{f['id']}  {f.get('severity', ''):<13} {f['status']:<14} {f.get('title', '')[:70]}  {loc}")
        print(f"{len(rows)} finding(s).")
        return 0
    finally:
        svc.close()


def cmd_show(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        f = findings.build_state(svc.store).get(args.id)
        if not f:
            print("Unknown finding.", file=sys.stderr)
            return 2
        print(json.dumps(f, indent=1, default=str))
        return 0
    finally:
        svc.close()


def cmd_checks(_args: argparse.Namespace) -> int:
    for c in runner.registry():
        print(f"{c['check_id']:<28} {c['category']:<13} {'required' if c['required'] else 'optional':<9} {c['methodology']:<24} {c['title']}")
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        f = findings.triage(svc.store, args.id, args.status, args.reason or "", args.actor)
        print(f"{f['id']} is now {f['status']}.")
        return 0
    except findings.FindingError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2
    finally:
        svc.close()


def cmd_propose(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        patch = Path(args.patch).read_text("utf-8") if args.patch else None
        p = remediation.propose(svc.store, svc.root, load_policy(), args.id, patch_text=patch, explanation=args.explain or "", actor=args.actor)
        print(f"Proposal {p['proposal_id']} for {p['finding_id']}: {p['summary']}\n\n{p['explanation']}\n")
        print(p["diff"] or "(no automated change)")
        if p["diff"]:
            print("To apply: python -m backend.audit remediate " + p["proposal_id"] + " " + " ".join(p["requires"]))
        return 0
    except remediation.RemediationError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2
    finally:
        svc.close()


def cmd_remediate(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        rec = remediation.apply(svc.store, svc.root, load_policy(), args.id, approve=args.approve,
                                approve_security_critical=args.approve_security_critical, actor=args.actor, data_dir=svc.data_dir)
        print(f"Applied and verified on branch {rec['branch']} (commit {rec['commit'][:12]}); verification audit {rec['verification_audit']}.")
        print(f"Tests before: {rec['tests_before']['counts']}  after: {rec['tests_after']['counts']}")
        return 0
    except remediation.RemediationError as e:
        print(f"Not applied: {e}", file=sys.stderr)
        return 2
    finally:
        svc.close()


def cmd_verify_chain(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        r = svc.store.verify_chain()
        print(json.dumps(r, indent=1))
        return 0 if r["valid"] else 2
    finally:
        svc.close()


def cmd_export(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        aid = args.audit or (runner.latest(svc.store) or {}).get("audit_id")
        if args.full:
            aid = None
        ex = build_export(svc.store, aid)
        if args.json:
            Path(args.json).write_bytes(dumps(ex))
            print(f"JSON export written: {args.json} (bundle sha256 {ex['bundle_sha256']})")
        if args.pdf:
            if aid is None:
                print("A PDF report needs one audit (omit --full).", file=sys.stderr)
                return 2
            from .report_pdf import render
            Path(args.pdf).write_bytes(render(ex, svc.store.verify_chain()))
            print(f"PDF report written: {args.pdf}")
        return 0
    finally:
        svc.close()


def cmd_verify_export(args: argparse.Namespace) -> int:
    r = verify_export(Path(args.file).read_bytes(), args.fingerprint)
    print(json.dumps(r, indent=1))
    return 0 if r["valid"] else 2


def cmd_external(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        assurance.record_external(svc.store, assessor=args.assessor, scope=args.scope, date=args.date, reference=args.reference or "",
                                  outcome=args.outcome, actor=args.actor)
        print("Recorded. It is shown as 'recorded by an administrator, not verified by CIPHER'; the computed level is unchanged.")
        return 0
    finally:
        svc.close()


def cmd_monitor(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        patch: dict[str, Any] = {}
        if args.enable or args.disable:
            patch["enabled"] = bool(args.enable)
        if args.interval_hours:
            patch["interval_hours"] = args.interval_hours
        if args.online_scheduled or args.offline_scheduled:
            patch["online"] = bool(args.online_scheduled)
        cfg = monitor.set_config(svc.store, patch, args.actor) if patch else monitor.get_config(svc.store)
        print(json.dumps(cfg, indent=1))
        print("Drift:", json.dumps(svc.drift_check(), indent=1))
        print("Note: scheduled audits run while the CIPHER app is running.")
        return 0
    finally:
        svc.close()


def cmd_notifications(args: argparse.Namespace) -> int:
    svc = _service(args)
    try:
        for n in monitor.notifications(svc.store, include_acknowledged=args.all):
            print(f"#{n['seq']} {n['at']} [{n['severity']}] {n['title']} - {n['detail'][:120]}{' (acknowledged)' if n['acknowledged'] else ''}")
        if args.ack:
            monitor.acknowledge(svc.store, args.ack, args.actor)
            print(f"Acknowledged #{args.ack}.")
        return 0
    finally:
        svc.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m backend.audit", description="CIPHER security auditor (self-assessment).")
    ap.add_argument("--data-dir", help="CIPHER data folder (contains audit/ and audit-signing/)")
    ap.add_argument("--actor", default="administrator", help="name recorded with your actions")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run an audit")
    r.add_argument("--online", action="store_true", help="allow the OSV/PyPI lookup (sends package names and versions only)")
    r.add_argument("--advisories", help="offline OSV advisory export (JSON)")
    r.add_argument("--tests", action="store_true", help="also run the project's test suite")
    r.add_argument("--no-external", action="store_true", help="do not run bandit/ruff/pip-audit")
    r.add_argument("--only", nargs="*", help="restrict to check ids or categories (the audit is then partial)")
    r.add_argument("--trigger", default="cli", choices=["cli", "ci", "manual"])
    r.add_argument("--json", help="also write a signed JSON export")
    r.add_argument("--pdf", help="also write a PDF report")
    r.add_argument("--quiet", action="store_true")
    r.set_defaults(fn=cmd_run)
    s = sub.add_parser("status")
    s.add_argument("--json", dest="json_out", action="store_true")
    s.set_defaults(fn=cmd_status)
    f = sub.add_parser("findings")
    f.add_argument("--all", action="store_true", help="include resolved and triaged findings")
    f.set_defaults(fn=cmd_findings)
    sh = sub.add_parser("show")
    sh.add_argument("id")
    sh.set_defaults(fn=cmd_show)
    sub.add_parser("checks").set_defaults(fn=cmd_checks)
    t = sub.add_parser("triage")
    t.add_argument("id")
    t.add_argument("status", choices=sorted(findings.TRIAGE_STATUSES))
    t.add_argument("--reason", required=False)
    t.set_defaults(fn=cmd_triage)
    p = sub.add_parser("propose")
    p.add_argument("id")
    p.add_argument("--patch")
    p.add_argument("--explain")
    p.set_defaults(fn=cmd_propose)
    m = sub.add_parser("remediate")
    m.add_argument("id")
    m.add_argument("--approve", action="store_true")
    m.add_argument("--approve-security-critical", action="store_true")
    m.set_defaults(fn=cmd_remediate)
    sub.add_parser("verify-chain").set_defaults(fn=cmd_verify_chain)
    e = sub.add_parser("export")
    e.add_argument("--audit")
    e.add_argument("--full", action="store_true", help="export the full history instead of one audit")
    e.add_argument("--json")
    e.add_argument("--pdf")
    e.set_defaults(fn=cmd_export)
    v = sub.add_parser("verify-export")
    v.add_argument("file")
    v.add_argument("--fingerprint")
    v.set_defaults(fn=cmd_verify_export)
    x = sub.add_parser("external-assessment", help="record an external assessment (not verified by CIPHER)")
    for a in ("--assessor", "--scope", "--date", "--outcome"):
        x.add_argument(a, required=True)
    x.add_argument("--reference")
    x.set_defaults(fn=cmd_external)
    mo = sub.add_parser("monitor")
    g = mo.add_mutually_exclusive_group()
    g.add_argument("--enable", action="store_true")
    g.add_argument("--disable", action="store_true")
    mo.add_argument("--interval-hours", type=int)
    g2 = mo.add_mutually_exclusive_group()
    g2.add_argument("--online-scheduled", action="store_true")
    g2.add_argument("--offline-scheduled", action="store_true")
    mo.set_defaults(fn=cmd_monitor)
    n = sub.add_parser("notifications")
    n.add_argument("--all", action="store_true")
    n.add_argument("--ack", type=int)
    n.set_defaults(fn=cmd_notifications)
    args = ap.parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    if hasattr(os, "umask"):
        os.umask(0o077)  # like the launcher: everything the auditor creates (database, reports) is private
    sys.exit(main())
