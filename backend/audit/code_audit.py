"""Check wrappers for the whole-tree scanners: inventory, SAST, network egress and secrets."""

from __future__ import annotations

import ast
from typing import Any

from . import sast, secrets_scan
from .env import AuditEnv
from .inventory import component_of
from .model import (
    FAIL,
    HIGH,
    INFO,
    M_INVENTORY,
    M_STATIC,
    MEDIUM,
    PASS,
    CheckSpec,
    FindingDraft,
    Outcome,
)

NETWORK_MODULES = ("socket", "urllib.request", "http.client", "httpx", "requests", "aiohttp", "urllib3", "ftplib", "smtplib", "websockets")


def _sast(env: AuditEnv) -> dict[str, Any]:
    if "sast" not in env.cache:
        env.cache["sast"] = sast.scan(env.inventory, env.policy)
    return env.cache["sast"]


def check_inventory(env: AuditEnv) -> Outcome:
    inv = env.inventory
    s = inv.summary()
    ev = {**{k: v for k, v in s.items() if k != "manifest"}, "manifest": inv.manifest,
          "files": [{"path": f.path, "sha256": f.sha256, "size": f.size, "type": f.type, "scanned": f.text, "note": f.note} for f in inv.files]}
    findings = []
    if inv.unreadable:
        findings.append(FindingDraft(rule_id="INV-UNREADABLE", title="Files could not be read by the auditor", component="audit", severity=MEDIUM,
                                     description=f"{len(inv.unreadable)} file(s) could not be read, so they were not inspected.",
                                     impact="Unread files are blind spots in the audit.", remediation="Fix the file permissions and re-run.",
                                     evidence={"unreadable": inv.unreadable}, fingerprint_material=",".join(u["path"] for u in inv.unreadable)))
    m = inv.manifest
    if m.get("present") and not (m.get("valid") and m.get("matches")):
        findings.append(FindingDraft(rule_id="INV-MANIFEST-MISMATCH", title="Bundled source copy does not match its build manifest", component="packaging",
                                     severity=HIGH, description="Files were added, removed or modified after the build manifest was written.",
                                     impact="The audited source may not be what was shipped.", remediation="Reinstall CIPHER from a verified package.",
                                     evidence={k: m.get(k) for k in ("valid", "missing", "modified", "unexpected")}, cwe="CWE-494",
                                     fingerprint_material=str(sorted(m.get("modified") or []))))
    if not inv.files:
        return Outcome(FAIL, ev, findings, failure="no files found")
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_sast(env: AuditEnv) -> Outcome:
    res = _sast(env)
    findings = [f for f in res["findings"] if f.rule_id not in ("PY-NETWORK-EGRESS", "PY-BIND-ALL")]
    ev = {"inspected_files": res["inspected"], "inspected_count": len(res["inspected"]), "not_analysed": res["not_analysed"],
          "rules": res["rules"], "finding_count": len(findings),
          "limitation": "Pattern and AST rules find known dangerous constructs only; they cannot find logic flaws."}
    if res["not_analysed"]:
        findings.append(FindingDraft(rule_id="SAST-NOT-ANALYSED", title="Source files could not be parsed", component="audit", severity=MEDIUM,
                                     description=f"{len(res['not_analysed'])} file(s) were not analysed.", impact="Blind spots in static analysis.",
                                     remediation="Fix the syntax error or extend the parser.", evidence={"files": res["not_analysed"]},
                                     fingerprint_material=",".join(x["path"] for x in res["not_analysed"])))
    return Outcome(PASS, ev, findings)


def check_network_egress(env: AuditEnv) -> Outcome:
    """Supports the 'works offline' claim: which files can open network connections, and are they all declared?"""
    declared: dict[str, str] = {**env.policy.get("declared_network_egress", {}), **env.policy.get("declared_listeners", {})}
    users: dict[str, list[str]] = {}
    for entry in env.inventory.by_type("python"):
        try:
            tree = ast.parse(entry.read_text(env.root))
        except SyntaxError:
            continue
        mods = set()
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            for n in names:
                if any(n == m or n.startswith(m + ".") for m in NETWORK_MODULES):
                    mods.add(n)
        if mods:
            users[entry.path] = sorted(mods)
    undeclared = {p: m for p, m in users.items() if not any(p == d or (d.endswith("/") and p.startswith(d)) for d in declared)}
    res = _sast(env)
    sast_hits = [f for f in res["findings"] if f.rule_id in ("PY-NETWORK-EGRESS", "PY-BIND-ALL")]
    ev = {"files_with_network_imports": users, "declared": declared, "undeclared": undeclared,
          "note": "uvicorn (a dependency) opens the local listener; dependencies are not inspected by this check."}
    findings = [FindingDraft(rule_id="NET-UNDECLARED-EGRESS", title=f"Undeclared network capability in {p}", component=component_of(p),
                             severity=MEDIUM, file=p, description=f"Imports {', '.join(m)} but is not listed in policy.declared_network_egress.",
                             impact="May contradict the documented offline behaviour.", remediation="Remove the network code or declare and document it.",
                             evidence={"modules": m}, fingerprint_material=",".join(m)) for p, m in undeclared.items()]
    findings += [f for f in sast_hits if f.severity != INFO]
    return Outcome(PASS, ev, findings)


def check_secrets(env: AuditEnv) -> Outcome:
    res = secrets_scan.scan(env.inventory, env.policy)
    ev = {"inspected_count": len(res["inspected"]), "inspected_files": res["inspected"], "patterns": res["patterns"],
          "matches": len(res["findings"]), "note": "Matched values are masked in every record; full values are never stored."}
    return Outcome(PASS, ev, res["findings"])


CHECKS = [
    CheckSpec("inventory.files", "Every file in the project inventoried and hashed", "inventory", "project", M_INVENTORY, check_inventory),
    CheckSpec("sast.code", "Static analysis of all Python, JavaScript, HTML and CSS", "sast", "project", M_STATIC, check_sast),
    CheckSpec("sast.network_egress", "Network capability limited to declared files", "sast", "project", M_STATIC, check_network_egress),
    CheckSpec("secrets.scan", "Secrets and credential files in the tree", "secrets", "project", M_STATIC, check_secrets),
]
