"""Independent third-party analysers, run when installed.

These tools were not written for CIPHER and do not share its rules, so they
provide a degree of independence from CIPHER's own scanners (they are still
automated tools, not a human review). A tool that is not installed is recorded
as SKIPPED with the reason; it is never counted as a pass.

  bandit     Python security linter (PyCQA)
  ruff -S    flake8-bandit rules re-implemented in Ruff
  pip-audit  PyPA vulnerability scanner (needs network: runs only with online checks enabled)
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess  # noqa: S404 - fixed argument lists, no shell
import sys
from typing import Any

from .env import AuditEnv
from .inventory import component_of
from .model import (
    ERROR,
    FAIL,
    HIGH,
    INFO,
    LOW,
    M_TOOL,
    MEDIUM,
    PASS,
    SKIPPED,
    CheckSpec,
    FindingDraft,
    Outcome,
)
from .secrets_scan import redact

TIMEOUT = 300
TARGETS = ["backend", "scripts", "packaging", "run.py"]


def _tool(module: str, exe: str) -> list[str] | None:
    # In a packaged build sys.executable is CIPHER itself, never a Python interpreter: only tools on PATH are used.
    if not getattr(sys, "frozen", False) and importlib.util.find_spec(module) is not None:
        return [sys.executable, "-m", module]
    path = shutil.which(exe)
    return [path] if path else None


def _child_env() -> dict[str, str]:
    """Environment for third-party tools. A PyInstaller build points the dynamic loader at its own bundled
    libraries; tools from the system must not inherit that (the original values are restored)."""
    child = dict(os.environ)
    if getattr(sys, "frozen", False):
        for var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "LIBPATH"):
            orig = child.pop(var + "_ORIG", None)
            if orig is not None:
                child[var] = orig
            else:
                child.pop(var, None)
    return child


def _run(cmd: list[str], env: AuditEnv) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=env.root, capture_output=True, text=True, timeout=TIMEOUT, env=_child_env(), check=False)  # noqa: S603


def _version(cmd: list[str], env: AuditEnv) -> str:
    try:
        out = _run([*cmd, "--version"], env)
        return (out.stdout or out.stderr).strip().splitlines()[0][:80]
    except (OSError, subprocess.SubprocessError, IndexError):
        return "unknown"


def _targets(env: AuditEnv) -> list[str]:
    """The inventoried Python files under TARGETS: exactly the files the audit reports as inspected, never
    untracked build output (packaging/build, packaging/dist) or virtual environments."""
    files = sorted(f.path for f in env.inventory.files
                   if f.path.endswith(".py") and any(f.path == t or f.path.startswith(t + "/") for t in TARGETS))
    return files


def check_bandit(env: AuditEnv) -> Outcome:
    if not env.options.external_tools:
        return Outcome(SKIPPED, {"reason": "external tools disabled for this audit"})
    cmd = _tool("bandit", "bandit")
    if not cmd:
        return Outcome(SKIPPED, {"reason": "bandit is not installed (pip install bandit)"})
    version = _version(cmd, env)
    proc = _run([*cmd, "-r", *_targets(env), "-f", "json", "-q"], env)
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return Outcome(ERROR, {"version": version, "exit_code": proc.returncode, "stderr": proc.stderr[-500:]}, failure="bandit output unreadable")
    sev_map = {"HIGH": HIGH, "MEDIUM": MEDIUM, "LOW": LOW}
    findings = []
    for r in data.get("results", []):
        rel = r["filename"].replace("\\", "/").removeprefix("./")
        sev = sev_map.get(r["issue_severity"], LOW)
        basis = f"bandit severity {r['issue_severity']}, confidence {r['issue_confidence']}"
        if r["issue_confidence"] == "LOW" and sev != LOW:
            sev, basis = LOW, basis + " (lowered one step: low confidence)"
        findings.append(FindingDraft(
            rule_id=f"BANDIT-{r['test_id']}", title=f"bandit {r['test_id']}: {r['test_name']}", description=r["issue_text"],
            component=component_of(rel), severity=sev, impact=r["issue_text"], remediation=r.get("more_info", ""),
            evidence={"file": rel, "line": r["line_number"], "code": redact(r.get("code", ""))[:300], "tool": version},
            file=rel, line=r["line_number"], cwe=f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe") else None,
            severity_basis=basis, reproduce=f"bandit {rel}", fingerprint_material=redact(r.get("code", "").strip())[:200]))
    metrics = data.get("metrics", {}).get("_totals", {})
    ev = {"version": version, "targets": _targets(env), "issues": len(findings), "lines_scanned": metrics.get("loc"),
          "errors": data.get("errors", [])[:20]}
    blocking = [f for f in findings if f.severity != INFO]
    return Outcome(FAIL if blocking else PASS, ev, findings)


def check_ruff_security(env: AuditEnv) -> Outcome:
    if not env.options.external_tools:
        return Outcome(SKIPPED, {"reason": "external tools disabled for this audit"})
    cmd = _tool("ruff", "ruff")
    if not cmd:
        return Outcome(SKIPPED, {"reason": "ruff is not installed"})
    version = _version(cmd, env)
    proc = _run([*cmd, "check", *_targets(env), "--select", "S", "--ignore", "S101", "--output-format", "json", "--no-cache", "--exit-zero"], env)
    try:
        data = json.loads(proc.stdout or "[]")
    except ValueError:
        return Outcome(ERROR, {"version": version, "stderr": proc.stderr[-500:]}, failure="ruff output unreadable")
    findings = []
    for r in data:
        r["message"] = redact(str(r.get("message", "")))
        rel = str(r["filename"]).replace("\\", "/")
        rel = rel[len(str(env.root)) + 1:] if rel.startswith(str(env.root).replace("\\", "/")) else rel
        findings.append(FindingDraft(
            rule_id=f"RUFF-{r['code']}", title=f"ruff {r['code']}: {r['message'][:80]}", description=r["message"], component=component_of(rel),
            severity=MEDIUM, impact=r["message"], remediation=r.get("url") or "", file=rel, line=r["location"]["row"],
            evidence={"file": rel, "line": r["location"]["row"], "tool": version},
            severity_basis="ruff reports no severity: medium assumed until triaged", reproduce="ruff check --select S",
            fingerprint_material=f"{r['code']}:{r['message']}"))
    ev = {"version": version, "targets": _targets(env), "issues": len(findings),
          "note": "Suppressions written in the source as '# noqa: S...' are honoured by ruff and are therefore NOT reported here; "
                  "bandit does not honour them, so it acts as a cross-check."}
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_pip_audit(env: AuditEnv) -> Outcome:
    if not env.options.external_tools:
        return Outcome(SKIPPED, {"reason": "external tools disabled for this audit"})
    if not env.options.online:
        return Outcome(SKIPPED, {"reason": "pip-audit queries an online vulnerability service; online checks are disabled for this audit"})
    cmd = _tool("pip_audit", "pip-audit")
    if not cmd:
        return Outcome(SKIPPED, {"reason": "pip-audit is not installed"})
    if not env.exists("requirements.lock"):
        return Outcome(SKIPPED, {"reason": "requirements.lock not present"})
    version = _version(cmd, env)
    proc = _run([*cmd, "-r", "requirements.lock", "--no-deps", "--disable-pip", "--format", "json", "--progress-spinner", "off"], env)
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return Outcome(ERROR, {"version": version, "exit_code": proc.returncode, "stderr": proc.stderr[-800:]}, failure="pip-audit did not complete")
    deps = data.get("dependencies", data if isinstance(data, list) else [])
    findings = []
    for d in deps:
        for v in d.get("vulns", []):
            findings.append(FindingDraft(
                rule_id="PIPAUDIT-VULN", title=f"{d['name']} {d['version']}: {v['id']}", description=(v.get("description") or "")[:400],
                component="dependencies", severity=MEDIUM, impact="Known vulnerability reported by pip-audit.",
                remediation=f"Upgrade to {', '.join(v.get('fix_versions', [])) or 'a fixed version'}.", file="requirements.lock",
                evidence={"package": d["name"], "version": d["version"], "id": v["id"], "aliases": v.get("aliases", []), "tool": version},
                severity_basis="pip-audit reports no severity: medium assumed; see the OSV check for CVSS", fingerprint_material=f"{v['id']}:{d['name']}"))
    ev: dict[str, Any] = {"version": version, "packages": len(deps), "vulnerabilities": len(findings), "sent": "package names and versions (PyPI/OSV)"}
    return Outcome(FAIL if findings else PASS, ev, findings)


CHECKS = [
    CheckSpec("external.bandit", "Bandit (independent Python security linter)", "external", "backend", M_TOOL, check_bandit, required=False),
    CheckSpec("external.ruff_security", "Ruff flake8-bandit rules", "external", "backend", M_TOOL, check_ruff_security, required=False),
    CheckSpec("external.pip_audit", "pip-audit (independent dependency scanner)", "external", "dependencies", M_TOOL, check_pip_audit, required=False),
]
