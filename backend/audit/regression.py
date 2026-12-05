"""Regression check: run the project's own pytest suite in a separate process and record the counts.

Available in source checkouts with the development tools installed. Packaged
builds do not ship pytest or the test-suite dependencies, so there the check
is SKIPPED with that reason (never counted as passed).
"""

from __future__ import annotations

import importlib.util
import os
import subprocess  # noqa: S404 - fixed argument list, no shell
import sys
import xml.etree.ElementTree as ET  # noqa: S405 - parses the XML file pytest itself just wrote into a private temp dir
from typing import Any

from .env import AuditEnv
from .model import FAIL, HIGH, M_TEST, PASS, SKIPPED, CheckSpec, FindingDraft, Outcome

TIMEOUT = 1800


def check_test_suite(env: AuditEnv) -> Outcome:
    if not env.options.run_test_suite:
        return Outcome(SKIPPED, {"reason": "Not requested for this audit (enable 'run the test suite' or pass --tests)."})
    if getattr(sys, "frozen", False) or importlib.util.find_spec("pytest") is None:
        return Outcome(SKIPPED, {"reason": "pytest is not available (packaged build or development tools not installed)."})
    if not (env.root / "tests").is_dir():
        return Outcome(SKIPPED, {"reason": "No tests/ directory in the audited tree."})
    report = env.workdir / "junit.xml"
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--ignore=tests/e2e", f"--junitxml={report}", "tests"]
    child_env = {k: v for k, v in os.environ.items() if not k.startswith("CIPHER_")}
    child_env["PYTHONPATH"] = str(env.root)
    proc = subprocess.run(cmd, cwd=env.root, capture_output=True, text=True, timeout=TIMEOUT, env=child_env, check=False)  # noqa: S603
    if not report.exists():
        return Outcome(FAIL, {"exit_code": proc.returncode, "tail": proc.stdout[-1500:] + proc.stderr[-500:]}, failure="pytest produced no report")
    root = ET.parse(report).getroot()  # noqa: S314 - trusted file written by pytest in the audit's private workdir
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    attrs = suite.attrib if suite is not None else {}
    counts = {k: int(attrs.get(k, 0)) for k in ("tests", "failures", "errors", "skipped")}
    failed: list[dict[str, Any]] = []
    for case in root.iter("testcase"):
        for tag in ("failure", "error"):
            node = case.find(tag)
            if node is not None:
                failed.append({"test": f"{case.get('classname')}::{case.get('name')}", "kind": tag, "message": (node.get("message") or "")[:300]})
    ev = {"command": " ".join(cmd[1:]), "exit_code": proc.returncode, "counts": counts, "duration_s": float(attrs.get("time", 0) or 0),
          "failed": failed[:50], "summary_line": (proc.stdout.strip().splitlines() or [""])[-1][:200],
          "note": "Browser end-to-end tests (tests/e2e) are excluded here; they need Playwright and run in CI."}
    findings = [FindingDraft(rule_id="REG-TEST-FAILED", title=f"Test failed: {f['test']}", component="tests", severity=HIGH,
                             description=f["message"] or f["kind"], impact="A tested behaviour (often a security property) no longer holds.",
                             remediation="Investigate the failure; a failed security test is a release blocker.", evidence=f,
                             severity_basis="high: the suite contains security regression tests; triage may lower this for non-security tests",
                             reproduce=f"python -m pytest '{f['test']}'", fingerprint_material=f["test"]) for f in failed]
    if proc.returncode != 0 and not findings:
        return Outcome(FAIL, ev, failure=f"pytest exited with {proc.returncode}")
    return Outcome(FAIL if findings else PASS, ev, findings)


CHECKS = [CheckSpec("regression.test_suite", "Project test suite (unit, integration, property-based)", "regression", "tests", M_TEST,
                    check_test_suite, required=False)]
