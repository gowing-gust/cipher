# ruff: noqa: S603, S607 - tests start git and the auditor CLI with fixed argument lists in temporary folders
"""Security auditor against planted vulnerabilities (built at run time in a temporary tree), the remediation
approval gate and verified fixes, the audit API, and the real CIPHER tree."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.audit import findings, remediation, sast, secrets_scan
from backend.audit.env import AuditOptions, make_env
from backend.audit.inventory import build_inventory, load_policy
from backend.audit.runner import latest, run_audit
from backend.audit.store import AuditStore

FAKE_AWS = "AKIA" + "Q" * 16  # assembled at run time so this test file itself contains no key-shaped literal
VULN_PY = f'''import pickle
import subprocess

AWS_KEY = "{FAKE_AWS}"


def load(blob, expr):
    subprocess.call("ls " + expr, shell=True)
    return pickle.loads(blob), eval(expr)
'''


def planted_tree(tmp: Path) -> Path:
    root = tmp / "proj"
    (root / "app").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "mod.py").write_text(VULN_PY)
    (root / "app" / "page.js").write_text("export function show(el, s) { el.innerHTML = s; }\n")
    (root / "tests" / "test_ok.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n")
    return root


def rules(drafts):
    return {d.rule_id for d in drafts}


def test_sast_and_secret_scanner_find_planted_vulnerabilities(tmp_path):
    root = planted_tree(tmp_path)
    policy = load_policy()
    inv = build_inventory(root, policy)
    assert {e.path for e in inv.files} >= {"app/mod.py", "app/page.js", "tests/test_ok.py"}  # reports what was inspected
    s = sast.scan(inv, policy)
    found = rules(s["findings"])
    assert {"PY-EVAL", "PY-DESERIALIZE", "PY-SHELL"} <= found, found
    assert any(r.startswith("JS-") for r in found), found
    sec = secrets_scan.scan(inv, policy)
    hits = [d for d in sec["findings"] if d.rule_id == "SEC-AWS-KEY"]
    assert hits and hits[0].file == "app/mod.py"
    assert FAKE_AWS not in repr([d.to_dict() for d in sec["findings"]])  # the secret value is never stored


def test_clean_code_produces_no_findings(tmp_path):
    root = tmp_path / "clean"
    (root / "app").mkdir(parents=True)
    (root / "app" / "ok.py").write_text("import json\n\n\ndef parse(s):\n    return json.loads(s)\n")
    policy = load_policy()
    inv = build_inventory(root, policy)
    assert sast.scan(inv, policy)["findings"] == []
    assert secrets_scan.scan(inv, policy)["findings"] == []


def _git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_remediation_gate_and_verified_fix(tmp_path):
    root = planted_tree(tmp_path)
    (root / "app" / "mod.py").write_text("def calc(expr):\n    return eval(expr)\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init")
    store = AuditStore(tmp_path / "a", tmp_path / "k")
    env = make_env(options=AuditOptions(only=["sast.code"], external_tools=False), root=root, workdir=tmp_path / "w1")
    run_audit(store, env)
    fid = next(f["id"] for f in findings.listing(store) if f["rule_id"] == "PY-EVAL")
    patch = ("--- a/app/mod.py\n+++ b/app/mod.py\n@@ -1,2 +1,4 @@\n-def calc(expr):\n-    return eval(expr)\n"
             "+import ast\n+\n+\n+def calc(expr):\n+    return ast.literal_eval(expr)\n")
    prop = remediation.propose(store, root, load_policy(), fid, patch_text=patch)
    assert findings.build_state(store)[fid]["status"] == "fix_proposed"
    with pytest.raises(remediation.RemediationError, match="approval"):
        remediation.apply(store, root, load_policy(), prop["proposal_id"], approve=False, approve_security_critical=False)
    assert "eval(expr)" in (root / "app" / "mod.py").read_text()  # nothing changed without approval
    import os
    env_git = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    old = {k: os.environ.get(k) for k in env_git}
    os.environ.update(env_git)
    try:
        rec = remediation.apply(store, root, load_policy(), prop["proposal_id"], approve=True, approve_security_critical=False)
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    assert rec["status"] == "applied_and_verified" and rec["tests_after"]["passed"]
    assert rec["branch"].startswith("audit-fix/")
    f = findings.build_state(store)[fid]
    assert f["status"] == "resolved" and f["resolved_in"] == rec["verification_audit"]  # resolved by the verifying check, not by the edit
    assert store.verify_chain()["valid"]


def test_security_critical_change_needs_second_approval(tmp_path):
    root = Path(__file__).resolve().parents[1]
    store = AuditStore(tmp_path / "a", tmp_path / "k")
    store.append("finding_created", "A-20260101-00000001", "CF-0001", {"fingerprint": "x",
        "rule_id": "CRYPTO-PBKDF2-BELOW-OWASP", "title": "t", "severity": "low", "check_id": "crypto.kdf_parameters"})
    prop = remediation.propose(store, root, load_policy(), "CF-0001")
    assert prop["security_critical_files"] and "--approve-security-critical" in prop["requires"]
    with pytest.raises(remediation.RemediationError, match="security-critical"):
        remediation.apply(store, root, load_policy(), prop["proposal_id"], approve=True, approve_security_critical=False)
    refused = [h for h in remediation.history(store) if h["kind"] == "remediation_refused"]
    assert refused  # the refusal is recorded


def test_audit_api_routes(tmp_path):
    from backend.api.app import create_app
    app = create_app(tmp_path / "data")
    with TestClient(app, base_url="http://127.0.0.1", headers={"x-cipher-client": "1"}) as c:
        assert c.get("/api/v1/audit/overview").json()["data"]["status"] == "unassessed"
        assert c.get("/api/v1/audit/export.json").status_code == 404
        svc = app.state.ctx.audit_service()
        run_audit(svc.store, make_env(options=AuditOptions(only=["crypto.kat"], external_tools=False), workdir=tmp_path / "w"))
        ov = c.get("/api/v1/audit/overview").json()["data"]
        assert ov["latest"]["partial"] and ov["latest"]["assurance"]["level"] == 0
        aid = ov["latest"]["audit_id"]
        assert c.get(f"/api/v1/audit/runs/{aid}").json()["data"]["checks"]["crypto.kat"]["result"] == "pass"
        r = c.get("/api/v1/audit/report.pdf")
        assert r.status_code == 200 and r.content.startswith(b"%PDF")
        assert c.get("/api/v1/audit/export.json").json()["format"] == "cipher-audit-export/1"
        assert c.get("/api/v1/audit/chain").json()["data"]["valid"]
        assert c.get("/api/v1/audit/export.json", params={"audit_id": "../etc"}).status_code == 422
        assert c.put("/api/v1/audit/monitor", json={"interval_hours": 0}).status_code == 422
        assert c.put("/api/v1/audit/monitor", json={"enabled": True, "interval_hours": 12}).json()["data"]["enabled"] is True
        r = c.post("/api/v1/audit/external-assessments", json={"assessor": "Example Lab", "scope": "full", "date": "2026-01-02", "outcome": "report"})
        assert r.json()["data"][0]["assessor"] == "Example Lab"
        assert c.get("/api/v1/audit/overview").json()["data"]["latest"]["assurance"]["level"] < 4
        assert c.post("/api/v1/audit/findings/CF-9999/triage", json={"status": "open"}).status_code == 400
    # restart: history persists
    app2 = create_app(tmp_path / "data")
    with TestClient(app2, base_url="http://127.0.0.1", headers={"x-cipher-client": "1"}) as c:
        assert c.get("/api/v1/audit/overview").json()["data"]["latest"]["audit_id"] == aid


def test_audit_api_requires_session(tmp_path):
    from backend.api.app import create_app
    app = create_app(tmp_path / "data", access_token="t" * 43)
    with TestClient(app, base_url="http://127.0.0.1", headers={"x-cipher-client": "1"}) as c:
        for path in ("/api/v1/audit/overview", "/api/v1/audit/export.json", "/api/v1/audit/report.pdf"):
            assert c.get(path).status_code == 401
        assert c.post("/api/v1/audit/run", json={}).status_code == 401


def test_cli_offline_audit_is_incomplete_and_exit_code_signals_it(tmp_path):
    p = subprocess.run([sys.executable, "-m", "backend.audit", "--data-dir", str(tmp_path), "run", "--quiet", "--no-external",
                        "--only", "crypto.kat"], cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=300)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "complete=False" in p.stdout and "not a certification" in p.stdout


def test_real_tree_audit_inspects_every_tracked_file(tmp_path):
    store = AuditStore(tmp_path / "a", tmp_path / "k")
    run_audit(store, make_env(options=AuditOptions(only=["inventory.files", "sast.code", "secrets.scan"], external_tools=False),
                              workdir=tmp_path / "w"))
    L = latest(store)
    inv = L["inventory"]
    root = Path(__file__).resolve().parents[1]
    tracked = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True).stdout.split() if (root / ".git").exists() else []
    if tracked:
        assert inv["files"] >= len([t for t in tracked if (root / t).is_file()]) * 0.95


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_cli_creates_a_private_data_folder(tmp_path):
    """Regression (found by the self-audit, CFG-PERMISSIONS): the CLI created a new data folder with mode 0755."""
    data = tmp_path / "new-data"
    subprocess.run([sys.executable, "-m", "backend.audit", "--data-dir", str(data), "status"],
                   cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=120, check=False)
    assert data.is_dir() and (data.stat().st_mode & 0o077) == 0


def test_external_tools_scan_only_inventoried_files(tmp_path):
    """Regression (found by the self-audit): bandit scanned untracked build output under packaging/."""
    from backend.audit import external_tools
    root = tmp_path / "tree"
    (root / "backend").mkdir(parents=True)
    (root / "backend" / "app.py").write_text("x = 1\n", "utf-8")
    (root / "packaging" / "build" / "source").mkdir(parents=True)
    (root / "packaging" / "build" / "source" / "copy.py").write_text("x = 1\n", "utf-8")
    (root / "packaging" / "dist").mkdir(parents=True)
    (root / "packaging" / "dist" / "bundled.py").write_text("x = 1\n", "utf-8")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / ".gitignore").write_text("packaging/build/\npackaging/dist/\n", "utf-8")
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    env = make_env(root=root, workdir=tmp_path / "w", data_dir=tmp_path / "d")
    try:
        assert external_tools._targets(env) == ["backend/app.py"]
    finally:
        env.cleanup()


# ---------------------------------------------------------------- regressions for the independent review (C1, C3-C5)
def test_secret_on_a_line_flagged_by_another_rule_is_masked_everywhere(tmp_path):
    """C1: a token on a line that SAST also flags (verify=False) must not appear unmasked in SAST evidence."""
    token = "ghp_" + "A1b2C3d4E5" * 4  # assembled at run time; 44 characters
    root = tmp_path / "p"
    (root / "app").mkdir(parents=True)
    (root / "app" / "m.py").write_text(f'import requests\n\n\ndef f():\n    return requests.get("https://x.invalid", headers={{"a": "{token}"}}, verify=False)\n')
    policy = load_policy()
    inv = build_inventory(root, policy)
    out = repr([d.to_dict() for d in sast.scan(inv, policy)["findings"]]) + repr([d.to_dict() for d in secrets_scan.scan(inv, policy)["findings"]])
    assert token not in out and token[4:20] not in out
    assert "ghp_" in out or "SEC-" in out  # something was reported


def _repo_with_finding(tmp_path, rel="app/mod.py"):
    root = tmp_path / "r"
    (root / "app").mkdir(parents=True)
    (root / "app" / "mod.py").write_text("def calc(expr):\n    return eval(expr)\n")
    (root / "tests").mkdir()
    (root / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init")
    store = AuditStore(tmp_path / "a", tmp_path / "k")
    store.append("finding_created", "A-20260101-00000001", "CF-0001", {"fingerprint": "x", "rule_id": "PY-EVAL",
                 "title": "t", "severity": "high", "check_id": "sast.code", "file": rel})
    return root, store


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
@pytest.mark.parametrize("patch", [
    # deletion: '+++ /dev/null' hides the path from a parser that only reads '+++ b/'
    "diff --git a/backend/services/keystore.py b/backend/services/keystore.py\ndeleted file mode 100644\n"
    "--- a/backend/services/keystore.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
    # a non-standard prefix
    "--- x/backend/services/keystore.py\n+++ y/backend/services/keystore.py\n@@ -1 +1 @@\n-x\n+y\n",
    # a second file hidden after an innocent one
    "--- a/app/mod.py\n+++ b/app/mod.py\n@@ -1 +1 @@\n-a\n+b\n--- a/backend/api/security.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
    # a pure rename away from a security-critical file (git's numstat lists only the new name)
    "diff --git a/backend/services/keystore.py b/app/k.py\nsimilarity index 100%\nrename from backend/services/keystore.py\nrename to app/k.py\n",
])
def test_diff_header_tricks_cannot_bypass_the_security_critical_gate(tmp_path, patch):
    """C3: the touched-file list comes from git's own reading of the patch."""
    root, store = _repo_with_finding(tmp_path)
    try:
        prop = remediation.propose(store, root, load_policy(), "CF-0001", patch_text=patch)
    except remediation.RemediationError:
        return  # refusing the patch outright is also safe
    assert prop["security_critical_files"], prop["files"]
    with pytest.raises(remediation.RemediationError, match="security-critical|cannot read|disagree"):
        remediation.apply(store, root, load_policy(), prop["proposal_id"], approve=True, approve_security_critical=False)


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_fix_is_reverted_and_reopened_when_the_verifying_check_does_not_run(tmp_path, monkeypatch):
    """C4 + C5: a verification run in which the originating check errored is not a verification; the change is
    reverted (only the patched file) and the finding ends up open again, never resolved."""
    root, store = _repo_with_finding(tmp_path)
    (root / "notes.txt").write_text("unrelated uncommitted work\n")
    patch = ("--- a/app/mod.py\n+++ b/app/mod.py\n@@ -1,2 +1,4 @@\n-def calc(expr):\n-    return eval(expr)\n"
             "+import ast\n+\n+\n+def calc(expr):\n+    return ast.literal_eval(expr)\n")
    prop = remediation.propose(store, root, load_policy(), "CF-0001", patch_text=patch)
    import backend.audit.runner as runner_mod

    def broken_audit(st, env, **kw):
        return {"audit_id": "A-20260101-deadbeef", "complete": False, "findings": {"observed": []},
                "results": {"sast.code": {"result": "error"}}}
    monkeypatch.setattr(runner_mod, "run_audit", broken_audit)
    for k in ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"):
        monkeypatch.setenv(k, "t")
    for k in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"):
        monkeypatch.setenv(k, "t@example.invalid")
    with pytest.raises(remediation.RemediationError, match="did not run"):
        remediation.apply(store, root, load_policy(), prop["proposal_id"], approve=True, approve_security_critical=False)
    assert "eval(expr)" in (root / "app" / "mod.py").read_text()  # reverted
    assert (root / "notes.txt").exists()  # unrelated work untouched
    f = findings.build_state(store)["CF-0001"]
    assert f["status"] in ("open", "reopened")
    assert store.verify_chain()["valid"]
