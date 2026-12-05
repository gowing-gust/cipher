"""Security auditor: audit database, signing, CVSS, findings lifecycle, assurance fail-safes, exports and PDF."""

from __future__ import annotations

import json
import sqlite3
import sys
import zlib
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from backend.audit import assurance, cvss, findings, frameworks, netclient
from backend.audit.export import build_export, dumps, verify_export
from backend.audit.model import FAIL, NOT_RUN, PASS, SKIPPED, UNVERIFIED
from backend.audit.report_pdf import render
from backend.audit.secrets_scan import mask
from backend.audit.store import AuditStore, canonical

ROOT = Path(__file__).resolve().parents[1]


def make_store(tmp: Path) -> AuditStore:
    return AuditStore(tmp / "audit", tmp / "audit-signing")


# ---------------------------------------------------------------- audit database
def test_store_chain_verifies_and_persists_across_restarts(tmp_path):
    s = make_store(tmp_path)
    for i in range(5):
        s.append("note", "A-20260101-00000000", f"s{i}", {"i": i})
    fp = s.signer.fingerprint
    assert s.verify_chain()["valid"]
    s.close()
    s2 = make_store(tmp_path)  # "restart"
    assert s2.count() == 6 and s2.signer.fingerprint == fp
    assert s2.verify_chain()["valid"]
    assert [r["payload"]["i"] for r in s2.query(kind="note")] == [0, 1, 2, 3, 4]


@pytest.mark.parametrize("tamper", ["payload", "delete", "signature", "reorder"])
def test_store_detects_tampering(tmp_path, tamper):
    s = make_store(tmp_path)
    for i in range(4):
        s.append("note", None, None, {"i": i})
    s.close()
    db = sqlite3.connect(tmp_path / "audit" / "audit.db")
    with pytest.raises(sqlite3.IntegrityError):  # ordinary writes are refused by triggers ...
        db.execute("DELETE FROM records WHERE seq = 3")
    # ... but someone with file access can drop them; the hash chain and signatures must still catch it.
    for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        db.execute(f"DROP TRIGGER {name}")
    if tamper == "payload":
        db.execute("UPDATE records SET payload = ? WHERE seq = 3", (json.dumps({"i": 99}),))
    elif tamper == "delete":
        db.execute("DELETE FROM records WHERE seq = 3")
    elif tamper == "signature":
        db.execute("UPDATE records SET signature = ? WHERE seq = 2", ("00" * 64,))
    else:
        db.execute("UPDATE records SET seq = 99 WHERE seq = 2")
    db.commit()
    db.close()
    r = make_store(tmp_path).verify_chain()
    assert not r["valid"] and r["problems"]


def test_store_has_no_update_or_delete_api(tmp_path):
    s = make_store(tmp_path)
    assert not any(hasattr(s, n) for n in ("update", "delete", "remove", "overwrite", "clear"))


def test_signing_key_is_separate_and_private(tmp_path):
    s = make_store(tmp_path)
    key = tmp_path / "audit-signing" / "audit-signing-ed25519.pem"
    assert key.is_file() and not (tmp_path / "audit" / key.name).exists()
    if hasattr(key, "stat") and __import__("os").name == "posix":
        assert key.stat().st_mode & 0o077 == 0
    assert s.signer.public_pem.startswith(b"-----BEGIN PUBLIC KEY")


# ---------------------------------------------------------------- CVSS
@pytest.mark.parametrize(("vector", "score", "rating"), [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "medium"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, "low"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0, "informational"),
])
def test_cvss_reference_scores(vector, score, rating):
    """Reference values from the FIRST CVSS v3.1 calculator / specification examples."""
    assert cvss.base_score(vector) == score
    assert cvss.rating(score) == rating


@pytest.mark.parametrize("bad", ["", "CVSS:3.1/AV:N", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                 "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H"])
def test_cvss_rejects_invalid_vectors(bad):
    with pytest.raises(cvss.CvssError):
        cvss.base_score(bad)


METRIC = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}


@settings(max_examples=300, deadline=None)
@given(st.fixed_dictionaries({k: st.sampled_from(v) for k, v in METRIC.items()}))
def test_cvss_property_bounds_and_monotonic_impact(m):
    vec = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in METRIC)
    s = cvss.base_score(vec)
    assert 0.0 <= s <= 10.0 and round(s, 1) == s
    if m["C"] == m["I"] == m["A"] == "N":
        assert s == 0.0
    higher = dict(m, C="H")
    assert cvss.base_score("CVSS:3.1/" + "/".join(f"{k}:{higher[k]}" for k in METRIC)) >= s


@settings(max_examples=200, deadline=None)
@given(st.recursive(st.none() | st.booleans() | st.integers() | st.text(), lambda c: st.lists(c) | st.dictionaries(st.text(), c), max_leaves=20))
def test_canonical_json_is_deterministic(obj):
    assert canonical(obj) == canonical(json.loads(canonical(obj)))


@settings(max_examples=200)
@given(st.text(min_size=12, max_size=200))
def test_secret_mask_never_reveals_more_than_a_prefix(secret):
    m = mask(secret)
    assert secret not in m or len(secret) <= 4


# ---------------------------------------------------------------- network
def test_network_client_is_disabled_unless_explicitly_enabled():
    with pytest.raises(netclient.NetworkDisabled):
        netclient.request_json("https://api.osv.dev/v1/querybatch", {"queries": []}, enabled=False)
    with pytest.raises(ValueError):
        netclient.request_json("https://example.com/x", None, enabled=True)
    with pytest.raises(ValueError):
        netclient.request_json("http://api.osv.dev/v1/query", None, enabled=True)


# ---------------------------------------------------------------- findings lifecycle
def _created(store, fid, check="sast.code", sev="high"):
    store.append("finding_created", "A-20260101-00000001", fid, {"fingerprint": fid.lower(),
        "rule_id": "PY-EVAL", "title": "t", "severity": sev, "check_id": check, "component": "c"})


def test_triage_requires_justification_and_cannot_resolve(tmp_path):
    s = make_store(tmp_path)
    _created(s, "CF-0001")
    with pytest.raises(findings.FindingError):
        findings.triage(s, "CF-0001", "false_positive", "too short", "admin")
    with pytest.raises(findings.FindingError):
        findings.triage(s, "CF-0001", "resolved", "x" * 40, "admin")
    f = findings.triage(s, "CF-0001", "accepted_risk", "Only reachable by the local administrator account.", "admin")
    assert f["status"] == "accepted_risk"
    assert [h["event"] for h in f["history"]] == ["created", "accepted_risk"]  # history kept


def test_fix_applied_is_not_resolution(tmp_path):
    s = make_store(tmp_path)
    _created(s, "CF-0001")
    findings.mark_fix(s, "CF-0001", "fix_applied", {"summary": "changed code"}, "admin")
    f = findings.build_state(s)["CF-0001"]
    assert f["status"] == "fix_applied" and f["resolved_at"] is None
    assert findings.counts(findings.build_state(s))["unresolved"] == 1


# ---------------------------------------------------------------- assurance fail-safes
def _results(**over):
    base = {cid: {"result": PASS, "category": cat, "required": True} for cid, cat in [
        ("inventory.files", "inventory"), ("sast.code", "sast"), ("sast.network_egress", "sast"), ("secrets.scan", "secrets"),
        ("deps.lock", "dependencies"), ("deps.sbom", "dependencies"), ("deps.vulnerabilities", "dependencies"),
        ("config.runtime", "config"), ("crypto.roundtrip", "crypto"), ("access.session_required", "access"),
        ("regression.test_suite", "regression"), ("external.bandit", "external"), ("verify.doc_claims", "verification"),
        ("verify.coverage", "verification"), ("verify.against_previous", "verification")]}
    for k, v in over.items():
        base[k.replace("__", ".")]["result"] = v
    return base


def test_missing_evidence_is_never_a_pass():
    a = assurance.compute(_results(deps__vulnerabilities=NOT_RUN), complete=False, partial=False, findings_state={})
    assert a["level"] == 0
    a = assurance.compute(_results(deps__vulnerabilities=SKIPPED), complete=False, partial=False, findings_state={})
    assert a["level"] == 0


def test_partial_audit_never_passes_any_level():
    a = assurance.compute(_results(), complete=True, partial=True, findings_state={}, frameworks_summary={"not_assessed_applicable": 0})
    assert a["level"] == 0 and "L1.not_partial" in a["next_level_blockers"]


def test_incomplete_or_partial_audit_cannot_reach_level_3():
    for complete, partial in ((False, False), (True, True)):
        a = assurance.compute(_results(), complete=complete, partial=partial, findings_state={},
                              frameworks_summary={"not_assessed_applicable": 0})
        assert a["level"] < 3


def test_unresolved_critical_blocks_and_level_4_is_never_awarded():
    crit = {"CF-0001": {"id": "CF-0001", "status": "open", "severity": "critical"}}
    a = assurance.compute(_results(), complete=True, partial=False, findings_state=crit, frameworks_summary={"not_assessed_applicable": 0})
    assert a["level"] == 0
    best = assurance.compute(_results(), complete=True, partial=False, findings_state={}, frameworks_summary={"not_assessed_applicable": 0})
    assert best["level"] <= 3 and assurance.MAX_COMPUTED_LEVEL == 3
    assert "not a certification" in best["statement"]


def test_unverified_crypto_property_is_reported_as_unverified():
    r = _results()
    r["crypto.constant_time"] = {"result": UNVERIFIED, "category": "crypto", "required": False}
    a = assurance.compute(r, complete=True, partial=False, findings_state={})
    assert "crypto.constant_time" in a["unverified_properties"]


def test_failed_check_stays_visible_in_frameworks():
    data = frameworks.load()
    assert len(data["controls"]) >= 150
    r = _results(sast__code=FAIL)
    out = frameworks.assess(r, {}, "A-20260101-00000001", "2026-01-01T00:00:00Z")
    by = {c["id"]: c for c in out["controls"]}
    affected = [c for c in out["controls"] if "sast.code" in c["evidence"].get("checks", {})]
    assert affected and all(c["status"] != "Verified" for c in affected)
    assert all(c["status"] in frameworks.STATUSES for c in by.values())
    assert "not compliance" in out["summary"]["disclaimer"].lower()


# ---------------------------------------------------------------- exports and PDF
def _audit_store(tmp_path):
    from backend.audit.env import AuditOptions, make_env
    from backend.audit.runner import run_audit
    s = make_store(tmp_path)
    env = make_env(options=AuditOptions(only=["crypto.kat", "crypto.tamper_every_byte", "config.security_headers"], external_tools=False),
                   workdir=tmp_path / "work")
    res = run_audit(s, env)
    return s, res["audit_id"]


def test_export_is_signed_and_tampering_is_detected(tmp_path):
    s, aid = _audit_store(tmp_path)
    exp = json.loads(dumps(build_export(s, aid)))
    ok = verify_export(exp, s.signer.fingerprint)
    assert ok["valid"], ok
    bad = json.loads(json.dumps(exp))
    bad["records"][-1]["payload"]["complete"] = True
    assert not verify_export(bad, s.signer.fingerprint)["valid"]
    assert not verify_export(exp, "00:" * 15 + "00")["valid"]  # wrong expected signer


def test_partial_audit_is_recorded_as_incomplete(tmp_path):
    s, aid = _audit_store(tmp_path)
    from backend.audit.runner import latest
    L = latest(s)
    assert L["audit_id"] == aid and L["partial"] and not L["complete"]
    assert L["assurance"]["level"] == 0


def test_pdf_report_is_a_valid_pdf(tmp_path):
    s, aid = _audit_store(tmp_path)
    pdf = render(build_export(s, aid), s.verify_chain())
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
    text = b"".join(zlib.decompress(part.split(b"stream\n", 1)[1].rsplit(b"\nendstream", 1)[0])
                    for part in pdf.split(b"endobj") if b"/FlateDecode" in part and b"stream\n" in part)
    assert aid.encode() in text and b"not a certification" in text


def test_packaged_build_never_runs_itself_as_python_and_restores_loader_paths(monkeypatch):
    """Regression (found by the packaged smoke test): in a PyInstaller build sys.executable is CIPHER, and the
    bootloader's library path must not leak into third-party tools."""
    from backend.audit import external_tools as et
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/bundle/_internal")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/usr/local/lib")
    monkeypatch.setenv("DYLD_LIBRARY_PATH", "/bundle/_internal")
    monkeypatch.delenv("DYLD_LIBRARY_PATH_ORIG", raising=False)
    child = et._child_env()
    assert child["LD_LIBRARY_PATH"] == "/usr/local/lib" and "LD_LIBRARY_PATH_ORIG" not in child
    assert "DYLD_LIBRARY_PATH" not in child
    cmd = et._tool("json", "definitely-not-on-path-cipher")  # an importable module must not be run via sys.executable
    assert cmd is None or cmd[0] != sys.executable


def test_crypto_static_checks_read_the_audited_tree_not_the_import_location(tmp_path):
    """Regression: in a package the engine is imported from the bundle, but its source is read from the audit root."""
    import shutil

    from backend.audit import crypto_audit
    from backend.audit.env import make_env
    root = tmp_path / "tree"
    (root / "backend" / "core").mkdir(parents=True)
    shutil.copy2(ROOT / "backend" / "core" / "engine.py", root / "backend" / "core" / "engine.py")
    env = make_env(root=root, workdir=tmp_path / "work", data_dir=tmp_path / "data")
    try:
        assert crypto_audit.check_encoding_vs_encryption(env).result == "pass"
        assert crypto_audit.unverified_constant_time(env).result == "unverified"
    finally:
        env.cleanup()


# ---------------------------------------------------------------- regressions for the independent review (C2, C6)
@pytest.mark.parametrize("status", ["false_positive", "accepted_risk", "fix_applied", "fix_proposed"])
@pytest.mark.parametrize("sev,level", [("critical", 1), ("high", 2)])
def test_triage_never_unblocks_a_critical_or_high_finding(status, sev, level):
    st = {"CF-0001": {"id": "CF-0001", "status": status, "severity": sev}}
    a = assurance.compute(_results(), complete=True, partial=False, findings_state=st, frameworks_summary={"not_assessed_applicable": 0})
    assert a["level"] < level


def test_export_with_duplicate_keys_is_rejected(tmp_path):
    s, aid = _audit_store(tmp_path)
    text = dumps(build_export(s, aid))
    assert verify_export(text, s.signer.fingerprint)["valid"]
    dup = text.replace(b'{', b'{"format": "x", ', 1)  # a second "format" key in the top-level object
    r = verify_export(dup, s.signer.fingerprint)
    assert not r["valid"] and "duplicate" in r["problems"][0]
    assert not verify_export(b"[1, 2]")["valid"] and not verify_export({"format": "cipher-audit-export/1"})["valid"]


def test_comparison_with_previous_audit_ignores_same_phase_checks(tmp_path):
    """Found by the second self-audit: verify.* checks of the current audit run after this comparison, so they
    must not be reported as coverage lost; a real regression in another check must still be reported."""
    from types import SimpleNamespace

    from backend.audit import verification
    prev = {"sast.code": PASS, "crypto.kat": PASS, "verify.coverage": PASS, "verify.doc_claims": FAIL}
    cur = {"sast.code": SimpleNamespace(result=FAIL), "crypto.kat": SimpleNamespace(result=PASS)}
    env = SimpleNamespace(cache={"previous_results": prev, "previous_audit_id": "A-20260101-00000001", "results": cur})
    out = verification.check_against_previous(env)
    assert out.evidence["coverage_lost"] == [] and out.evidence["regressions"] == ["sast.code"]
    assert [f.rule_id for f in out.findings] == ["VER-REGRESSION"]
