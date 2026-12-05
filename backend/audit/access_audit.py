"""Authentication, authorisation, session and request-handling tests.

Every test runs against a FRESH CIPHER application created for the audit, with
its own temporary data folder and a random access token, called in-process
(no sockets). The user's running instance, data and key store are not touched.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import tempfile
import time
from dataclasses import replace
from typing import Any

from ..core import engine as ce
from .asgi_client import ASGIClient, Response
from .env import AuditEnv
from .model import (
    CRITICAL,
    FAIL,
    HIGH,
    LOW,
    M_TEST,
    MEDIUM,
    PASS,
    CheckSpec,
    FindingDraft,
    Outcome,
)

PW = "audit-password-" + "x" * 4  # throw-away credential for the isolated app only


class Isolated:
    def __init__(self, env: AuditEnv):
        from ..api.app import create_app
        self.token = secrets.token_urlsafe(32)
        self.dir = env.workdir / "isolated-app"
        saved_tempdir = tempfile.tempdir  # create_app redirects tempfile into its data folder; restore it afterwards
        try:
            cfg = replace(env.config, data_dir=self.dir, max_json_mib=1, max_upload_mib=4, job_workers=1)
            self.app = create_app(self.dir, access_token=self.token, config=cfg)
        finally:
            tempfile.tempdir = saved_tempdir
        self.ctx = self.app.state.ctx
        self.ctx.settings.update({"argon2_memory_mib": 19, "argon2_iterations": 2, "chunk_size_kib": 1})
        self.anon = ASGIClient(self.app)
        self.client = ASGIClient(self.app)
        self.client.default_headers = {"cookie": f"cipher_session={self.token}", "x-cipher-client": "1"}

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.ctx.jobs.shutdown()
        with contextlib.suppress(Exception):
            self.ctx.keystore.lock()

    # helpers ---------------------------------------------------------------
    def cred(self, password: str = PW) -> dict[str, str]:
        return {"mode": "password", "password": password}

    def upload(self, data: bytes, name: str) -> dict[str, Any]:
        r = self.client.post("/api/v1/uploads", params={"name": name}, content=data)
        if r.status != 201:
            raise RuntimeError(f"upload failed with HTTP {r.status}")
        return r.json()["data"]

    def job(self, kind: str, data: bytes, name: str = "doc.bin", credential: dict[str, str] | None = None, **opts: Any) -> dict[str, Any]:
        up = self.upload(data, name)
        r = self.client.post(f"/api/v1/{kind}/file", json_body={"upload_id": up["upload_id"], "credential": credential or self.cred(), **opts})
        if r.status != 202:
            return {"state": "rejected", "http": r.status, "body": r.json()}
        jid = r.json()["data"]["job_id"]
        end = time.monotonic() + 60
        while time.monotonic() < end:
            j: dict[str, Any] = self.client.get(f"/api/v1/jobs/{jid}").json()["data"]
            if j["state"] not in ("queued", "running"):
                return j
            time.sleep(0.02)
        raise RuntimeError("job did not finish within 60 s")

    def output_files(self) -> list[str]:
        out = self.dir / "output"
        return sorted(p.name for p in out.iterdir()) if out.exists() else []


def isolated(env: AuditEnv) -> Isolated:
    if "isolated" not in env.cache:
        app = Isolated(env)
        env.cache["isolated"] = app
        env.cleanups.append(app.close)
    iso: Isolated = env.cache["isolated"]
    return iso


def _f(rule: str, title: str, sev: str, desc: str, ev: dict[str, Any], impact: str, fix: str, *, cvss: str | None = None,
       cwe: str | None = None, component: str = "access-control", file: str = "backend/api/security.py") -> FindingDraft:
    score = None
    if cvss:
        from .cvss import base_score
        score = base_score(cvss)
    return FindingDraft(rule_id=rule, title=title, description=desc, component=component, severity=sev, impact=impact,
                        remediation=fix, evidence=ev, file=file, cvss_vector=cvss, cvss_score=score, cwe=cwe,
                        severity_basis="CVSS v3.1 base score" if cvss else "rule default", fingerprint_material=rule,
                        reproduce="python -m backend.audit run --only access")


def _status_map(results: dict[str, Response]) -> dict[str, int]:
    return {k: v.status for k, v in results.items()}


# --------------------------------------------------------------------------- #
def check_session_required(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    paths = ["/api/v1/status", "/api/v1/keys", "/api/v1/settings", "/api/docs", "/api/openapi.json", "/api/v1/audit/summary", "/"]
    res = {p: iso.anon.get(p, headers={"x-cipher-client": "1"}) for p in paths}
    res["POST /api/v1/encrypt"] = iso.anon.post("/api/v1/encrypt", json_body={"text": "x", "credential": iso.cred()}, headers={"x-cipher-client": "1"})
    res["wrong cookie"] = iso.anon.get("/api/v1/status", headers={"x-cipher-client": "1", "cookie": "cipher_session=" + secrets.token_urlsafe(32)})
    res["malformed cookie"] = iso.anon.get("/api/v1/status", headers={"x-cipher-client": "1", "cookie": 'cipher_session="unterminated'})
    res["token on API path"] = iso.anon.get("/api/v1/status", params={"token": iso.token}, headers={"x-cipher-client": "1"})
    res["valid cookie"] = iso.client.get("/api/v1/status")
    codes = _status_map(res)
    unprotected = [k for k, v in codes.items() if k != "valid cookie" and v != 401]
    ev = {"responses": codes, "unprotected": unprotected}
    findings = []
    if unprotected:
        findings.append(_f("AUTH-SESSION-BYPASS", "Endpoint reachable without a valid session", CRITICAL, f"Not rejected with 401: {unprotected}.", ev,
                           "Another local account or process could use CIPHER's API.", "Apply the session check to every path.",
                           cvss="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", cwe="CWE-306"))
    if codes["valid cookie"] != 200:
        findings.append(_f("AUTH-SESSION-VALID-REJECTED", "Valid session rejected", MEDIUM, f"HTTP {codes['valid cookie']}.", ev,
                           "The application is unusable.", "Investigate the middleware.", cwe="CWE-703"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_session_cookie(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    good = iso.anon.get("/", params={"token": iso.token})
    bad = iso.anon.get("/", params={"token": "wrong-" + secrets.token_urlsafe(16)})
    cookie = (good.header("set-cookie") or "")
    low = cookie.lower()
    ev: dict[str, Any] = {"exchange_status": good.status, "cookie_flags": {"httponly": "httponly" in low, "samesite_strict": "samesite=strict" in low,
                                                           "path_root": "path=/" in low},
          "cookie_value_length": len(cookie.split(";")[0].split("=", 1)[-1]) if cookie else 0,
          "wrong_token_status": bad.status, "wrong_token_sets_cookie": bad.header("set-cookie") is not None,
          "token_entropy_bits": 256, "note": "Secure flag is not set because the server is plain HTTP on loopback; cookies are host-only."}
    problems = []
    if good.status != 303 or not all(ev["cookie_flags"].values()):
        problems.append("session cookie missing or lacks HttpOnly/SameSite=Strict/Path=/")
    if bad.status != 401 or ev["wrong_token_sets_cookie"]:
        problems.append("a wrong launch token is accepted")
    if problems:
        return Outcome(FAIL, ev, [_f("AUTH-COOKIE", "Session cookie handling defect", HIGH, "; ".join(problems), ev,
                                     "Session theft or fixation becomes easier.", "Set HttpOnly; SameSite=Strict and reject wrong tokens.", cwe="CWE-1004")])
    return Outcome(PASS, ev)


def check_client_header(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    cookie = {"cookie": f"cipher_session={iso.token}"}
    res = {"GET status": iso.anon.get("/api/v1/status", headers=cookie),
           "POST encrypt": iso.anon.post("/api/v1/encrypt", json_body={"text": "x", "credential": iso.cred()}, headers=cookie),
           "PUT settings": iso.anon.put("/api/v1/settings", json_body={"theme": "light"}, headers=cookie),
           "header value 0": iso.anon.get("/api/v1/status", headers={**cookie, "x-cipher-client": "0"})}
    codes = _status_map(res)
    bad = [k for k, v in codes.items() if v != 403]
    ev = {"responses": codes, "not_rejected": bad,
          "purpose": "Blocks cross-site request forgery: other websites cannot add this header without a CORS pre-flight."}
    if bad:
        return Outcome(FAIL, ev, [_f("AUTH-CSRF-HEADER", "API accepts requests without the X-Cipher-Client header", HIGH, f"Accepted: {bad}.", ev,
                                     "Cross-site request forgery from a malicious web page.", "Require the header on every API call.",
                                     cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N", cwe="CWE-352")])
    return Outcome(PASS, ev)


def check_host_and_cors(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    evil_host = ASGIClient(iso.app, host="attacker.example")
    evil_host.default_headers = dict(iso.client.default_headers)
    rebinding = evil_host.get("/api/v1/status")
    ok_hosts = {}
    for h in ("127.0.0.1:8765", "localhost:8765", "[::1]:8765"):
        c = ASGIClient(iso.app, host=h)
        c.default_headers = dict(iso.client.default_headers)
        ok_hosts[h] = c.get("/api/v1/status").status
    pre = iso.client.request("OPTIONS", "/api/v1/encrypt", headers={"origin": "https://attacker.example", "access-control-request-method": "POST",
                                                                   "access-control-request-headers": "x-cipher-client"})
    cross = iso.client.get("/api/v1/status", headers={"origin": "https://attacker.example"})
    acao = [pre.header("access-control-allow-origin"), cross.header("access-control-allow-origin")]
    ev = {"foreign_host_status": rebinding.status, "loopback_host_status": ok_hosts, "preflight_status": pre.status,
          "access_control_allow_origin": acao}
    findings = []
    if rebinding.status != 400:
        findings.append(_f("ACCESS-DNS-REBINDING", "Foreign Host header accepted", HIGH, f"HTTP {rebinding.status} for Host: attacker.example.", ev,
                           "DNS-rebinding attacks could reach the API from a web page.", "Validate the Host header.",
                           cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", cwe="CWE-350"))
    if any(acao):
        findings.append(_f("ACCESS-CORS", "Cross-origin access allowed", HIGH, f"Access-Control-Allow-Origin: {acao}.", ev,
                           "Other websites could read API responses.", "Do not enable CORS.", cwe="CWE-942"))
    if any(v != 200 for v in ok_hosts.values()):
        findings.append(_f("ACCESS-LOOPBACK-REJECTED", "Loopback host name rejected", LOW, f"{ok_hosts}.", ev, "Usability.", "Allow 127.0.0.1, localhost and [::1]."))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_live_headers(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    responses = {"200": iso.client.get("/api/v1/status"), "401": iso.anon.get("/api/v1/status"),
                 "404": iso.client.get("/api/v1/does-not-exist"), "403": iso.anon.get("/api/v1/status", headers={"cookie": f"cipher_session={iso.token}"})}
    required = {"content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff", "x-frame-options": "DENY",
                "referrer-policy": "no-referrer"}
    missing = {code: [h for h, v in required.items() if v not in (r.header(h) or "")] for code, r in responses.items()}
    missing = {k: v for k, v in missing.items() if v}
    ev = {"statuses": {k: r.status for k, r in responses.items()}, "missing": missing,
          "cache_control_on_api": responses["200"].header("cache-control")}
    if missing:
        # Middleware-generated rejections (401/403) have fixed bodies with no user input: lower contextual severity.
        only_static = set(missing) <= {"401", "403"}
        f = _f("ACCESS-HEADERS-MISSING", "Security headers missing from some responses", LOW if only_static else MEDIUM, f"{missing}.", ev,
               "Weaker browser-side protection for those responses.", "Add the same headers (including the CSP) to every response path.", cwe="CWE-693")
        if only_static:
            f.severity_basis = "low: affected responses are fixed server-generated texts (no user input reflected), so script injection is not possible through them"
        return Outcome(FAIL, ev, [f])
    return Outcome(PASS, ev)


def check_input_limits_and_errors(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    marker = "SECRET-MARKER-" + secrets.token_hex(6)
    big = iso.client.post("/api/v1/encrypt", content=b"{}", headers={"content-length": str(2 * 1024 * 1024), "content-type": "application/json"})
    badlen = iso.client.post("/api/v1/encrypt", content=b"{}", headers={"content-length": "abc", "content-type": "application/json"})
    invalid = iso.client.post("/api/v1/encrypt", json_body={"text": 5, "credential": {"mode": "password", "password": marker}, "extra": marker})
    malformed = iso.client.post("/api/v1/encrypt", content=("{" + marker).encode(), headers={"content-type": "application/json"})
    reflected = iso.client.get("/api/v1/<script>" + marker)
    weak = iso.client.post("/api/v1/encrypt", json_body={"text": "x", "credential": {"mode": "password", "password": "short"}})
    bodies = {"invalid": invalid, "malformed": malformed, "unknown_path": reflected}
    echoed = [k for k, r in bodies.items() if marker.encode() in r.body]
    envelope_ok = all(set(r.json().get("error", {})) == {"code", "message"} for r in (invalid, malformed, reflected, weak))
    ev = {"oversized_status": big.status, "invalid_content_length_status": badlen.status, "invalid_body_status": invalid.status,
          "malformed_json_status": malformed.status, "weak_password_status": weak.status, "echoed_marker_in": echoed,
          "uniform_error_envelope": envelope_ok}
    findings = []
    if big.status != 413 or badlen.status != 400:
        findings.append(_f("INPUT-SIZE-LIMIT", "Request size limit not enforced", MEDIUM, f"Oversized: {big.status}, bad length: {badlen.status}.", ev,
                           "Memory exhaustion.", "Reject by Content-Length and while streaming.", cwe="CWE-770"))
    if echoed:
        findings.append(_f("INFO-ECHO", "Error responses echo request content", MEDIUM, f"Marker echoed in: {echoed}.", ev,
                           "Passwords or plaintext could be reflected into responses and logs.", "Never echo input in errors.", cwe="CWE-209"))
    if invalid.status != 422 or weak.status not in (400, 422):
        findings.append(_f("INPUT-VALIDATION", "Invalid input not rejected as expected", MEDIUM, f"invalid={invalid.status} weak={weak.status}.", ev,
                           "Unexpected processing of invalid input.", "Validate request bodies strictly.", cwe="CWE-20"))
    if not envelope_ok:
        findings.append(_f("INFO-ERROR-FORMAT", "Error responses are not uniform", LOW, "Some errors lack the {code, message} envelope.", ev,
                           "Possible information disclosure through framework errors.", "Use the error envelope everywhere.", cwe="CWE-209"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_download_tokens_and_paths(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    job = iso.job("encrypt", os.urandom(3000), "report.pdf", destination="folder")
    ev: dict[str, Any] = {"encrypt_job_state": job.get("state")}
    if job.get("state") != "succeeded":
        raise RuntimeError(f"setup failed: encrypt job state {job.get('state')}")
    name = job["result"]["filename"]
    link = iso.client.post(f"/api/v1/storage/files/{name}/link").json()["data"]["url"]
    first = iso.anon.get(link, headers={"cookie": f"cipher_session={iso.token}"})
    second = iso.anon.get(link, headers={"cookie": f"cipher_session={iso.token}"})
    no_session = iso.anon.get(link)
    dl_job = iso.job("encrypt", b"abc", "a.txt")
    base = f"/api/v1/jobs/{dl_job['job_id']}/download"
    wrong_token = iso.client.get(base, params={"token": "x" * 43})
    traversal = {p: iso.client.post(f"/api/v1/storage/files/{p}/link").status for p in ("..%2F..%2Fsettings.json", ".hidden", "..", "%2Fetc%2Fpasswd")}
    up_name = iso.upload(b"x", "../../etc/passwd")["name"]
    ev.update({"storage_link_first": first.status, "storage_link_second": second.status, "storage_link_without_session": no_session.status,
               "job_download_wrong_token": wrong_token.status, "traversal_statuses": traversal, "upload_name_sanitised_to": up_name})
    problems = []
    if first.status != 200 or second.status != 404:
        problems.append("download link is not single-use")
    if no_session.status != 401:
        problems.append("download link works without a session")
    if wrong_token.status != 404:
        problems.append("job download accepts a wrong token")
    if any(s not in (400, 404) for s in traversal.values()) or "/" in up_name or ".." in up_name:
        problems.append("path traversal not blocked")
    if problems:
        return Outcome(FAIL, ev, [_f("ACCESS-DOWNLOAD", "Download or path authorisation defect", HIGH, "; ".join(problems), ev,
                                     "Files could be read or written outside the intended folder, or links reused.",
                                     "Use single-use tokens and strict filename validation.", cwe="CWE-22", file="backend/api/routes_system.py")])
    return Outcome(PASS, ev)


def check_fail_closed_decryption(env: AuditEnv) -> Outcome:
    """A file whose LAST chunk is corrupted must produce no output at all (earlier chunks would decrypt)."""
    from ..core import fileops
    iso = isolated(env)
    pw = ce.PasswordSecret(PW)
    blob = bytearray(ce.encrypt_bytes(os.urandom(20_000), pw, chunk_size=1024,
                                      password_kdf=ce.PasswordKdf(ce.KDF_ARGON2ID, 1, 8 * 1024, 1), metadata={"name": "x.bin"}))
    blob[-5] ^= 0xFF
    before = iso.output_files()
    tampered = iso.job("decrypt", bytes(blob), "x.bin.cipher", destination="folder")
    wrong = iso.job("decrypt", bytes(ce.encrypt_bytes(b"abc", pw, password_kdf=ce.PasswordKdf(ce.KDF_ARGON2ID, 1, 8 * 1024, 1))),
                    "y.cipher", credential=iso.cred("wrong-password-123"), destination="folder")
    after = iso.output_files()
    parts = [n for n in after if n.startswith(fileops.PART_PREFIX)]
    ev = {"tampered_job": {"state": tampered.get("state"), "error": (tampered.get("error") or {}).get("code"), "has_result": bool(tampered.get("result"))},
          "wrong_password_job": {"state": wrong.get("state"), "error": (wrong.get("error") or {}).get("code"), "has_result": bool(wrong.get("result"))},
          "new_output_files": sorted(set(after) - set(before)), "partial_files_left": parts}
    bad = (tampered.get("state") != "failed" or wrong.get("state") != "failed" or tampered.get("result") or wrong.get("result")
           or set(after) - set(before) or parts)
    if bad:
        return Outcome(FAIL, ev, [_f("CRYPTO-FAIL-OPEN", "Failed decryption leaves output", CRITICAL, "Output or partial files exist after an authentication failure.", ev,
                                     "Unauthenticated (possibly attacker-modified) plaintext is released.", "Write to a private temp file; publish only after full verification.",
                                     cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", cwe="CWE-354", component="services", file="backend/services/jobs.py")])
    return Outcome(PASS, ev)


def check_unlock_throttling(env: AuditEnv) -> Outcome:
    iso = isolated(env)
    ks_pw = "keystore-" + secrets.token_hex(6)
    iso.client.post("/api/v1/keystore/create", json_body={"password": ks_pw})
    iso.client.post("/api/v1/keystore/lock")
    codes = [iso.client.post("/api/v1/keystore/unlock", json_body={"password": f"wrong-{i}-attempt"}).status for i in range(6)]
    blocked = iso.client.post("/api/v1/keystore/unlock", json_body={"password": ks_pw})
    ev = {"wrong_attempt_statuses": codes, "correct_password_during_backoff": blocked.status,
          "retry_after": blocked.header("retry-after"),
          "note": "Back-off is in memory and resets when CIPHER restarts; it slows online guessing through the API only. "
                  "Offline guessing against a copied key store is limited by the password KDF, not by this throttle."}
    iso.ctx.keystore._blocked_until = 0
    if 429 in codes and blocked.status == 429:
        return Outcome(PASS, ev)
    return Outcome(FAIL, ev, [_f("AUTH-NO-THROTTLE", "Key store unlock is not rate limited", MEDIUM, f"Statuses: {codes}.", ev,
                                 "Faster online password guessing.", "Add exponential back-off.", cwe="CWE-307", component="key-management",
                                 file="backend/services/keystore.py")])


CHECKS = [
    CheckSpec("access.session_required", "Every path requires the session (no-cookie, wrong-cookie, malformed)", "access", "access-control", M_TEST, check_session_required),
    CheckSpec("access.session_cookie", "Launch-token exchange and cookie flags", "access", "access-control", M_TEST, check_session_cookie),
    CheckSpec("access.csrf_header", "CSRF protection header is required", "access", "access-control", M_TEST, check_client_header),
    CheckSpec("access.host_cors", "DNS-rebinding protection and no CORS", "access", "access-control", M_TEST, check_host_and_cors),
    CheckSpec("access.live_headers", "Security headers on success and error responses", "access", "access-control", M_TEST, check_live_headers),
    CheckSpec("access.input_errors", "Size limits, validation and non-echoing errors", "access", "api", M_TEST, check_input_limits_and_errors),
    CheckSpec("access.downloads_paths", "Single-use download links and path traversal", "access", "api", M_TEST, check_download_tokens_and_paths),
    CheckSpec("access.fail_closed", "Failed decryption releases no output", "access", "services", M_TEST, check_fail_closed_decryption),
    CheckSpec("access.unlock_throttle", "Key store unlock back-off", "access", "key-management", M_TEST, check_unlock_throttling),
]
