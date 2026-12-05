#!/usr/bin/env python3
"""Smoke test for a packaged CIPHER build (standard library only).

    python packaging/smoke_test.py path/to/cipher.exe        # Windows
    python packaging/smoke_test.py CIPHER.app/Contents/MacOS/CIPHER

It starts the executable with a temporary data folder and --no-browser, reads the
session token from its console output, then drives the real engine through the
local API:

  * cryptographic self-test passed; interface and bundled documentation served
  * text: encrypt -> decrypt round trip; the token header uses Argon2id (64 MiB, t=3, p=4)
  * wrong password and a modified token are both refused (HTTP 403), with no plaintext
  * file: upload -> encrypt -> download -> upload -> decrypt -> identical bytes
  * a truncated encrypted file is refused
  * quit through the API; the process exits with status 0

Exit status 0 means every check passed. Nothing is sent anywhere except 127.0.0.1.
"""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import subprocess  # noqa: S404 - launches the build under test
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

PW = "smoke-test passphrase \u00e9"  # non-ASCII on purpose (NFC normalisation)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Client:
    def __init__(self, base: str, token: str):
        self.base, self.token = base, token

    def call(self, method: str, path: str, body=None, raw: bytes | None = None, expect=200):
        headers = {"Cookie": f"cipher_session={self.token}", "X-Cipher-Client": "1"}
        data = None
        if raw is not None:
            data, headers["Content-Type"] = raw, "application/octet-stream"
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)  # noqa: S310 - http://127.0.0.1 only
        try:
            with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 - 127.0.0.1 only
                status, payload, ctype = r.status, r.read(), r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            status, payload, ctype = e.code, e.read(), e.headers.get("Content-Type", "")
        if status != expect:
            raise AssertionError(f"{method} {path}: HTTP {status} (expected {expect}): {payload[:300]!r}")
        return json.loads(payload) if "json" in ctype else payload


def check(cond: bool, what: str) -> None:
    if not cond:
        raise AssertionError(what)
    print(f"  ok  {what}", flush=True)


def token_header(token: str) -> dict:
    blob = token.split(".", 1)[1]
    raw = base64.urlsafe_b64decode(blob + "=" * (-len(blob) % 4))
    assert raw[:6] == b"CIPHER"
    hl = int.from_bytes(raw[7:9], "big")
    return json.loads(raw[9:9 + hl])


def run_job(c: Client, path: str, body: dict) -> dict:
    job = c.call("POST", path, body, expect=202)["data"]
    for _ in range(600):
        job = c.call("GET", f"/api/v1/jobs/{job['job_id']}")["data"]
        if job["state"] not in ("queued", "running"):
            return job
        time.sleep(0.1)
    raise AssertionError("job did not finish")


def smoke(exe: str) -> None:
    port = free_port()
    with tempfile.TemporaryDirectory(prefix="cipher-smoke-") as data:
        print(f"Starting {exe} on 127.0.0.1:{port}", flush=True)
        proc = subprocess.Popen([exe, "--no-browser", "--port", str(port), "--data-dir", data],  # noqa: S603
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace")
        lines: list[str] = []
        token = None
        deadline = time.time() + 120
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            lines.append(line)
            m = re.search(r"\?token=([A-Za-z0-9_-]+)", line)
            if m:
                token = m.group(1)
                break
        if not token:
            proc.kill()
            raise AssertionError("no launch link in the output:\n" + "".join(lines))
        threading.Thread(target=lambda: lines.extend(proc.stdout), daemon=True).start()
        try:
            c = Client(f"http://127.0.0.1:{port}", token)
            for _ in range(100):
                try:
                    st = c.call("GET", "/api/v1/status")["data"]
                    break
                except (urllib.error.URLError, ConnectionError):
                    time.sleep(0.1)
            else:
                raise AssertionError("the API did not answer on 127.0.0.1 within 10 seconds")
            check(st["self_test"]["passed"] is True, "cryptographic self-test passed")
            check(st["engine"]["kdf"] == "Argon2id", f"password KDF is Argon2id ({st['engine']['kdf_description']})")
            about = c.call("GET", "/api/v1/about")["data"]
            check(about["frozen"] is True, f"running the packaged build (CIPHER {about['version']}, {about['platform']})")
            html = c.call("GET", "/")
            check(b"<title>CIPHER" in html, "graphical interface is served")
            docs = c.call("GET", "/api/v1/docs/index")["data"]["docs"]
            missing = [d["slug"] for d in docs if not d["available"]]
            check(not missing, f"all {len(docs)} documentation pages are bundled (missing: {missing})")
            c.call("GET", "/api/v1/docs/page/cryptography")

            # Text
            cred = {"mode": "password", "password": PW}
            tok = c.call("POST", "/api/v1/encrypt", {"text": "smoke test \u2713", "credential": cred})["data"]["token"]
            hdr = token_header(tok)
            check(hdr["kdf"]["name"] == "Argon2id" and hdr["kdf"]["memory_kib"] == 65536
                  and hdr["kdf"]["iterations"] == 3 and hdr["kdf"]["lanes"] == 4,
                  "new data uses Argon2id m=64 MiB, t=3, p=4 (read from the token header)")
            out = c.call("POST", "/api/v1/decrypt", {"token": tok, "credential": cred})["data"]
            check(out["text"] == "smoke test \u2713" and out["verified"] is True, "text round trip")
            err = c.call("POST", "/api/v1/decrypt", {"token": tok, "credential": {"mode": "password", "password": "wrong password"}}, expect=403)
            check(err["error"]["code"] == "authentication_failed" and "text" not in json.dumps(err.get("data") or {}),
                  "wrong password refused (403), no plaintext")
            raw = bytearray(base64.urlsafe_b64decode(tok.split(".", 1)[1] + "=" * (-len(tok.split(".", 1)[1]) % 4)))
            raw[-5] ^= 0x01
            bad = "CIPHER1." + base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
            c.call("POST", "/api/v1/decrypt", {"token": bad, "credential": cred}, expect=403)
            check(True, "modified ciphertext refused (403)")

            # File
            payload = os.urandom(5 * 1024 * 1024 + 123)
            up = c.call("POST", "/api/v1/uploads?name=sample.bin", raw=payload, expect=201)["data"]
            job = run_job(c, "/api/v1/encrypt/file", {"upload_id": up["upload_id"], "credential": cred})
            check(job["state"] == "succeeded", "file encrypted")
            enc = c.call("GET", job["download_url"])
            check(isinstance(enc, bytes) and enc[:6] == b"CIPHER" and payload[:64] not in enc, "encrypted file downloaded")
            up2 = c.call("POST", "/api/v1/uploads?name=sample.bin.cipher", raw=enc, expect=201)["data"]
            check(up2["is_cipher"] is True, "encrypted file recognised")
            job = run_job(c, "/api/v1/decrypt/file", {"upload_id": up2["upload_id"], "credential": cred})
            check(job["state"] == "succeeded" and job["result"]["verified"] is True, "file decrypted and verified")
            dec = c.call("GET", job["download_url"])
            check(dec == payload, f"decrypted file is identical ({len(payload):,} bytes)")
            up3 = c.call("POST", "/api/v1/uploads?name=cut.cipher", raw=enc[:-1000], expect=201)["data"]
            job = run_job(c, "/api/v1/decrypt/file", {"upload_id": up3["upload_id"], "credential": cred})
            check(job["state"] == "failed" and "download_url" not in job, f"truncated file refused ({job['error']['code']})")

            # Built-in security auditor (offline; inspects the bundled source copy)
            c.call("POST", "/api/v1/audit/run", {"external_tools": False}, expect=202)
            for _ in range(600):
                prog = c.call("GET", "/api/v1/audit/progress")["data"]
                if not prog["running"]:
                    break
                time.sleep(0.5)
            check(not prog.get("error"), f"security self-audit ran in the package ({prog.get('error') or prog.get('last_audit_id')})")
            ov = c.call("GET", "/api/v1/audit/overview")["data"]
            run = c.call("GET", f"/api/v1/audit/runs/{ov['latest']['audit_id']}")["data"]
            inv = run["checks"]["inventory.files"]
            man = inv["evidence"].get("manifest", {})
            check(inv["result"] == "pass" and man.get("matches") is True,
                  f"auditor inspected {len(inv['evidence'].get('files', []))} bundled source files; manifest matches")
            check(run["checks"]["crypto.tamper_every_byte"]["result"] == "pass", "auditor crypto tests pass in the package")
            check(ov["latest"]["assurance"]["level"] < 4 and not ov["latest"]["complete"],
                  "offline audit is reported as incomplete (dependency vulnerability data not available offline)")
            check(c.call("GET", "/api/v1/audit/chain")["data"]["valid"] is True, "audit database chain verifies")
            pdf = c.call("GET", "/api/v1/audit/report.pdf")
            check(isinstance(pdf, bytes) and pdf.startswith(b"%PDF"), "PDF audit report generated")

            c.call("POST", "/api/v1/shutdown")
            code = proc.wait(30)
            check(code == 0, "quit through the API; process exited with status 0")
        except BaseException:
            print("".join(lines[-40:]), file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(10)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    try:
        smoke(sys.argv[1])
    except AssertionError as e:
        print(f"SMOKE TEST FAILED: {e}", file=sys.stderr)
        return 1
    print("SMOKE TEST PASSED", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
