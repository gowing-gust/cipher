import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.core import engine as ce  # noqa: E402

# Windows has no POSIX permission bits: os.chmod only toggles the read-only flag and
# st_mode always reports 0o666/0o777. There, CIPHER's data folder (%APPDATA%\CIPHER)
# is protected by the user profile's ACL instead (see SECURITY.md). Tests that assert
# mode bits are therefore meaningful only on macOS and Linux.
posix_permissions = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX permission bits do not exist on Windows (ACL-based)")

FAST = 100_000  # minimum accepted iteration count; keeps the suite fast
PW = "a strong password"


@pytest.fixture
def pw():
    return ce.PasswordSecret("correct horse battery staple")


@pytest.fixture
def key():
    return ce.KeySecret(ce.generate_key())


def make_client(data_dir, **kw):
    from fastapi.testclient import TestClient

    from backend.api.app import create_app
    app = create_app(data_dir, **kw)
    app.state.ctx.settings.update({"argon2_memory_mib": 19, "argon2_iterations": 1})  # fast but valid
    c = TestClient(app, base_url="http://127.0.0.1", headers={"X-Cipher-Client": "1"})
    c.data_dir = Path(data_dir)
    c.ctx = app.state.ctx
    return c


@pytest.fixture
def client(tmp_path):
    c = make_client(tmp_path / "data")
    with c:
        yield c


# ---------------- helpers shared by API tests ------------------------------- #

def cred(**kw):
    return {"mode": "password", "password": PW, **kw}


def data_of(r, status=200):
    assert r.status_code == status, r.text
    body = r.json()
    assert body["ok"] is True
    return body["data"]


def error_of(r, status):
    assert r.status_code == status, r.text
    body = r.json()
    assert body["ok"] is False and set(body["error"]) == {"code", "message"}
    return body["error"]["code"]


def upload(client, data, name="doc.bin"):
    return data_of(client.post("/api/v1/uploads", params={"name": name}, content=data), 201)


def wait_job(client, job_id, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        j = data_of(client.get(f"/api/v1/jobs/{job_id}"))
        if j["state"] not in ("queued", "running"):
            return j
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def run_job(client, kind, data, name="doc.bin", credential=None, **opts):
    """Upload `data`, run an encrypt/decrypt/verify job, and return the finished job."""
    up = upload(client, data, name)
    r = client.post(f"/api/v1/{kind}/file", json={"upload_id": up["upload_id"],
                                                   "credential": credential or cred(), **opts})
    if r.status_code != 202:
        return r
    return wait_job(client, data_of(r, 202)["job_id"])


def download(client, job):
    assert job["state"] == "succeeded", job
    r = client.get(job["download_url"], headers={"X-Cipher-Client": ""})
    assert r.status_code == 200
    return r.content
