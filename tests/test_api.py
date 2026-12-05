"""Local API tests: envelope, security, text, key store, settings, activity, storage."""
import pytest

from backend.core import engine as ce
from conftest import PW, cred, data_of, error_of, make_client, posix_permissions, run_job

# ---------------- security plumbing ---------------------------------------- #


def test_requires_client_header(client):
    from fastapi.testclient import TestClient
    bare = TestClient(client.app, base_url="http://127.0.0.1")
    r = bare.post("/api/v1/encrypt", json={"text": "x", "credential": cred()})
    assert error_of(r, 403) == "forbidden"


@pytest.mark.parametrize("host", ["evil.example.com", "testserver", "127.0.0.1.evil.example"])
def test_rejects_foreign_host(client, host):
    assert client.get("/api/v1/status", headers={"Host": host}).status_code == 400


@pytest.mark.parametrize("host", ["127.0.0.1:8765", "localhost:8765", "[::1]:8765"])
def test_accepts_loopback_hosts(client, host):
    assert client.get("/api/v1/status", headers={"Host": host}).status_code == 200


def test_security_headers(client):
    r = client.get("/api/v1/status")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_security_headers_on_errors_too(client):
    r = client.post("/api/v1/decrypt", json={"token": "nope", "credential": cred()})
    assert r.status_code == 400 and r.headers["x-content-type-options"] == "nosniff"


def test_status(client):
    s = data_of(client.get("/api/v1/status"))
    assert s["self_test"]["passed"] and s["local_only"]
    assert s["engine"]["algorithm"] == "AES-256-GCM" and s["engine"]["format_version"] == 2
    assert s["engine"]["readable_versions"] == [1, 2]
    from backend import __version__
    assert s["version"] == __version__ == "2.1.0"


def test_about_lists_dependencies(client):
    a = data_of(client.get("/api/v1/about"))
    assert a["dependencies"]["cryptography"] and a["dependencies"]["fastapi"]
    assert "OpenSSL" in a["openssl"] and a["license"] == "MIT"


def test_unknown_endpoint_uses_envelope(client):
    assert error_of(client.get("/api/v1/does-not-exist"), 404) == "not_found"


def test_unversioned_v1_paths_are_gone(client):
    assert client.post("/api/text/encrypt", json={}).status_code == 404


def test_openapi_available(client):
    spec = client.get("/api/openapi.json").json()
    for path in ("/api/v1/encrypt", "/api/v1/decrypt", "/api/v1/encrypt/file", "/api/v1/decrypt/file",
                 "/api/v1/keys/generate", "/api/v1/status"):
        assert path in spec["paths"]


@pytest.mark.parametrize("body", [
    {"text": 12345, "credential": {"password": "TOPSECRETPW"}},
    {"credential": {"password": "TOPSECRETPW"}},
    {"text": "x"},
    {"text": "x", "credential": {"mode": "magic", "password": "TOPSECRETPW"}},
    {"text": "x", "credential": {"password": "TOPSECRETPW"}, "unexpected": True},
])
def test_invalid_requests_rejected_without_echo(client, body):
    r = client.post("/api/v1/encrypt", json=body)
    assert error_of(r, 422) == "invalid_request"
    assert "TOPSECRETPW" not in r.text


def test_malformed_json(client):
    r = client.post("/api/v1/encrypt", content=b"{not json", headers={"content-type": "application/json"})
    assert error_of(r, 422) == "invalid_request"


def test_oversized_json_rejected_by_content_length(client):
    big = b'{"text":"' + b"a" * (65 * 1024 * 1024) + b'"}'
    r = client.post("/api/v1/encrypt", content=big, headers={"content-type": "application/json"})
    assert error_of(r, 413) == "payload_too_large"


def test_oversized_streamed_body_rejected(tmp_path):
    from backend.config import Config
    c = make_client(tmp_path / "d", config=Config(max_json_mib=1))

    def gen():
        for _ in range(3):
            yield b"x" * (600 * 1024)
    with c:
        r = c.post("/api/v1/encrypt", content=gen(), headers={"content-type": "application/json"})
        assert error_of(r, 413) == "payload_too_large"


def test_session_token_required(tmp_path):
    """With an access token (the launcher always uses one), requests need the session cookie."""
    from fastapi.testclient import TestClient

    from backend.api.app import create_app
    c = TestClient(create_app(tmp_path / "d", access_token="T0KEN-abc"), base_url="http://127.0.0.1", headers={"X-Cipher-Client": "1"},
                   follow_redirects=False)
    assert error_of(c.get("/api/v1/status"), 401) == "unauthorized"
    assert c.get("/?token=wrong").status_code == 401
    assert c.get("/api/v1/status?token=T0KEN-abc").status_code == 401  # tokens are exchanged on the page only
    r = c.get("/?token=T0KEN-abc")
    assert r.status_code == 303 and "httponly" in r.headers["set-cookie"].lower()
    assert "samesite=strict" in r.headers["set-cookie"].lower()
    assert c.get("/api/v1/status").status_code == 200


def test_bad_cookie_header_is_unauthorized_not_500(tmp_path):
    from fastapi.testclient import TestClient

    from backend.api.app import create_app
    c = TestClient(create_app(tmp_path / "d", access_token="T0KEN-abc"), base_url="http://127.0.0.1", headers={"X-Cipher-Client": "1"})
    r = c.get("/api/v1/status", headers={"cookie": 'cipher_session="unterminated'})
    assert r.status_code == 401


def test_spool_dir_is_private(client):
    import tempfile
    assert tempfile.gettempdir() == str(client.data_dir.resolve() / "tmp")


def test_shutdown_unavailable_without_launcher(client):
    assert error_of(client.post("/api/v1/shutdown"), 409) == "not_supported"


# ---------------- text ------------------------------------------------------ #

@pytest.mark.parametrize("text", ["hello", "", "Ünïcødé ✓ 🔐 中文", "x" * 2_000_000])
def test_text_roundtrip(client, text):
    d = data_of(client.post("/api/v1/encrypt", json={"text": text, "credential": cred()}))
    assert d["token"].startswith("CIPHER1.") and d["format_version"] == 2
    out = data_of(client.post("/api/v1/decrypt", json={"token": d["token"], "credential": cred()}))
    assert out["text"] == text and out["verified"] is True


def test_text_wrong_password_has_no_output(client):
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "s", "credential": cred()}))["token"]
    r = client.post("/api/v1/decrypt", json={"token": tok, "credential": cred(password="nope nope")})
    assert error_of(r, 403) == "authentication_failed"
    assert "data" not in r.json()


def test_text_tampered(client):
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "secret", "credential": cred()}))["token"]
    bad = tok[:-3] + ("A" if tok[-3] != "A" else "B") + tok[-2:]
    r = client.post("/api/v1/decrypt", json={"token": bad, "credential": cred()})
    assert r.status_code in (400, 403) and r.json()["ok"] is False


def test_weak_password_rejected_for_encryption(client):
    r = client.post("/api/v1/encrypt", json={"text": "x", "credential": cred(password="short")})
    assert error_of(r, 400) == "invalid_secret"


def test_text_inspect(client):
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "s", "credential": cred()}))["token"]
    info = data_of(client.post("/api/v1/inspect", json={"token": tok}))
    assert info["content"] == "text" and info["kdf"] == "Argon2id" and info["memory_kib"] == 19 * 1024 and info["protection"] == "password"


def test_garbage_token(client):
    r = client.post("/api/v1/decrypt", json={"token": "not encrypted", "credential": cred()})
    assert error_of(r, 400) == "invalid_format"


def test_file_token_refused_by_text_decrypt(client, pw):
    blob = ce.encrypt_bytes(b"x", ce.PasswordSecret(PW), iterations=ce.MIN_ITERATIONS)
    r = client.post("/api/v1/decrypt", json={"token": ce.to_token(blob), "credential": cred()})
    assert error_of(r, 422) == "content_not_allowed"


def test_raw_key_text(client):
    k = ce.generate_key().hex()
    c = {"mode": "raw", "raw_key": k}
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "raw!", "credential": c}))["token"]
    assert data_of(client.post("/api/v1/decrypt", json={"token": tok, "credential": c}))["text"] == "raw!"
    other = {"mode": "raw", "raw_key": ce.generate_key().hex()}
    assert error_of(client.post("/api/v1/decrypt", json={"token": tok, "credential": other}), 409) == "key_mismatch"


def test_password_token_with_raw_key_explains(client):
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "s", "credential": cred()}))["token"]
    r = client.post("/api/v1/decrypt", json={"token": tok, "credential": {"mode": "raw", "raw_key": "00" * 32}})
    assert error_of(r, 400) == "invalid_secret" and "password" in r.json()["error"]["message"]


def test_v1_token_decrypts_through_api(client):
    import json
    from pathlib import Path
    fx = Path(__file__).parent / "fixtures"
    meta = json.loads((fx / "v1_fixtures.json").read_text("utf-8"))
    r = client.post("/api/v1/decrypt", json={"token": (fx / "v1_text_password.txt").read_text(),
                                             "credential": cred(password=meta["password"])})
    d = data_of(r)
    assert d["text"] == meta["text_password"] and d["format_version"] == 1


# ---------------- key store ------------------------------------------------- #

def test_keystore_lifecycle(client):
    assert error_of(client.get("/api/v1/keys"), 423) == "keystore_locked"
    assert error_of(client.post("/api/v1/keystore/create", json={"password": "short"}), 400) == "invalid_secret"
    assert data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))["unlocked"]
    k = data_of(client.post("/api/v1/keys/generate", json={"label": "Work", "description": "Shared with Sam"}))
    assert len(k["id"]) == 16 and "key" not in k and k["description"] == "Shared with Sam"
    raw = (client.data_dir / "keystore.cipher").read_bytes()
    assert raw.startswith(b"CIPHER") and b"Work" not in raw and b"Sam" not in raw

    c = {"mode": "key", "key_id": k["id"]}
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "with stored key", "credential": c}))["token"]
    assert data_of(client.post("/api/v1/decrypt", json={"token": tok, "credential": c}))["text"] == "with stored key"

    exp = client.post(f"/api/v1/keys/{k['id']}/export", json={"password": "backup password"})
    assert exp.status_code == 200 and exp.content.startswith(b"CIPHER")
    assert exp.headers["cache-control"] == "no-store"
    data_of(client.delete(f"/api/v1/keys/{k['id']}"))
    assert error_of(client.post("/api/v1/decrypt", json={"token": tok, "credential": c}), 404) == "key_not_found"
    bad = client.post("/api/v1/keys/import-file", files={"file": ("k.cipherkey", exp.content)},
                      data={"password": "wrong pass"})
    assert error_of(bad, 403) == "authentication_failed"
    imp = data_of(client.post("/api/v1/keys/import-file", files={"file": ("k.cipherkey", exp.content)},
                              data={"password": "backup password"}))
    assert imp["id"] == k["id"] and imp["label"] == "Work" and imp["description"] == "Shared with Sam"
    assert data_of(client.post("/api/v1/decrypt", json={"token": tok, "credential": c}))["text"] == "with stored key"

    data_of(client.post("/api/v1/keystore/lock"))
    assert error_of(client.get("/api/v1/keys"), 423) == "keystore_locked"
    assert error_of(client.post("/api/v1/keystore/unlock", json={"password": "wrong password"}), 403)
    assert data_of(client.post("/api/v1/keystore/unlock", json={"password": "keystore pass"}))["key_count"] == 1


def test_key_update(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    k = data_of(client.post("/api/v1/keys/generate", json={"label": "Old"}))
    u = data_of(client.patch(f"/api/v1/keys/{k['id']}", json={"description": "notes\nline 2"}))
    assert u["label"] == "Old" and u["description"] == "notes\nline 2"
    assert error_of(client.patch(f"/api/v1/keys/{k['id']}", json={"label": "bad\nlabel"}), 400) == "keystore_error"
    assert client.patch("/api/v1/keys/NOT-A-KEY-ID", json={"label": "x"}).status_code == 422
    assert error_of(client.patch("/api/v1/keys/0000000000000000", json={"label": "x"}), 404) == "key_not_found"


def test_onetime_key_generation_is_not_stored(client):
    r = client.post("/api/v1/keys/generate", json={"store": False})
    d = data_of(r)
    assert len(d["key"]) == 64 and d["key_id"] == ce.key_id(bytes.fromhex(d["key"])) and d["stored"] is False
    assert r.headers["cache-control"] == "no-store"
    assert not (client.data_dir / "keystore.cipher").exists()  # works without a key store
    assert d["key"] not in (client.data_dir / "activity.json").read_text()


def test_key_inspect(client):
    raw = ce.generate_key()
    assert data_of(client.post("/api/v1/keys/inspect", json={"key": raw.hex()}))["key_id"] == ce.key_id(raw)


def test_import_raw_key_and_duplicates(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    raw = ce.generate_key()
    assert data_of(client.post("/api/v1/keys/import", json={"key": raw.hex(), "label": "Imp"}))["id"] == ce.key_id(raw)
    assert error_of(client.post("/api/v1/keys/import", json={"key": raw.hex()}), 400) == "keystore_error"
    assert error_of(client.post("/api/v1/keys/import", json={"key": "nothex"}), 400) == "invalid_secret"


def test_keystore_password_change(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    data_of(client.post("/api/v1/keys/generate", json={"label": "A"}))
    r = client.post("/api/v1/keystore/password", json={"current_password": "bad", "new_password": "new password!"})
    assert error_of(r, 403) == "authentication_failed"
    data_of(client.post("/api/v1/keystore/password",
                        json={"current_password": "keystore pass", "new_password": "new password!"}))
    data_of(client.post("/api/v1/keystore/lock"))
    assert client.post("/api/v1/keystore/unlock", json={"password": "keystore pass"}).status_code == 403
    assert data_of(client.post("/api/v1/keystore/unlock", json={"password": "new password!"}))["unlocked"]


def test_unlock_backoff_after_repeated_failures(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    data_of(client.post("/api/v1/keystore/lock"))
    codes = [client.post("/api/v1/keystore/unlock", json={"password": f"wrong {i}"}).status_code for i in range(5)]
    assert codes[:4] == [403, 403, 403, 403] and codes[4] == 429
    r = client.post("/api/v1/keystore/unlock", json={"password": "keystore pass"})
    assert error_of(r, 429) == "too_many_attempts" and "retry-after" in r.headers
    client.ctx.keystore._blocked_until = 0  # simulate the wait elapsing
    assert data_of(client.post("/api/v1/keystore/unlock", json={"password": "keystore pass"}))["unlocked"]


def test_keystore_file_cannot_be_decrypted_as_a_file(client):
    """Audit defect D2: key material must never be written out in plaintext."""
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    data_of(client.post("/api/v1/keys/generate", json={"label": "secret"}))
    blob = (client.data_dir / "keystore.cipher").read_bytes()
    up = data_of(client.post("/api/v1/uploads", params={"name": "keystore.cipher"}, content=blob), 201)
    assert up["cipher"]["content"] == "keystore"
    r = client.post("/api/v1/decrypt/file", json={"upload_id": up["upload_id"],
                                                  "credential": cred(password="keystore pass")})
    assert error_of(r, 422) == "content_not_allowed"
    assert list((client.data_dir / "output").iterdir()) == []


# ---------------- settings & activity -------------------------------------- #

@pytest.mark.parametrize("patch", [
    {"pbkdf2_iterations": 1000}, {"unknown": 1}, {"output_dir": "relative/path"}, {"accent": "neon"},
    {"font_scale": 300}, {"reduce_motion": "yes"}, {"default_destination": "cloud"}, {"chunk_size_kib": True},
])
def test_settings_validation(client, patch):
    assert error_of(client.put("/api/v1/settings", json=patch), 400) == "invalid_setting"


def test_settings_roundtrip_and_persistence(client, tmp_path):
    out = tmp_path / "chosen output"
    d = data_of(client.put("/api/v1/settings", json={"pbkdf2_iterations": 300_000, "accent": "violet",
                                                     "reduce_motion": True, "output_dir": str(out),
                                                     "onboarding_completed": True}))
    assert d["accent"] == "violet" and d["effective_output_dir"] == str(out)
    again = make_client(client.data_dir)
    s = again.ctx.settings.settings
    assert s.accent == "violet" and s.reduce_motion and s.onboarding_completed


@posix_permissions
def test_output_dir_permissions_are_not_changed(client, tmp_path):
    """Audit defect D3: a user-chosen folder must keep its permissions."""
    import os
    import stat
    folder = tmp_path / "shared"
    folder.mkdir()
    os.chmod(folder, 0o755)  # noqa: S103 - restore normal permissions after the test
    data_of(client.put("/api/v1/settings", json={"output_dir": str(folder)}))
    job = run_job(client, "encrypt", b"abc", "a.txt", destination="folder")
    assert job["state"] == "succeeded"
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755


@posix_permissions
def test_read_only_output_dir_is_rejected(client, tmp_path):
    import os
    folder = tmp_path / "ro"
    folder.mkdir()
    os.chmod(folder, 0o500)
    try:
        assert error_of(client.put("/api/v1/settings", json={"output_dir": str(folder)}), 403) == "permission_denied"
    finally:
        os.chmod(folder, 0o700)


def test_corrupt_settings_file_falls_back_per_key(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "settings.json").write_text('{"accent": "violet", "pbkdf2_iterations": 5, "bogus": 1}')
    c = make_client(d)
    assert c.ctx.settings.settings.accent == "violet"


def test_activity_log_has_no_secrets(client):
    secret_text = "MY-PRIVATE-PLAINTEXT"
    tok = data_of(client.post("/api/v1/encrypt", json={"text": secret_text, "credential": cred()}))["token"]
    client.post("/api/v1/decrypt", json={"token": tok, "credential": cred(password="wrong pass")})
    entries = data_of(client.get("/api/v1/activity"))["entries"]
    assert [e["status"] for e in entries[:2]] == ["failed", "ok"]
    disk = (client.data_dir / "activity.json").read_text()
    assert secret_text not in disk and PW not in disk and "wrong pass" not in disk and tok[10:40] not in disk
    data_of(client.put("/api/v1/settings", json={"activity_log_enabled": False}))
    client.post("/api/v1/encrypt", json={"text": "x", "credential": cred()})
    assert len(data_of(client.get("/api/v1/activity"))["entries"]) == 2
    data_of(client.delete("/api/v1/activity"))
    assert data_of(client.get("/api/v1/activity"))["entries"] == []


def test_no_secrets_on_disk(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    raw = ce.generate_key()
    data_of(client.post("/api/v1/keys/import", json={"key": raw.hex()}))
    data_of(client.post("/api/v1/encrypt", json={"text": "x", "credential": cred()}))
    for p in client.data_dir.rglob("*"):
        if p.is_file():
            b = p.read_bytes()
            assert raw not in b and raw.hex().encode() not in b and b"keystore pass" not in b and PW.encode() not in b
