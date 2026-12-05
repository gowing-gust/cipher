"""Local API tests: text/file operations, key store, settings, security behaviour."""
import io
import json
import os

import pytest

from backend import crypto_engine as ce

PW = "a strong password"


def cred(**kw):
    return {"mode": "password", "password": PW, **kw}


def enc_file(client, data, name="doc.bin", **form):
    return client.post("/api/file/encrypt", files={"file": (name, data)},
                       data={"mode": "password", "password": PW, **form})


def dec_file(client, blob, name="doc.bin.cipher", **form):
    return client.post("/api/file/decrypt", files={"file": (name, blob)},
                       data={"mode": "password", "password": PW, **form})


# ---------------- security plumbing ---------------------------------------- #

def test_requires_client_header(client):
    from fastapi.testclient import TestClient
    bare = TestClient(client.app)
    r = bare.post("/api/text/encrypt", json={"text": "x", "credential": cred()})
    assert r.status_code == 403


def test_rejects_foreign_host(client):
    r = client.get("/api/status", headers={"Host": "evil.example.com"})
    assert r.status_code == 400


def test_security_headers(client):
    r = client.get("/api/status")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"


def test_status(client):
    s = client.get("/api/status").json()
    assert s["self_test"]["passed"] and s["local_only"]
    assert s["engine"]["algorithm"] == "AES-256-GCM"


def test_validation_errors_do_not_echo_secrets(client):
    r = client.post("/api/text/encrypt", json={"text": 12345, "credential": {"password": "TOPSECRETPW"}})
    assert r.status_code == 422
    assert "TOPSECRETPW" not in r.text


# ---------------- text ------------------------------------------------------ #

@pytest.mark.parametrize("text", ["hello", "", "Ünïcødé ✓ 🔐 中文", "x" * 2_000_000])
def test_text_roundtrip(client, text):
    r = client.post("/api/text/encrypt", json={"text": text, "credential": cred()})
    assert r.status_code == 200, r.text
    tok = r.json()["token"]
    assert PW not in r.text
    r = client.post("/api/text/decrypt", json={"token": tok, "credential": cred()})
    assert r.status_code == 200 and r.json()["text"] == text


def test_text_wrong_password(client):
    tok = client.post("/api/text/encrypt", json={"text": "s", "credential": cred()}).json()["token"]
    r = client.post("/api/text/decrypt", json={"token": tok, "credential": cred(password="nope nope")})
    assert r.status_code == 403 and r.json()["error"] == "authentication_failed"
    assert "text" not in r.json()


def test_text_tampered(client):
    tok = client.post("/api/text/encrypt", json={"text": "secret", "credential": cred()}).json()["token"]
    bad = tok[:-3] + ("A" if tok[-3] != "A" else "B") + tok[-2:]
    r = client.post("/api/text/decrypt", json={"token": bad, "credential": cred()})
    assert r.status_code in (400, 403)


def test_weak_password_rejected_for_encryption(client):
    r = client.post("/api/text/encrypt", json={"text": "x", "credential": cred(password="short")})
    assert r.status_code == 400 and r.json()["error"] == "invalid_secret"


def test_text_inspect(client):
    tok = client.post("/api/text/encrypt", json={"text": "s", "credential": cred()}).json()["token"]
    info = client.post("/api/text/inspect", json={"token": tok}).json()
    assert info["content"] == "text" and info["iterations"] == 210_000


def test_garbage_token(client):
    r = client.post("/api/text/decrypt", json={"token": "not encrypted", "credential": cred()})
    assert r.status_code == 400 and r.json()["error"] == "invalid_format"


def test_raw_key_text(client):
    k = ce.generate_key().hex()
    c = {"mode": "raw", "raw_key": k}
    tok = client.post("/api/text/encrypt", json={"text": "raw!", "credential": c}).json()["token"]
    assert client.post("/api/text/decrypt", json={"token": tok, "credential": c}).json()["text"] == "raw!"
    r = client.post("/api/text/decrypt", json={"token": tok, "credential": {"mode": "raw", "raw_key": ce.generate_key().hex()}})
    assert r.status_code == 409


# ---------------- files ----------------------------------------------------- #

def test_file_roundtrip_download(client):
    data = os.urandom(300_000) + bytes(range(256))
    r = enc_file(client, data, "photo.jpg")
    assert r.status_code == 200
    assert 'filename="photo.jpg.cipher"' in r.headers["content-disposition"]
    assert r.content[:6] == b"CIPHER"
    r2 = dec_file(client, r.content, "photo.jpg.cipher")
    assert r2.status_code == 200 and r2.content == data
    assert 'filename="photo.jpg"' in r2.headers["content-disposition"]


def test_empty_file(client):
    r = enc_file(client, b"", "empty.txt")
    assert dec_file(client, r.content).content == b""


def test_large_file_api(client):
    data = os.urandom(20 * 1024 * 1024)
    r = enc_file(client, data, "big.bin")
    assert r.status_code == 200
    assert dec_file(client, r.content).content == data


def test_file_wrong_password_no_output(client):
    blob = enc_file(client, os.urandom(5000)).content
    r = dec_file(client, blob, password="wrong password", destination="folder")
    assert r.status_code == 403
    assert list(client.app.state.settings.output_dir().iterdir()) == []
    assert list((client.data_dir / "tmp").iterdir()) == []


def test_tampered_file_fails_closed_no_partial_output(client):
    client.put("/api/settings", json={"chunk_size_kib": 1})
    data = os.urandom(50_000)
    blob = bytearray(enc_file(client, data).content)
    blob[-5] ^= 0xFF  # corrupt the LAST chunk: earlier chunks would decrypt fine
    r = dec_file(client, bytes(blob), destination="folder")
    assert r.status_code == 403
    assert list(client.app.state.settings.output_dir().iterdir()) == []
    assert list((client.data_dir / "tmp").iterdir()) == []


def test_invalid_file_format(client):
    r = dec_file(client, b"this is just a text file", "notes.txt")
    assert r.status_code == 400 and r.json()["error"] == "invalid_format"


def test_save_to_folder_never_overwrites(client):
    data = b"payload"
    for i in range(3):
        r = enc_file(client, data, "report.pdf", destination="folder")
        assert r.status_code == 200
    names = sorted(p.name for p in (client.data_dir / "output").iterdir())
    assert names == ["report.pdf (1).cipher", "report.pdf (2).cipher", "report.pdf.cipher"]
    listing = client.get("/api/storage").json()
    assert len(listing["files"]) == 3
    blob = client.get("/api/storage/files/report.pdf.cipher").content
    assert dec_file(client, blob).content == data


def test_path_traversal_filename(client):
    r = enc_file(client, b"x", "../../etc/passwd", destination="folder")
    assert r.status_code == 200 and r.json()["filename"] == "passwd.cipher"
    assert client.get("/api/storage/files/..%2F..%2Fsettings.json").status_code in (400, 404)


def test_verify_and_inspect(client):
    blob = enc_file(client, b"intact").content
    r = client.post("/api/file/verify", files={"file": ("x.cipher", blob)}, data={"password": PW})
    assert r.status_code == 200 and r.json()["valid"] is True
    bad = bytearray(blob); bad[-1] ^= 1
    r = client.post("/api/file/verify", files={"file": ("x.cipher", bytes(bad))}, data={"password": PW})
    assert r.status_code == 403
    info = client.post("/api/file/inspect", files={"file": ("x.cipher", blob)}).json()
    assert info["algorithm"] == "AES-256-GCM" and info["file_bytes"] == len(blob)


# ---------------- key store ------------------------------------------------- #

def test_keystore_lifecycle(client):
    assert client.get("/api/keys").status_code == 423
    assert client.post("/api/keystore/create", json={"password": "short"}).status_code == 400
    assert client.post("/api/keystore/create", json={"password": "keystore pass"}).json()["unlocked"]
    k = client.post("/api/keys/generate", json={"label": "Work"}).json()
    assert len(k["id"]) == 16 and "key" not in k
    # the keystore file on disk is encrypted
    raw = (client.data_dir / "keystore.cipher").read_bytes()
    assert raw.startswith(b"CIPHER") and b"Work" not in raw

    c = {"mode": "key", "key_id": k["id"]}
    tok = client.post("/api/text/encrypt", json={"text": "with stored key", "credential": c}).json()["token"]
    assert client.post("/api/text/decrypt", json={"token": tok, "credential": c}).json()["text"] == "with stored key"
    blob = client.post("/api/file/encrypt", files={"file": ("a", b"abc")}, data={"mode": "key", "key_id": k["id"]}).content
    assert client.post("/api/file/decrypt", files={"file": ("a.cipher", blob)}, data={"mode": "key", "key_id": k["id"]}).content == b"abc"

    # export / delete / import from backup
    exp = client.post(f"/api/keys/{k['id']}/export", json={"password": "backup password"})
    assert exp.status_code == 200 and exp.content.startswith(b"CIPHER")
    assert client.delete(f"/api/keys/{k['id']}").status_code == 200
    assert client.post("/api/text/decrypt", json={"token": tok, "credential": c}).status_code == 400
    bad = client.post("/api/keys/import-file", files={"file": ("k.cipherkey", exp.content)}, data={"password": "wrong pass"})
    assert bad.status_code == 403
    imp = client.post("/api/keys/import-file", files={"file": ("k.cipherkey", exp.content)}, data={"password": "backup password"})
    assert imp.json()["id"] == k["id"] and imp.json()["label"] == "Work"
    assert client.post("/api/text/decrypt", json={"token": tok, "credential": c}).json()["text"] == "with stored key"

    # lock / unlock
    client.post("/api/keystore/lock")
    assert client.get("/api/keys").status_code == 423
    assert client.post("/api/keystore/unlock", json={"password": "wrong password"}).status_code == 403
    assert client.post("/api/keystore/unlock", json={"password": "keystore pass"}).json()["key_count"] == 1


def test_import_raw_key_and_duplicates(client):
    client.post("/api/keystore/create", json={"password": "keystore pass"})
    raw = ce.generate_key()
    r = client.post("/api/keys/import", json={"key": raw.hex(), "label": "Imported"})
    assert r.json()["id"] == ce.key_id(raw)
    assert client.post("/api/keys/import", json={"key": raw.hex()}).status_code == 400
    assert client.post("/api/keys/import", json={"key": "nothex"}).status_code == 400


def test_keystore_password_change(client):
    client.post("/api/keystore/create", json={"password": "keystore pass"})
    client.post("/api/keys/generate", json={"label": "A"})
    assert client.post("/api/keystore/password", json={"current_password": "bad", "new_password": "new password!"}).status_code == 403
    assert client.post("/api/keystore/password", json={"current_password": "keystore pass", "new_password": "new password!"}).status_code == 200
    client.post("/api/keystore/lock")
    assert client.post("/api/keystore/unlock", json={"password": "keystore pass"}).status_code == 403
    assert client.post("/api/keystore/unlock", json={"password": "new password!"}).status_code == 200


# ---------------- settings & activity -------------------------------------- #

def test_settings_validation(client):
    assert client.put("/api/settings", json={"pbkdf2_iterations": 1000}).status_code == 400
    assert client.put("/api/settings", json={"unknown": 1}).status_code == 400
    assert client.put("/api/settings", json={"output_dir": "relative/path"}).status_code == 400
    r = client.put("/api/settings", json={"pbkdf2_iterations": 300_000})
    assert r.status_code == 200 and r.json()["pbkdf2_iterations"] == 300_000


def test_activity_log_has_no_secrets(client):
    secret_text = "MY-PRIVATE-PLAINTEXT"
    tok = client.post("/api/text/encrypt", json={"text": secret_text, "credential": cred()}).json()["token"]
    client.post("/api/text/decrypt", json={"token": tok, "credential": cred(password="wrong pass")})
    entries = client.get("/api/activity").json()["entries"]
    assert [e["status"] for e in entries[:2]] == ["failed", "ok"]
    disk = (client.data_dir / "activity.json").read_text()
    assert secret_text not in disk and PW not in disk and "wrong pass" not in disk
    client.put("/api/settings", json={"activity_log_enabled": False})
    client.post("/api/text/encrypt", json={"text": "x", "credential": cred()})
    assert len(client.get("/api/activity").json()["entries"]) == 2
    client.delete("/api/activity")
    assert client.get("/api/activity").json()["entries"] == []


def test_no_secrets_on_disk(client):
    client.post("/api/keystore/create", json={"password": "keystore pass"})
    raw = ce.generate_key()
    client.post("/api/keys/import", json={"key": raw.hex()})
    for p in client.data_dir.rglob("*"):
        if p.is_file():
            b = p.read_bytes()
            assert raw not in b and raw.hex().encode() not in b and b"keystore pass" not in b


def test_session_token_required(tmp_path):
    """With an access token (as run.py always uses), requests need the session cookie."""
    from fastapi.testclient import TestClient
    from backend.api import create_app
    c = TestClient(create_app(tmp_path / "d", access_token="T0KEN-abc"), headers={"X-Cipher-Client": "1"},
                   follow_redirects=False)
    assert c.get("/api/status").status_code == 401
    assert c.get("/?token=wrong").status_code == 401
    r = c.get("/?token=T0KEN-abc")
    assert r.status_code == 303 and "httponly" in r.headers["set-cookie"].lower()
    assert "samesite=strict" in r.headers["set-cookie"].lower()
    assert c.get("/api/status").status_code == 200  # cookie now stored in the client


def test_upload_spool_stays_in_private_dir(client):
    import tempfile
    assert tempfile.gettempdir() == str(client.data_dir.resolve() / "tmp")
