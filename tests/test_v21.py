"""CIPHER 2.1: Argon2id, key rotation, re-encryption, key store backup/restore, offline operation."""
import contextlib
import io
import json
import os
import socket
from pathlib import Path

import pytest

from backend.core import engine as ce
from conftest import PW, cred, data_of, download, error_of, run_job, upload, wait_job

FAST_ARGON = ce.PasswordKdf(ce.KDF_ARGON2ID, 1, 8 * 1024, 1)


# ---------------- Argon2id in the engine ------------------------------------ #

def test_argon2id_rfc9106_vector_in_self_test():
    assert ce.self_test()["checks"]["argon2id_kat"] is True


def test_argon2id_is_the_default_for_new_password_data(pw):
    h = ce.read_header(io.BytesIO(ce.encrypt_bytes(b"x", pw)))
    assert (h.kdf, h.memory_kib, h.iterations, h.lanes) == (ce.KDF_ARGON2ID, 64 * 1024, 3, 4)
    assert ce.DEFAULT_PASSWORD_KDF.name == ce.KDF_ARGON2ID


def test_argon2id_roundtrip_and_wrong_password(pw):
    blob = ce.encrypt_bytes(b"argon data", pw, password_kdf=FAST_ARGON)
    assert ce.decrypt_bytes(blob, pw) == b"argon data"
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(blob, ce.PasswordSecret("not the password"))


def test_argon2id_parameters_are_authenticated(pw):
    """Changing a cost parameter in the header changes the AAD and the derived key."""
    blob = ce.encrypt_bytes(b"x", pw, password_kdf=FAST_ARGON)
    raw = blob.replace(b'"iterations":1', b'"iterations":2', 1)
    assert raw != blob
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(raw, pw)


def _with_kdf(blob: bytes, **changes) -> bytes:
    """Rewrite header kdf fields (re-encoding the length) to test the validator."""
    hlen = int.from_bytes(blob[7:9], "big")
    d = json.loads(blob[9:9 + hlen])
    d["kdf"].update(changes)
    for k in [k for k, v in changes.items() if v is None]:
        del d["kdf"][k]
    body = json.dumps(d, separators=(",", ":")).encode()
    return blob[:7] + len(body).to_bytes(2, "big") + body + blob[9 + hlen:]


@pytest.mark.parametrize("changes", [
    {"memory_kib": 4 * 1024 * 1024},        # 4 GiB: memory-exhaustion file
    {"memory_kib": 1024},                   # below the decoding floor
    {"iterations": 0}, {"iterations": 1000},
    {"lanes": 0}, {"lanes": 64},
    {"memory_kib": "65536"}, {"iterations": True},
    {"normalization": "NFD"},
    {"lanes": None},                        # missing field
    {"extra": 1},                           # unknown field
])
def test_argon2id_header_bounds(pw, changes):
    blob = ce.encrypt_bytes(b"x", pw, password_kdf=FAST_ARGON)
    with pytest.raises(ce.FormatError):
        ce.decrypt_bytes(_with_kdf(blob, **changes), pw)


def test_argon2id_not_accepted_in_v1_container(pw):
    blob = bytearray(ce.encrypt_bytes(b"x", pw, password_kdf=FAST_ARGON))
    blob[6] = 1
    with pytest.raises(ce.FormatError):
        ce.decrypt_bytes(bytes(blob), pw)


def test_argon2id_with_raw_key_is_refused(pw, key):
    blob = ce.encrypt_bytes(b"x", pw, password_kdf=FAST_ARGON)
    with pytest.raises(ce.InvalidSecretError):
        ce.decrypt_bytes(blob, key)


@pytest.mark.parametrize("kdf", [
    ce.PasswordKdf(ce.KDF_ARGON2ID, 0, 65536, 4), ce.PasswordKdf(ce.KDF_ARGON2ID, 3, 1024, 4),
    ce.PasswordKdf(ce.KDF_ARGON2ID, 3, 65536, 0), ce.PasswordKdf.pbkdf2(1000),
    ce.PasswordKdf("scrypt", 1, 1, 1),
])
def test_weak_or_unknown_encrypt_parameters_refused(pw, kdf):
    with pytest.raises(ValueError):
        ce.encrypt_bytes(b"x", pw, password_kdf=kdf)


def test_pbkdf2_still_decrypts_and_is_only_used_when_requested(pw):
    blob = ce.encrypt_bytes(b"old", pw, iterations=ce.MIN_ITERATIONS)
    assert ce.read_header(io.BytesIO(blob)).kdf == ce.KDF_PBKDF2
    assert ce.decrypt_bytes(blob, pw) == b"old"


def test_v1_and_v20_fixtures_still_decrypt():
    fx = Path(__file__).parent / "fixtures"
    meta = json.loads((fx / "v1_fixtures.json").read_text("utf-8"))
    out = ce.decrypt_bytes((fx / "v1_file_password.bin.cipher").read_bytes(), ce.PasswordSecret(meta["password"]))
    assert out == (fx / "v1_plain.bin").read_bytes()


# ---------------- settings: no silent downgrade ----------------------------- #

def test_settings_kdf_choice_and_limits(client):
    s = data_of(client.get("/api/v1/settings"))
    assert s["password_kdf"] == "argon2id" and s["limits"]["argon2_memory_mib"] == [19, 1024]
    for bad in ({"password_kdf": "md5"}, {"argon2_memory_mib": 8}, {"argon2_iterations": 0},
                {"argon2_memory_mib": 4096}, {"theme": "neon"}):
        assert error_of(client.put("/api/v1/settings", json=bad), 400) == "invalid_setting"


def test_status_reports_the_kdf_actually_used(client):
    e = data_of(client.get("/api/v1/status"))["engine"]
    assert e["kdf"] == "Argon2id" and e["memory_kib"] == 19 * 1024 and "Argon2id" in e["readable_kdfs"]
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "t", "credential": cred()}))["token"]
    assert ce.read_header_from_token(tok).memory_kib == 19 * 1024
    data_of(client.put("/api/v1/settings", json={"password_kdf": "pbkdf2"}))
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "t", "credential": cred()}))["token"]
    assert ce.read_header_from_token(tok).kdf == ce.KDF_PBKDF2
    assert data_of(client.get("/api/v1/status"))["engine"]["kdf"] == ce.KDF_PBKDF2


def test_theme_setting(client):
    assert data_of(client.put("/api/v1/settings", json={"theme": "light"}))["theme"] == "light"


# ---------------- key rotation ---------------------------------------------- #

@pytest.fixture
def ks(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    return client


def test_rotation_retires_old_key_and_refuses_it_for_encryption(ks):
    old = data_of(ks.post("/api/v1/keys/generate", json={"label": "Team"}))
    c_old = {"mode": "key", "key_id": old["id"]}
    blob = download(ks, run_job(ks, "encrypt", b"before rotation", "a.txt", credential=c_old))
    res = data_of(ks.post(f"/api/v1/keys/{old['id']}/rotate", json={}))
    new, retired = res["new"], res["retired"]
    assert retired["status"] == "retired" and retired["replaced_by"] == new["id"]
    assert new["status"] == "active" and new["rotated_from"] == old["id"] and new["label"] == "Team"
    # Old key still decrypts old data, but cannot encrypt new data.
    assert download(ks, run_job(ks, "decrypt", blob, "a.txt.cipher", credential=c_old)) == b"before rotation"
    assert error_of(ks.post("/api/v1/encrypt", json={"text": "x", "credential": c_old}), 400) == "keystore_error"
    assert run_job(ks, "encrypt", b"x", credential=c_old).status_code == 400
    assert error_of(ks.post(f"/api/v1/keys/{old['id']}/rotate", json={}), 400) == "keystore_error"
    # Survives lock/unlock (persisted).
    data_of(ks.post("/api/v1/keystore/lock"))
    data_of(ks.post("/api/v1/keystore/unlock", json={"password": "keystore pass"}))
    st = {k["id"]: k["status"] for k in data_of(ks.get("/api/v1/keys"))["keys"]}
    assert st == {old["id"]: "retired", new["id"]: "active"}


def test_rotation_rolls_back_if_save_fails(ks, monkeypatch):
    old = data_of(ks.post("/api/v1/keys/generate", json={"label": "K"}))

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr("backend.services.keystore.atomic_write", boom)
    assert ks.post(f"/api/v1/keys/{old['id']}/rotate", json={}).status_code >= 400
    monkeypatch.undo()
    keys = data_of(ks.get("/api/v1/keys"))["keys"]
    assert [(k["id"], k["status"]) for k in keys] == [(old["id"], "active")]


def test_reencrypt_with_rotated_key(ks):
    old = data_of(ks.post("/api/v1/keys/generate", json={"label": "K"}))
    c_old = {"mode": "key", "key_id": old["id"]}
    data = os.urandom(300_000)
    blob = download(ks, run_job(ks, "encrypt", data, "report.pdf", credential=c_old))
    new = data_of(ks.post(f"/api/v1/keys/{old['id']}/rotate", json={}))["new"]
    c_new = {"mode": "key", "key_id": new["id"]}
    up = upload(ks, blob, "report.pdf.cipher")
    job = wait_job(ks, data_of(ks.post("/api/v1/reencrypt/file", json={
        "upload_id": up["upload_id"], "credential": c_old, "new_credential": c_new}), 202)["job_id"])
    assert job["state"] == "succeeded" and job["result"]["verified"] and job["result"]["original_unchanged"]
    assert job["result"]["new_key_id"] == new["id"] and job["percent"] == 100.0
    out = download(ks, job)
    assert ce.read_header(io.BytesIO(out)).key_id == new["id"]
    dec = run_job(ks, "decrypt", out, "report.pdf.cipher", credential=c_new)
    assert dec["result"]["filename"] == "report.pdf" and download(ks, dec) == data


def test_reencrypt_password_to_new_password(client):
    blob = download(client, run_job(client, "encrypt", b"hello", "h.txt"))
    up = upload(client, blob, "h.txt.cipher")
    job = wait_job(client, data_of(client.post("/api/v1/reencrypt/file", json={
        "upload_id": up["upload_id"], "credential": cred(),
        "new_credential": cred(password="a brand new password")}), 202)["job_id"])
    out = download(client, job)
    assert job["result"]["new_kdf"] == "Argon2id"
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(out, ce.PasswordSecret(PW))
    assert ce.decrypt_bytes(out, ce.PasswordSecret("a brand new password")) == b"hello"


def test_reencrypt_wrong_old_password_fails_closed(client):
    blob = download(client, run_job(client, "encrypt", b"x" * 5000))
    before = sorted(p.name for p in (client.data_dir / "output").iterdir())
    up = upload(client, blob, "doc.bin.cipher")
    job = wait_job(client, data_of(client.post("/api/v1/reencrypt/file", json={
        "upload_id": up["upload_id"], "credential": cred(password="wrong password"),
        "new_credential": cred(password="another password"), "destination": "folder"}), 202)["job_id"])
    assert job["state"] == "failed" and job["error"]["code"] == "authentication_failed"
    assert job["result"] is None and "download_url" not in job
    assert sorted(p.name for p in (client.data_dir / "output").iterdir()) == before
    assert [p for p in (client.data_dir / "tmp").rglob("*.part") if p.is_file()] == []


def test_reencrypt_tampered_file_fails_closed(client):
    blob = bytearray(download(client, run_job(client, "encrypt", os.urandom(20_000))))
    blob[-3] ^= 1
    up = upload(client, bytes(blob), "doc.bin.cipher")
    job = wait_job(client, data_of(client.post("/api/v1/reencrypt/file", json={
        "upload_id": up["upload_id"], "credential": cred(), "new_credential": cred(password="another password")}),
        202)["job_id"])
    assert job["state"] == "failed" and job["error"]["code"] == "authentication_failed"


def test_reencrypt_requires_cipher_file_and_valid_new_password(client):
    up = upload(client, b"plain", "p.txt")
    assert client.post("/api/v1/reencrypt/file", json={
        "upload_id": up["upload_id"], "credential": cred(), "new_credential": cred()}).status_code == 400
    blob = download(client, run_job(client, "encrypt", b"x"))
    up = upload(client, blob, "x.cipher")
    assert client.post("/api/v1/reencrypt/file", json={
        "upload_id": up["upload_id"], "credential": cred(), "new_credential": cred(password="short")}).status_code == 400


# ---------------- backup and recovery --------------------------------------- #

def test_full_backup_and_restore_into_new_install(ks, tmp_path):
    from conftest import make_client
    a = data_of(ks.post("/api/v1/keys/generate", json={"label": "A"}))
    data_of(ks.post(f"/api/v1/keys/{a['id']}/rotate", json={}))
    b = data_of(ks.post("/api/v1/keys/generate", json={"label": "B"}))
    blob = download(ks, run_job(ks, "encrypt", b"recover me", credential={"mode": "key", "key_id": b["id"]}))
    r = ks.post("/api/v1/keystore/backup", json={"password": "backup password"})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    backup = r.content
    assert backup[:6] == b"CIPHER" and b"keystore pass" not in backup
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(backup, ce.PasswordSecret("keystore pass"))

    # Disaster: a fresh installation with a different key store password.
    with make_client(tmp_path / "other") as c2:
        data_of(c2.post("/api/v1/keystore/create", json={"password": "different pass"}))
        bad = c2.post("/api/v1/keystore/restore", files={"file": ("b.cipherkey", backup)},
                      data={"password": "wrong password"})
        assert error_of(bad, 403) == "authentication_failed"
        assert data_of(c2.get("/api/v1/keys"))["keys"] == []
        res = data_of(c2.post("/api/v1/keystore/restore", files={"file": ("b.cipherkey", backup)},
                              data={"password": "backup password"}))
        assert len(res["restored"]) == 3 and res["skipped"] == []
        statuses = sorted(k["status"] for k in data_of(c2.get("/api/v1/keys"))["keys"])
        assert statuses == ["active", "active", "retired"]
        dec = run_job(c2, "decrypt", blob, credential={"mode": "key", "key_id": b["id"]})
        assert download(c2, dec) == b"recover me"
        again = data_of(c2.post("/api/v1/keystore/restore", files={"file": ("b.cipherkey", backup)},
                                data={"password": "backup password"}))
        assert again["restored"] == [] and len(again["skipped"]) == 3


def test_restore_rejects_tampered_backup_without_changes(ks):
    data_of(ks.post("/api/v1/keys/generate", json={"label": "A"}))
    backup = bytearray(ks.post("/api/v1/keystore/backup", json={"password": "backup password"}).content)
    backup[-2] ^= 1
    r = ks.post("/api/v1/keystore/restore", files={"file": ("b.cipherkey", bytes(backup))},
                data={"password": "backup password"})
    assert error_of(r, 403) == "authentication_failed"
    assert len(data_of(ks.get("/api/v1/keys"))["keys"]) == 1


def test_single_key_import_refuses_full_backup(ks):
    data_of(ks.post("/api/v1/keys/generate", json={"label": "A"}))
    backup = ks.post("/api/v1/keystore/backup", json={"password": "backup password"}).content
    r = ks.post("/api/v1/keys/import-file", files={"file": ("b.cipherkey", backup)}, data={"password": "backup password"})
    assert error_of(r, 400) == "keystore_error"


def test_single_key_backup_restores_through_restore(ks):
    k = data_of(ks.post("/api/v1/keys/generate", json={"label": "Solo"}))
    one = ks.post(f"/api/v1/keys/{k['id']}/export", json={"password": "backup password"}).content
    data_of(ks.delete(f"/api/v1/keys/{k['id']}"))
    res = data_of(ks.post("/api/v1/keystore/restore", files={"file": ("k.cipherkey", one)},
                          data={"password": "backup password"}))
    assert [x["id"] for x in res["restored"]] == [k["id"]]


def test_backup_requires_unlocked_store_and_strong_password(ks):
    assert error_of(ks.post("/api/v1/keystore/backup", json={"password": "short"}), 400) == "invalid_secret"
    data_of(ks.post("/api/v1/keystore/lock"))
    assert error_of(ks.post("/api/v1/keystore/backup", json={"password": "backup password"}), 423) == "keystore_locked"


def test_v20_keystore_payload_is_read_as_active(tmp_path):
    """A key store written by CIPHER 2.0 (payload version 2, no status fields) still unlocks."""
    from backend.services.keystore import Keystore
    k = ce.generate_key()
    payload = json.dumps({"version": 2, "keys": [{"id": ce.key_id(k), "label": "old", "description": "",
                                                  "created": 1, "key": k.hex()}]}).encode()
    (tmp_path / "keystore.cipher").write_bytes(
        ce.encrypt_bytes(payload, ce.PasswordSecret("keystore pass"), content=ce.CONTENT_KEYSTORE,
                         iterations=ce.DEFAULT_ITERATIONS))
    store = Keystore(tmp_path, kdf_fn=lambda: FAST_ARGON, autolock_fn=lambda: 15)
    store.unlock("keystore pass")
    assert store.list()[0]["status"] == "active"
    store.generate("new")  # re-saved with the current KDF
    assert ce.read_header(io.BytesIO((tmp_path / "keystore.cipher").read_bytes())).kdf == ce.KDF_ARGON2ID


# ---------------- offline operation ----------------------------------------- #

def test_no_outbound_network_during_full_workflow(client, monkeypatch):
    """Every connect() to anything other than loopback fails the test."""
    attempts = []
    real_connect = socket.socket.connect

    def guarded(self, addr):
        host = addr[0] if isinstance(addr, tuple) else str(addr)
        if host not in ("127.0.0.1", "::1", "localhost"):
            attempts.append(host)
            raise AssertionError(f"unexpected network connection to {host}")
        return real_connect(self, addr)
    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: attempts.append(a) or (_ for _ in ()).throw(
        AssertionError("unexpected create_connection")))
    tok = data_of(client.post("/api/v1/encrypt", json={"text": "offline", "credential": cred()}))["token"]
    assert data_of(client.post("/api/v1/decrypt", json={"token": tok, "credential": cred()}))["text"] == "offline"
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    k = data_of(client.post("/api/v1/keys/generate", json={"label": "x"}))
    blob = download(client, run_job(client, "encrypt", b"f", credential={"mode": "key", "key_id": k["id"]}))
    download(client, run_job(client, "decrypt", blob, credential={"mode": "key", "key_id": k["id"]}))
    for path in ("/api/v1/status", "/api/v1/about", "/api/v1/settings", "/api/v1/activity", "/api/v1/docs/index"):
        assert client.get(path).status_code == 200
    assert attempts == []


def test_backend_has_no_network_client_code():
    """Static check (AST): no network client module is imported by application code.

    The single exception is backend/audit/netclient.py, the optional, off-by-default
    online dependency lookup of the security auditor (see test_audit_core.py → test_network_client_is_disabled_unless_explicitly_enabled).
    """
    import ast
    root = Path(__file__).resolve().parents[1] / "backend"
    banned = ("requests", "httpx", "urllib.request", "http.client", "aiohttp", "smtplib", "ftplib", "urllib3", "websockets")
    allowed = {root / "audit" / "netclient.py"}
    hits = []
    for p in root.rglob("*.py"):
        tree = ast.parse(p.read_text("utf-8"))
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else (
                [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
            hits += [(p.name, n) for n in names if any(n == b or n.startswith(b + ".") for b in banned) and p not in allowed]
            if isinstance(node, ast.Attribute) and node.attr == "create_connection":
                hits.append((p.name, "create_connection"))
    assert hits == []


# ---------------- interrupted upload ---------------------------------------- #

def test_interrupted_upload_leaves_no_partial_file(client):
    """The browser disconnects half-way through an upload: nothing is kept or registered."""
    import anyio

    app = client.app
    uploads_dir = client.ctx.uploads.dir
    before = set(uploads_dir.iterdir())
    messages = [{"type": "http.request", "body": b"x" * 300_000, "more_body": True},
                {"type": "http.disconnect"}]
    sent: list[dict] = []

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "http", "path": "/api/v1/uploads", "raw_path": b"/api/v1/uploads",
             "query_string": b"name=big.bin", "root_path": "", "client": ("127.0.0.1", 50000),
             "server": ("127.0.0.1", 80),
             "headers": [(b"host", b"127.0.0.1"), (b"x-cipher-client", b"1"),
                         (b"content-type", b"application/octet-stream"), (b"content-length", b"10000000")]}

    async def go():
        with contextlib.suppress(Exception):  # a disconnect may surface as an exception; the files matter
            await app(scope, receive, send)
    anyio.run(go)
    assert set(uploads_dir.iterdir()) == before  # no .part file left behind
    assert not any(m.get("status") == 201 for m in sent if m["type"] == "http.response.start")
    assert data_of(client.get("/api/v1/jobs"))["jobs"] == []


@pytest.mark.parametrize("dest", ["folder", "download"])
def test_failure_is_published_only_after_partial_output_is_removed(client, monkeypatch, dest):
    """Found on Windows CI: a client polling the job could see "failed" while the .part file still existed.

    The outcome is now recorded (activity) and published (job.state) only after clean-up.
    """
    from backend.services import jobs as jobs_mod

    def failing(src, dst, secret, **kw):
        dst.write(b"partial ciphertext")
        raise ce.CipherError("simulated failure")
    monkeypatch.setattr(jobs_mod.ce, "encrypt_stream", failing)
    seen = []
    manager = client.ctx.jobs
    original = manager.on_finish

    def observe(job, state):
        out = client.data_dir / "output"
        parts = [p.name for d in (out, manager.work_dir) if d.exists() for p in d.iterdir()
                 if p.name.startswith(".cipher-part-")]
        seen.append((state, job.state, parts))
        original(job, state)
    monkeypatch.setattr(manager, "on_finish", observe)
    job = run_job(client, "encrypt", b"x" * 5000, destination=dest)
    assert job["state"] == "failed"
    assert seen == [("failed", "running", [])]  # recorded before publication, with nothing left behind
    assert data_of(client.get("/api/v1/activity"))["entries"][0]["status"] == "failed"
