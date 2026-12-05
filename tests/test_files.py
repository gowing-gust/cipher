"""File workflow tests: uploads, background jobs, progress, cancellation, safe output."""
import errno
import os
import threading
import time

import pytest

from backend.core import engine as ce
from backend.core import fileops
from conftest import cred, data_of, download, error_of, run_job, upload, wait_job


def output_files(client):
    return sorted(p.name for p in (client.data_dir / "output").iterdir())


def tmp_leftovers(client):
    return [p for p in (client.data_dir / "tmp").rglob("*") if p.is_file()]


# ---------------- uploads ---------------------------------------------------- #

def test_upload_detects_cipher_format(client):
    plain = upload(client, b"hello, these are ordinary notes", "notes.txt")
    assert plain["is_cipher"] is False and "format identifier" in plain["format_error"]
    blob = ce.encrypt_bytes(b"x", ce.PasswordSecret("password123"), iterations=ce.MIN_ITERATIONS)
    enc = upload(client, blob, "x.cipher")
    assert enc["is_cipher"] and enc["cipher"]["protection"] == "password" and enc["cipher"]["version"] == 2


def test_upload_lifecycle(client):
    up = upload(client, b"abc")
    assert data_of(client.get(f"/api/v1/uploads/{up['upload_id']}"))["bytes"] == 3
    assert data_of(client.delete(f"/api/v1/uploads/{up['upload_id']}"))["deleted"] is True
    assert error_of(client.get(f"/api/v1/uploads/{up['upload_id']}"), 404) == "upload_not_found"
    r = client.post("/api/v1/encrypt/file", json={"upload_id": up["upload_id"], "credential": cred()})
    assert error_of(r, 404) == "upload_not_found"


def test_upload_name_is_sanitised(client):
    assert upload(client, b"x", "../../etc/passwd")["name"] == "passwd"
    assert upload(client, b"x", "C:\\Users\\a\\evil.exe")["name"] == "evil.exe"
    assert upload(client, b"x", "CON.txt")["name"] == "_CON.txt"


def test_oversized_upload_rejected(tmp_path):
    from backend.config import Config
    from conftest import make_client
    c = make_client(tmp_path / "d", config=Config(max_upload_mib=1))
    with c:
        r = c.post("/api/v1/uploads", params={"name": "big"}, content=b"x" * (2 * 1024 * 1024))
        assert error_of(r, 413) == "payload_too_large"

        def gen():  # no Content-Length: the limit is enforced while streaming
            for _ in range(4):
                yield b"y" * (512 * 1024)
        r = c.post("/api/v1/uploads", params={"name": "big"}, content=gen())
        assert error_of(r, 413) == "payload_too_large"
        assert tmp_leftovers(c) == []


def test_insufficient_space_reported_before_upload(client, monkeypatch):
    class Usage:
        free = 1024
    monkeypatch.setattr(fileops.shutil, "disk_usage", lambda _p: Usage())
    r = client.post("/api/v1/uploads", params={"name": "a"}, content=b"x" * 1000)
    assert error_of(r, 507) == "insufficient_storage"


# ---------------- round trips ----------------------------------------------- #

@pytest.mark.parametrize("size", [0, 1, 1023, 300_000, 3 * 1024 * 1024 + 7])
def test_file_roundtrip_download(client, size):
    data = os.urandom(size)
    job = run_job(client, "encrypt", data, "photo.jpg")
    assert job["result"]["filename"] == "photo.jpg.cipher" and job["percent"] == 100.0
    blob = download(client, job)
    assert blob[:6] == b"CIPHER" and b"photo.jpg" not in blob
    dec = run_job(client, "decrypt", blob, "photo.jpg.cipher")
    assert dec["result"]["filename"] == "photo.jpg" and dec["result"]["verified"] is True
    assert download(client, dec) == data


def test_large_file(client):
    data = os.urandom(40 * 1024 * 1024)
    job = run_job(client, "encrypt", data, "big.bin")
    dec = run_job(client, "decrypt", download(client, job), "big.bin.cipher")
    assert download(client, dec) == data


def test_binary_all_byte_values(client):
    data = bytes(range(256)) * 4096
    dec = run_job(client, "decrypt", download(client, run_job(client, "encrypt", data, "b.bin")), "b.bin.cipher")
    assert download(client, dec) == data


@pytest.mark.parametrize("name", ["résumé.pdf", "фото.jpg", "日本語のファイル.txt", "emoji 🔐.png", "a b  c.tar.gz"])
def test_unicode_filenames(client, name):
    job = run_job(client, "encrypt", b"unicode", name, destination="folder")
    assert job["result"]["filename"] == name + ".cipher"
    assert (client.data_dir / "output" / (name + ".cipher")).exists()
    dec = run_job(client, "decrypt", (client.data_dir / "output" / (name + ".cipher")).read_bytes(), "x.cipher")
    assert dec["result"]["filename"] == name


def test_original_name_restored_after_rename(client):
    blob = download(client, run_job(client, "encrypt", b"data", "Quarterly report.xlsx"))
    dec = run_job(client, "decrypt", blob, "renamed-by-user.bin")
    assert dec["result"]["filename"] == "Quarterly report.xlsx"
    assert dec["result"]["restored_original_name"] is True


def test_hidden_filename_option(client):
    job = run_job(client, "encrypt", b"data", "Secret plans.docx", hide_filename=True)
    assert job["result"]["filename"].startswith("encrypted-") and job["result"]["filename_hidden"]
    dec = run_job(client, "decrypt", download(client, job), job["result"]["filename"])
    assert dec["result"]["filename"] == "Secret plans.docx"


def test_hide_filename_default_from_settings(client):
    data_of(client.put("/api/v1/settings", json={"hide_filenames": True}))
    assert run_job(client, "encrypt", b"d", "plan.txt")["result"]["filename"].startswith("encrypted-")


def test_v1_file_fixture_through_api(client):
    import json
    from pathlib import Path
    fx = Path(__file__).parent / "fixtures"
    meta = json.loads((fx / "v1_fixtures.json").read_text("utf-8"))
    dec = run_job(client, "decrypt", (fx / "v1_file_password.bin.cipher").read_bytes(), "v1_file_password.bin.cipher",
                  credential=cred(password=meta["password"]))
    assert dec["result"]["format_version"] == 1 and dec["result"]["filename"] == "v1_file_password.bin"
    assert download(client, dec) == (fx / "v1_plain.bin").read_bytes()


def test_stored_key_file_roundtrip(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    k = data_of(client.post("/api/v1/keys/generate", json={"label": "Files"}))
    c = {"mode": "key", "key_id": k["id"]}
    job = run_job(client, "encrypt", b"abc", "a.txt", credential=c)
    assert download(client, run_job(client, "decrypt", download(client, job), "a.txt.cipher", credential=c)) == b"abc"


# ---------------- failures are never reported as success -------------------- #

def test_wrong_password_no_output(client):
    blob = download(client, run_job(client, "encrypt", os.urandom(5000)))
    job = run_job(client, "decrypt", blob, credential=cred(password="wrong password"), destination="folder")
    assert job["state"] == "failed" and job["error"]["code"] == "authentication_failed"
    assert job["result"] is None and "download_url" not in job
    assert [n for n in output_files(client) if not n.endswith(".cipher")] == []


def test_tampered_last_chunk_fails_closed(client):
    data_of(client.put("/api/v1/settings", json={"chunk_size_kib": 1}))
    blob = bytearray(download(client, run_job(client, "encrypt", os.urandom(50_000))))
    blob[-5] ^= 0xFF  # corrupt the LAST chunk: earlier chunks would decrypt fine
    before = output_files(client)
    job = run_job(client, "decrypt", bytes(blob), destination="folder")
    assert job["state"] == "failed" and job["error"]["code"] == "authentication_failed"
    assert output_files(client) == before
    assert not any(p.name.startswith(fileops.PART_PREFIX) for p in (client.data_dir / "output").iterdir())


def test_invalid_file_format_rejected_before_job(client):
    up = upload(client, b"this is just a text file", "notes.txt")
    r = client.post("/api/v1/decrypt/file", json={"upload_id": up["upload_id"], "credential": cred()})
    assert error_of(r, 400) == "invalid_format"


def test_truncated_file(client):
    blob = download(client, run_job(client, "encrypt", os.urandom(10_000)))
    job = run_job(client, "decrypt", blob[:-20])
    assert job["state"] == "failed" and job["error"]["code"] == "authentication_failed"


def test_key_backup_refused_by_file_decrypt(client):
    data_of(client.post("/api/v1/keystore/create", json={"password": "keystore pass"}))
    k = data_of(client.post("/api/v1/keys/generate", json={"label": "K"}))
    exp = client.post(f"/api/v1/keys/{k['id']}/export", json={"password": "backup password"}).content
    up = upload(client, exp, "k.cipherkey")
    r = client.post("/api/v1/decrypt/file", json={"upload_id": up["upload_id"],
                                                  "credential": cred(password="backup password")})
    assert error_of(r, 422) == "content_not_allowed"


def test_job_reports_disk_full_during_write(client, monkeypatch):
    from backend.services import jobs as jobs_mod

    def full_disk(src, dst, secret, **kw):
        dst.write(b"partial")
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(jobs_mod.ce, "encrypt_stream", full_disk)
    job = run_job(client, "encrypt", b"x" * 5000, destination="folder")
    assert job["state"] == "failed" and job["error"]["code"] == "insufficient_storage"
    assert "disk space" in job["error"]["message"] and job["result"] is None
    assert output_files(client) == []


def test_job_reports_permission_error(client, monkeypatch):
    from backend.services import jobs as jobs_mod

    def denied(*_a, **_k):
        raise PermissionError(errno.EACCES, "Permission denied")
    monkeypatch.setattr(jobs_mod, "publish_exclusive", denied)
    job = run_job(client, "encrypt", b"x", destination="folder")
    assert job["state"] == "failed" and job["error"]["code"] == "permission_denied"


def test_unexpected_error_is_generic_and_fails(client, monkeypatch):
    from backend.services import jobs as jobs_mod

    def bug(*_a, **_k):
        raise RuntimeError("internal detail /home/secret/path")
    monkeypatch.setattr(jobs_mod.ce, "encrypt_stream", bug)
    job = run_job(client, "encrypt", b"x")
    assert job["state"] == "failed" and job["error"]["code"] == "internal_error"
    assert "/home/secret" not in job["error"]["message"] and "Traceback" not in job["error"]["message"]


# ---------------- verify ------------------------------------------------------ #

def test_verify(client):
    blob = download(client, run_job(client, "encrypt", b"intact", "i.txt"))
    job = run_job(client, "verify", blob)
    assert job["state"] == "succeeded" and job["result"]["valid"] and job["result"]["original_name"] == "i.txt"
    assert "download_url" not in job
    bad = bytearray(blob)
    bad[-1] ^= 1
    assert run_job(client, "verify", bytes(bad))["error"]["code"] == "authentication_failed"


# ---------------- output folder ---------------------------------------------- #

def test_save_to_folder_never_overwrites(client):
    for _ in range(3):
        assert run_job(client, "encrypt", b"payload", "report.pdf", destination="folder")["result"]["saved"]
    assert output_files(client) == ["report.pdf (1).cipher", "report.pdf (2).cipher", "report.pdf.cipher"]
    listing = data_of(client.get("/api/v1/storage"))
    assert len(listing["files"]) == 3 and all(f["encrypted"] for f in listing["files"])


def test_existing_user_file_is_preserved(client):
    out = client.data_dir / "output"
    (out / "notes.txt").write_bytes(b"ORIGINAL - must survive")
    blob = download(client, run_job(client, "encrypt", b"decrypted content", "notes.txt"))
    job = run_job(client, "decrypt", blob, "notes.txt.cipher", destination="folder")
    assert job["result"]["filename"] == "notes (1).txt"
    assert (out / "notes.txt").read_bytes() == b"ORIGINAL - must survive"
    assert (out / "notes (1).txt").read_bytes() == b"decrypted content"


def test_storage_download_link_is_single_use(client):
    run_job(client, "encrypt", b"payload", "r.pdf", destination="folder")
    url = data_of(client.post("/api/v1/storage/files/r.pdf.cipher/link"))["url"]
    r = client.get(url, headers={"X-Cipher-Client": ""})
    assert r.status_code == 200 and r.content.startswith(b"CIPHER")
    assert client.get(url).status_code == 404


def test_storage_path_traversal(client):
    assert client.post("/api/v1/storage/files/..%2F..%2Fsettings.json/link").status_code in (400, 404)
    assert error_of(client.post("/api/v1/storage/files/.hidden/link"), 400) == "invalid_filename"
    assert error_of(client.delete("/api/v1/storage/files/missing.cipher"), 404) == "not_found"


def test_storage_delete(client):
    run_job(client, "encrypt", b"x", "d.txt", destination="folder")
    data_of(client.delete("/api/v1/storage/files/d.txt.cipher"))
    assert output_files(client) == []


# ---------------- downloads, cancellation, cleanup -------------------------- #

def test_download_requires_correct_token(client):
    job = run_job(client, "encrypt", b"x")
    base = f"/api/v1/jobs/{job['job_id']}/download"
    assert error_of(client.get(base, params={"token": "x" * 40}), 404) == "not_found"
    assert client.get(base).status_code == 422
    assert client.get(job["download_url"]).status_code == 200


def test_job_delete_removes_temporary_result(client):
    job = run_job(client, "encrypt", b"x" * 1000)
    data_of(client.delete(f"/api/v1/jobs/{job['job_id']}"))
    assert error_of(client.get(f"/api/v1/jobs/{job['job_id']}"), 404) == "job_not_found"
    assert error_of(client.get(job["download_url"]), 404) == "job_not_found"
    assert not any(p.parent.name == "jobs" for p in tmp_leftovers(client))


def test_results_expire(client):
    job = run_job(client, "encrypt", b"x")
    client.ctx.jobs.result_ttl = 0
    time.sleep(0.01)
    assert error_of(client.get(f"/api/v1/jobs/{job['job_id']}"), 404) == "job_not_found"


def test_cancel_running_job(client, monkeypatch):
    gate = threading.Event()
    real = ce.encrypt_stream

    def slow(src, dst, secret, progress=None, **kw):
        def p(n):
            gate.wait(5)
            progress(n)
        return real(src, dst, secret, progress=p, **kw)
    from backend.services import jobs as jobs_mod
    monkeypatch.setattr(jobs_mod.ce, "encrypt_stream", slow)
    up = upload(client, b"z" * 50_000)
    j = data_of(client.post("/api/v1/encrypt/file", json={"upload_id": up["upload_id"], "credential": cred(),
                                                          "destination": "folder"}), 202)
    c = data_of(client.post(f"/api/v1/jobs/{j['job_id']}/cancel"))
    assert c["state"] in ("queued", "running")
    gate.set()
    done = wait_job(client, j["job_id"])
    assert done["state"] == "cancelled" and done["error"]["code"] == "cancelled" and done["result"] is None
    assert output_files(client) == []


def test_jobs_list(client):
    run_job(client, "encrypt", b"1")
    run_job(client, "encrypt", b"2")
    assert len(data_of(client.get("/api/v1/jobs"))["jobs"]) == 2


def test_activity_records_jobs_without_names(client):
    run_job(client, "encrypt", b"x", "very-private-name.txt")
    entries = data_of(client.get("/api/v1/activity"))["entries"]
    assert entries[0]["op"] == "file_encrypt" and entries[0]["status"] == "ok"
    assert "very-private-name" not in (client.data_dir / "activity.json").read_text()


def test_crash_leftovers_cleaned_on_start(tmp_path):
    from conftest import make_client
    d = tmp_path / "d"
    c = make_client(d)
    out = c.ctx.settings.output_dir()
    (out / (fileops.PART_PREFIX + "abc.tmp")).write_bytes(b"partial plaintext")
    (d / "tmp" / "stale-upload").write_bytes(b"x")
    make_client(d)
    assert list(out.iterdir()) == []
    assert not (d / "tmp" / "stale-upload").exists()
    assert not (out / (fileops.PART_PREFIX + "abc.tmp")).exists()
