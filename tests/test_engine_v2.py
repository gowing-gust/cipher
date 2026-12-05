"""Engine behaviour introduced in format v2, and backward compatibility with v1 files."""
import io
import json
import struct
from pathlib import Path

import pytest

from backend.core import engine as ce
from conftest import FAST

FIXTURES = Path(__file__).parent / "fixtures"
FX = json.loads((FIXTURES / "v1_fixtures.json").read_text("utf-8"))


# ---------------- backward compatibility (files made by CIPHER 1.0.0) ------ #

def test_v1_text_password_fixture_decrypts():
    tok = (FIXTURES / "v1_text_password.txt").read_text()
    assert ce.read_header_from_token(tok).version == 1
    assert ce.decrypt_text(tok, ce.PasswordSecret(FX["password"])) == FX["text_password"]


def test_v1_text_rawkey_fixture_decrypts():
    tok = (FIXTURES / "v1_text_rawkey.txt").read_text()
    assert ce.decrypt_text(tok, ce.KeySecret(bytes.fromhex(FX["raw_key_hex"]))) == FX["text_rawkey"]


@pytest.mark.parametrize("name,secret", [
    ("v1_file_password.bin.cipher", ce.PasswordSecret(FX["password"])),
    ("v1_file_rawkey.bin.cipher", ce.KeySecret(bytes.fromhex(FX["raw_key_hex"]))),
])
def test_v1_file_fixtures_decrypt(name, secret):
    out = io.BytesIO()
    with open(FIXTURES / name, "rb") as f:
        res = ce.decrypt_stream(f, out, secret)
    assert out.getvalue() == (FIXTURES / "v1_plain.bin").read_bytes()
    assert res.header.version == 1 and res.metadata == {}


def test_v1_fixture_tamper_still_detected():
    blob = bytearray((FIXTURES / "v1_file_password.bin.cipher").read_bytes())
    blob[-100] ^= 1
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(bytes(blob), ce.PasswordSecret(FX["password"]))


def test_v1_wrong_password_rejected():
    tok = (FIXTURES / "v1_text_password.txt").read_text()
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_text(tok, ce.PasswordSecret("not the fixture password"))


def test_v1_header_rejects_v2_fields(key):
    d = ce.read_header(io.BytesIO(ce.encrypt_bytes(b"x", key))).to_dict()
    body = json.dumps(d).encode()  # contains "meta", which v1 does not define
    with pytest.raises(ce.FormatError, match="Unknown header field"):
        ce.decrypt_bytes(struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, 1, len(body)) + body + bytes(32), key)


def test_new_data_is_written_as_v2(pw):
    assert ce.read_header_from_token(ce.encrypt_text("x", pw, iterations=FAST)).version == 2


# ---------------- Unicode password normalisation (audit defect D1) --------- #

@pytest.mark.parametrize("enc,dec", [
    ("caf\u00e9 password", "cafe\u0301 password"),   # precomposed vs combining accent
    ("cafe\u0301 password", "caf\u00e9 password"),
    ("\u00c5ngstr\u00f6m-pass", "A\u030angstro\u0308m-pass"),
    ("\ud55c\uad6d\uc5b4 \ube44\ubc00\ubc88\ud638", "\u1112\u1161\u11ab\u1100\u116e\u11a8\u110b\u1165 \u1107\u1175\u1106\u1175\u11af\u1107\u1165\u11ab\u1112\u1169"),
])
def test_visually_identical_passwords_match(enc, dec):
    tok = ce.encrypt_text("normalised", ce.PasswordSecret(enc), iterations=FAST)
    assert ce.decrypt_text(tok, ce.PasswordSecret(dec)) == "normalised"


def test_header_records_normalization(pw):
    blob = ce.encrypt_bytes(b"x", pw, iterations=FAST)
    assert ce.read_header(io.BytesIO(blob)).to_dict()["kdf"]["normalization"] == "NFC"


@pytest.mark.parametrize("mutate", [
    lambda k: k.pop("normalization"),
    lambda k: k.update(normalization="NFD"),
    lambda k: k.update(normalization=None),
])
def test_v2_normalization_field_strict(pw, mutate):
    blob = ce.encrypt_bytes(b"x", pw, iterations=FAST)
    d = ce.read_header(io.BytesIO(blob)).to_dict()
    mutate(d["kdf"])
    body = json.dumps(d).encode()
    with pytest.raises(ce.FormatError):
        ce.decrypt_bytes(struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, 2, len(body)) + body + bytes(32), pw)


def test_distinct_passwords_still_distinct():
    tok = ce.encrypt_text("x", ce.PasswordSecret("password-A1"), iterations=FAST)
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_text(tok, ce.PasswordSecret("password-a1"))  # case is NOT folded


# ---------------- encrypted metadata record --------------------------------- #

@pytest.mark.parametrize("name", ["report.pdf", "фото 2024.jpg", "日本語.txt", "a" * 255, "x"])
def test_metadata_roundtrip(key, name):
    data = b"payload bytes" * 500
    blob = ce.encrypt_bytes(data, key, chunk_size=1024, metadata={"name": name})
    out = io.BytesIO()
    res = ce.decrypt_stream(io.BytesIO(blob), out, key)
    assert out.getvalue() == data and res.metadata == {"name": name}
    assert res.plaintext_bytes == len(data)
    if len(name) >= 6:  # short byte strings can occur in random ciphertext by chance
        assert name.encode() not in blob  # the name is encrypted


def test_metadata_with_empty_payload(pw):
    blob = ce.encrypt_bytes(b"", pw, iterations=FAST, metadata={"name": "empty.txt"})
    out = io.BytesIO()
    res = ce.decrypt_stream(io.BytesIO(blob), out, pw)
    assert out.getvalue() == b"" and res.metadata["name"] == "empty.txt"


def test_metadata_spanning_chunks(key):
    name = "n" * 255
    blob = ce.encrypt_bytes(b"z" * 10, key, chunk_size=ce.MIN_CHUNK_SIZE, metadata={"name": name})
    out = io.BytesIO()
    assert ce.decrypt_stream(io.BytesIO(blob), out, key).metadata["name"] == name


@pytest.mark.parametrize("meta", [{"name": ""}, {"name": "x" * 256}, {"name": 5}, {"path": "/etc"}])
def test_invalid_metadata_rejected_on_encrypt(key, meta):
    with pytest.raises(ValueError):
        ce.encrypt_bytes(b"x", key, metadata=meta)


def test_metadata_tamper_detected(key):
    blob = bytearray(ce.encrypt_bytes(b"x" * 100, key, metadata={"name": "a.txt"}))
    hlen = len(ce.read_header(io.BytesIO(bytes(blob))).raw)
    blob[hlen + 2] ^= 1  # inside the encrypted metadata record
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(bytes(blob), key)


def test_meta_flag_flip_detected(key):
    """Claiming 'no metadata' for a container that has some must fail authentication."""
    blob = ce.encrypt_bytes(b"x", key, metadata={"name": "a"})
    h = ce.read_header(io.BytesIO(blob))
    d = h.to_dict()
    d["meta"] = False
    body = json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, 2, len(body)) + body + blob[len(h.raw):], key)


def test_text_tokens_have_no_metadata(pw):
    assert ce.read_header_from_token(ce.encrypt_text("x", pw, iterations=FAST)).meta is False


# ---------------- content restriction (audit defect D2) -------------------- #

@pytest.mark.parametrize("content", ["key", "keystore"])
def test_key_material_refused_by_user_decryption(pw, content):
    blob = ce.encrypt_bytes(b'{"key":"00"}', pw, iterations=FAST, content=content)
    with pytest.raises(ce.ContentNotAllowedError, match="Key Manager"):
        ce.decrypt_stream(io.BytesIO(blob), io.BytesIO(), pw, allowed_content=ce.USER_CONTENT)


def test_content_check_happens_before_key_derivation(pw):
    blob = ce.encrypt_bytes(b"x", pw, iterations=FAST, content="keystore")
    # A wrong password still yields the content error: no KDF work, no oracle.
    with pytest.raises(ce.ContentNotAllowedError):
        ce.decrypt_stream(io.BytesIO(blob), None, ce.PasswordSecret("wrong"), allowed_content=ce.USER_CONTENT)


# ---------------- progress and cancellation -------------------------------- #

def test_progress_reports_payload_bytes(key):
    seen = []
    data = b"q" * 5000
    blob = io.BytesIO()
    ce.encrypt_stream(io.BytesIO(data), blob, key, chunk_size=1024, metadata={"name": "p"}, progress=seen.append)
    assert seen[-1] == len(data) and seen == sorted(seen)
    seen.clear()
    ce.decrypt_stream(io.BytesIO(blob.getvalue()), io.BytesIO(), key, progress=seen.append)
    assert seen[-1] == len(data)


def test_cancel_during_encrypt(key):
    def cb(n):
        if n > 2048:
            raise ce.OperationCancelled()
    with pytest.raises(ce.OperationCancelled):
        ce.encrypt_stream(io.BytesIO(b"x" * 10_000), io.BytesIO(), key, chunk_size=1024, progress=cb)


def test_cancel_during_decrypt(key):
    blob = ce.encrypt_bytes(b"x" * 10_000, key, chunk_size=1024)

    def cb(n):
        raise ce.OperationCancelled()
    with pytest.raises(ce.OperationCancelled):
        ce.decrypt_stream(io.BytesIO(blob), io.BytesIO(), key, progress=cb)


# ---------------- self-test ------------------------------------------------- #

def test_self_test_covers_every_primitive():
    checks = ce.self_test()["checks"]
    for name in ("aes_gcm_kat_empty", "aes_gcm_kat_block", "pbkdf2_kat", "hkdf_kat", "roundtrip", "tamper_detected"):
        assert checks[name] is True


def test_aead_registry_only_contains_audited_algorithms():
    assert set(ce.AEAD_REGISTRY) == {"AES-256-GCM"}
