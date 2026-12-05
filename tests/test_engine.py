"""Cryptographic engine tests (independent of the API / UI)."""
import io
import json
import os
import struct

import pytest

from backend.core import engine as ce
from conftest import FAST


def rt(data, secret, **kw):
    kw.setdefault("iterations", FAST)
    return ce.decrypt_bytes(ce.encrypt_bytes(data, secret, **kw), secret)


# ---------------- round trips ---------------------------------------------- #

def test_self_test_passes():
    r = ce.self_test()
    assert r["passed"], r


def test_text_roundtrip(pw):
    tok = ce.encrypt_text("Hello, world!", pw, iterations=FAST)
    assert tok.startswith("CIPHER1.")
    assert "Hello" not in tok
    assert ce.decrypt_text(tok, pw) == "Hello, world!"


@pytest.mark.parametrize("text", [
    "", "a", "héllo wörld", "日本語のテキスト", "emoji 🔐🌍👩‍👩‍👧", "مرحبا بالعالم", "\u0000\uffff\n\t",
    "𝔘𝔫𝔦𝔠𝔬𝔡𝔢 " * 100,
])
def test_unicode_and_empty_text(pw, text):
    assert ce.decrypt_text(ce.encrypt_text(text, pw, iterations=FAST), pw) == text


def test_empty_bytes(pw, key):
    assert rt(b"", pw) == b""
    assert rt(b"", key) == b""


def test_large_text_input(key):
    text = ("The quick brown fox 🦊 jumps over the lazy dog. " * 120_000)  # ~6 MB
    tok = ce.encrypt_text(text, key, chunk_size=64 * 1024)
    assert ce.decrypt_text(tok, key) == text


def test_binary_all_byte_values(pw, key):
    data = bytes(range(256)) * 300 + os.urandom(10_000)
    assert rt(data, pw, chunk_size=1024) == data
    assert rt(data, key, chunk_size=1024) == data


@pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025, 2048, 4095, 4096, 4097, 10_000])
def test_chunk_boundaries(key, size):
    data = os.urandom(size)
    assert rt(data, key, chunk_size=1024) == data


def test_large_file_streaming(tmp_path, key):
    src = tmp_path / "big.bin"
    with open(src, "wb") as f:
        for _ in range(64):
            f.write(os.urandom(1024 * 1024))  # 64 MiB
    enc, dec = tmp_path / "big.cipher", tmp_path / "big.out"
    with open(src, "rb") as s, open(enc, "wb") as d:
        ce.encrypt_stream(s, d, key, chunk_size=1024 * 1024)
    with open(enc, "rb") as s, open(dec, "wb") as d:
        ce.decrypt_stream(s, d, key)
    assert src.read_bytes() == dec.read_bytes()
    assert enc.stat().st_size > src.stat().st_size


def test_raw_key_parsing():
    k = ce.generate_key()
    import base64
    assert ce.parse_raw_key(k.hex()) == k
    assert ce.parse_raw_key(k.hex().upper()) == k
    assert ce.parse_raw_key(base64.urlsafe_b64encode(k).decode().rstrip("=")) == k
    assert ce.parse_raw_key(base64.b64encode(k).decode()) == k
    for bad in ["", "abc", "zz" * 32, k.hex()[:-2], "!" * 43]:
        with pytest.raises(ce.InvalidSecretError):
            ce.parse_raw_key(bad)


# ---------------- uniqueness / randomness --------------------------------- #

def test_multiple_encryptions_unique(pw, key):
    for secret in (pw, key):
        blobs = [ce.encrypt_bytes(b"same message", secret, iterations=FAST) for _ in range(20)]
        assert len(set(blobs)) == 20
        headers = [ce.read_header(io.BytesIO(b)) for b in blobs]
        assert len({h.salt for h in headers}) == 20
        assert len({h.nonce_prefix for h in headers}) == 20
        assert all(ce.decrypt_bytes(b, secret) == b"same message" for b in blobs)


def test_generated_keys_unique():
    keys = {ce.generate_key() for _ in range(1000)}
    assert len(keys) == 1000 and all(len(k) == 32 for k in keys)


def test_key_id_stable_and_non_secret():
    k = ce.generate_key()
    assert ce.key_id(k) == ce.key_id(k) and len(ce.key_id(k)) == 16
    assert ce.key_id(k) not in k.hex()


# ---------------- authentication failures (fail closed) -------------------- #

def test_wrong_password(pw):
    tok = ce.encrypt_text("secret", pw, iterations=FAST)
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_text(tok, ce.PasswordSecret("wrong password"))


def test_wrong_raw_key(key):
    blob = ce.encrypt_bytes(b"secret", key)
    with pytest.raises(ce.KeyMismatchError):
        ce.decrypt_bytes(blob, ce.KeySecret(ce.generate_key()))


def test_secret_type_mismatch(pw, key):
    with pytest.raises(ce.InvalidSecretError):
        ce.decrypt_bytes(ce.encrypt_bytes(b"x", pw, iterations=FAST), key)
    with pytest.raises(ce.InvalidSecretError):
        ce.decrypt_bytes(ce.encrypt_bytes(b"x", key), pw)


def test_every_ciphertext_byte_is_authenticated(key):
    blob = ce.encrypt_bytes(b"A" * 3000, key, chunk_size=1024)
    hlen = len(ce.read_header(io.BytesIO(blob)).raw)
    for i in range(hlen, len(blob)):
        bad = bytearray(blob)
        bad[i] ^= 0x01
        with pytest.raises(ce.AuthenticationError):
            ce.decrypt_bytes(bytes(bad), key)


def test_modified_tag(pw):
    blob = bytearray(ce.encrypt_bytes(b"data", pw, iterations=FAST))
    blob[-16:] = os.urandom(16)
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(bytes(blob), pw)


def test_zeroed_tag(key):
    blob = bytearray(ce.encrypt_bytes(b"data", key))
    blob[-16:] = bytes(16)
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(bytes(blob), key)


def test_tampered_header_metadata_is_authenticated(key):
    """Changing metadata (even to another *valid* value) breaks authentication."""
    blob = ce.encrypt_bytes(b"data" * 10, key, content="file")
    h = ce.read_header(io.BytesIO(blob))
    d = h.to_dict()
    d["content"] = "text"
    body = json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
    forged = struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, h.version, len(body)) + body + blob[len(h.raw):]
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(forged, key)


def test_truncation_detected(key):
    blob = ce.encrypt_bytes(os.urandom(5000), key, chunk_size=1024)
    hlen = len(ce.read_header(io.BytesIO(blob)).raw)
    for cut in (1, 16, 1040, 2080, len(blob) - hlen):
        with pytest.raises((ce.AuthenticationError, ce.FormatError)):
            ce.decrypt_bytes(blob[:-cut], key)


def test_truncation_at_exact_chunk_boundary(key):
    """Dropping whole trailing chunks must fail (last-chunk flag)."""
    blob = ce.encrypt_bytes(os.urandom(4096), key, chunk_size=1024)
    hlen = len(ce.read_header(io.BytesIO(blob)).raw)
    for n in (1, 2, 3):
        with pytest.raises(ce.AuthenticationError):
            ce.decrypt_bytes(blob[: hlen + n * 1040], key)


def test_chunk_reordering_detected(key):
    blob = ce.encrypt_bytes(os.urandom(3072), key, chunk_size=1024)
    hlen = len(ce.read_header(io.BytesIO(blob)).raw)
    c = [blob[hlen + i * 1040: hlen + (i + 1) * 1040] for i in range(3)]
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(blob[:hlen] + c[1] + c[0] + c[2], key)


def test_appended_data_detected(key):
    blob = ce.encrypt_bytes(b"hello", key)
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(blob + b"extra", key)


def test_no_partial_plaintext_when_verify_only(key):
    blob = bytearray(ce.encrypt_bytes(os.urandom(4000), key, chunk_size=1024))
    blob[-1] ^= 1
    with pytest.raises(ce.AuthenticationError):
        ce.verify_stream(io.BytesIO(bytes(blob)), key)


# ---------------- format validation ---------------------------------------- #

def _forge(d, version=ce.FORMAT_VERSION, tail=b"\x00" * 32):
    body = json.dumps(d).encode()
    return struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, version, len(body)) + body + tail


def _good_dict(key):
    blob = ce.encrypt_bytes(b"x", key)
    return ce.read_header(io.BytesIO(blob)).to_dict()


@pytest.mark.parametrize("data", [
    b"", b"CIPH", b"NOTCIPHER" + b"\x00" * 50, b"\x00" * 100, os.urandom(500),
    b"CIPHER\x01\x00\x00", b"CIPHER\x01\xff\xff" + b"{}",
])
def test_invalid_formats(data, key):
    with pytest.raises(ce.FormatError):
        ce.decrypt_bytes(data, key)


def test_unsupported_version(key):
    with pytest.raises(ce.FormatError, match="version"):
        ce.decrypt_bytes(_forge(_good_dict(key), version=99), key)


@pytest.mark.parametrize("field", ["alg", "chunk_size", "content", "kdf", "meta", "nonce_prefix", "tag_len"])
def test_missing_metadata(key, field):
    d = _good_dict(key)
    del d[field]
    with pytest.raises(ce.FormatError, match="Missing"):
        ce.decrypt_bytes(_forge(d), key)


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(alg="AES-128-CBC"),
    lambda d: d.update(alg="ROT13"),
    lambda d: d.update(tag_len=8),
    lambda d: d.update(chunk_size=0),
    lambda d: d.update(chunk_size=10 ** 12),
    lambda d: d.update(chunk_size="1024"),
    lambda d: d.update(content="exe"),
    lambda d: d.update(nonce_prefix="AAAA"),
    lambda d: d.update(nonce_prefix="!!!notbase64"),
    lambda d: d.update(extra="field"),
    lambda d: d["kdf"].update(name="MD5"),
    lambda d: d["kdf"].update(salt="AA=="),
    lambda d: d["kdf"].update(key_id="XYZ"),
    lambda d: d["kdf"].pop("key_id"),
    lambda d: d.update(kdf="none"),
])
def test_invalid_metadata(key, mutate):
    d = _good_dict(key)
    mutate(d)
    with pytest.raises(ce.FormatError):
        ce.decrypt_bytes(_forge(d), key)


@pytest.mark.parametrize("iters", [0, 1, 99_999, 10_000_001, True, "600000", 1.5])
def test_invalid_iterations_rejected(pw, iters):
    blob = ce.encrypt_bytes(b"x", pw, iterations=FAST)
    d = ce.read_header(io.BytesIO(blob)).to_dict()
    d["kdf"]["iterations"] = iters
    with pytest.raises(ce.FormatError):
        ce.decrypt_bytes(_forge(d), pw)


def test_duplicate_header_keys_rejected(key):
    d = _good_dict(key)
    body = json.dumps(d)[:-1] + ',"alg":"AES-256-GCM"}'
    body = body.encode()
    blob = struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, ce.FORMAT_VERSION, len(body)) + body + b"\x00" * 32
    with pytest.raises(ce.FormatError, match="Duplicate"):
        ce.decrypt_bytes(blob, key)


def test_header_only_no_ciphertext(key):
    blob = ce.encrypt_bytes(b"x", key)
    h = ce.read_header(io.BytesIO(blob))
    with pytest.raises(ce.AuthenticationError):
        ce.decrypt_bytes(h.raw, key)


@pytest.mark.parametrize("tok", ["", "hello", "CIPHER1.", "CIPHER1.***", "CIPHER2.AAAA", "CIPHER1.AAAA"])
def test_invalid_tokens(pw, tok):
    with pytest.raises(ce.FormatError):
        ce.decrypt_text(tok, pw)


def test_token_whitespace_tolerated(pw):
    tok = ce.encrypt_text("wrapped", pw, iterations=FAST)
    wrapped = "\n".join(tok[i:i + 60] for i in range(0, len(tok), 60))
    assert ce.decrypt_text("  " + wrapped + "\n", pw) == "wrapped"


def test_content_type_enforced(pw):
    blob = ce.encrypt_bytes(b"file", pw, content="file", iterations=FAST)
    with pytest.raises(ce.ContentNotAllowedError):
        ce.decrypt_text(ce.to_token(blob), pw)


# ---------------- secrets --------------------------------------------------- #

def test_password_validation():
    with pytest.raises(ce.InvalidSecretError):
        ce.PasswordSecret("")
    with pytest.raises(ce.InvalidSecretError):
        ce.validate_new_password("short")
    with pytest.raises(ce.InvalidSecretError):
        ce.PasswordSecret("x" * 2000)
    ce.validate_new_password("long enough")


def test_secret_repr_hides_material(pw, key):
    assert "correct horse" not in repr(pw)
    assert key.key.hex() not in repr(key)


def test_key_size_enforced():
    for n in (0, 16, 31, 33, 64):
        with pytest.raises(ce.InvalidSecretError):
            ce.KeySecret(b"\x00" * n)


def test_plaintext_not_in_ciphertext(pw):
    marker = b"VERY-RECOGNISABLE-PLAINTEXT-MARKER"
    blob = ce.encrypt_bytes(marker * 100, pw, iterations=FAST)
    assert marker not in blob
    assert b"correct horse" not in blob


def test_inspect_has_no_secrets(pw):
    blob = ce.encrypt_bytes(b"x", pw, iterations=FAST)
    info = ce.inspect(blob)
    assert info["algorithm"] == "AES-256-GCM" and info["kdf"] == "PBKDF2-HMAC-SHA256"
    assert info["iterations"] == FAST
    assert "salt" not in json.dumps(info)
