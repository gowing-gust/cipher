"""Cryptographic implementation audit: executes real, reproducible tests against the engine.

Everything runs in memory or in the audit's private temporary directory, with
keys and passwords generated for the test. The user's key store is never read.
Randomised tests use a recorded seed so a failure can be reproduced exactly.

Properties that cannot be established by testing in Python (constant-time
behaviour, erasure of secrets from memory, CSPRNG quality) are reported as
UNVERIFIED with the reason, never as passed.
"""

from __future__ import annotations

import ast
import io
import json
import os
import random  # noqa: S311 - seeded, reproducible test-case generation only; never used for keys or nonces
import struct
from typing import Any

from ..core import engine as ce
from .env import AuditEnv
from .model import (
    CRITICAL,
    FAIL,
    HIGH,
    INFO,
    M_STATIC,
    M_TEST,
    MEDIUM,
    NOT_APPLICABLE,
    PASS,
    UNVERIFIED,
    CheckSpec,
    FindingDraft,
    Outcome,
)

FAST_ARGON = ce.PasswordKdf(ce.KDF_ARGON2ID, 1, 8 * 1024, 1)  # test-only cost; never used for user data
CHUNK = ce.MIN_CHUNK_SIZE
ENGINE_SRC = "backend/core/engine.py"  # read through the audit root (the bundled source copy in a package)


def _finding(rule: str, title: str, sev: str, desc: str, evidence: dict[str, Any], *, impact: str, fix: str,
             cvss: str | None = None, component: str = "encryption-engine", cwe: str | None = None,
             basis: str = "rule default") -> FindingDraft:
    score = None
    if cvss:
        from .cvss import base_score
        score = base_score(cvss)
    return FindingDraft(rule_id=rule, title=title, description=desc, component=component, severity=sev, impact=impact,
                        remediation=fix, evidence=evidence, file="backend/core/engine.py", cvss_vector=cvss, cvss_score=score,
                        cwe=cwe, severity_basis=basis, fingerprint_material=rule,
                        reproduce=f"python -m backend.audit run --only {rule.lower()}  (seed recorded in evidence)")


def _expect_rejection(fn: Any) -> tuple[bool, str]:
    """Run fn(); success means it raised a CipherError. Returns (rejected, outcome-name)."""
    try:
        fn()
    except ce.CipherError as e:
        return True, type(e).__name__
    except Exception as e:  # noqa: BLE001 - any other exception is a robustness defect, reported as such
        return False, f"unexpected {type(e).__name__}"
    return False, "accepted"


# --------------------------------------------------------------------------- #
def check_kat(env: AuditEnv) -> Outcome:
    """Known-answer tests: the engine's built-in KATs plus independent NIST GCM vectors held here."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    st = ce.self_test()
    k = bytes.fromhex("feffe9928665731c6d6a8f9467308308" * 2)
    iv = bytes.fromhex("cafebabefacedbaddecaf888")
    p = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    tc15 = AESGCM(k).encrypt(iv, p, None).hex().endswith("b094dac5d93471bdec1a502270e3cc6c")
    tc16 = AESGCM(k).encrypt(iv, p[:60], aad).hex().endswith("76fc6ece0f4e1768cddf8853bb2d551b")
    ev = {"engine_self_test": st["checks"], "nist_gcm_test_case_15": tc15, "nist_gcm_test_case_16_with_aad": tc16,
          "source": "McGrew & Viega, The Galois/Counter Mode of Operation (GCM), test cases 15-16; RFC 5869; RFC 7914; RFC 9106"}
    if st["passed"] and tc15 and tc16:
        return Outcome(PASS, ev)
    return Outcome(FAIL, ev, [_finding("CRYPTO-KAT", "Known-answer test failed", CRITICAL, "A cryptographic primitive produced a wrong result.",
                                       ev, impact="Encryption output cannot be trusted.", fix="Reinstall the pinned cryptography package; do not use CIPHER until fixed.",
                                       basis="critical: primitive correctness")])


def check_roundtrip(env: AuditEnv) -> Outcome:
    rng = random.Random(env.options.seed)  # noqa: S311
    key = ce.KeySecret(ce.generate_key())
    pw = ce.PasswordSecret("audit-" + os.urandom(8).hex())
    sizes = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7]
    cases, failures = 0, []
    for size in sizes:
        data = rng.randbytes(size)
        for secret in (key, pw):
            for meta in (None, {"name": "a.bin"}):
                kw: dict[str, Any] = {"chunk_size": CHUNK, "metadata": meta}
                if isinstance(secret, ce.PasswordSecret):
                    kw["password_kdf"] = FAST_ARGON
                blob = ce.encrypt_bytes(data, secret, **kw)
                out = io.BytesIO()
                res = ce.decrypt_stream(io.BytesIO(blob), out, secret)
                cases += 1
                if out.getvalue() != data or (meta and res.metadata != meta):
                    failures.append({"size": size, "secret": type(secret).__name__, "meta": bool(meta)})
    text = "Grüße · 你好 · " + rng.randbytes(20).hex()
    tok = ce.encrypt_text(text, key)
    if ce.decrypt_text(tok, key) != text:
        failures.append({"text_token": True})
    cases += 1
    ev = {"cases": cases, "sizes": sizes, "chunk_size": CHUNK, "seed": env.options.seed, "failures": failures}
    if failures:
        return Outcome(FAIL, ev, [_finding("CRYPTO-ROUNDTRIP", "Round trip does not restore the plaintext", CRITICAL,
                                           f"{len(failures)} round-trip case(s) failed.", ev, impact="Data loss.", fix="Investigate the engine.")])
    return Outcome(PASS, ev)


def _sample_blob(secret: ce.Secret, size: int = 3 * CHUNK + 5, meta: bool = True) -> tuple[bytes, bytes]:
    data = bytes(range(256)) * (size // 256) + bytes(size % 256)
    kw: dict[str, Any] = {"chunk_size": CHUNK, "metadata": {"name": "t.bin"} if meta else None}
    if isinstance(secret, ce.PasswordSecret):
        kw["password_kdf"] = FAST_ARGON
    return ce.encrypt_bytes(data, secret, **kw), data


def check_tamper(env: AuditEnv) -> Outcome:
    """Flip one bit in EVERY byte of a container: every modification must be rejected."""
    key = ce.KeySecret(ce.generate_key())
    blob, _ = _sample_blob(key, size=CHUNK + 40)
    rng = random.Random(env.options.seed)  # noqa: S311
    accepted: list[dict[str, Any]] = []
    unexpected: list[dict[str, Any]] = []
    for i in range(len(blob)):
        bad = bytearray(blob)
        bad[i] ^= 1 << rng.randrange(8)
        ok, how = _expect_rejection(lambda b=bytes(bad): ce.decrypt_bytes(b, key))
        if not ok:
            (unexpected if how.startswith("unexpected") else accepted).append({"offset": i, "outcome": how})
    # password container: header bytes and a sample of body bytes (each attempt runs the KDF)
    pw = ce.PasswordSecret("audit-pw-" + os.urandom(6).hex())
    pblob, _ = _sample_blob(pw, size=200, meta=False)
    hdr_len = ce.PREAMBLE_LEN + struct.unpack(ce.PREAMBLE_FMT, pblob[:ce.PREAMBLE_LEN])[2]
    positions = sorted(set(range(0, hdr_len, 3)) | set(rng.sample(range(hdr_len, len(pblob)), 24)))
    for i in positions:
        bad = bytearray(pblob)
        bad[i] ^= 0x01
        ok, how = _expect_rejection(lambda b=bytes(bad): ce.decrypt_bytes(b, pw))
        if not ok:
            (unexpected if how.startswith("unexpected") else accepted).append({"offset": i, "outcome": how, "password": True})
    ev = {"raw_key_container_bytes": len(blob), "raw_key_positions_tested": len(blob),
          "password_container_positions_tested": len(positions), "seed": env.options.seed,
          "accepted_modifications": accepted[:50], "unexpected_exceptions": unexpected[:50]}
    findings = []
    if accepted:
        findings.append(_finding("CRYPTO-TAMPER-ACCEPTED", "Modified ciphertext was accepted", CRITICAL,
                                 f"{len(accepted)} single-bit modification(s) decrypted without error.", ev,
                                 impact="Integrity protection is broken: an attacker could alter encrypted data undetected.",
                                 fix="Every byte must be covered by the AEAD tag or the AAD.",
                                 cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", cwe="CWE-354"))
    if unexpected:
        findings.append(_finding("CRYPTO-TAMPER-CRASH", "Modified ciphertext causes an unexpected exception", MEDIUM,
                                 f"{len(unexpected)} modification(s) raised a non-CIPHER exception.", ev,
                                 impact="Unhandled errors may leak details or crash a job.", fix="Translate the exception into FormatError.", cwe="CWE-755"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_truncation(env: AuditEnv) -> Outcome:
    key = ce.KeySecret(ce.generate_key())
    blob, _ = _sample_blob(key)
    hdr_len = ce.PREAMBLE_LEN + struct.unpack(ce.PREAMBLE_FMT, blob[:ce.PREAMBLE_LEN])[2]
    body = blob[hdr_len:]
    block = CHUNK + ce.TAG_LEN
    chunks = [body[i:i + block] for i in range(0, len(body), block)]
    hdr = blob[:hdr_len]
    variants: dict[str, bytes] = {
        "header_only": hdr,
        "drop_last_chunk": hdr + b"".join(chunks[:-1]),
        "drop_first_chunk": hdr + b"".join(chunks[1:]),
        "swap_chunks_0_1": hdr + chunks[1] + chunks[0] + b"".join(chunks[2:]),
        "duplicate_chunk_0": hdr + chunks[0] + b"".join(chunks),
        "append_byte": blob + b"\x00",
        "append_chunk": blob + chunks[0],
        "truncate_1_byte": blob[:-1],
        "truncate_tag": blob[:-ce.TAG_LEN],
    }
    for cut in range(hdr_len + 1, len(blob), 97):
        variants[f"truncate_at_{cut}"] = blob[:cut]
    results = {}
    bad = []
    for name, data in variants.items():
        ok, how = _expect_rejection(lambda d=data: ce.decrypt_bytes(d, key))
        results[name] = how
        if not ok:
            bad.append(name)
    ev = {"chunks": len(chunks), "variants_tested": len(variants), "results": results, "not_rejected": bad}
    if bad:
        return Outcome(FAIL, ev, [_finding("CRYPTO-TRUNCATION", "Truncated, reordered or extended ciphertext accepted", HIGH,
                                           f"Not rejected: {bad}.", ev, impact="An attacker could cut or rearrange encrypted files undetected.",
                                           fix="Bind chunk order and the final chunk into the nonce.", cwe="CWE-354",
                                           cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N")])
    return Outcome(PASS, ev)


def check_wrong_secret(env: AuditEnv) -> Outcome:
    key = ce.KeySecret(ce.generate_key())
    other = ce.KeySecret(ce.generate_key())
    pw = ce.PasswordSecret("correct-" + os.urandom(6).hex())
    kblob, _ = _sample_blob(key, 100)
    pblob, _ = _sample_blob(pw, 100)
    hdr = ce.read_header(io.BytesIO(kblob))
    raw = json.loads(hdr.raw[ce.PREAMBLE_LEN:])
    raw["kdf"]["key_id"] = other.key_id  # forge the key identifier so the cheap pre-check passes
    body = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
    forged = struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, hdr.version, len(body)) + body + kblob[len(hdr.raw):]
    cases = {
        "wrong_raw_key": lambda: ce.decrypt_bytes(kblob, other),
        "wrong_password": lambda: ce.decrypt_bytes(pblob, ce.PasswordSecret("wrong-password-1")),
        "password_for_key_container": lambda: ce.decrypt_bytes(kblob, pw),
        "key_for_password_container": lambda: ce.decrypt_bytes(pblob, key),
        "forged_key_id_with_wrong_key": lambda: ce.decrypt_bytes(forged, other),
        "password_differs_by_case": lambda: ce.decrypt_bytes(pblob, ce.PasswordSecret(pw.password.upper())),
    }
    results, bad = {}, []
    for name, fn in cases.items():
        ok, how = _expect_rejection(fn)
        results[name] = how
        if not ok:
            bad.append(name)
    ev = {"results": results, "not_rejected": bad,
          "note": "Error types are checked for correctness only; whether messages leak timing information is not measured."}
    if bad:
        return Outcome(FAIL, ev, [_finding("CRYPTO-WRONG-SECRET", "Wrong key or password accepted", CRITICAL, f"Not rejected: {bad}.", ev,
                                           impact="Confidentiality failure.", fix="Investigate key derivation and tag checking.", cwe="CWE-287")])
    return Outcome(PASS, ev)


def check_malformed_fuzz(env: AuditEnv) -> Outcome:
    """Seeded mutation fuzzing of the container parser. Only CipherError subclasses are acceptable."""
    rng = random.Random(env.options.seed)  # noqa: S311
    key = ce.KeySecret(ce.generate_key())
    blob, _ = _sample_blob(key, 300)
    hdr = ce.read_header(io.BytesIO(blob))
    hdr_dict = json.loads(hdr.raw[ce.PREAMBLE_LEN:])

    def with_header(d: Any, version: int = hdr.version, raw: bytes | None = None) -> bytes:
        b = raw if raw is not None else json.dumps(d).encode()
        return struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, version, len(b) % 65536) + b + blob[len(hdr.raw):]

    structured: dict[str, bytes] = {
        "empty": b"", "magic_only": ce.MAGIC, "wrong_magic": b"XIPHER" + blob[6:],
        "version_0": with_header(hdr_dict, 0), "version_255": with_header(hdr_dict, 255),
        "header_len_zero": struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, 2, 0) + blob[len(hdr.raw):],
        "header_len_max": struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, 2, 65535) + blob[ce.PREAMBLE_LEN:],
        "not_json": with_header(None, raw=b"{not json"), "json_array": with_header([1, 2]),
        "invalid_utf8": with_header(None, raw=b"\xff\xfe{}"),
        "duplicate_keys": with_header(None, raw=hdr.raw[ce.PREAMBLE_LEN:-1] + b',"alg":"AES-256-GCM"}'),
        "alg_aes128cbc": with_header({**hdr_dict, "alg": "AES-128-CBC"}),
        "alg_none": with_header({**hdr_dict, "alg": "none"}),
        "tag_len_8": with_header({**hdr_dict, "tag_len": 8}),
        "tag_len_bool": with_header({**hdr_dict, "tag_len": True}),
        "chunk_size_0": with_header({**hdr_dict, "chunk_size": 0}),
        "chunk_size_huge": with_header({**hdr_dict, "chunk_size": 2 ** 40}),
        "chunk_size_float": with_header({**hdr_dict, "chunk_size": 1024.0}),
        "content_unknown": with_header({**hdr_dict, "content": "exe"}),
        "unknown_field": with_header({**hdr_dict, "extra": 1}),
        "missing_kdf": with_header({k: v for k, v in hdr_dict.items() if k != "kdf"}),
        "kdf_unknown": with_header({**hdr_dict, "kdf": {"name": "MD5", "salt": "AA"}}),
        "salt_short": with_header({**hdr_dict, "kdf": {**hdr_dict["kdf"], "salt": "AAAA"}}),
        "nonce_prefix_short": with_header({**hdr_dict, "nonce_prefix": "AAAA"}),
        "pbkdf2_1_iteration": with_header({**hdr_dict, "kdf": {"name": ce.KDF_PBKDF2, "salt": "A" * 22, "iterations": 1, "normalization": "NFC"}}),
        "argon2_huge_memory": with_header({**hdr_dict, "kdf": {"name": ce.KDF_ARGON2ID, "salt": "A" * 22, "iterations": 1,
                                                                "memory_kib": 2 ** 31, "lanes": 1, "normalization": "NFC"}}),
    }
    random_cases = 400
    crashes: list[dict[str, Any]] = []
    accepted: list[dict[str, Any]] = []
    for name, data in structured.items():
        ok, how = _expect_rejection(lambda d=data: ce.decrypt_bytes(d, key))
        if not ok:
            (crashes if how.startswith("unexpected") else accepted).append({"case": name, "outcome": how})
    for i in range(random_cases):
        buf = bytearray(blob[: len(hdr.raw) + rng.randrange(0, 80)])
        for _ in range(rng.randrange(1, 6)):
            op = rng.randrange(4)
            pos = rng.randrange(len(buf)) if buf else 0
            if op == 0 and buf:
                buf[pos] = rng.randrange(256)
            elif op == 1:
                buf[pos:pos] = rng.randbytes(rng.randrange(1, 9))
            elif op == 2 and buf:
                del buf[pos:pos + rng.randrange(1, 9)]
            else:
                del buf[pos:]
        ok, how = _expect_rejection(lambda d=bytes(buf): ce.decrypt_bytes(d, key))
        if not ok:
            (crashes if how.startswith("unexpected") else accepted).append({"case": f"random#{i}", "outcome": how})
    tokens = ["", "CIPHER1.", "CIPHER1.!!!!", "CIPHER1." + "A" * 3, "cipher1.AAAA", "CIPHER1.AAAA\x00", 12345]
    for t in tokens:
        ok, how = _expect_rejection(lambda t=t: ce.decrypt_text(t, key))  # type: ignore[arg-type]
        if not ok:
            (crashes if how.startswith("unexpected") else accepted).append({"case": f"token {t!r}"[:40], "outcome": how})
    ev = {"structured_cases": len(structured), "random_cases": random_cases, "token_cases": len(tokens),
          "seed": env.options.seed, "unexpected_exceptions": crashes[:50], "accepted": accepted[:50],
          "limitation": "Mutation fuzzing with a fixed budget; it is not coverage-guided and cannot prove the parser free of defects."}
    findings = []
    if accepted:
        findings.append(_finding("CRYPTO-MALFORMED-ACCEPTED", "Malformed container accepted", HIGH, f"{len(accepted)} malformed input(s) decrypted.", ev,
                                 impact="Integrity or downgrade problems.", fix="Tighten header validation.", cwe="CWE-20"))
    if crashes:
        findings.append(_finding("CRYPTO-PARSER-CRASH", "Malformed input causes an unexpected exception", MEDIUM, f"{len(crashes)} input(s) raised a non-CIPHER exception.",
                                 ev, impact="Unhandled errors; possible denial of service of a job.", fix="Translate the exception to FormatError.", cwe="CWE-248"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_downgrade(env: AuditEnv) -> Outcome:
    """Header fields are authenticated (AAD): changing algorithm/KDF parameters must not be silently accepted."""
    pw = ce.PasswordSecret("downgrade-" + os.urandom(6).hex())
    blob, _ = _sample_blob(pw, 64, meta=False)
    hdr = ce.read_header(io.BytesIO(blob))
    d = json.loads(hdr.raw[ce.PREAMBLE_LEN:])

    def rebuild(new: dict[str, Any], version: int = hdr.version) -> bytes:
        b = json.dumps(new, sort_keys=True, separators=(",", ":")).encode()
        return struct.pack(ce.PREAMBLE_FMT, ce.MAGIC, version, len(b)) + b + blob[len(hdr.raw):]

    changed_passes = 2 if d["kdf"]["iterations"] == 1 else 1  # always a DIFFERENT value than the original
    lowered = {**d, "kdf": {**d["kdf"], "iterations": changed_passes}}
    lower_memory = {**d, "kdf": {**d["kdf"], "memory_kib": d["kdf"]["memory_kib"] + 1024}}
    to_pbkdf2 = {**d, "kdf": {"name": ce.KDF_PBKDF2, "salt": d["kdf"]["salt"], "iterations": ce.MIN_ITERATIONS, "normalization": "NFC"}}
    cases = {"argon2_passes_changed": rebuild(lowered), "argon2_memory_changed": rebuild(lower_memory), "kdf_switched_to_pbkdf2": rebuild(to_pbkdf2),
             "format_version_1": rebuild({k: v for k, v in d.items() if k != "meta"}, 1),
             "alg_renamed": rebuild({**d, "alg": "AES-128-GCM"})}
    results, bad = {}, []
    for name, data in cases.items():
        ok, how = _expect_rejection(lambda b=data: ce.decrypt_bytes(b, pw))
        results[name] = how
        if not ok:
            bad.append(name)
    src = env.read(ENGINE_SRC)
    alg_fixed = src.count("ALG_AES256GCM, ") >= 2  # both Header constructions in encrypt_stream use the constant
    ev = {"results": results, "not_rejected": bad, "encrypt_uses_fixed_algorithm": alg_fixed,
          "aead_registry": list(ce.AEAD_REGISTRY)}
    findings = []
    if bad:
        findings.append(_finding("CRYPTO-DOWNGRADE", "Modified security parameters accepted", HIGH, f"Not rejected: {bad}.", ev,
                                 impact="An attacker could weaken parameters of existing files.", fix="Authenticate the full header as AAD.",
                                 cwe="CWE-757", cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N"))
    if not alg_fixed or list(ce.AEAD_REGISTRY) != [ce.ALG_AES256GCM]:
        findings.append(_finding("CRYPTO-ALG-SELECTION", "Encryption algorithm is not fixed to AES-256-GCM", HIGH,
                                 "New data could be encrypted with an algorithm other than AES-256-GCM.", ev,
                                 impact="Silent downgrade.", fix="Encrypt only with the reviewed AEAD.", cwe="CWE-757"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_nonce_salt_uniqueness(env: AuditEnv) -> Outcome:
    key = ce.KeySecret(ce.generate_key())
    n = 300
    prefixes, salts, cts = set(), set(), set()
    for _ in range(n):
        blob = ce.encrypt_bytes(b"same plaintext", key, chunk_size=CHUNK)
        h = ce.read_header(io.BytesIO(blob))
        prefixes.add(h.nonce_prefix)
        salts.add(h.salt)
        cts.add(blob[len(h.raw):])
    # per-container nonce construction: prefix || counter || last-flag must be unique within a container
    p = os.urandom(ce.NONCE_PREFIX_LEN)
    nonces = {ce._nonce(p, c, last) for c in range(2000) for last in (False, True)}
    ev = {"containers": n, "distinct_nonce_prefixes": len(prefixes), "distinct_salts": len(salts),
          "distinct_ciphertexts": len(cts), "nonce_len": len(next(iter(nonces))), "nonces_constructed": 4000, "distinct_nonces": len(nonces),
          "design": "Each container derives a fresh AES key (HKDF with a fresh 256-bit salt, or a password KDF with a fresh 128-bit salt), "
                    "so nonce uniqueness is required only within a container, where it is guaranteed by the chunk counter.",
          "limitation": "A collision test over a finite sample cannot prove uniqueness; it can only detect gross failures (e.g. a constant nonce)."}
    ok = len(prefixes) == n and len(salts) == n and len(cts) == n and len(nonces) == 4000 and ev["nonce_len"] == ce.NONCE_LEN
    if ok:
        return Outcome(PASS, ev)
    return Outcome(FAIL, ev, [_finding("CRYPTO-NONCE-REUSE", "Nonce, salt or ciphertext repeated", CRITICAL, "Repeated values were observed.", ev,
                                       impact="Nonce reuse under AES-GCM breaks confidentiality and integrity.", fix="Use fresh random salts and nonce prefixes.",
                                       cwe="CWE-323", cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N")])


def check_algorithms_static(env: AuditEnv) -> Outcome:
    """Static: which primitives does the engine import? Only reviewed, current algorithms are acceptable."""
    rel = "backend/core/engine.py"
    tree = ast.parse(env.read(rel))
    imported = sorted({f"{n.module}.{a.name}" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module
                       for a in n.names if "cryptography" in (n.module or "")})
    weak = [i for i in imported if any(w in i for w in ("modes", "ARC4", "TripleDES", "Blowfish", "MD5", "SHA1", "padding", "ECB", "CBC"))]
    rng_calls = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "os.urandom")
    uses_random_module = any(isinstance(n, (ast.Import, ast.ImportFrom)) and any(a.name == "random" for a in n.names) for n in ast.walk(tree))
    ev = {"file": rel, "cryptography_imports": imported, "weak_imports": weak, "os_urandom_call_sites": rng_calls,
          "imports_random_module": uses_random_module,
          "parameters": {"key_bits": ce.KEY_LEN * 8, "tag_bits": ce.TAG_LEN * 8, "nonce_bits": ce.NONCE_LEN * 8,
                         "pbkdf2_salt_bits": ce.SALT_LEN * 8, "hkdf_salt_bits": ce.HKDF_SALT_LEN * 8},
          "library": "pyca/cryptography (OpenSSL); CIPHER implements no primitive itself"}
    findings = []
    if weak:
        findings.append(_finding("CRYPTO-WEAK-PRIMITIVE", "Engine imports a weak or unauthenticated primitive", HIGH, f"Imports: {weak}.", ev,
                                 impact="Risk of unauthenticated or weak encryption.", fix="Use only AEAD and modern KDFs.", cwe="CWE-327"))
    if uses_random_module or rng_calls < 3:
        findings.append(_finding("CRYPTO-RNG", "Engine randomness source is not exclusively os.urandom", HIGH, "Unexpected random source usage.", ev,
                                 impact="Predictable keys or nonces.", fix="Use os.urandom/secrets only.", cwe="CWE-338"))
    if ce.KEY_LEN != 32 or ce.TAG_LEN != 16 or ce.NONCE_LEN != 12 or ce.SALT_LEN < 16:
        findings.append(_finding("CRYPTO-PARAMETERS", "Cryptographic parameter below the documented value", HIGH, "Parameter mismatch.", ev,
                                 impact="Weaker security.", fix="Restore the documented sizes.", cwe="CWE-326"))
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_encoding_vs_encryption(env: AuditEnv) -> Outcome:
    """Base64 text armor must carry ciphertext, never recoverable plaintext; encoding is labelled as encoding."""
    key = ce.KeySecret(ce.generate_key())
    marker = "PLAINTEXT-MARKER-" + os.urandom(6).hex()
    tok = ce.encrypt_text(marker, key)
    decoded = ce.from_token(tok)
    ev = {"token_prefix": tok[:8], "decoded_starts_with_magic": decoded.startswith(ce.MAGIC),
          "plaintext_visible_after_base64_decoding": marker.encode() in decoded,
          "token_roundtrip": ce.from_token(ce.to_token(decoded)) == decoded,
          "engine_doc_states_encoding_only": "ENCODING ONLY" in env.read(ENGINE_SRC),
          "definitions": {"encryption": "AES-256-GCM (confidentiality + integrity, requires the key)",
                          "encoding": "base64url text armor (reversible by anyone, provides no secrecy)",
                          "hashing": "SHA-256 inside HMAC/HKDF/PBKDF2 and for audit records (one-way, not encryption)"}}
    if ev["plaintext_visible_after_base64_decoding"] or not ev["decoded_starts_with_magic"] or not ev["token_roundtrip"]:
        return Outcome(FAIL, ev, [_finding("CRYPTO-ENCODING-AS-ENCRYPTION", "Encoding used where encryption is required", CRITICAL,
                                           "Plaintext is recoverable from the token without the key.", ev, impact="No confidentiality.",
                                           fix="Encrypt before encoding.", cwe="CWE-311")])
    return Outcome(PASS, ev)


def check_key_separation(env: AuditEnv) -> Outcome:
    key = ce.KeySecret(ce.generate_key())
    file_blob = ce.encrypt_bytes(b"x", key, content=ce.CONTENT_FILE)
    ks_blob = ce.encrypt_bytes(b"{}", key, content=ce.CONTENT_KEYSTORE)
    rejected_cross, how = _expect_rejection(lambda: ce.decrypt_bytes(ks_blob, key, expected_content=ce.CONTENT_FILE))
    kid = key.key_id
    ev = {"hkdf_info": ce.HKDF_INFO.decode(), "key_id_label": ce.KEY_ID_INFO.decode(),
          "labels_distinct": ce.HKDF_INFO != ce.KEY_ID_INFO, "key_id_is_not_key_prefix": kid not in key.key.hex(),
          "key_id_bits": len(kid) * 4, "content_type_bound_and_enforced": rejected_cross, "cross_content_outcome": how,
          "per_container_subkeys": "derived with HKDF-SHA256 and a fresh 256-bit salt per container",
          "file_blob_is_file": ce.read_header(io.BytesIO(file_blob)).content == ce.CONTENT_FILE}
    if ev["labels_distinct"] and ev["key_id_is_not_key_prefix"] and rejected_cross:
        return Outcome(PASS, ev)
    return Outcome(FAIL, ev, [_finding("CRYPTO-KEY-SEPARATION", "Insufficient key or domain separation", HIGH, "A separation property failed.", ev,
                                       impact="Keys or content types could be confused.", fix="Use distinct labels and bind content type.", cwe="CWE-323")])


def check_keystore_at_rest(env: AuditEnv) -> Outcome:
    """A throw-away key store in the audit's temp folder: is key material encrypted at rest; does rotation retire keys?"""
    from ..services.keystore import Keystore
    folder = env.workdir / "keystore-test"
    folder.mkdir(parents=True, exist_ok=True)
    ks = Keystore(folder, kdf_fn=lambda: FAST_ARGON, autolock_fn=lambda: 15)
    password = "audit-ks-" + os.urandom(8).hex()
    ks.create(password)
    rec = ks.generate("audit test key")
    raw = ks.get(rec["id"]).key
    blob = (folder / "keystore.cipher").read_bytes()
    hdr = ce.read_header(io.BytesIO(blob))
    rot = ks.rotate(rec["id"])
    retired_refused, how = False, "accepted"
    try:
        ks.get(rec["id"], for_encryption=True)
    except Exception as e:  # noqa: BLE001 - KeystoreError expected
        retired_refused, how = True, type(e).__name__
    still_decrypts = ks.get(rec["id"]).key == raw
    ks.lock()
    wrong_rejected, wrong_how = _expect_rejection(lambda: ks.unlock("not-the-password"))
    ev = {"key_hex_in_file": raw.hex().encode() in blob or raw.hex().upper().encode() in blob, "raw_key_bytes_in_file": raw in blob,
          "file_content_type": hdr.content, "file_kdf": hdr.kdf, "file_alg": hdr.alg,
          "rotation_new_key_differs": rot["new"]["id"] != rec["id"], "retired_key_refused_for_encryption": retired_refused,
          "retired_refusal": how, "retired_key_still_decrypts": still_decrypts, "wrong_password_rejected": wrong_rejected,
          "wrong_password_outcome": wrong_how,
          "note": "Uses a throw-away key store with reduced KDF cost in a temporary folder; the user's key store is not opened."}
    problems = [k for k in ("key_hex_in_file", "raw_key_bytes_in_file") if ev[k]] + \
               [k for k in ("rotation_new_key_differs", "retired_key_refused_for_encryption", "retired_key_still_decrypts", "wrong_password_rejected") if not ev[k]]
    if hdr.content != ce.CONTENT_KEYSTORE or not hdr.is_password:
        problems.append("keystore container type/KDF unexpected")
    if problems:
        return Outcome(FAIL, ev, [_finding("CRYPTO-KEYSTORE", "Key store protection or rotation defect", HIGH, f"Failed: {problems}.", ev,
                                           impact="Stored keys could be exposed or misused.", fix="Investigate keystore.py.",
                                           component="key-management", cwe="CWE-312")])
    return Outcome(PASS, ev)


def check_password_policy(env: AuditEnv) -> Outcome:
    short_rejected, how = _expect_rejection(lambda: ce.validate_new_password("a" * (ce.MIN_PASSWORD_LEN - 1)))
    ok_len = True
    try:
        ce.validate_new_password("a" * ce.MIN_PASSWORD_LEN + "B1")
    except ce.CipherError:
        ok_len = False
    long_ok = True
    try:
        ce.validate_new_password("p" * 64 + " spaces and ünïcödé allowed")
    except ce.CipherError:
        long_ok = False
    ev = {"min_length": ce.MIN_PASSWORD_LEN, "max_length": ce.MAX_PASSWORD_LEN, "too_short_rejected": short_rejected,
          "min_length_accepted": ok_len, "long_unicode_passphrase_accepted": long_ok, "normalisation": "NFC (format v2)",
          "not_checked": "Breached-password lists (ASVS 6.2.4) are not implemented: it would require an online service or a large offline list."}
    if short_rejected and ok_len and long_ok:
        return Outcome(PASS, ev)
    return Outcome(FAIL, ev, [_finding("AUTH-PASSWORD-POLICY", "Password policy not enforced as documented", MEDIUM, "Password rule mismatch.", ev,
                                       impact="Weak passwords may be accepted.", fix="Enforce at least 8 characters.", cwe="CWE-521",
                                       component="key-management")])


def check_library_versions(env: AuditEnv) -> Outcome:
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend as ossl
    lock = env.root / "requirements.lock"
    pinned = None
    if lock.exists():
        for line in lock.read_text("utf-8").splitlines():
            if line.lower().startswith("cryptography=="):
                pinned = line.split("==", 1)[1].split()[0].strip(" \\")
    ev = {"cryptography": cryptography.__version__, "openssl": ossl.openssl_version_text(), "pinned_in_lock": pinned,
          "argon2id_available": True}
    try:
        ce.encrypt_bytes(b"x", ce.PasswordSecret("argon2-check"), password_kdf=FAST_ARGON)
    except ce.CipherError:
        ev["argon2id_available"] = False
    findings = []
    if pinned and pinned != cryptography.__version__:
        findings.append(_finding("CRYPTO-LIB-MISMATCH", "Installed cryptography differs from the lock file", MEDIUM,
                                 f"Installed {cryptography.__version__}, locked {pinned}.", ev, impact="Untested library version in use.",
                                 fix="Reinstall from requirements.lock.", component="dependencies", cwe="CWE-1104"))
    if not ev["argon2id_available"]:
        findings.append(_finding("CRYPTO-NO-ARGON2", "Argon2id unavailable in this OpenSSL build", HIGH, "Argon2id key derivation failed.", ev,
                                 impact="Password encryption unavailable.", fix="Use a cryptography wheel built with OpenSSL 3.2+.", component="dependencies"))
    if pinned is None:
        ev["note"] = "requirements.lock not present in the audited tree; version pinning not compared."
    return Outcome(FAIL if findings else PASS, ev, findings)


def check_engine_minimums(env: AuditEnv) -> Outcome:
    """Engine-level (API) minimums for NEW encryption, independent of the settings layer."""
    accepted = []
    for name, kdf in (("argon2_8MiB_1pass", ce.PasswordKdf(ce.KDF_ARGON2ID, 1, 8 * 1024, 1)),
                      ("pbkdf2_100k", ce.PasswordKdf.pbkdf2(ce.MIN_ITERATIONS))):
        try:
            kdf.validate()
            accepted.append(name)
        except ValueError:
            pass
    ev = {"engine_accepts_for_encryption": accepted,
          "context": "The engine accepts these low costs so it can decrypt older files and so tests run fast. The application "
                     "only encrypts with parameters from the settings layer (checked by crypto.kdf_parameters). Callers that "
                     "use the engine directly as a library are not constrained."}
    if not accepted:
        return Outcome(PASS, ev)
    f = _finding("CRYPTO-ENGINE-LOW-MINIMUMS", "Engine API accepts low password-KDF costs for new encryption", INFO,
                 f"PasswordKdf.validate accepts {accepted} when encrypting.", ev,
                 impact="Only relevant to code that calls the engine directly; the application does not.",
                 fix="Consider separate, stricter minimums for encryption in PasswordKdf.validate.",
                 basis="informational: no application path reaches it (verified by reading the call sites: settings.kdf_params)")
    return Outcome(PASS, ev, [f])


def check_v1_compat(env: AuditEnv) -> Outcome:
    """Known-answer test on the format level: files written by CIPHER 1.0.0 must still decrypt to the recorded plaintext."""
    fx_dir = env.root / "tests" / "fixtures"
    if not (fx_dir / "v1_fixtures.json").exists():
        return Outcome(NOT_APPLICABLE, {"reason": "v1 fixtures not present in the audited tree"})
    fx = json.loads((fx_dir / "v1_fixtures.json").read_text("utf-8"))
    pw, key = ce.PasswordSecret(fx["password"]), ce.KeySecret(bytes.fromhex(fx["raw_key_hex"]))
    plain = (fx_dir / "v1_plain.bin").read_bytes()
    results = {
        "file_password": ce.decrypt_bytes((fx_dir / "v1_file_password.bin.cipher").read_bytes(), pw) == plain,
        "file_rawkey": ce.decrypt_bytes((fx_dir / "v1_file_rawkey.bin.cipher").read_bytes(), key) == plain,
        "text_password": ce.decrypt_text((fx_dir / "v1_text_password.txt").read_text("utf-8").strip(), pw) == fx["text_password"],
        "text_rawkey": ce.decrypt_text((fx_dir / "v1_text_rawkey.txt").read_text("utf-8").strip(), key) == fx["text_rawkey"],
    }
    ev = {"results": results, "fixtures": "tests/fixtures (generated by CIPHER 1.0.0; test-only secrets)"}
    if all(results.values()):
        return Outcome(PASS, ev)
    return Outcome(FAIL, ev, [_finding("CRYPTO-V1-COMPAT", "Version 1 files no longer decrypt correctly", HIGH, f"Results: {results}.", ev,
                                       impact="Users could lose access to older encrypted data.", fix="Restore v1 decoding.")])


def unverified_constant_time(env: AuditEnv) -> Outcome:
    src = env.read(ENGINE_SRC)
    return Outcome(UNVERIFIED, {
        "observed": {"engine_uses_hmac_compare_digest": "hmac.compare_digest" in src,
                     "tag_verification": "performed inside OpenSSL by AESGCM.decrypt"},
        "reason": "Timing side channels cannot be measured reliably from Python in a general-purpose environment; "
                  "this property needs specialised tooling (e.g. dudect-style measurement) and expert review."})


def unverified_memory(env: AuditEnv) -> Outcome:
    return Outcome(UNVERIFIED, {
        "reason": "Python strings and bytes are immutable and garbage-collected; CIPHER cannot guarantee that passwords, keys "
                  "or plaintext are erased from memory, swap or crash dumps. This is a documented limitation, not a tested property."})


def unverified_rng_quality(env: AuditEnv) -> Outcome:
    sample = os.urandom(1 << 16)
    ones = sum(bin(b).count("1") for b in sample)
    return Outcome(UNVERIFIED, {
        "sanity_monobit_ones_ratio": round(ones / (len(sample) * 8), 4),
        "reason": "CIPHER uses the operating system CSPRNG (os.urandom / OpenSSL). Its quality cannot be established by a "
                  "statistical test of its output; it depends on the OS implementation (see NIST SP 800-90A/B)."})


CHECKS = [
    CheckSpec("crypto.kat", "Known-answer tests (NIST GCM, RFC vectors)", "crypto", "encryption-engine", M_TEST, check_kat),
    CheckSpec("crypto.roundtrip", "Round trips at chunk boundaries (key, password, metadata, text)", "crypto", "encryption-engine", M_TEST, check_roundtrip),
    CheckSpec("crypto.tamper_every_byte", "Every modified byte is rejected", "crypto", "encryption-engine", M_TEST, check_tamper),
    CheckSpec("crypto.truncation", "Truncated, reordered and extended ciphertext is rejected", "crypto", "encryption-engine", M_TEST, check_truncation),
    CheckSpec("crypto.wrong_secret", "Wrong keys and passwords are rejected", "crypto", "encryption-engine", M_TEST, check_wrong_secret),
    CheckSpec("crypto.malformed_fuzz", "Malformed containers and tokens are rejected safely (seeded fuzzing)", "crypto", "encryption-engine", M_TEST, check_malformed_fuzz),
    CheckSpec("crypto.downgrade", "Header parameters are authenticated; no silent downgrade", "crypto", "encryption-engine", M_TEST, check_downgrade),
    CheckSpec("crypto.nonce_salt", "Salts, nonce prefixes and nonces do not repeat", "crypto", "encryption-engine", M_TEST, check_nonce_salt_uniqueness),
    CheckSpec("crypto.algorithms", "Only reviewed primitives and the OS CSPRNG are used", "crypto", "encryption-engine", M_STATIC, check_algorithms_static),
    CheckSpec("crypto.encoding", "Encoding is not used as encryption", "crypto", "encryption-engine", M_TEST, check_encoding_vs_encryption),
    CheckSpec("crypto.key_separation", "Key and domain separation", "crypto", "encryption-engine", M_TEST, check_key_separation),
    CheckSpec("crypto.keystore", "Key store encrypts keys at rest; rotation retires keys", "crypto", "key-management", M_TEST, check_keystore_at_rest),
    CheckSpec("crypto.password_policy", "Password length policy", "crypto", "key-management", M_TEST, check_password_policy),
    CheckSpec("crypto.library", "Cryptographic library version and capabilities", "crypto", "dependencies", M_TEST, check_library_versions),
    CheckSpec("crypto.engine_minimums", "Engine-level KDF minimums", "crypto", "encryption-engine", M_TEST, check_engine_minimums),
    CheckSpec("crypto.v1_fixtures", "Format v1 known-answer files decrypt", "crypto", "encryption-engine", M_STATIC, check_v1_compat),
    CheckSpec("crypto.constant_time", "Constant-time behaviour", "crypto", "encryption-engine", M_STATIC, unverified_constant_time,
              required=False, description='Cannot be established by an automated test; always reported as UNVERIFIED.'),
    CheckSpec("crypto.memory_erasure", "Erasure of secrets from memory", "crypto", "encryption-engine", M_STATIC, unverified_memory,
              required=False, description='Cannot be established by an automated test; always reported as UNVERIFIED.'),
    CheckSpec("crypto.rng_quality", "Quality of the operating-system CSPRNG", "crypto", "encryption-engine", M_STATIC, unverified_rng_quality,
              required=False, description='Cannot be established by an automated test; always reported as UNVERIFIED.'),
]

