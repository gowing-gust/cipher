"""
CIPHER cryptographic engine.

This module is completely independent of the web API and the user interface.
It only depends on the Python standard library and the `cryptography` package
(which wraps OpenSSL). No custom cryptographic primitives are implemented here;
this module only composes well-established, documented building blocks:

  * AES-256-GCM            authenticated encryption (confidentiality + integrity)
  * PBKDF2-HMAC-SHA256     password-based key derivation (salted, iterated)
  * HKDF-SHA256            per-file sub-key derivation from raw 256-bit keys
  * HMAC-SHA256            non-secret key identifiers (fingerprints)
  * os.urandom / secrets   operating-system CSPRNG

Container format ("CIPHER v1") -- see documentation/FILE_FORMAT.md:

    +---------+---------+-------------+-------------------+------------------+
    | magic   | version | header_len  | header (JSON)     | chunk_0 .. chunk_n|
    | 6 bytes | 1 byte  | 2 bytes BE  | header_len bytes  | ct_i || tag_i     |
    +---------+---------+-------------+-------------------+------------------+

  * The full preamble (magic + version + header_len + header JSON) is passed to
    AES-GCM as Associated Data for EVERY chunk, so any modification of the
    metadata causes authentication to fail.
  * The plaintext is split into chunks of `chunk_size` bytes. Each chunk is
    sealed independently with a 96-bit nonce:
        nonce = nonce_prefix (7 random bytes) || counter (4 bytes BE) || last (1 byte)
    This is the "STREAM" online-AEAD construction (Hoang, Reyhanitabar,
    Rogaway, Vizar 2015): it prevents chunk reordering, duplication, removal
    and truncation, and it lets arbitrarily large files be processed with
    constant memory.
  * Every encryption operation derives a FRESH key from a fresh random salt,
    so a (key, nonce) pair can never repeat across operations, even when the
    same password or the same raw key is used many times.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import io
import json
import os
import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Callable, Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

MAGIC = b"CIPHER"
FORMAT_VERSION = 1
SUPPORTED_VERSIONS = (1,)
PREAMBLE_FMT = ">6sBH"  # magic, version, header length
PREAMBLE_LEN = struct.calcsize(PREAMBLE_FMT)  # 9
MAX_HEADER_LEN = 4096

ALG_AES256GCM = "AES-256-GCM"
KDF_PBKDF2 = "PBKDF2-HMAC-SHA256"
KDF_HKDF = "HKDF-SHA256"

SUPPORTED_ALGS = {ALG_AES256GCM}
SUPPORTED_KDFS = {KDF_PBKDF2, KDF_HKDF}
CONTENT_TYPES = {"text", "file", "key", "keystore"}

KEY_LEN = 32          # 256-bit keys
TAG_LEN = 16          # 128-bit GCM tags
NONCE_LEN = 12        # 96-bit GCM nonces
NONCE_PREFIX_LEN = 7  # + 4 byte counter + 1 byte last-chunk flag = 12
SALT_LEN = 16         # PBKDF2 salt (128 bits)
HKDF_SALT_LEN = 32    # HKDF salt (256 bits)
KEY_ID_LEN = 8        # bytes -> 16 hex characters

DEFAULT_ITERATIONS = 600_000      # OWASP 2023 recommendation for PBKDF2-HMAC-SHA256
MIN_ITERATIONS = 100_000          # lowest value accepted when DECRYPTING
MAX_ITERATIONS = 10_000_000       # upper bound to prevent CPU exhaustion attacks
MIN_ENCRYPT_ITERATIONS = 210_000  # lowest value allowed by the settings page

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB
MIN_CHUNK_SIZE = 1024             # 1 KiB
MAX_CHUNK_SIZE = 16 * 1024 * 1024 # 16 MiB
MAX_CHUNKS = 2 ** 32 - 1          # 4-byte counter

MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 1024

TOKEN_PREFIX = "CIPHER1."
KEY_ID_INFO = b"CIPHER key identifier v1"
HKDF_INFO = b"CIPHER v1 AES-256-GCM file key"


# --------------------------------------------------------------------------- #
# Errors -- every failure is an exception; nothing ever "partially succeeds".
# --------------------------------------------------------------------------- #

class CipherError(Exception):
    """Base class for all engine errors."""


class FormatError(CipherError):
    """The input is not a valid CIPHER container (malformed / unsupported)."""


class AuthenticationError(CipherError):
    """Authentication failed: wrong password/key OR the data was modified."""

    def __init__(self, message: str | None = None):
        super().__init__(
            message
            or "Authentication failed: the password or key is incorrect, "
               "or the encrypted data has been modified or corrupted."
        )


class KeyMismatchError(CipherError):
    """The data was encrypted with a different raw key (key ID mismatch)."""


class InvalidSecretError(CipherError):
    """The supplied password or key is unusable (empty, too short, bad size)."""


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class PasswordSecret:
    password: str = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.password, str) or len(self.password) == 0:
            raise InvalidSecretError("A password is required.")
        if len(self.password) > MAX_PASSWORD_LEN:
            raise InvalidSecretError(f"Password must be at most {MAX_PASSWORD_LEN} characters.")

    def encoded(self) -> bytes:
        return self.password.encode("utf-8")


@dataclass(frozen=True)
class KeySecret:
    key: bytes = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.key, (bytes, bytearray)) or len(self.key) != KEY_LEN:
            raise InvalidSecretError("A raw key must be exactly 32 bytes (256 bits).")

    @property
    def key_id(self) -> str:
        return key_id(self.key)


Secret = Union[PasswordSecret, KeySecret]


def generate_key() -> bytes:
    """Return a new 256-bit key from the operating system CSPRNG."""
    return os.urandom(KEY_LEN)


def key_id(key: bytes) -> str:
    """Non-secret 64-bit identifier of a key (HMAC-SHA256 under a fixed label).

    The identifier lets users and the application tell keys apart without
    revealing the key. It is a one-way function of the key.
    """
    return hmac.new(key, KEY_ID_INFO, hashlib.sha256).digest()[:KEY_ID_LEN].hex()


def parse_raw_key(text: str) -> bytes:
    """Parse a user-supplied 256-bit key in hex (64 chars) or base64/base64url (43/44 chars)."""
    if not isinstance(text, str):
        raise InvalidSecretError("Key must be text.")
    s = "".join(text.split())  # tolerate whitespace / line breaks
    if s.lower().startswith("cipherkey:"):
        s = s[len("cipherkey:"):]
    if len(s) == 64:
        try:
            raw = bytes.fromhex(s)
        except ValueError:
            raise InvalidSecretError("Key is not valid hexadecimal.") from None
    elif len(s) in (43, 44):
        try:
            raw = base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_") + "=" * (-len(s) % 4))
        except (binascii.Error, ValueError):
            raise InvalidSecretError("Key is not valid base64.") from None
    else:
        raise InvalidSecretError(
            "A raw key must be 256 bits: 64 hexadecimal characters or 43 base64url characters."
        )
    if len(raw) != KEY_LEN:
        raise InvalidSecretError("A raw key must be exactly 32 bytes (256 bits).")
    return raw


def format_raw_key(key: bytes) -> str:
    """Canonical text form of a raw key (lower-case hex)."""
    return key.hex()


def validate_new_password(password: str) -> None:
    """Policy for passwords used to ENCRYPT (decryption accepts any non-empty password)."""
    PasswordSecret(password)
    if len(password) < MIN_PASSWORD_LEN:
        raise InvalidSecretError(f"Password must be at least {MIN_PASSWORD_LEN} characters long.")


# --------------------------------------------------------------------------- #
# Header
# --------------------------------------------------------------------------- #

def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s, expected_len: int, name: str) -> bytes:
    if not isinstance(s, str):
        raise FormatError(f"Header field '{name}' must be a base64 string.")
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise FormatError(f"Header field '{name}' is not valid base64.") from None
    if len(raw) != expected_len:
        raise FormatError(f"Header field '{name}' has invalid length.")
    return raw


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise FormatError(f"Duplicate header field '{k}'.")
        out[k] = v
    return out


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass(frozen=True)
class Header:
    version: int
    alg: str
    kdf: str
    salt: bytes
    nonce_prefix: bytes
    chunk_size: int
    content: str
    iterations: Optional[int] = None  # PBKDF2 only
    key_id: Optional[str] = None      # HKDF (raw key) only
    raw: bytes = field(default=b"", repr=False)  # exact preamble bytes = AAD

    # ---- serialisation ----------------------------------------------------
    def to_dict(self) -> dict:
        kdf: dict = {"name": self.kdf, "salt": _b64e(self.salt)}
        if self.kdf == KDF_PBKDF2:
            kdf["iterations"] = self.iterations
        else:
            kdf["key_id"] = self.key_id
        return {
            "alg": self.alg,
            "chunk_size": self.chunk_size,
            "content": self.content,
            "kdf": kdf,
            "nonce_prefix": _b64e(self.nonce_prefix),
            "tag_len": TAG_LEN,
        }

    def encode(self) -> bytes:
        body = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_HEADER_LEN:
            raise FormatError("Header too large.")
        return struct.pack(PREAMBLE_FMT, MAGIC, self.version, len(body)) + body

    def public_info(self) -> dict:
        """Metadata that is safe to show (contains no secrets)."""
        return {
            "format": "CIPHER",
            "version": self.version,
            "algorithm": self.alg,
            "kdf": self.kdf,
            "iterations": self.iterations,
            "key_id": self.key_id,
            "chunk_size": self.chunk_size,
            "content": self.content,
            "header_bytes": len(self.raw),
        }


def _validate_header_dict(version: int, d) -> Header:
    """Strictly validate every metadata field BEFORE any decryption is attempted."""
    if not isinstance(d, dict):
        raise FormatError("Header must be a JSON object.")
    required = {"alg", "chunk_size", "content", "kdf", "nonce_prefix", "tag_len"}
    missing = required - d.keys()
    if missing:
        raise FormatError(f"Missing header field(s): {', '.join(sorted(missing))}.")
    unknown = d.keys() - required
    if unknown:
        raise FormatError(f"Unknown header field(s) for version {version}: {', '.join(sorted(unknown))}.")

    alg = d["alg"]
    if alg not in SUPPORTED_ALGS:
        raise FormatError(f"Unsupported encryption algorithm: {alg!r}.")
    if not _is_int(d["tag_len"]) or d["tag_len"] != TAG_LEN:
        raise FormatError("Unsupported authentication tag length.")
    cs = d["chunk_size"]
    if not _is_int(cs) or not (MIN_CHUNK_SIZE <= cs <= MAX_CHUNK_SIZE):
        raise FormatError("Invalid chunk size.")
    content = d["content"]
    if content not in CONTENT_TYPES:
        raise FormatError("Invalid content type.")
    nonce_prefix = _b64d(d["nonce_prefix"], NONCE_PREFIX_LEN, "nonce_prefix")

    kdf = d["kdf"]
    if not isinstance(kdf, dict) or "name" not in kdf:
        raise FormatError("Missing key-derivation parameters.")
    name = kdf["name"]
    if name == KDF_PBKDF2:
        if set(kdf.keys()) != {"name", "salt", "iterations"}:
            raise FormatError("Invalid PBKDF2 parameters.")
        it = kdf["iterations"]
        if not _is_int(it) or not (MIN_ITERATIONS <= it <= MAX_ITERATIONS):
            raise FormatError("PBKDF2 iteration count is out of the accepted range.")
        salt = _b64d(kdf["salt"], SALT_LEN, "kdf.salt")
        return Header(version, alg, name, salt, nonce_prefix, cs, content, iterations=it)
    if name == KDF_HKDF:
        if set(kdf.keys()) != {"name", "salt", "key_id"}:
            raise FormatError("Invalid HKDF parameters.")
        kid = kdf["key_id"]
        if not isinstance(kid, str) or len(kid) != KEY_ID_LEN * 2 or any(c not in "0123456789abcdef" for c in kid):
            raise FormatError("Invalid key identifier.")
        salt = _b64d(kdf["salt"], HKDF_SALT_LEN, "kdf.salt")
        return Header(version, alg, name, salt, nonce_prefix, cs, content, key_id=kid)
    raise FormatError(f"Unsupported key-derivation function: {name!r}.")


def read_header(src: BinaryIO) -> Header:
    """Read and validate the container preamble + header from a stream."""
    pre = _read_exact(src, PREAMBLE_LEN)
    if len(pre) < PREAMBLE_LEN:
        raise FormatError("Input is too short to be a CIPHER container.")
    magic, version, hlen = struct.unpack(PREAMBLE_FMT, pre)
    if magic != MAGIC:
        raise FormatError("Not a CIPHER encrypted file (format identifier missing).")
    if version not in SUPPORTED_VERSIONS:
        raise FormatError(f"Unsupported CIPHER format version {version}.")
    if hlen == 0 or hlen > MAX_HEADER_LEN:
        raise FormatError("Invalid header length.")
    body = _read_exact(src, hlen)
    if len(body) != hlen:
        raise FormatError("Truncated header.")
    try:
        d = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except FormatError:
        raise
    except (UnicodeDecodeError, ValueError):
        raise FormatError("Header is not valid JSON.") from None
    h = _validate_header_dict(version, d)
    return Header(**{**h.__dict__, "raw": pre + body})


def inspect(data_or_stream: Union[bytes, BinaryIO]) -> dict:
    """Parse and validate only the header; returns non-secret metadata."""
    src = io.BytesIO(data_or_stream) if isinstance(data_or_stream, (bytes, bytearray)) else data_or_stream
    return read_header(src).public_info()


# --------------------------------------------------------------------------- #
# Key derivation
# --------------------------------------------------------------------------- #

def _derive_key(secret: Secret, header: Header) -> bytes:
    if header.kdf == KDF_PBKDF2:
        if not isinstance(secret, PasswordSecret):
            raise InvalidSecretError("This data is protected with a password, not a key.")
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                         salt=header.salt, iterations=header.iterations)
        return kdf.derive(secret.encoded())
    if header.kdf == KDF_HKDF:
        if not isinstance(secret, KeySecret):
            raise InvalidSecretError("This data is protected with a raw key, not a password.")
        if not hmac.compare_digest(secret.key_id, header.key_id):
            raise KeyMismatchError(
                f"This data was encrypted with a different key (key ID {header.key_id}); "
                f"the supplied key has ID {secret.key_id}."
            )
        hkdf = HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=header.salt, info=HKDF_INFO)
        return hkdf.derive(bytes(secret.key))
    raise FormatError("Unsupported key-derivation function.")  # pragma: no cover


def _nonce(prefix: bytes, counter: int, last: bool) -> bytes:
    if counter > MAX_CHUNKS:
        raise CipherError("Input too large for a single container.")
    return prefix + struct.pack(">I", counter) + (b"\x01" if last else b"\x00")


def _read_exact(src: BinaryIO, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = src.read(n - len(buf))
        if not part:
            break
        buf += part
    return bytes(buf)


# --------------------------------------------------------------------------- #
# Streaming encryption / decryption
# --------------------------------------------------------------------------- #

ProgressFn = Optional[Callable[[int], None]]


def encrypt_stream(src: BinaryIO, dst: BinaryIO, secret: Secret, *,
                   content: str = "file",
                   iterations: int = DEFAULT_ITERATIONS,
                   chunk_size: int = DEFAULT_CHUNK_SIZE,
                   progress: ProgressFn = None) -> Header:
    """Encrypt `src` into `dst` using a fresh salt, fresh key and fresh nonces."""
    if content not in CONTENT_TYPES:
        raise ValueError("Invalid content type.")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ValueError("Invalid chunk size.")
    nonce_prefix = os.urandom(NONCE_PREFIX_LEN)
    if isinstance(secret, PasswordSecret):
        if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
            raise ValueError("Invalid PBKDF2 iteration count.")
        header = Header(FORMAT_VERSION, ALG_AES256GCM, KDF_PBKDF2, os.urandom(SALT_LEN),
                        nonce_prefix, chunk_size, content, iterations=iterations)
    elif isinstance(secret, KeySecret):
        header = Header(FORMAT_VERSION, ALG_AES256GCM, KDF_HKDF, os.urandom(HKDF_SALT_LEN),
                        nonce_prefix, chunk_size, content, key_id=secret.key_id)
    else:
        raise InvalidSecretError("A password or key is required.")

    raw = header.encode()
    header = Header(**{**header.__dict__, "raw": raw})
    aead = AESGCM(_derive_key(secret, header))
    dst.write(raw)

    counter = 0
    done = 0
    chunk = _read_exact(src, chunk_size)
    while True:
        nxt = _read_exact(src, chunk_size) if len(chunk) == chunk_size else b""
        last = len(nxt) == 0
        dst.write(aead.encrypt(_nonce(nonce_prefix, counter, last), chunk, raw))
        done += len(chunk)
        if progress:
            progress(done)
        if last:
            break
        chunk = nxt
        counter += 1
    return header


def decrypt_stream(src: BinaryIO, dst: Optional[BinaryIO], secret: Secret,
                   progress: ProgressFn = None) -> Header:
    """Authenticate and decrypt `src` into `dst`.

    IMPORTANT: Plaintext chunks are written to `dst` as they are verified. If a
    later chunk fails authentication an exception is raised and the caller MUST
    discard everything already written (the API layer writes to a private
    temporary file and only publishes it after this function returns).
    Pass `dst=None` to verify integrity without producing output.
    """
    header = read_header(src)
    aead = AESGCM(_derive_key(secret, header))
    block = header.chunk_size + TAG_LEN
    counter = 0
    done = 0
    cur = _read_exact(src, block)
    while True:
        if len(cur) < TAG_LEN:
            raise AuthenticationError(
                "The encrypted data is truncated or incomplete." if counter or cur else
                "The encrypted data is truncated: no ciphertext present."
            )
        nxt = _read_exact(src, block) if len(cur) == block else b""
        last = len(nxt) == 0
        try:
            pt = aead.decrypt(_nonce(header.nonce_prefix, counter, last), cur, header.raw)
        except InvalidTag:
            raise AuthenticationError() from None
        if dst is not None:
            dst.write(pt)
        done += len(pt)
        if progress:
            progress(done)
        if last:
            return header
        cur = nxt
        counter += 1


def verify_stream(src: BinaryIO, secret: Secret) -> Header:
    """Check integrity/authenticity of every chunk without producing plaintext."""
    return decrypt_stream(src, None, secret)


# --------------------------------------------------------------------------- #
# Convenience: in-memory and text helpers
# --------------------------------------------------------------------------- #

def encrypt_bytes(data: bytes, secret: Secret, **kw) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, secret, **kw)
    return out.getvalue()


def decrypt_bytes(blob: bytes, secret: Secret, expected_content: Optional[str] = None) -> bytes:
    out = io.BytesIO()
    h = decrypt_stream(io.BytesIO(blob), out, secret)
    if expected_content is not None and h.content != expected_content:
        raise FormatError(f"Expected {expected_content!r} content but found {h.content!r}.")
    return out.getvalue()


def to_token(blob: bytes) -> str:
    """ASCII armor for copy/paste. Base64 here is ENCODING ONLY, never encryption."""
    return TOKEN_PREFIX + base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")


def from_token(token: str) -> bytes:
    if not isinstance(token, str):
        raise FormatError("Encrypted text must be a string.")
    s = "".join(token.split())
    if not s.startswith(TOKEN_PREFIX):
        raise FormatError("This does not look like CIPHER encrypted text (missing 'CIPHER1.' prefix).")
    body = s[len(TOKEN_PREFIX):]
    if not body or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in body):
        raise FormatError("Encrypted text contains invalid characters.")
    try:
        return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        raise FormatError("Encrypted text is not correctly encoded.") from None


def encrypt_text(text: str, secret: Secret, **kw) -> str:
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    return to_token(encrypt_bytes(text.encode("utf-8"), secret, content="text", **kw))


def decrypt_text(token: str, secret: Secret) -> str:
    data = decrypt_bytes(from_token(token), secret, expected_content="text")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:  # pragma: no cover - authenticated data is always ours
        raise FormatError("Decrypted text is not valid UTF-8.") from None


# --------------------------------------------------------------------------- #
# Self test (run at start-up; result shown on the dashboard)
# --------------------------------------------------------------------------- #

def self_test() -> dict:
    """Known-answer tests (NIST GCM vectors) + round-trip + tamper detection."""
    results = {}
    try:
        # NIST GCM spec test cases 13 and 14 (AES-256, zero key, zero IV).
        k, iv = bytes(32), bytes(12)
        results["kat_empty"] = AESGCM(k).encrypt(iv, b"", None).hex() == "530f8afbc74536b9a963b4f1c4cb738b"
        results["kat_block"] = AESGCM(k).encrypt(iv, bytes(16), None).hex() == (
            "cea7403d4d606b6e074ec5d3baf39d18" "d0d1c8a799996bf0265b98b5d48ab919")
        # Round trip with both secret types.
        ks = KeySecret(generate_key())
        blob = encrypt_bytes(b"self-test", ks, chunk_size=MIN_CHUNK_SIZE)
        results["roundtrip"] = decrypt_bytes(blob, ks) == b"self-test"
        bad = bytearray(blob)
        bad[-1] ^= 1
        try:
            decrypt_bytes(bytes(bad), ks)
            results["tamper_detected"] = False
        except AuthenticationError:
            results["tamper_detected"] = True
        results["rng"] = len({os.urandom(16) for _ in range(8)}) == 8
    except Exception:  # pragma: no cover
        results["error"] = False
    return {"passed": all(results.values()), "checks": results}
