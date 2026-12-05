"""
CIPHER cryptographic engine.

This module does not depend on the web API, the user interface or any other
CIPHER module. It only uses the Python standard library and the
`cryptography` package (which wraps OpenSSL). It implements no cryptographic
primitive itself. It composes these well-established, documented building
blocks:

  * AES-256-GCM            authenticated encryption (confidentiality + integrity)
  * Argon2id               memory-hard password-based key derivation (default, RFC 9106)
  * PBKDF2-HMAC-SHA256     legacy/compatibility password-based key derivation
  * HKDF-SHA256            per-container sub-key derivation from raw 256-bit keys
  * HMAC-SHA256            non-secret key identifiers (fingerprints)
  * os.urandom             operating-system CSPRNG

Container layout (documentation/FILE_FORMAT.md is the normative description):

    +---------+---------+-------------+-------------------+-------------------+
    | magic   | version | header_len  | header (JSON)     | chunk_0 .. chunk_n|
    | 6 bytes | 1 byte  | 2 bytes BE  | header_len bytes  | ct_i || tag_i     |
    +---------+---------+-------------+-------------------+-------------------+

  * The full preamble (magic + version + header_len + header JSON) is the
    AES-GCM Associated Data of EVERY chunk, so any change to the metadata
    makes authentication fail.
  * The plaintext is split into `chunk_size` chunks. Each chunk is sealed with
    a 96-bit nonce:
        nonce = nonce_prefix (7 random bytes) || counter (u32 BE) || last (1 byte)
    This is the "STREAM" online-AEAD construction (Hoang, Reyhanitabar,
    Rogaway, Vizar 2015). It rejects reordered, duplicated, removed and
    truncated chunks, and it processes files of any size in constant memory.
  * Every encryption derives a FRESH key from a fresh random salt, so a
    (key, nonce) pair never repeats across operations, even when the same
    password or raw key is used many times.

Format versions:
  * v1 (CIPHER 1.x): password bytes are the raw UTF-8 of the input.
  * v2 (CIPHER 2.x): passwords are Unicode NFC-normalised before UTF-8
    encoding, recorded as `"normalization": "NFC"` in the KDF block. An
    optional encrypted metadata record (the original filename) may precede the
    payload inside the encrypted stream (`"meta": true`).
    Password containers use Argon2id (CIPHER 2.1+) or PBKDF2 (2.0, or when
    explicitly selected); the KDF name and its cost parameters are recorded in
    the authenticated header, so every file carries its own parameters.
  Version 1 containers can still be decrypted. New data is always written as
  version 2.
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
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

MAGIC = b"CIPHER"
FORMAT_VERSION = 2
SUPPORTED_VERSIONS = (1, 2)
PREAMBLE_FMT = ">6sBH"  # magic, version, header length
PREAMBLE_LEN = struct.calcsize(PREAMBLE_FMT)  # 9
MAX_HEADER_LEN = 4096

ALG_AES256GCM = "AES-256-GCM"
KDF_PBKDF2 = "PBKDF2-HMAC-SHA256"
KDF_HKDF = "HKDF-SHA256"
KDF_ARGON2ID = "Argon2id"
PASSWORD_KDFS = (KDF_ARGON2ID, KDF_PBKDF2)
NORMALIZATION_NFC = "NFC"

# Extension point: a future AEAD (for example XChaCha20-Poly1305) is added by
# registering its constructor here together with a new format version. Old
# entries must never be removed, otherwise old files could not be decrypted.
AEAD_REGISTRY: dict[str, Callable[[bytes], AESGCM]] = {ALG_AES256GCM: AESGCM}
SUPPORTED_KDFS = (KDF_ARGON2ID, KDF_PBKDF2, KDF_HKDF)

CONTENT_TEXT = "text"
CONTENT_FILE = "file"
CONTENT_KEY = "key"
CONTENT_KEYSTORE = "keystore"
CONTENT_TYPES = frozenset({CONTENT_TEXT, CONTENT_FILE, CONTENT_KEY, CONTENT_KEYSTORE})
USER_CONTENT = frozenset({CONTENT_TEXT, CONTENT_FILE})  # what file/text decryption may output

KEY_LEN = 32          # 256-bit keys
TAG_LEN = 16          # 128-bit GCM tags
NONCE_LEN = 12        # 96-bit GCM nonces
NONCE_PREFIX_LEN = 7  # + 4 byte counter + 1 byte last-chunk flag = 12
SALT_LEN = 16         # PBKDF2 salt (128 bits)
HKDF_SALT_LEN = 32    # HKDF salt (256 bits)
KEY_ID_LEN = 8        # bytes -> 16 hex characters

DEFAULT_ITERATIONS = 600_000      # OWASP 2023 recommendation for PBKDF2-HMAC-SHA256
MIN_ITERATIONS = 100_000          # lowest value accepted when DECRYPTING
MAX_ITERATIONS = 10_000_000       # upper bound against CPU-exhaustion files
MIN_ENCRYPT_ITERATIONS = 210_000  # lowest value the settings page allows

# Argon2id. Defaults follow RFC 9106 section 4 ("second recommended option":
# 64 MiB, 3 passes, 4 lanes). Decoding bounds stop memory/CPU-exhaustion files.
ARGON2_DEFAULT_MEMORY_KIB = 64 * 1024
ARGON2_DEFAULT_ITERATIONS = 3
ARGON2_DEFAULT_LANES = 4
ARGON2_MIN_MEMORY_KIB = 8 * 1024        # accepted when decrypting
ARGON2_MAX_MEMORY_KIB = 1024 * 1024     # 1 GiB
ARGON2_MIN_ENCRYPT_MEMORY_KIB = 19 * 1024  # OWASP minimum; lowest value the settings allow
ARGON2_MAX_ITERATIONS = 16
ARGON2_MAX_LANES = 16

DEFAULT_CHUNK_SIZE = 1024 * 1024   # 1 MiB
MIN_CHUNK_SIZE = 1024              # 1 KiB
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB
MAX_CHUNKS = 2 ** 32 - 1           # 4-byte counter

MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 1024

META_LEN_FMT = ">I"
META_LEN_SIZE = 4
MAX_META_LEN = 4096
MAX_META_NAME = 255

TOKEN_PREFIX = "CIPHER1."  # noqa: S105 - text armor marker, not a secret
KEY_ID_INFO = b"CIPHER key identifier v1"
HKDF_INFO = b"CIPHER v1 AES-256-GCM file key"  # the container version is bound via the AAD


# --------------------------------------------------------------------------- #
# Errors: every failure is an exception and nothing ever partially succeeds.
# --------------------------------------------------------------------------- #

class CipherError(Exception):
    """Base class for all engine errors."""


class FormatError(CipherError):
    """The input is not a valid CIPHER container (malformed or unsupported)."""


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
    """The supplied password or key is unusable (empty, too short, wrong size)."""


class ContentNotAllowedError(CipherError):
    """The container holds content that this operation must not output."""


class OperationCancelled(CipherError):
    """Raised (normally from a progress callback) to abort an operation."""


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class PasswordSecret:
    """A user password. Its value is excluded from repr() so it never appears in logs."""

    password: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.password, str) or len(self.password) == 0:
            raise InvalidSecretError("A password is required.")
        if len(self.password) > MAX_PASSWORD_LEN:
            raise InvalidSecretError(f"Password must be at most {MAX_PASSWORD_LEN} characters.")

    def encoded(self, version: int = FORMAT_VERSION) -> bytes:
        """Password bytes for the KDF: NFC-normalised for v2+, unchanged for v1."""
        if version >= 2:
            return unicodedata.normalize("NFC", self.password).encode("utf-8")
        return self.password.encode("utf-8")


@dataclass(frozen=True)
class KeySecret:
    """A raw 256-bit key. Its value is excluded from repr()."""

    key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.key, (bytes, bytearray)) or len(self.key) != KEY_LEN:
            raise InvalidSecretError("A raw key must be exactly 32 bytes (256 bits).")

    @property
    def key_id(self) -> str:
        return key_id(self.key)


Secret = PasswordSecret | KeySecret
ProgressFn = Callable[[int], None] | None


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
    """Parse a 256-bit key given as hex (64 chars) or base64/base64url (43/44 chars)."""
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
    if len(unicodedata.normalize("NFC", password)) < MIN_PASSWORD_LEN:
        raise InvalidSecretError(f"Password must be at least {MIN_PASSWORD_LEN} characters long.")


# --------------------------------------------------------------------------- #
# Header
# --------------------------------------------------------------------------- #

def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: object, expected_len: int, name: str) -> bytes:
    if not isinstance(s, str):
        raise FormatError(f"Header field '{name}' must be a base64 string.")
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise FormatError(f"Header field '{name}' is not valid base64.") from None
    if len(raw) != expected_len:
        raise FormatError(f"Header field '{name}' has invalid length.")
    return raw


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise FormatError(f"Duplicate header field '{k}'.")
        out[k] = v
    return out


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass(frozen=True)
class Header:
    """Validated container header. `raw` holds the exact preamble bytes (the AAD)."""

    version: int
    alg: str
    kdf: str
    salt: bytes
    nonce_prefix: bytes
    chunk_size: int
    content: str
    iterations: int | None = None  # PBKDF2 and Argon2id
    key_id: str | None = None      # HKDF (raw key) only
    memory_kib: int | None = None  # Argon2id only
    lanes: int | None = None       # Argon2id only
    meta: bool = False             # v2+: encrypted metadata record precedes the payload
    raw: bytes = field(default=b"", repr=False)

    @property
    def is_password(self) -> bool:
        return self.kdf in PASSWORD_KDFS

    def to_dict(self) -> dict[str, Any]:
        kdf: dict[str, Any] = {"name": self.kdf, "salt": _b64e(self.salt)}
        if self.kdf == KDF_PBKDF2:
            kdf["iterations"] = self.iterations
            if self.version >= 2:
                kdf["normalization"] = NORMALIZATION_NFC
        elif self.kdf == KDF_ARGON2ID:
            kdf.update({"iterations": self.iterations, "memory_kib": self.memory_kib,
                        "lanes": self.lanes, "normalization": NORMALIZATION_NFC})
        else:
            kdf["key_id"] = self.key_id
        d: dict[str, Any] = {
            "alg": self.alg,
            "chunk_size": self.chunk_size,
            "content": self.content,
            "kdf": kdf,
            "nonce_prefix": _b64e(self.nonce_prefix),
            "tag_len": TAG_LEN,
        }
        if self.version >= 2:
            d["meta"] = self.meta
        return d

    def encode(self) -> bytes:
        body = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_HEADER_LEN:
            raise FormatError("Header too large.")
        return struct.pack(PREAMBLE_FMT, MAGIC, self.version, len(body)) + body

    def public_info(self) -> dict[str, Any]:
        """Metadata that is safe to show (contains no secrets)."""
        return {
            "format": "CIPHER",
            "version": self.version,
            "algorithm": self.alg,
            "kdf": self.kdf,
            "protection": "password" if self.is_password else "raw_key",
            "iterations": self.iterations,
            "memory_kib": self.memory_kib,
            "lanes": self.lanes,
            "key_id": self.key_id,
            "chunk_size": self.chunk_size,
            "content": self.content,
            "has_encrypted_metadata": self.meta,
            "header_bytes": len(self.raw),
        }


_REQUIRED_FIELDS = {
    1: {"alg", "chunk_size", "content", "kdf", "nonce_prefix", "tag_len"},
    2: {"alg", "chunk_size", "content", "kdf", "meta", "nonce_prefix", "tag_len"},
}


def _validate_header_dict(version: int, d: object) -> Header:
    """Strictly validate every metadata field BEFORE any decryption is attempted."""
    if not isinstance(d, dict):
        raise FormatError("Header must be a JSON object.")
    required = _REQUIRED_FIELDS[version]
    missing = required - d.keys()
    if missing:
        raise FormatError(f"Missing header field(s): {', '.join(sorted(missing))}.")
    unknown = d.keys() - required
    if unknown:
        raise FormatError(f"Unknown header field(s) for version {version}: {', '.join(sorted(unknown))}.")

    alg = d["alg"]
    if alg not in AEAD_REGISTRY:
        raise FormatError(f"Unsupported encryption algorithm: {alg!r}.")
    if not _is_int(d["tag_len"]) or d["tag_len"] != TAG_LEN:
        raise FormatError("Unsupported authentication tag length.")
    cs = d["chunk_size"]
    if not _is_int(cs) or not (MIN_CHUNK_SIZE <= cs <= MAX_CHUNK_SIZE):
        raise FormatError("Invalid chunk size.")
    content = d["content"]
    if content not in CONTENT_TYPES:
        raise FormatError("Invalid content type.")
    meta = d.get("meta", False)
    if not isinstance(meta, bool):
        raise FormatError("Header field 'meta' must be true or false.")
    nonce_prefix = _b64d(d["nonce_prefix"], NONCE_PREFIX_LEN, "nonce_prefix")

    kdf = d["kdf"]
    if not isinstance(kdf, dict) or "name" not in kdf:
        raise FormatError("Missing key-derivation parameters.")
    name = kdf["name"]
    if name == KDF_PBKDF2:
        expected = {"name", "salt", "iterations"} | ({"normalization"} if version >= 2 else set())
        if set(kdf.keys()) != expected:
            raise FormatError("Invalid PBKDF2 parameters.")
        if version >= 2 and kdf["normalization"] != NORMALIZATION_NFC:
            raise FormatError("Unsupported password normalization.")
        it = kdf["iterations"]
        if not _is_int(it) or not (MIN_ITERATIONS <= it <= MAX_ITERATIONS):
            raise FormatError("PBKDF2 iteration count is out of the accepted range.")
        salt = _b64d(kdf["salt"], SALT_LEN, "kdf.salt")
        return Header(version, alg, name, salt, nonce_prefix, cs, content, iterations=it, meta=meta)
    if name == KDF_HKDF:
        if set(kdf.keys()) != {"name", "salt", "key_id"}:
            raise FormatError("Invalid HKDF parameters.")
        kid = kdf["key_id"]
        if not isinstance(kid, str) or len(kid) != KEY_ID_LEN * 2 or any(c not in "0123456789abcdef" for c in kid):
            raise FormatError("Invalid key identifier.")
        salt = _b64d(kdf["salt"], HKDF_SALT_LEN, "kdf.salt")
        return Header(version, alg, name, salt, nonce_prefix, cs, content, key_id=kid, meta=meta)
    if name == KDF_ARGON2ID and version >= 2:
        if set(kdf.keys()) != {"name", "salt", "iterations", "memory_kib", "lanes", "normalization"}:
            raise FormatError("Invalid Argon2id parameters.")
        if kdf["normalization"] != NORMALIZATION_NFC:
            raise FormatError("Unsupported password normalization.")
        it, mem, lanes = kdf["iterations"], kdf["memory_kib"], kdf["lanes"]
        if not _is_int(it) or not (1 <= it <= ARGON2_MAX_ITERATIONS):
            raise FormatError("Argon2id pass count is out of the accepted range.")
        if not _is_int(lanes) or not (1 <= lanes <= ARGON2_MAX_LANES):
            raise FormatError("Argon2id lane count is out of the accepted range.")
        if not _is_int(mem) or not (max(ARGON2_MIN_MEMORY_KIB, 8 * lanes) <= mem <= ARGON2_MAX_MEMORY_KIB):
            raise FormatError("Argon2id memory cost is out of the accepted range.")
        salt = _b64d(kdf["salt"], SALT_LEN, "kdf.salt")
        return Header(version, alg, name, salt, nonce_prefix, cs, content, iterations=it,
                      memory_kib=mem, lanes=lanes, meta=meta)
    raise FormatError(f"Unsupported key-derivation function: {name!r}.")


def read_header(src: BinaryIO) -> Header:
    """Read and validate the container preamble and header from a stream."""
    pre = _read_exact(src, PREAMBLE_LEN)
    if len(pre) < PREAMBLE_LEN:
        raise FormatError("Input is too short to be a CIPHER container.")
    magic, version, hlen = struct.unpack(PREAMBLE_FMT, pre)
    if magic != MAGIC:
        raise FormatError("Not a CIPHER encrypted file (format identifier missing).")
    if version not in SUPPORTED_VERSIONS:
        raise FormatError(
            f"Unsupported CIPHER format version {version}. "
            "It may have been created by a newer version of CIPHER."
        )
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
    return replace(_validate_header_dict(version, d), raw=pre + body)


def inspect(data_or_stream: bytes | BinaryIO) -> dict[str, Any]:
    """Parse and validate only the header. Returns non-secret metadata."""
    src = io.BytesIO(data_or_stream) if isinstance(data_or_stream, (bytes, bytearray)) else data_or_stream
    return read_header(src).public_info()


# --------------------------------------------------------------------------- #
# Key derivation
# --------------------------------------------------------------------------- #

def _derive_key(secret: Secret, header: Header) -> bytes:
    if header.kdf == KDF_ARGON2ID:
        if not isinstance(secret, PasswordSecret):
            raise InvalidSecretError("This data is protected with a password, not a raw key.")
        if header.iterations is None or header.memory_kib is None or header.lanes is None:
            raise FormatError("Missing Argon2id parameters.")  # guaranteed by validation
        try:
            argon = Argon2id(salt=header.salt, length=KEY_LEN, iterations=header.iterations,
                             lanes=header.lanes, memory_cost=header.memory_kib)
        except UnsupportedAlgorithm:  # pragma: no cover - depends on the OpenSSL build
            raise CipherError("Argon2id is not available in this cryptography/OpenSSL build.") from None
        return argon.derive(secret.encoded(header.version))
    if header.kdf == KDF_PBKDF2:
        if not isinstance(secret, PasswordSecret):
            raise InvalidSecretError("This data is protected with a password, not a raw key.")
        if header.iterations is None:  # guaranteed by validation; keeps typing sound
            raise FormatError("Missing PBKDF2 iteration count.")
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                         salt=header.salt, iterations=header.iterations)
        return kdf.derive(secret.encoded(header.version))
    if header.kdf == KDF_HKDF:
        if not isinstance(secret, KeySecret):
            raise InvalidSecretError("This data is protected with a raw key, not a password.")
        if header.key_id is None or not hmac.compare_digest(secret.key_id, header.key_id):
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
# Encrypted metadata record (v2)
# --------------------------------------------------------------------------- #

def encode_metadata(metadata: dict[str, Any]) -> bytes:
    """Serialise the inner metadata record: u32 BE length || canonical JSON."""
    unknown = set(metadata) - {"name"}
    if unknown:
        raise ValueError(f"Unsupported metadata field(s): {', '.join(sorted(unknown))}.")
    name = metadata.get("name")
    if name is not None and (not isinstance(name, str) or not 0 < len(name) <= MAX_META_NAME):
        raise ValueError("Metadata 'name' must be a non-empty string of at most 255 characters.")
    body = json.dumps({k: v for k, v in metadata.items() if v is not None},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_META_LEN:
        raise ValueError("Metadata record too large.")
    return struct.pack(META_LEN_FMT, len(body)) + body


def _decode_metadata(body: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except FormatError:
        raise
    except (UnicodeDecodeError, ValueError):
        raise FormatError("The encrypted metadata record is malformed.") from None
    if not isinstance(obj, dict) or set(obj) - {"name"}:
        raise FormatError("The encrypted metadata record is malformed.")
    name = obj.get("name")
    if name is not None and (not isinstance(name, str) or not 0 < len(name) <= MAX_META_NAME):
        raise FormatError("The encrypted metadata record is malformed.")
    return obj


class _PrefixedReader:
    """Reads `prefix` first, then the wrapped stream (used to prepend metadata)."""

    def __init__(self, prefix: bytes, src: BinaryIO):
        self._prefix = memoryview(prefix)
        self._src = src

    def read(self, n: int) -> bytes:
        if self._prefix:
            part = bytes(self._prefix[:n])
            self._prefix = self._prefix[len(part):]
            return part
        return self._src.read(n)


class _MetadataSplitter:
    """Write-side counterpart: strips the metadata record from authenticated plaintext."""

    def __init__(self, dst: BinaryIO | None):
        self._dst = dst
        self._buf = bytearray()
        self._need: int | None = None
        self.metadata: dict[str, Any] | None = None
        self.payload_bytes = 0

    def write(self, data: bytes) -> None:
        if self.metadata is None:
            self._buf += data
            if self._need is None and len(self._buf) >= META_LEN_SIZE:
                (n,) = struct.unpack(META_LEN_FMT, self._buf[:META_LEN_SIZE])
                if n > MAX_META_LEN:
                    raise FormatError("The encrypted metadata record is too large.")
                self._need = META_LEN_SIZE + n
            if self._need is None or len(self._buf) < self._need:
                return
            self.metadata = _decode_metadata(bytes(self._buf[META_LEN_SIZE:self._need]))
            data = bytes(self._buf[self._need:])
            self._buf = bytearray()
        self.payload_bytes += len(data)
        if self._dst is not None and data:
            self._dst.write(data)

    def finish(self) -> dict[str, Any]:
        if self.metadata is None:
            raise FormatError("The encrypted metadata record is incomplete.")
        return self.metadata


class _CountingWriter:
    def __init__(self, dst: BinaryIO | None):
        self._dst = dst
        self.payload_bytes = 0

    def write(self, data: bytes) -> None:
        self.payload_bytes += len(data)
        if self._dst is not None:
            self._dst.write(data)


# --------------------------------------------------------------------------- #
# Streaming encryption / decryption
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class DecryptResult:
    """Outcome of a FULLY authenticated decryption."""

    header: Header
    metadata: dict[str, Any]
    plaintext_bytes: int


@dataclass(frozen=True)
class PasswordKdf:
    """Cost parameters for deriving a key from a password when ENCRYPTING.

    Decryption never uses this: it reads the parameters stored in the header.
    """

    name: str = KDF_ARGON2ID
    iterations: int = ARGON2_DEFAULT_ITERATIONS
    memory_kib: int = ARGON2_DEFAULT_MEMORY_KIB
    lanes: int = ARGON2_DEFAULT_LANES

    @classmethod
    def pbkdf2(cls, iterations: int = DEFAULT_ITERATIONS) -> PasswordKdf:
        return cls(KDF_PBKDF2, iterations, 0, 0)

    def validate(self) -> None:
        if self.name == KDF_ARGON2ID:
            if not (1 <= self.iterations <= ARGON2_MAX_ITERATIONS and 1 <= self.lanes <= ARGON2_MAX_LANES
                    and max(ARGON2_MIN_MEMORY_KIB, 8 * self.lanes) <= self.memory_kib <= ARGON2_MAX_MEMORY_KIB):
                raise ValueError("Invalid Argon2id parameters.")
        elif self.name == KDF_PBKDF2:
            if not (MIN_ITERATIONS <= self.iterations <= MAX_ITERATIONS):
                raise ValueError("Invalid PBKDF2 iteration count.")
        else:
            raise ValueError(f"Unsupported password KDF: {self.name!r}.")

    def describe(self) -> str:
        if self.name == KDF_ARGON2ID:
            return f"Argon2id, {self.memory_kib // 1024} MiB memory, {self.iterations} pass{'es' if self.iterations != 1 else ''}, {self.lanes} lanes"
        return f"PBKDF2-HMAC-SHA256, {self.iterations:,} iterations"


DEFAULT_PASSWORD_KDF = PasswordKdf()


def encrypt_stream(src: BinaryIO, dst: BinaryIO, secret: Secret, *,
                   content: str = CONTENT_FILE,
                   password_kdf: PasswordKdf | None = None,
                   iterations: int | None = None,
                   chunk_size: int = DEFAULT_CHUNK_SIZE,
                   metadata: dict[str, Any] | None = None,
                   progress: ProgressFn = None) -> Header:
    """Encrypt `src` into `dst` using a fresh salt, a fresh key and fresh nonces.

    `metadata` (for example {"name": "report.pdf"}) is encrypted together with
    the payload, so it is as confidential and tamper-proof as the data.
    `progress(n)` receives the number of payload bytes processed so far and
    may raise OperationCancelled to abort.

    Password secrets use `password_kdf` (Argon2id by default). Passing only
    `iterations` explicitly selects PBKDF2 with that count (CIPHER 2.0
    compatible); it is never chosen implicitly.
    """
    if content not in CONTENT_TYPES:
        raise ValueError("Invalid content type.")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ValueError("Invalid chunk size.")
    meta_bytes = encode_metadata(metadata) if metadata is not None else b""
    nonce_prefix = os.urandom(NONCE_PREFIX_LEN)
    if isinstance(secret, PasswordSecret):
        if password_kdf is None:
            password_kdf = PasswordKdf.pbkdf2(iterations) if iterations is not None else DEFAULT_PASSWORD_KDF
        password_kdf.validate()
        argon = password_kdf.name == KDF_ARGON2ID
        header = Header(FORMAT_VERSION, ALG_AES256GCM, password_kdf.name, os.urandom(SALT_LEN),
                        nonce_prefix, chunk_size, content, iterations=password_kdf.iterations,
                        memory_kib=password_kdf.memory_kib if argon else None,
                        lanes=password_kdf.lanes if argon else None,
                        meta=metadata is not None)
    elif isinstance(secret, KeySecret):
        header = Header(FORMAT_VERSION, ALG_AES256GCM, KDF_HKDF, os.urandom(HKDF_SALT_LEN),
                        nonce_prefix, chunk_size, content, key_id=secret.key_id,
                        meta=metadata is not None)
    else:
        raise InvalidSecretError("A password or key is required.")

    header = replace(header, raw=header.encode())
    aead = AEAD_REGISTRY[header.alg](_derive_key(secret, header))
    reader: BinaryIO = _PrefixedReader(meta_bytes, src) if meta_bytes else src  # type: ignore[assignment]
    dst.write(header.raw)

    counter = 0
    done = -len(meta_bytes)
    chunk = _read_exact(reader, chunk_size)
    while True:
        nxt = _read_exact(reader, chunk_size) if len(chunk) == chunk_size else b""
        last = len(nxt) == 0
        dst.write(aead.encrypt(_nonce(nonce_prefix, counter, last), chunk, header.raw))
        done += len(chunk)
        if progress:
            progress(max(done, 0))
        if last:
            break
        chunk = nxt
        counter += 1
    return header


def decrypt_stream(src: BinaryIO, dst: BinaryIO | None, secret: Secret, *,
                   allowed_content: frozenset[str] | None = None,
                   progress: ProgressFn = None) -> DecryptResult:
    """Authenticate and decrypt `src` into `dst`.

    IMPORTANT: plaintext chunks are written to `dst` as each chunk is
    verified. If a later chunk fails authentication an exception is raised,
    and the caller MUST discard everything already written. The application
    layer writes to a private temporary file and only publishes it after this
    function returns. Pass `dst=None` to verify integrity without producing
    output.

    `allowed_content` restricts which content types may be decrypted. It is
    checked before any key derivation.
    """
    header = read_header(src)
    if allowed_content is not None and header.content not in allowed_content:
        raise ContentNotAllowedError(content_refusal(header.content))
    aead = AEAD_REGISTRY[header.alg](_derive_key(secret, header))
    sink: _MetadataSplitter | _CountingWriter = _MetadataSplitter(dst) if header.meta else _CountingWriter(dst)
    block = header.chunk_size + TAG_LEN
    counter = 0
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
        sink.write(pt)
        if progress:
            progress(sink.payload_bytes)
        if last:
            meta = sink.finish() if isinstance(sink, _MetadataSplitter) else {}
            return DecryptResult(header, meta, sink.payload_bytes)
        cur = nxt
        counter += 1


def content_refusal(content: str) -> str:
    if content == CONTENT_KEY:
        return ("This is a CIPHER key backup file (.cipherkey). Key backups cannot be decrypted "
                "here; import it in the Key Manager instead.")
    if content == CONTENT_KEYSTORE:
        return ("This is CIPHER's key store file. It cannot be decrypted here; "
                "unlock it in the Key Manager instead.")
    return f"This operation does not accept {content!r} content."


def verify_stream(src: BinaryIO, secret: Secret, *, progress: ProgressFn = None) -> DecryptResult:
    """Check the integrity and authenticity of every chunk without producing plaintext."""
    return decrypt_stream(src, None, secret, progress=progress)


# --------------------------------------------------------------------------- #
# Convenience: in-memory and text helpers
# --------------------------------------------------------------------------- #

def encrypt_bytes(data: bytes, secret: Secret, **kw: Any) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, secret, **kw)
    return out.getvalue()


def decrypt_bytes(blob: bytes, secret: Secret, expected_content: str | None = None) -> bytes:
    out = io.BytesIO()
    allowed = frozenset({expected_content}) if expected_content is not None else None
    try:
        decrypt_stream(io.BytesIO(blob), out, secret, allowed_content=allowed)
    except ContentNotAllowedError:
        found = read_header(io.BytesIO(blob)).content
        raise FormatError(f"Expected {expected_content!r} content but found {found!r}.") from None
    return out.getvalue()


def to_token(blob: bytes) -> str:
    """ASCII armor for copy and paste. Base64 here is ENCODING ONLY, never encryption."""
    return TOKEN_PREFIX + base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")


_TOKEN_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def from_token(token: str) -> bytes:
    if not isinstance(token, str):
        raise FormatError("Encrypted text must be a string.")
    s = "".join(token.split())
    if not s.startswith(TOKEN_PREFIX):
        raise FormatError("This does not look like CIPHER encrypted text (it should start with 'CIPHER1.').")
    body = s[len(TOKEN_PREFIX):]
    if not body or not set(body) <= _TOKEN_ALPHABET:
        raise FormatError("Encrypted text contains invalid characters. Make sure it was copied completely.")
    try:
        return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        raise FormatError("Encrypted text is not correctly encoded.") from None


def read_header_from_token(token: str) -> Header:
    """Validate and return the header of a text token (no decryption)."""
    return read_header(io.BytesIO(from_token(token)))


def encrypt_text(text: str, secret: Secret, **kw: Any) -> str:
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    return to_token(encrypt_bytes(text.encode("utf-8"), secret, content=CONTENT_TEXT, **kw))


def decrypt_text(token: str, secret: Secret) -> str:
    blob = from_token(token)
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), out, secret, allowed_content=frozenset({CONTENT_TEXT}))
    try:
        return out.getvalue().decode("utf-8")
    except UnicodeDecodeError:  # pragma: no cover - authenticated data is always ours
        raise FormatError("Decrypted text is not valid UTF-8.") from None


# --------------------------------------------------------------------------- #
# Self-test (run at start-up; the result is shown on the dashboard)
# --------------------------------------------------------------------------- #

def self_test() -> dict[str, Any]:
    """Known-answer tests for every primitive, plus round-trip and tamper detection."""
    results: dict[str, bool] = {}
    try:
        # NIST GCM specification test cases 13 and 14 (AES-256, zero key, zero IV).
        k, iv = bytes(32), bytes(12)
        results["aes_gcm_kat_empty"] = AESGCM(k).encrypt(iv, b"", None).hex() == "530f8afbc74536b9a963b4f1c4cb738b"
        results["aes_gcm_kat_block"] = AESGCM(k).encrypt(iv, bytes(16), None).hex() == (
            "cea7403d4d606b6e074ec5d3baf39d18" "d0d1c8a799996bf0265b98b5d48ab919")
        # RFC 7914 section 11: PBKDF2-HMAC-SHA256("passwd", "salt", c=1, dkLen=64).
        results["pbkdf2_kat"] = PBKDF2HMAC(hashes.SHA256(), 64, b"salt", 1).derive(b"passwd").hex() == (
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")
        # RFC 5869 test case 1 (HKDF-SHA256).
        # RFC 9106 section 5.3 (Argon2id test vector).
        results["argon2id_kat"] = Argon2id(salt=b"\x02" * 16, length=32, iterations=3, lanes=4, memory_cost=32,
                                           ad=b"\x04" * 12, secret=b"\x03" * 8).derive(b"\x01" * 32).hex() == (
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        results["hkdf_kat"] = HKDF(hashes.SHA256(), 42, bytes(range(13)), bytes(range(0xF0, 0xFA))).derive(
            b"\x0b" * 22).hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db0"
                                    "2d56ecc4c5bf34007208d5b887185865")
        ks = KeySecret(generate_key())
        blob = encrypt_bytes(b"self-test", ks, chunk_size=MIN_CHUNK_SIZE, metadata={"name": "t"})
        out = io.BytesIO()
        res = decrypt_stream(io.BytesIO(blob), out, ks)
        results["roundtrip"] = out.getvalue() == b"self-test" and res.metadata == {"name": "t"}
        bad = bytearray(blob)
        bad[-1] ^= 1
        try:
            decrypt_bytes(bytes(bad), ks)
            results["tamper_detected"] = False
        except AuthenticationError:
            results["tamper_detected"] = True
        results["rng"] = len({os.urandom(16) for _ in range(8)}) == 8
    except Exception:  # pragma: no cover - any failure means the self-test failed
        results["unexpected_error"] = False
    return {"passed": all(results.values()), "checks": results}
