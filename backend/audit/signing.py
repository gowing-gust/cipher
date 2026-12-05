"""Ed25519 signing key for audit records.

The key lives in its own folder, `<data>/audit-signing/`, separate from the
key store, the settings and every other application credential. Only the
public key and its fingerprint are ever exposed (API, reports, exports). The
private key is never returned by any function in this package.

Limitation (documented in ASSURANCE.md): malware running as the same OS
user can read the key file and could forge a fully re-signed history. Pin the
fingerprint out of band (it is printed in every report) to detect a replaced key.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..core.fileops import ensure_private_dir

KEY_FILE = "audit-signing-ed25519.pem"


def public_fingerprint(public_pem: bytes) -> str:
    """SHA-256 of the raw 32-byte public key, hex, grouped for reading."""
    pub = serialization.load_pem_public_key(public_pem)
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    h = hashlib.sha256(raw).hexdigest()
    return ":".join(h[i:i + 4] for i in range(0, 32, 4))


def verify(public_pem: bytes, signature_hex: str, message: bytes) -> bool:
    pub = serialization.load_pem_public_key(public_pem)
    if not isinstance(pub, Ed25519PublicKey):
        return False
    try:
        pub.verify(bytes.fromhex(signature_hex), message)
    except (InvalidSignature, ValueError):
        return False
    return True


class AuditSigner:
    def __init__(self, signing_dir: Path):
        self.dir = ensure_private_dir(signing_dir)
        self.path = self.dir / KEY_FILE
        self._key = self._load_or_create()
        self.public_pem = self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.fingerprint = public_fingerprint(self.public_pem)

    def _load_or_create(self) -> Ed25519PrivateKey:
        if self.path.exists():
            key = serialization.load_pem_private_key(self.path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("The audit signing key file does not contain an Ed25519 key.")
            return key
        key = Ed25519PrivateKey.generate()  # OS CSPRNG through OpenSSL
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        # O_EXCL: never overwrite an existing key (that would orphan the history's signatures).
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        with contextlib.suppress(OSError):
            os.chmod(self.path, 0o600)
        return key

    def sign(self, message: bytes) -> str:
        return self._key.sign(message).hex()
