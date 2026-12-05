"""Request models for the /api/v1 endpoints (strict: unknown fields are rejected)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..core import engine as ce

MAX_TEXT_CHARS = 10 * 1024 * 1024   # 10 million characters of plaintext
MAX_TOKEN_CHARS = 16 * 1024 * 1024
ID_PATTERN = r"^[A-Za-z0-9_\-]{1,64}$"
KEY_ID_PATTERN = r"^[0-9a-f]{16}$"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credential(Strict):
    """How the data is (or will be) protected.

    * `password`: a password you choose (Argon2id derives the key).
    * `key`: a 256-bit key stored in the encrypted key store, chosen by `key_id`.
    * `raw`: a 256-bit key you paste in (hex or base64url), used once and never stored.
    """

    mode: Literal["password", "key", "raw"] = "password"
    password: str | None = Field(default=None, max_length=ce.MAX_PASSWORD_LEN)
    key_id: str | None = Field(default=None, pattern=KEY_ID_PATTERN)
    raw_key: str | None = Field(default=None, max_length=200)


class TextEncryptRequest(Strict):
    text: str = Field(max_length=MAX_TEXT_CHARS)
    credential: Credential


class TextDecryptRequest(Strict):
    token: str = Field(min_length=1, max_length=MAX_TOKEN_CHARS)
    credential: Credential


class TokenRequest(Strict):
    token: str = Field(min_length=1, max_length=MAX_TOKEN_CHARS)


class FileJobRequest(Strict):
    upload_id: str = Field(pattern=ID_PATTERN)
    credential: Credential
    destination: Literal["download", "folder"] = "download"
    hide_filename: bool | None = None  # encryption only; None -> settings default


class ReencryptJobRequest(Strict):
    upload_id: str = Field(pattern=ID_PATTERN)
    credential: Credential       # the credential the file is encrypted with now
    new_credential: Credential   # the credential to protect the new copy with
    destination: Literal["download", "folder"] = "download"


class VerifyJobRequest(Strict):
    upload_id: str = Field(pattern=ID_PATTERN)
    credential: Credential


class PasswordRequest(Strict):
    password: str = Field(max_length=ce.MAX_PASSWORD_LEN)


class ChangePasswordRequest(Strict):
    current_password: str = Field(max_length=ce.MAX_PASSWORD_LEN)
    new_password: str = Field(max_length=ce.MAX_PASSWORD_LEN)


class GenerateKeyRequest(Strict):
    label: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    store: bool = True  # False: return a one-time key that is NOT saved anywhere


class ImportKeyRequest(Strict):
    key: str = Field(max_length=200)
    label: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=1000)


class UpdateKeyRequest(Strict):
    label: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=1000)


class RotateKeyRequest(Strict):
    label: str | None = Field(default=None, max_length=200)  # None -> keep the old key's label
