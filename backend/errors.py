"""Centralised error classification.

Every exception that can reach a user, whether through an HTTP response or a
failed background job, is mapped here to a stable error code, an HTTP status
and a plain-language message. Messages never include stack traces, file
contents, passwords, keys or absolute paths.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from .core import engine as ce
from .core.fileops import StorageError, translate_os_error
from .services.keystore import (
    KeyNotFound,
    KeystoreError,
    KeystoreLocked,
    KeystoreThrottled,
)
from .services.settings import SettingsError

log = logging.getLogger("cipher.errors")


class AppError(Exception):
    """An error raised deliberately by the application layer."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ErrorInfo:
    status: int
    code: str
    message: str
    unexpected: bool = False


_STORAGE_STATUS = {"insufficient_storage": 507, "permission_denied": 403, "not_found": 404,
                   "upload_not_found": 404, "job_not_found": 404, "invalid_path": 400,
                   "invalid_filename": 400, "name_unavailable": 409}


def classify(exc: BaseException) -> ErrorInfo:
    """Return the user-facing description of `exc`. Unknown errors are reported generically."""
    if isinstance(exc, AppError):
        return ErrorInfo(exc.status, exc.code, exc.message)
    if isinstance(exc, ce.AuthenticationError):
        return ErrorInfo(403, "authentication_failed", str(exc))
    if isinstance(exc, ce.KeyMismatchError):
        return ErrorInfo(409, "key_mismatch", str(exc))
    if isinstance(exc, ce.ContentNotAllowedError):
        return ErrorInfo(422, "content_not_allowed", str(exc))
    if isinstance(exc, ce.OperationCancelled):
        return ErrorInfo(409, "cancelled", "The operation was cancelled. No output was produced.")
    if isinstance(exc, ce.FormatError):
        return ErrorInfo(400, "invalid_format", str(exc))
    if isinstance(exc, ce.InvalidSecretError):
        return ErrorInfo(400, "invalid_secret", str(exc))
    if isinstance(exc, ce.CipherError):
        return ErrorInfo(400, "crypto_error", str(exc))
    if isinstance(exc, KeystoreLocked):
        return ErrorInfo(423, "keystore_locked", str(exc))
    if isinstance(exc, KeystoreThrottled):
        return ErrorInfo(429, "too_many_attempts", str(exc))
    if isinstance(exc, KeyNotFound):
        return ErrorInfo(404, "key_not_found", str(exc))
    if isinstance(exc, KeystoreError):
        return ErrorInfo(400, "keystore_error", str(exc))
    if isinstance(exc, SettingsError):
        return ErrorInfo(400, "invalid_setting", str(exc))
    if isinstance(exc, StorageError):
        return ErrorInfo(_STORAGE_STATUS.get(exc.code, 500), exc.code, str(exc))
    if isinstance(exc, OSError):
        return classify(translate_os_error(exc))
    if isinstance(exc, MemoryError):
        return ErrorInfo(507, "insufficient_memory", "The computer ran out of memory. No output was produced.")
    return ErrorInfo(500, "internal_error", "An unexpected internal error occurred. No output was produced.",
                     unexpected=True)


def log_unexpected(exc: BaseException, where: str) -> None:
    """Log an unexpected error by type and location only (the message could contain data)."""
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    loc = f"{tb.tb_frame.f_code.co_filename.rsplit('/', 1)[-1]}:{tb.tb_lineno}" if tb else "?"
    log.error("Unexpected %s in %s at %s", type(exc).__name__, where, loc)
