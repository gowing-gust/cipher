"""Filesystem safety helpers: filenames, private directories, atomic and exclusive output.

Guarantees provided here:
  * `atomic_write` replaces CIPHER's OWN state files (settings, key store) via a
    temporary file plus `os.replace`, so a crash never leaves a half-written file.
  * `publish_exclusive` releases a finished result into a user folder
    atomically and WITHOUT overwriting anything. It first tries `os.link`
    (atomic, fails if the name exists) and falls back to an exclusive
    placeholder plus `os.replace`.
  * Only CIPHER's own data directories are made private (0700). Folders the
    user selects are never re-permissioned.
"""

from __future__ import annotations

import contextlib
import errno
import os
import re
import shutil
import tempfile
import unicodedata
from pathlib import Path

PART_PREFIX = ".cipher-part-"
_BAD = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')
_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
MAX_NAME = 200
SPACE_MARGIN = 16 * 1024 * 1024  # keep at least 16 MiB free on the target volume


class StorageError(Exception):
    """A filesystem problem, with a user-facing message and a stable error code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class InsufficientSpaceError(StorageError):
    def __init__(self, message: str = "There is not enough free disk space to complete this operation."):
        super().__init__("insufficient_storage", message)


class StoragePermissionError(StorageError):
    def __init__(self, message: str = "CIPHER does not have permission to write to that location."):
        super().__init__("permission_denied", message)


def translate_os_error(exc: OSError) -> StorageError:
    """Map a low-level OSError to a StorageError with a helpful, path-free message."""
    if exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)):
        return InsufficientSpaceError()
    if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
        return StoragePermissionError()
    if exc.errno == errno.ENOENT:
        return StorageError("not_found", "A required file or folder no longer exists.")
    if exc.errno == errno.ENAMETOOLONG:
        return StorageError("invalid_filename", "The file name or path is too long for this system.")
    return StorageError("io_error", "A file system error occurred. No output was produced.")


def ensure_private_dir(path: Path) -> Path:
    """Create one of CIPHER's own directories, readable only by the current user."""
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):  # e.g. Windows or a foreign filesystem
        os.chmod(path, 0o700)
    return path


def ensure_user_dir(path: Path) -> Path:
    """Create (if needed) and validate a folder chosen by the user. Permissions are left untouched."""
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise translate_os_error(e) from None
    if not path.is_dir():
        raise StorageError("invalid_path", "The output location exists but is not a folder.")
    if not os.access(path, os.W_OK | os.X_OK):
        raise StoragePermissionError("CIPHER cannot write to the selected output folder.")
    return path


def atomic_write(path: Path, data: bytes) -> None:
    """Write CIPHER state via a private temp file in the same directory, then rename."""
    ensure_private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def unlink_quiet(path: Path | str | None) -> None:
    if path:
        with contextlib.suppress(FileNotFoundError, IsADirectoryError, PermissionError):
            os.unlink(path)


def check_free_space(directory: Path, needed: int) -> None:
    """Fail early with a clear message if `directory` cannot hold `needed` more bytes."""
    try:
        free = shutil.disk_usage(directory).free
    except OSError:
        return  # cannot determine; the write itself will report ENOSPC
    if free < needed + SPACE_MARGIN:
        raise InsufficientSpaceError(
            f"Not enough free disk space: about {_human(needed)} is needed but only "
            f"{_human(max(free - SPACE_MARGIN, 0))} is available."
        )


def _human(n: int) -> str:
    size = float(n)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} bytes"  # pragma: no cover


def new_part_file(directory: Path) -> tuple[Path, int]:
    """Create a hidden, private work file in `directory` (same filesystem as the result)."""
    fd, path = tempfile.mkstemp(prefix=PART_PREFIX, suffix=".tmp", dir=directory)
    return Path(path), fd


def remove_stale_parts(directory: Path) -> int:
    """Delete work files left behind by a crash. Returns how many were removed."""
    removed = 0
    try:
        entries = list(directory.iterdir())
    except OSError:
        return 0
    for p in entries:
        if p.name.startswith(PART_PREFIX) and p.is_file():
            unlink_quiet(p)
            removed += 1
    return removed


# --------------------------------------------------------------------------- #
# Filenames
# --------------------------------------------------------------------------- #

def safe_filename(name: str | None, default: str = "file") -> str:
    """Reduce an untrusted filename to a safe basename (no paths, no control characters)."""
    name = unicodedata.normalize("NFC", name or "")
    name = name.replace("\\", "/").split("/")[-1]
    name = _BAD.sub("_", name).strip().strip(".")
    if not name:
        name = default
    if name.split(".")[0].upper() in _WINDOWS_RESERVED:
        name = "_" + name
    if len(name) > MAX_NAME:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:180] + dot + ext[:16]) if dot and len(ext) <= 16 else name[:MAX_NAME]
    return name


def encrypted_name(original: str) -> str:
    return safe_filename(original) + ".cipher"


def decrypted_name(encrypted: str) -> str:
    n = safe_filename(encrypted, "decrypted")
    if n.lower().endswith(".cipher") and len(n) > len(".cipher"):
        return n[: -len(".cipher")]
    return n + ".decrypted"


def _candidates(name: str):
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem:
        stem, ext, dot = name, "", ""
    for i in range(10_000):
        yield name if i == 0 else f"{stem} ({i}){dot}{ext}"


def publish_exclusive(part: Path, directory: Path, name: str) -> Path:
    """Atomically move a finished work file to `directory/name` without overwriting.

    If `name` exists, 'name (1).ext', 'name (2).ext' and so on are tried. `part`
    must be on the same filesystem as `directory`. On success `part` no longer
    exists; on failure it is left for the caller to delete.
    """
    for cand in _candidates(name):
        target = directory / cand
        try:
            os.link(part, target)  # atomic; fails with FileExistsError if taken
        except FileExistsError:
            continue
        except OSError as e:
            if e.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK):
                raise translate_os_error(e) from None
            # No hard-link support (FAT/exFAT, some network shares): reserve the
            # name exclusively, then atomically replace our own empty placeholder.
            try:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            except FileExistsError:
                continue
            except OSError as e2:
                raise translate_os_error(e2) from None
            os.close(fd)
            try:
                os.replace(part, target)
            except OSError as e3:
                unlink_quiet(target)
                raise translate_os_error(e3) from None
            return target
        unlink_quiet(part)
        return target
    raise StorageError("name_unavailable", "Could not find a free file name in the output folder.")
