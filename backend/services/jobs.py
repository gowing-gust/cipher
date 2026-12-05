"""Uploads and background file jobs (encrypt / decrypt / verify / re-encrypt).

Flow:
  1. The browser streams a file to `POST /api/v1/uploads`. The bytes land in a
     private temporary file (`UploadStore`).
  2. The browser starts a job referencing the upload. The job runs in a
     worker thread, reports real progress, and can be cancelled.
  3. On success the result is either published atomically into the output
     folder, or kept as a private temporary file that the browser downloads
     once through an unguessable download token.

Fail-closed guarantees:
  * Decrypted output stays in a hidden work file until EVERY chunk has been
    authenticated. On any failure or cancellation the work file is deleted
    and the job reports failure. A job is only marked "succeeded" after the
    result has been fully written, flushed and published.
  * Results never overwrite existing files.
  * Re-encryption (key rotation, password change) decrypts into a private
    work file, encrypts that into a new container with the new credential,
    then verifies the NEW container with the new credential before it is
    published. The original encrypted file is never modified or deleted.
"""

from __future__ import annotations

import io
import logging
import math
import os
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core import engine as ce
from ..core.fileops import (
    StorageError,
    check_free_space,
    decrypted_name,
    encrypted_name,
    ensure_private_dir,
    new_part_file,
    publish_exclusive,
    safe_filename,
    unlink_quiet,
)
from ..errors import ErrorInfo, classify, log_unexpected

log = logging.getLogger("cipher.jobs")

KINDS = ("encrypt", "decrypt", "verify", "reencrypt")
ACTIVE_STATES = ("queued", "running")
_PREVIEW_BYTES = ce.PREAMBLE_LEN + ce.MAX_HEADER_LEN


# --------------------------------------------------------------------------- #
# Uploads
# --------------------------------------------------------------------------- #

@dataclass
class Upload:
    id: str
    path: Path
    name: str
    size: int
    created: float
    last_used: float
    cipher_info: dict[str, Any] | None = None   # header metadata if the file is a CIPHER container
    cipher_error: str | None = None             # why it is not a valid container

    def public(self) -> dict[str, Any]:
        return {"upload_id": self.id, "name": self.name, "bytes": self.size,
                "is_cipher": self.cipher_info is not None, "cipher": self.cipher_info,
                "format_error": self.cipher_error}


class UploadStore:
    """Private temporary storage for uploaded input files."""

    def __init__(self, directory: Path, ttl_seconds: int, max_bytes: int):
        self.dir = ensure_private_dir(directory)
        self.ttl = ttl_seconds
        self.max_bytes = max_bytes
        self._items: dict[str, Upload] = {}
        self._lock = threading.Lock()

    def new_file(self) -> tuple[str, Path, Any]:
        uid = secrets.token_urlsafe(12)
        path, fd = new_part_file(self.dir)
        return uid, path, os.fdopen(fd, "wb")

    def register(self, uid: str, path: Path, name: str) -> Upload:
        size = path.stat().st_size
        up = Upload(uid, path, safe_filename(name, "file"), size, time.time(), time.time())
        try:
            with open(path, "rb") as f:
                up.cipher_info = ce.inspect(io.BytesIO(f.read(_PREVIEW_BYTES)))
        except ce.CipherError as e:
            up.cipher_error = str(e)
        with self._lock:
            self._items[uid] = up
        return up

    def get(self, uid: str) -> Upload:
        with self._lock:
            up = self._items.get(uid)
            if up is None or not up.path.exists():
                raise StorageError("upload_not_found",
                                   "The selected file is no longer available. Please choose it again.")
            up.last_used = time.time()
            return up

    def delete(self, uid: str) -> bool:
        with self._lock:
            up = self._items.pop(uid, None)
        if up:
            unlink_quiet(up.path)
        return up is not None

    def sweep(self, in_use: set[str]) -> None:
        cutoff = time.time() - self.ttl
        with self._lock:
            stale = [u for u in self._items.values() if u.last_used < cutoff and u.id not in in_use]
            for u in stale:
                del self._items[u.id]
        for u in stale:
            unlink_quiet(u.path)

    def clear(self) -> None:
        with self._lock:
            items, self._items = list(self._items.values()), {}
        for u in items:
            unlink_quiet(u.path)


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #

@dataclass
class Job:
    id: str
    kind: str
    upload_id: str
    destination: str
    mode: str
    state: str = "queued"
    total: int = 0
    done: int = 0
    created: float = field(default_factory=time.time)
    started: float | None = None
    finished: float | None = None
    result: dict[str, Any] | None = None
    error: ErrorInfo | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)
    output_path: Path | None = field(default=None, repr=False)
    download_name: str | None = None
    download_token: str | None = field(default=None, repr=False)

    def public(self) -> dict[str, Any]:
        pct = 100.0 if self.state == "succeeded" else (
            min(99.9, 100.0 * self.done / self.total) if self.total else 0.0)
        elapsed = ((self.finished or time.time()) - self.started) if self.started else 0.0
        d: dict[str, Any] = {
            "job_id": self.id, "kind": self.kind, "state": self.state, "mode": self.mode,
            "destination": self.destination, "bytes_done": self.done, "bytes_total": self.total,
            "percent": round(pct, 1), "elapsed_seconds": round(elapsed, 2),
            "cancellable": self.state in ACTIVE_STATES, "result": self.result, "error": None,
        }
        if self.error:
            d["error"] = {"code": self.error.code, "message": self.error.message}
        if self.state == "succeeded" and self.download_token:
            d["download_url"] = f"/api/v1/jobs/{self.id}/download?token={self.download_token}"
        return d


@dataclass(frozen=True)
class JobOptions:
    password_kdf: ce.PasswordKdf
    chunk_size: int
    hide_filename: bool
    output_dir: Path | None  # None -> browser download
    new_secret: ce.Secret | None = None  # re-encryption only


class JobManager:
    def __init__(self, work_dir: Path, uploads: UploadStore, workers: int, result_ttl_seconds: int,
                 on_finish: Any = None):
        self.work_dir = ensure_private_dir(work_dir)
        self.uploads = uploads
        self.result_ttl = result_ttl_seconds
        self.on_finish = on_finish  # callback(job, final_state) for the activity log
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cipher-job")
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    # ---- public API -----------------------------------------------------
    def submit(self, kind: str, upload: Upload, secret: ce.Secret, mode: str, opts: JobOptions) -> Job:
        if kind not in KINDS:
            raise ValueError("Unknown job kind.")
        if (kind == "reencrypt") != (opts.new_secret is not None):
            raise ValueError("A new credential is required for (and only for) re-encryption.")
        job = Job(secrets.token_urlsafe(12), kind, upload.id,
                  "none" if kind == "verify" else ("folder" if opts.output_dir else "download"), mode)
        job.total = self._expected_bytes(kind, upload)
        out_dir = opts.output_dir or self.work_dir
        if kind != "verify":
            check_free_space(out_dir, upload.size + 1024 * 1024)
        if kind == "reencrypt":
            check_free_space(self.work_dir, upload.size + 1024 * 1024)
        with self._lock:
            self._jobs[job.id] = job
        self._pool.submit(self._run, job, upload, secret, opts)
        return job

    def get(self, job_id: str) -> Job:
        self.sweep()
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise StorageError("job_not_found", "That operation no longer exists (it may have expired).")
        return job

    def list(self) -> list[Job]:
        self.sweep()
        with self._lock:
            return sorted(self._jobs.values(), key=lambda j: j.created, reverse=True)

    def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        if job.state in ACTIVE_STATES:
            job.cancel_event.set()
        return job

    def delete(self, job_id: str) -> None:
        job = self.get(job_id)
        job.cancel_event.set()
        if job.state in ACTIVE_STATES:
            return  # the worker cleans up and the sweep removes it later
        with self._lock:
            self._jobs.pop(job_id, None)
        self._discard_output(job)

    def take_download(self, job_id: str, token: str) -> tuple[Path, str]:
        job = self.get(job_id)
        if (job.state != "succeeded" or not job.download_token or not job.output_path
                or not secrets.compare_digest(token, job.download_token)):
            raise StorageError("not_found", "This download link is invalid or has expired.")
        return job.output_path, job.download_name or "download"

    def sweep(self) -> None:
        """Forget finished jobs older than the TTL and delete their temporary results."""
        cutoff = time.time() - self.result_ttl
        with self._lock:
            expired = [j for j in self._jobs.values()
                       if j.state not in ACTIVE_STATES and (j.finished or 0) < cutoff]
            for j in expired:
                del self._jobs[j.id]
            in_use = {j.upload_id for j in self._jobs.values() if j.state in ACTIVE_STATES}
        for j in expired:
            self._discard_output(j)
        self.uploads.sweep(in_use)

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for j in self._jobs.values() if j.state in ACTIVE_STATES)

    def shutdown(self) -> None:
        with self._lock:
            jobs = list(self._jobs.values())
        for j in jobs:
            j.cancel_event.set()
        self._pool.shutdown(wait=True, cancel_futures=True)
        for j in jobs:
            self._discard_output(j)
        self.uploads.clear()

    # ---- internals ------------------------------------------------------------
    @staticmethod
    def _expected_bytes(kind: str, upload: Upload) -> int:
        """Bytes of payload the engine will report, for the progress bar."""
        if kind == "encrypt" or not upload.cipher_info:
            return upload.size
        if kind == "reencrypt":  # decrypt + encrypt + verify passes over the plaintext
            return 3 * JobManager._expected_bytes("decrypt", upload)
        info = upload.cipher_info
        body = max(upload.size - info["header_bytes"], 0)
        chunks = max(1, math.ceil(body / (info["chunk_size"] + ce.TAG_LEN)))
        return max(body - chunks * ce.TAG_LEN, 0)

    def _discard_output(self, job: Job) -> None:
        if job.output_path and job.destination == "download":
            unlink_quiet(job.output_path)
            job.output_path = None

    def _progress(self, job: Job, offset: int = 0):
        def cb(n: int) -> None:
            job.done = offset + n
            if job.cancel_event.is_set():
                raise ce.OperationCancelled()
        return cb

    def _run(self, job: Job, upload: Upload, secret: ce.Secret, opts: JobOptions) -> None:
        if job.cancel_event.is_set():
            self._finish(job, "cancelled", error=classify(ce.OperationCancelled()))
            return
        job.state, job.started = "running", time.time()
        part: Path | None = None
        try:
            if job.kind == "verify":
                with open(upload.path, "rb") as src:
                    res = ce.verify_stream(src, secret, progress=self._progress(job))
                job.result = {"valid": True, "message": "Every part of the file was authenticated. It is intact.",
                              "original_name": res.metadata.get("name"), **res.header.public_info()}
                self._finish(job, "succeeded")
                return
            if job.kind == "reencrypt":
                self._reencrypt(job, upload, secret, opts)
                return
            out_dir = opts.output_dir or self.work_dir
            fd: int
            part, fd = new_part_file(out_dir)
            with os.fdopen(fd, "wb") as dst, open(upload.path, "rb") as src:
                if job.kind == "encrypt":
                    ce.encrypt_stream(src, dst, secret, content=ce.CONTENT_FILE,
                                      password_kdf=opts.password_kdf,
                                      chunk_size=opts.chunk_size, metadata={"name": upload.name},
                                      progress=self._progress(job))
                    name = (f"encrypted-{secrets.token_hex(4)}.cipher" if opts.hide_filename
                            else encrypted_name(upload.name))
                    extra: dict[str, Any] = {"filename_hidden": opts.hide_filename}
                else:
                    res = ce.decrypt_stream(src, dst, secret, allowed_content=ce.USER_CONTENT,
                                            progress=self._progress(job))
                    name = self._decrypted_name(upload.name, res)
                    extra = {"restored_original_name": bool(res.metadata.get("name")),
                             "verified": True, "format_version": res.header.version}
                dst.flush()
                os.fsync(dst.fileno())
            self._deliver(job, part, name, opts, extra)
            part = None
        except BaseException as e:  # noqa: BLE001 - every failure must be reported, never swallowed
            unlink_quiet(part)  # remove partial output BEFORE the failure becomes visible to clients
            part = None
            info = classify(e)
            if info.unexpected:
                log_unexpected(e, f"{job.kind} job")
            self._finish(job, "cancelled" if isinstance(e, ce.OperationCancelled) else "failed", error=info)
        finally:
            unlink_quiet(part)  # fail closed: partial output never survives

    def _deliver(self, job: Job, part: Path, name: str, opts: JobOptions, extra: dict[str, Any]) -> None:
        """Publish a finished work file and mark the job succeeded (the work file is consumed)."""
        if job.cancel_event.is_set():
            raise ce.OperationCancelled()
        size = part.stat().st_size
        if opts.output_dir:
            final = publish_exclusive(part, opts.output_dir, name)
            job.output_path = final
            job.result = {"saved": True, "filename": final.name, "directory": str(final.parent),
                          "bytes": size, **extra}
        else:
            job.output_path = part
            job.download_name = name
            job.download_token = secrets.token_urlsafe(32)
            job.result = {"saved": False, "filename": name, "bytes": size, **extra}
        job.done = job.total
        self._finish(job, "succeeded")

    def _reencrypt(self, job: Job, upload: Upload, old: ce.Secret, opts: JobOptions) -> None:
        if opts.new_secret is None:  # enforced by submit(); checked explicitly so it also holds under python -O
            raise ValueError("Re-encryption needs the new password or key.")
        plain: Path | None = None
        part: Path | None = None
        try:
            plain, fd = new_part_file(self.work_dir)
            with os.fdopen(fd, "wb") as dst, open(upload.path, "rb") as src:
                res = ce.decrypt_stream(src, dst, old, allowed_content=ce.USER_CONTENT,
                                        progress=self._progress(job))
            third = res.plaintext_bytes
            part, fd = new_part_file(opts.output_dir or self.work_dir)
            meta = {"name": res.metadata["name"]} if res.metadata.get("name") else None
            with os.fdopen(fd, "wb") as dst, open(plain, "rb") as src:
                ce.encrypt_stream(src, dst, opts.new_secret, content=res.header.content,
                                  password_kdf=opts.password_kdf, chunk_size=opts.chunk_size,
                                  metadata=meta, progress=self._progress(job, third))
                dst.flush()
                os.fsync(dst.fileno())
            unlink_quiet(plain)
            plain = None
            with open(part, "rb") as src:  # prove the new file opens with the NEW credential
                check = ce.verify_stream(src, opts.new_secret, progress=self._progress(job, 2 * third))
            if check.plaintext_bytes != third:
                raise ce.CipherError("Re-encryption verification failed: size mismatch.")
            name = upload.name if upload.name.lower().endswith(".cipher") else encrypted_name(upload.name)
            self._deliver(job, part, name, opts, {"verified": True, "original_unchanged": True,
                                                  "new_kdf": check.header.kdf, "new_key_id": check.header.key_id})
            part = None
        finally:
            unlink_quiet(plain)
            unlink_quiet(part)

    @staticmethod
    def _decrypted_name(upload_name: str, res: ce.DecryptResult) -> str:
        original = res.metadata.get("name")
        name = safe_filename(original, "decrypted") if original else decrypted_name(upload_name)
        if res.header.content == ce.CONTENT_TEXT and not name.lower().endswith(".txt"):
            name += ".txt"
        return name

    def _finish(self, job: Job, state: str, error: ErrorInfo | None = None) -> None:
        """Record the outcome, then publish the final state last.

        Clients poll `job.state`; setting it only after clean-up and the activity record
        means a client never sees "failed" while partial output still exists, nor
        "succeeded" before the activity entry is written.
        """
        job.error, job.finished = error, time.time()
        if state != "succeeded":
            job.result = None
        log.info("job %s %s %s in %.2fs (%d bytes)", job.kind, job.mode, state,
                 job.finished - (job.started or job.created), job.done)
        if self.on_finish:
            try:
                self.on_finish(job, state)
            except Exception as e:  # noqa: BLE001 - activity logging must never break a job
                log_unexpected(e, "activity log")
        job.state = state
