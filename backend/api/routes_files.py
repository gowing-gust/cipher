"""File uploads and background file jobs (encrypt, decrypt, verify, download)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import anyio
from fastapi import APIRouter, Query, Request
from fastapi.responses import FileResponse, JSONResponse

from ..core import engine as ce
from ..core.fileops import check_free_space, unlink_quiet
from ..errors import AppError
from ..services.jobs import JobOptions
from .context import AppContext, Ctx, ok
from .schemas import ID_PATTERN, FileJobRequest, ReencryptJobRequest, VerifyJobRequest

router = APIRouter(prefix="/api/v1", tags=["files"])
WRITE_BUFFER = 4 * 1024 * 1024


@router.post("/uploads", status_code=201, summary="Upload a file for processing")
async def upload(request: Request, ctx: Ctx,
                 name: str = Query("file", min_length=1, max_length=255)) -> dict[str, Any]:
    """Stream the raw request body (any content type) into private temporary storage.

    The response says whether the file is a CIPHER container and, if so,
    returns its non-secret header details (used for format validation before
    decryption).
    """
    declared = request.headers.get("content-length")
    if declared and declared.isdigit():
        check_free_space(ctx.uploads.dir, int(declared) * 2)  # the upload plus its result
    uid, path, fh = ctx.uploads.new_file()
    complete = False
    try:
        buf = bytearray()
        async for chunk in request.stream():
            buf += chunk
            if len(buf) >= WRITE_BUFFER:
                data, buf = bytes(buf), bytearray()
                await anyio.to_thread.run_sync(fh.write, data)
        if buf:
            await anyio.to_thread.run_sync(fh.write, bytes(buf))
        await anyio.to_thread.run_sync(fh.close)
        complete = True
    finally:
        if not complete:
            fh.close()
            unlink_quiet(path)  # interrupted or oversized upload: nothing is kept
    up = await anyio.to_thread.run_sync(ctx.uploads.register, uid, path, name)
    return ok(up.public())


@router.get("/uploads/{upload_id}", summary="Describe an uploaded file")
def get_upload(upload_id: str, ctx: Ctx) -> dict[str, Any]:
    return ok(ctx.uploads.get(upload_id).public())


@router.delete("/uploads/{upload_id}", summary="Delete an uploaded file now")
def delete_upload(upload_id: str, ctx: Ctx) -> dict[str, Any]:
    return ok({"deleted": ctx.uploads.delete(upload_id)})


def _options(ctx: AppContext, destination: str, hide: bool | None, new_secret: ce.Secret | None = None) -> JobOptions:
    params = ctx.encryption_params()
    return JobOptions(
        password_kdf=params["password_kdf"], chunk_size=params["chunk_size"],
        hide_filename=ctx.settings.settings.hide_filenames if hide is None else hide,
        output_dir=ctx.settings.output_dir() if destination == "folder" else None, new_secret=new_secret)


def _accepted(data: dict[str, Any]) -> JSONResponse:
    return JSONResponse(ok(data), status_code=202)


@router.post("/encrypt/file", status_code=202, summary="Start encrypting an uploaded file")
def encrypt_file(req: FileJobRequest, ctx: Ctx) -> JSONResponse:
    up = ctx.uploads.get(req.upload_id)
    secret = ctx.resolve_secret(req.credential, encrypting=True)
    job = ctx.jobs.submit("encrypt", up, secret, req.credential.mode, _options(ctx, req.destination, req.hide_filename))
    return _accepted(job.public())


@router.post("/decrypt/file", status_code=202, summary="Start decrypting an uploaded file")
def decrypt_file(req: FileJobRequest, ctx: Ctx) -> JSONResponse:
    up = ctx.uploads.get(req.upload_id)
    if up.cipher_info is None:
        raise ce.FormatError(up.cipher_error or "This is not a CIPHER encrypted file.")
    if up.cipher_info["content"] not in ce.USER_CONTENT:
        raise ce.ContentNotAllowedError(ce.content_refusal(up.cipher_info["content"]))
    secret = ctx.resolve_secret(req.credential, encrypting=False)
    job = ctx.jobs.submit("decrypt", up, secret, req.credential.mode, _options(ctx, req.destination, None))
    return _accepted(job.public())


@router.post("/reencrypt/file", status_code=202,
             summary="Re-encrypt an encrypted file with a new key or password (key rotation)")
def reencrypt_file(req: ReencryptJobRequest, ctx: Ctx) -> JSONResponse:
    """Produces a NEW encrypted file; the uploaded original is not changed.

    The new file is verified with the new credential before it is offered.
    """
    up = ctx.uploads.get(req.upload_id)
    if up.cipher_info is None:
        raise ce.FormatError(up.cipher_error or "This is not a CIPHER encrypted file.")
    if up.cipher_info["content"] not in ce.USER_CONTENT:
        raise ce.ContentNotAllowedError(ce.content_refusal(up.cipher_info["content"]))
    old = ctx.resolve_secret(req.credential, encrypting=False)
    new = ctx.resolve_secret(req.new_credential, encrypting=True)
    mode = f"{req.credential.mode}->{req.new_credential.mode}"
    job = ctx.jobs.submit("reencrypt", up, old, mode, _options(ctx, req.destination, None, new))
    return _accepted(job.public())


@router.post("/verify/file", status_code=202, summary="Start verifying an encrypted file without decrypting it")
def verify_file(req: VerifyJobRequest, ctx: Ctx) -> JSONResponse:
    up = ctx.uploads.get(req.upload_id)
    if up.cipher_info is None:
        raise ce.FormatError(up.cipher_error or "This is not a CIPHER encrypted file.")
    secret = ctx.resolve_secret(req.credential, encrypting=False)
    job = ctx.jobs.submit("verify", up, secret, req.credential.mode, _options(ctx, "download", None))
    return _accepted(job.public())


@router.get("/jobs", summary="List recent file operations")
def list_jobs(ctx: Ctx) -> dict[str, Any]:
    return ok({"jobs": [j.public() for j in ctx.jobs.list()]})


@router.get("/jobs/{job_id}", summary="Get progress or the result of a file operation")
def get_job(job_id: str, ctx: Ctx) -> dict[str, Any]:
    return ok(ctx.jobs.get(job_id).public())


@router.post("/jobs/{job_id}/cancel", summary="Cancel a running file operation")
def cancel_job(job_id: str, ctx: Ctx) -> dict[str, Any]:
    return ok(ctx.jobs.cancel(job_id).public())


@router.delete("/jobs/{job_id}", summary="Forget a finished operation and delete its temporary result")
def delete_job(job_id: str, ctx: Ctx) -> dict[str, Any]:
    ctx.jobs.delete(job_id)
    return ok({"deleted": job_id})


@router.get("/jobs/{job_id}/download", summary="Download a finished result (browser link)")
def download_job(job_id: str, ctx: Ctx, token: str = Query(min_length=20, max_length=100)) -> FileResponse:
    if not _valid_id(job_id):
        raise AppError(404, "not_found", "Unknown operation.")
    path, name = ctx.jobs.take_download(job_id, token)
    return _file_response(path, name)


def _valid_id(v: str) -> bool:
    return re.fullmatch(ID_PATTERN, v) is not None


def _file_response(path: Path, name: str) -> FileResponse:
    if not path.exists():
        raise AppError(404, "not_found", "The result file no longer exists.")
    return FileResponse(path, filename=name, media_type="application/octet-stream",
                        headers={"Cache-Control": "no-store"})
