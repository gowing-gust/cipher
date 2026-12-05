"""Key store and key management.

Raw keys never leave the backend through these endpoints except in two cases
the user explicitly asks for: a one-time generated key (`store: false`), which
is shown once and saved nowhere, and password-encrypted `.cipherkey` backups
(one key, or the whole key store).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, File, Form, Path, UploadFile
from fastapi.responses import JSONResponse, Response

from ..core import engine as ce
from .context import Ctx, ok
from .schemas import (
    KEY_ID_PATTERN,
    ChangePasswordRequest,
    GenerateKeyRequest,
    ImportKeyRequest,
    PasswordRequest,
    RotateKeyRequest,
    UpdateKeyRequest,
)

router = APIRouter(prefix="/api/v1", tags=["keys"])
MAX_KEYFILE_BYTES = 64 * 1024
MAX_BACKUP_BYTES = 2 * 1024 * 1024  # 500 keys with labels/descriptions fit easily
KeyId = Path(pattern=KEY_ID_PATTERN, description="16-character key identifier")


@router.get("/keystore", summary="Key store status")
def keystore_status(ctx: Ctx) -> dict[str, Any]:
    return ok(ctx.keystore.status())


@router.post("/keystore/create", summary="Create the encrypted key store")
def keystore_create(req: PasswordRequest, ctx: Ctx) -> dict[str, Any]:
    ctx.keystore.create(req.password)
    ctx.activity.add(op="keystore_create", status="ok")
    return ok(ctx.keystore.status())


@router.post("/keystore/unlock", summary="Unlock the key store")
def keystore_unlock(req: PasswordRequest, ctx: Ctx) -> dict[str, Any]:
    try:
        ctx.keystore.unlock(req.password)
    except Exception as e:
        ctx.activity.add(op="keystore_unlock", status="failed", detail=type(e).__name__)
        raise
    ctx.activity.add(op="keystore_unlock", status="ok")
    return ok(ctx.keystore.status())


@router.post("/keystore/lock", summary="Lock the key store (forget keys from memory)")
def keystore_lock(ctx: Ctx) -> dict[str, Any]:
    ctx.keystore.lock()
    return ok(ctx.keystore.status())


@router.post("/keystore/password", summary="Change the key store password")
def keystore_password(req: ChangePasswordRequest, ctx: Ctx) -> dict[str, Any]:
    ctx.keystore.change_password(req.current_password, req.new_password)
    ctx.activity.add(op="keystore_password", status="ok")
    return ok(ctx.keystore.status())


@router.post("/keystore/backup", summary="Download a password-protected backup of every key")
def keystore_backup(req: PasswordRequest, ctx: Ctx) -> Response:
    blob = ctx.keystore.export_backup(req.password)
    ctx.activity.add(op="keystore_backup", status="ok")
    return Response(blob, media_type="application/octet-stream", headers={
        "Content-Disposition": 'attachment; filename="cipher-keystore-backup.cipherkey"', "Cache-Control": "no-store"})


@router.post("/keystore/restore", summary="Restore keys from a .cipherkey backup (merges, never overwrites)")
def keystore_restore(ctx: Ctx, file: UploadFile = File(...),  # noqa: B008
                     password: str = Form(..., max_length=1024)) -> dict[str, Any]:
    blob = file.file.read(MAX_BACKUP_BYTES + 1)
    if len(blob) > MAX_BACKUP_BYTES:
        raise ce.FormatError("That file is too large to be a CIPHER key backup.")
    res = ctx.keystore.restore_backup(blob, password)
    ctx.activity.add(op="keystore_restore", status="ok", detail=f"{len(res['restored'])} restored")
    return ok(res)


@router.get("/keys", summary="List stored keys (metadata only)")
def keys_list(ctx: Ctx) -> dict[str, Any]:
    return ok({"keys": ctx.keystore.list()})


@router.post("/keys/generate", summary="Generate a new 256-bit key")
def keys_generate(req: GenerateKeyRequest, ctx: Ctx) -> Any:
    """`store: true` (default) saves the key in the key store and returns only its metadata.

    `store: false` returns a one-time key (hex) that is NOT saved anywhere: the
    user must copy it. This is the only endpoint that returns a raw key, and it
    does so only for a key created for this request.
    """
    if req.store:
        k = ctx.keystore.generate(req.label, req.description)
        ctx.activity.add(op="key_generate", status="ok", key_id=k["id"])
        return ok(k)
    key = ce.generate_key()
    ctx.activity.add(op="key_generate_onetime", status="ok", key_id=ce.key_id(key))
    return JSONResponse(ok({"key": ce.format_raw_key(key), "key_id": ce.key_id(key), "stored": False,
                            "warning": "This key is not saved anywhere. Copy it to a safe place now. "
                                       "Without it, data encrypted with it cannot be recovered."}),
                        headers={"Cache-Control": "no-store"})


@router.post("/keys/inspect", summary="Show the identifier of a raw key without storing it")
def keys_inspect(req: ImportKeyRequest, ctx: Ctx) -> dict[str, Any]:
    return ok({"key_id": ce.key_id(ce.parse_raw_key(req.key))})


@router.post("/keys/import", summary="Add an existing raw key to the key store")
def keys_import(req: ImportKeyRequest, ctx: Ctx) -> dict[str, Any]:
    k = ctx.keystore.add(ce.parse_raw_key(req.key), req.label, req.description)
    ctx.activity.add(op="key_import", status="ok", key_id=k["id"])
    return ok(k)


@router.post("/keys/import-file", summary="Import a password-protected .cipherkey backup")
def keys_import_file(ctx: Ctx, file: UploadFile = File(...), password: str = Form(..., max_length=1024),  # noqa: B008
                     label: str | None = Form(None, max_length=200)) -> dict[str, Any]:
    blob = file.file.read(MAX_KEYFILE_BYTES + 1)
    if len(blob) > MAX_KEYFILE_BYTES:
        raise ce.FormatError("That file is too large to be a CIPHER key backup.")
    k = ctx.keystore.import_key_file(blob, password, label)
    ctx.activity.add(op="key_import", status="ok", key_id=k["id"])
    return ok(k)


@router.post("/keys/{kid}/export", summary="Export one key as a password-protected .cipherkey backup")
def keys_export(req: PasswordRequest, ctx: Ctx, kid: str = KeyId) -> Response:
    blob = ctx.keystore.export_key(kid, req.password)
    ctx.activity.add(op="key_export", status="ok", key_id=kid)
    return Response(blob, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="cipher-key-{kid}.cipherkey"', "Cache-Control": "no-store"})


@router.post("/keys/{kid}/rotate", summary="Replace a key with a new one and retire the old key")
def keys_rotate(req: RotateKeyRequest, ctx: Ctx, kid: str = KeyId) -> dict[str, Any]:
    """The retired key can still decrypt; it is refused for new encryption."""
    res = ctx.keystore.rotate(kid, req.label)
    ctx.activity.add(op="key_rotate", status="ok", key_id=kid, detail=f"replaced by {res['new']['id']}")
    return ok(res)


@router.patch("/keys/{kid}", summary="Change a key's label or description")
def keys_update(req: UpdateKeyRequest, ctx: Ctx, kid: str = KeyId) -> dict[str, Any]:
    return ok(ctx.keystore.update(kid, req.label, req.description))


@router.delete("/keys/{kid}", summary="Delete a key permanently")
def keys_delete(ctx: Ctx, kid: str = KeyId) -> dict[str, Any]:
    ctx.keystore.delete(kid)
    ctx.activity.add(op="key_delete", status="ok", key_id=kid)
    return ok({"deleted": kid})
