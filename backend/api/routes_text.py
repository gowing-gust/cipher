"""Text encryption and decryption (synchronous; bounded to 10 million characters)."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter

from ..core import engine as ce
from .context import Ctx, key_id_of, ok
from .schemas import TextDecryptRequest, TextEncryptRequest, TokenRequest

router = APIRouter(prefix="/api/v1", tags=["text"])


@router.post("/encrypt", summary="Encrypt text")
def encrypt_text(req: TextEncryptRequest, ctx: Ctx) -> dict[str, Any]:
    """Encrypt UTF-8 text. Returns a copy-and-paste token beginning with `CIPHER1.`."""
    t0 = time.perf_counter()
    try:
        secret = ctx.resolve_secret(req.credential, encrypting=True)
        token = ce.encrypt_text(req.text, secret, **ctx.encryption_params())
    except Exception as e:
        ctx.activity.add(op="text_encrypt", status="failed", mode=req.credential.mode, detail=type(e).__name__)
        raise
    ms = int((time.perf_counter() - t0) * 1000)
    ctx.activity.add(op="text_encrypt", status="ok", mode=req.credential.mode,
                     bytes=len(req.text.encode("utf-8")), key_id=key_id_of(secret), duration_ms=ms)
    return ok({"token": token, "length": len(token), "key_id": key_id_of(secret),
               "format_version": ce.FORMAT_VERSION, "duration_ms": ms})


@router.post("/decrypt", summary="Decrypt text")
def decrypt_text(req: TextDecryptRequest, ctx: Ctx) -> dict[str, Any]:
    """Decrypt a `CIPHER1.` token. Succeeds ONLY if every byte authenticates."""
    t0 = time.perf_counter()
    try:
        secret = ctx.resolve_secret(req.credential, encrypting=False)
        text = ce.decrypt_text(req.token, secret)
        version = ce.read_header_from_token(req.token).version
    except Exception as e:
        ctx.activity.add(op="text_decrypt", status="failed", mode=req.credential.mode, detail=type(e).__name__)
        raise
    ms = int((time.perf_counter() - t0) * 1000)
    ctx.activity.add(op="text_decrypt", status="ok", mode=req.credential.mode,
                     bytes=len(text.encode("utf-8")), key_id=key_id_of(secret), duration_ms=ms)
    return ok({"text": text, "verified": True, "format_version": version, "duration_ms": ms})


@router.post("/inspect", summary="Inspect an encrypted text token")
def inspect_text(req: TokenRequest) -> dict[str, Any]:
    """Validate the token's header and return non-secret metadata. Nothing is decrypted."""
    return ok(ce.read_header_from_token(req.token).public_info())
