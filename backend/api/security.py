"""Local-access protection, request size limits and security headers (pure ASGI middleware).

Threats handled here:
  * Other websites open in the browser: every API call needs the custom
    header `X-Cipher-Client: 1`. Cross-origin pages cannot send it without a
    CORS pre-flight, and CORS is not enabled. Download links instead require
    an unguessable single-purpose token.
  * DNS rebinding: TrustedHostMiddleware (configured in app.py) only accepts
    localhost host names.
  * Other user accounts on the same computer: a random per-launch session
    token. It is printed in the terminal, exchanged once for an HttpOnly
    SameSite=Strict cookie, then required on every request.
  * Memory exhaustion: request bodies are capped, both from Content-Length
    and while streaming.
"""

from __future__ import annotations

import hmac
import json
import re
from collections.abc import Awaitable, Callable, MutableMapping
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qs

from ..errors import AppError

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

CLIENT_HEADER = b"x-cipher-client"
SESSION_COOKIE = "cipher_session"
UPLOAD_PATH = "/api/v1/uploads"
# GET endpoints that browsers open directly; they carry their own unguessable token instead of the header.
TOKEN_LINK = re.compile(r"^/api/v1/(jobs/[A-Za-z0-9_\-]+/download|storage/download)$")
DOCS_PATHS = ("/api/docs", "/api/openapi.json")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
]

LOCKED_PAGE = b"""<!doctype html><meta charset=utf-8><title>CIPHER - session required</title>
<body style="background:#0a0f1d;color:#e7ebf4;font:16px system-ui,sans-serif;padding:60px;max-width:640px">
<h1>CIPHER session required</h1>
<p>For your protection, CIPHER only accepts connections from the browser window it opened.</p>
<p>Open the link printed in the terminal where CIPHER is running (it contains a one-time access token),
or restart CIPHER with the start script.</p></body>"""


def _json(status: int, code: str, message: str) -> tuple[int, bytes]:
    return status, json.dumps({"ok": False, "error": {"code": code, "message": message}}).encode()


async def _respond(send: Send, status: int, body: bytes, ctype: bytes = b"application/json",
                   extra: list[tuple[bytes, bytes]] | None = None) -> None:
    headers = [(b"content-type", ctype), (b"content-length", str(len(body)).encode()),
               (b"cache-control", b"no-store"), *SECURITY_HEADERS, *(extra or [])]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class LocalSecurityMiddleware:
    def __init__(self, app: ASGIApp, *, access_token: str | None, max_json_bytes: int, max_upload_bytes: int):
        self.app = app
        self.token = access_token
        self.max_json = max_json_bytes
        self.max_upload = max_upload_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        headers = dict(scope.get("headers") or [])
        is_api = path.startswith("/api/")
        is_docs = path.startswith(DOCS_PATHS)

        if self.token:
            query = parse_qs(scope.get("query_string", b"").decode("latin-1"))
            supplied = query.get("token", [None])[0]
            if not is_api and supplied is not None and hmac.compare_digest(supplied, self.token):
                cookie = (f"{SESSION_COOKIE}={self.token}; HttpOnly; SameSite=Strict; Path=/").encode()
                await _respond(send, 303, b"", b"text/plain", [(b"location", b"/"), (b"set-cookie", cookie)])
                return
            jar: SimpleCookie = SimpleCookie()
            try:
                jar.load(headers.get(b"cookie", b"").decode("latin-1"))
            except Exception:  # noqa: BLE001 - a malformed cookie header simply means "no session"
                jar = SimpleCookie()
            morsel = jar.get(SESSION_COOKIE)
            if morsel is None or not hmac.compare_digest(morsel.value.encode(), self.token.encode()):
                if is_api:
                    await _respond(send, *_json(401, "unauthorized",
                                                "Your session has expired. Reopen CIPHER using the link printed "
                                                "in the terminal."))
                else:
                    await _respond(send, 401, LOCKED_PAGE, b"text/html; charset=utf-8")
                return

        token_link = scope["method"] == "GET" and bool(TOKEN_LINK.match(path))
        if is_api and not is_docs and not token_link and headers.get(CLIENT_HEADER) != b"1":
            await _respond(send, *_json(403, "forbidden", "Missing X-Cipher-Client header."))
            return

        limit = self.max_upload if path == UPLOAD_PATH else self.max_json
        declared = headers.get(b"content-length")
        if declared is not None:
            try:
                too_big = int(declared) > limit
            except ValueError:
                await _respond(send, *_json(400, "invalid_request", "Invalid Content-Length header."))
                return
            if too_big:
                await _respond(send, *_json(413, "payload_too_large", _too_large_message(limit)))
                return

        app_receive: Receive
        if path == UPLOAD_PATH:
            # Uploads are streamed to disk by the route; enforce the cap while streaming.
            received = 0

            async def limited_receive() -> Message:
                nonlocal received
                message = await receive()
                if message["type"] == "http.request":
                    received += len(message.get("body", b""))
                    if received > limit:
                        raise AppError(413, "payload_too_large", _too_large_message(limit))
                return message
            app_receive = limited_receive
        else:
            # Other bodies are small JSON documents that the framework parses in memory
            # anyway: read them up to the cap here, so oversized ones get a clean 413.
            buffered: list[Message] = []
            total = 0
            while True:
                message = await receive()
                buffered.append(message)
                if message["type"] != "http.request":
                    break
                total += len(message.get("body", b""))
                if total > limit:
                    await _respond(send, *_json(413, "payload_too_large", _too_large_message(limit)))
                    return
                if not message.get("more_body", False):
                    break

            async def replay_receive() -> Message:
                return buffered.pop(0) if buffered else await receive()
            app_receive = replay_receive

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                names = {k.lower() for k, _ in hdrs}
                hdrs += [h for h in SECURITY_HEADERS if h[0] not in names]
                if not is_docs:
                    hdrs.append((b"content-security-policy", CSP.encode()))
                if is_api and b"cache-control" not in names:
                    hdrs.append((b"cache-control", b"no-store"))
                message["headers"] = hdrs
            await send(message)

        await self.app(scope, app_receive, send_with_headers)


def _too_large_message(limit: int) -> str:
    mib = limit / (1024 * 1024)
    size = f"{mib / 1024:.0f} GiB" if mib >= 1024 else f"{mib:.0f} MiB"
    return f"The request is too large. The maximum allowed size is {size}."
