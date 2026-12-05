"""A minimal in-process ASGI client for the access-control audit.

Requests are delivered directly to the application object: nothing is sent
over a network socket, so the audit cannot reach other systems, and it never
talks to the CIPHER instance the user is running.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode


@dataclass
class Response:
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str) -> str | None:
        name = name.lower()
        return next((v for k, v in self.headers if k == name), None)

    def headers_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name.lower()]

    def json(self) -> Any:
        return json.loads(self.body)


class ASGIClient:
    def __init__(self, app: Any, host: str = "127.0.0.1"):
        self.app = app
        self.host = host
        self.default_headers: dict[str, str] = {}

    def request(self, method: str, path: str, *, params: dict[str, str] | None = None, json_body: Any = None,
                content: bytes | None = None, headers: dict[str, str] | None = None) -> Response:
        hdrs = {"host": self.host, **{k.lower(): v for k, v in self.default_headers.items()},
                **{k.lower(): v for k, v in (headers or {}).items()}}
        body = b""
        if json_body is not None:
            body = json.dumps(json_body).encode()
            hdrs.setdefault("content-type", "application/json")
        elif content is not None:
            body = content
        if body or method in ("POST", "PUT", "PATCH"):
            hdrs.setdefault("content-length", str(len(body)))
        path_only, _, query = path.partition("?")
        if params:
            query = (query + "&" if query else "") + urlencode(params)
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
                 "scheme": "http", "path": path_only, "raw_path": path_only.encode(), "root_path": "",
                 "query_string": query.encode("latin-1"), "server": ("127.0.0.1", 8765), "client": ("127.0.0.1", 50000),
                 "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in hdrs.items() if v is not None]}
        return asyncio.run(self._call(scope, body))

    async def _call(self, scope: dict[str, Any], body: bytes) -> Response:
        sent = False
        status = 0
        out_headers: list[tuple[str, str]] = []
        chunks: list[bytes] = []

        async def receive() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.sleep(3600)  # pragma: no cover - only reached if the app waits for disconnect
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                out_headers.extend((k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in message.get("headers", []))
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))

        await self.app(scope, receive, send)
        return Response(status, out_headers, b"".join(chunks))

    def get(self, path: str, **kw: Any) -> Response:
        return self.request("GET", path, **kw)

    def post(self, path: str, **kw: Any) -> Response:
        return self.request("POST", path, **kw)

    def put(self, path: str, **kw: Any) -> Response:
        return self.request("PUT", path, **kw)
