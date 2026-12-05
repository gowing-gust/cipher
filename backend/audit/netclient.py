"""The ONLY module in CIPHER that can make an outbound network request.

It is used solely by the optional online dependency check, which is OFF by
default and must be enabled explicitly for each audit (CLI `--online`, or the
"online dependency check" option in the audit settings). What it sends:
package names and version numbers of CIPHER's dependencies. Never source
code, keys, file names, plaintext or anything from the user's data.

Only HTTPS requests to the hosts below are possible; redirects are refused
(a redirect could lead to a host outside the list); certificate verification
uses the platform default and is never disabled.

Note: when the same audit is run with `--online`, the external pip-audit tool
(if installed) also queries its vulnerability service itself. That traffic
does not pass through this module; it likewise carries only package names
and versions. Without `--online`, pip-audit is not run against the network.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any
from urllib.parse import urlsplit

ALLOWED_HOSTS = frozenset({"api.osv.dev", "pypi.org"})
TIMEOUT_SECONDS = 20
MAX_RESPONSE = 8 * 1024 * 1024


class NetworkDisabled(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise ValueError(f"Redirect to {urlsplit(newurl).hostname!r} refused.")


_OPENER = urllib.request.build_opener(_NoRedirect)


def _check(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"Outbound request to {parts.hostname!r} is not allowed.")


def request_json(url: str, payload: Any | None, *, enabled: bool) -> Any:
    """POST (payload) or GET (None) a JSON document. `enabled` must be the audit's explicit opt-in flag."""
    if not enabled:
        raise NetworkDisabled("Online checks are disabled for this audit.")
    _check(url)
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",  # noqa: S310 - scheme and host checked above
                                 headers={"content-type": "application/json", "user-agent": "CIPHER-audit"})
    with _OPENER.open(req, timeout=TIMEOUT_SECONDS) as resp:  # noqa: S310 - https + allow-listed host only
        body = resp.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE:
        raise ValueError("Response too large.")
    return json.loads(body)
