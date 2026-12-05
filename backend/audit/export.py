"""Signed JSON export of audit records, and offline verification of an export.

An export contains the original signed records (unchanged), the signing public
key, and an Ed25519 signature over the whole bundle. `verify_export` re-checks
every record hash and signature and the bundle signature, using only the
public key in the file. To detect a substituted key, compare the printed key
fingerprint with one you recorded independently (e.g. from the first report).

Exports contain finding details (file paths, short code excerpts, masked
secret matches). They never contain key material, passwords or plaintext.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .. import __version__
from . import SELF_ASSESSMENT_NOTICE, signing
from .model import utc_now
from .store import AuditStore, canonical, record_hash

FORMAT = "cipher-audit-export/1"


def _related(store: AuditStore, audit_id: str | None) -> list[dict[str, Any]]:
    rows = store.all_records()
    if audit_id is None:
        return rows
    upto = next((r["seq"] for r in rows if r["kind"] == "audit_completed" and r["audit_id"] == audit_id), None)
    if upto is None:
        raise ValueError("No completed audit with that id.")
    fids = {r["subject"] for r in rows if r["audit_id"] == audit_id and r["kind"].startswith("finding_")}
    keep = []
    for r in rows:
        if r["seq"] > upto:
            break
        if r["kind"] == "store_initialized" or r["audit_id"] == audit_id or (r["kind"].startswith("finding_") and r["subject"] in fids) \
                or r["kind"] == "external_assessment":
            keep.append(r)
    return keep


def build_export(store: AuditStore, audit_id: str | None = None) -> dict[str, Any]:
    records = _related(store, audit_id)
    chain = store.verify_chain()
    body = {"format": FORMAT, "exported_at": utc_now(), "cipher_version": __version__, "scope": "audit" if audit_id else "full_history",
            "audit_id": audit_id, "notice": SELF_ASSESSMENT_NOTICE,
            "signing_public_key_pem": store.signer.public_pem.decode("ascii"), "signing_key_fingerprint": store.signer.fingerprint,
            "store_chain_at_export": {k: chain.get(k) for k in ("valid", "records", "head_hash", "problem_count")},
            "records": records}
    digest = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
    return {**body, "bundle_sha256": digest, "bundle_signature": store.signer.sign(digest.encode("ascii"))}


def dumps(export: dict[str, Any]) -> bytes:
    return json.dumps(export, indent=1, ensure_ascii=False).encode("utf-8")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key " + next(k for k in keys if keys.count(k) > 1))
    return dict(pairs)


def load_export(text: str | bytes) -> dict[str, Any]:
    """Parse an export file strictly. Duplicate keys are rejected: otherwise a reader that keeps the first
    occurrence and one that keeps the last could see different content under the same valid signature."""
    data = json.loads(text, object_pairs_hook=_no_duplicates)
    if not isinstance(data, dict):
        raise ValueError("an export must be a JSON object")
    return data


def verify_export(data: dict[str, Any] | str | bytes, expected_fingerprint: str | None = None) -> dict[str, Any]:
    if isinstance(data, (str, bytes)):
        try:
            data = load_export(data)
        except ValueError as e:
            return {"valid": False, "problems": [f"not a well-formed export: {e}"]}
    try:
        return _verify(data, expected_fingerprint)
    except (KeyError, TypeError, AttributeError, ValueError) as e:  # malformed structure is invalid, never a crash
        return {"valid": False, "problems": [f"malformed export: {type(e).__name__}: {e}"]}


def _verify(data: dict[str, Any], expected_fingerprint: str | None) -> dict[str, Any]:
    problems: list[str] = []
    if data.get("format") != FORMAT:
        return {"valid": False, "problems": ["unknown export format"]}
    pub = data["signing_public_key_pem"].encode("ascii")
    fp = signing.public_fingerprint(pub)
    if fp != data.get("signing_key_fingerprint"):
        problems.append("stated key fingerprint does not match the included key")
    if expected_fingerprint and fp != expected_fingerprint:
        problems.append("signing key is not the expected key")
    body = {k: v for k, v in data.items() if k not in ("bundle_sha256", "bundle_signature")}
    digest = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
    if digest != data.get("bundle_sha256"):
        problems.append("bundle content does not match its hash (modified)")
    if not signing.verify(pub, data.get("bundle_signature", ""), digest.encode("ascii")):
        problems.append("bundle signature invalid")
    prev_seq, prev_hash = None, None
    for r in data["records"]:
        h = record_hash(r["seq"], r["kind"], r["audit_id"], r["subject"], r["created_at"], r["payload"], r["prev_hash"])
        if h != r["hash"]:
            problems.append(f"record {r['seq']}: content does not match its hash")
        if not signing.verify(pub, r["signature"], r["hash"].encode("ascii")):
            problems.append(f"record {r['seq']}: invalid signature")
        if prev_seq is not None and r["seq"] == prev_seq + 1 and r["prev_hash"] != prev_hash:
            problems.append(f"record {r['seq']}: chain link broken")
        prev_seq, prev_hash = r["seq"], r["hash"]
    if data["records"] and data["records"][0]["kind"] == "store_initialized":
        g = data["records"][0]["payload"]
        if g.get("signing_key_fingerprint") != fp:
            problems.append("export key differs from the key recorded when the audit database was created")
    return {"valid": not problems, "problems": problems[:100], "records": len(data["records"]), "signing_key_fingerprint": fp,
            "scope": data.get("scope"), "audit_id": data.get("audit_id"),
            "note": "Proves the records were signed by this key and not modified since. It does not prove the checks themselves were correct."}


def audit_view(data: dict[str, Any], audit_id: str | None = None) -> dict[str, Any]:
    """Reassemble one audit (started, check results, completion, findings) from export or store records."""
    recs = data["records"]
    aid = audit_id or data.get("audit_id") or next((r["audit_id"] for r in reversed(recs) if r["kind"] == "audit_completed"), None)
    started = next((r for r in recs if r["kind"] == "audit_started" and r["audit_id"] == aid), None)
    done = next((r for r in recs if r["kind"] == "audit_completed" and r["audit_id"] == aid), None)
    checks = {r["subject"]: r["payload"] for r in recs if r["kind"] == "check_result" and r["audit_id"] == aid}
    return {"audit_id": aid, "started": started, "completed": done, "checks": checks}
