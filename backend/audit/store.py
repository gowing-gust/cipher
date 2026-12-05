"""Persistent, append-only, tamper-evident audit database (SQLite, standard library).

Every record (audit start, check result, finding observation, finding state
change, remediation, notification, configuration change, external assessment)
is one row in `records`:

    hash      = SHA-256(canonical JSON of {seq, kind, audit_id, subject, created_at, payload, prev})
    prev_hash = hash of the previous row (genesis: 64 zeros)
    signature = Ed25519 signature of `hash` by the audit signing key

SQLite triggers reject UPDATE and DELETE, so history cannot be overwritten by
accident through CIPHER or by ordinary SQL. Someone who deliberately bypasses
the triggers (or edits the file) breaks the hash chain and the signatures,
which `verify_chain()` reports. See ASSURANCE.md for what this does NOT protect.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..core.fileops import ensure_private_dir
from . import signing
from .model import utc_now

GENESIS = "0" * 64
SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    seq        INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL,
    audit_id   TEXT,
    subject    TEXT,
    created_at TEXT NOT NULL,
    payload    TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL UNIQUE,
    signature  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS records_kind ON records(kind, audit_id);
CREATE INDEX IF NOT EXISTS records_subject ON records(subject);
CREATE TRIGGER IF NOT EXISTS records_no_update BEFORE UPDATE ON records
BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS records_no_delete BEFORE DELETE ON records
BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;
"""


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def record_hash(seq: int, kind: str, audit_id: str | None, subject: str | None, created_at: str,
                payload: Any, prev: str) -> str:
    body = canonical({"seq": seq, "kind": kind, "audit_id": audit_id, "subject": subject,
                      "created_at": created_at, "payload": payload, "prev": prev})
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class AuditStore:
    def __init__(self, audit_dir: Path, signing_dir: Path):
        self.dir = ensure_private_dir(audit_dir)
        self.path = self.dir / "audit.db"
        self.signer = signing.AuditSigner(signing_dir)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        if self.count() == 0:
            self.append("store_initialized", None, None, {
                "schema_version": SCHEMA_VERSION,
                "signing_public_key_pem": self.signer.public_pem.decode("ascii"),
                "signing_key_fingerprint": self.signer.fingerprint,
            })

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---- writing ------------------------------------------------------------
    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Group appends so that one audit's records are contiguous and all-or-nothing."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def append(self, kind: str, audit_id: str | None, subject: str | None, payload: Any) -> dict[str, Any]:
        with self._lock:
            own = not self._db.in_transaction
            if own:
                self._db.execute("BEGIN IMMEDIATE")
            try:
                last = self._db.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
                seq = (last["seq"] + 1) if last else 1
                prev = last["hash"] if last else GENESIS
                created = utc_now()
                payload = json.loads(canonical(payload))  # normalise exactly as it will be hashed
                h = record_hash(seq, kind, audit_id, subject, created, payload, prev)
                sig = self.signer.sign(h.encode("ascii"))
                self._db.execute(
                    "INSERT INTO records(seq, kind, audit_id, subject, created_at, payload, prev_hash, hash, signature)"
                    " VALUES (?,?,?,?,?,?,?,?,?)", (seq, kind, audit_id, subject, created, canonical(payload), prev, h, sig))
                if own:
                    self._db.execute("COMMIT")
            except BaseException:
                if own:
                    self._db.execute("ROLLBACK")
                raise
        return {"seq": seq, "kind": kind, "audit_id": audit_id, "subject": subject, "created_at": created,
                "payload": payload, "prev_hash": prev, "hash": h, "signature": sig}

    # ---- reading ------------------------------------------------------------
    def count(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM records").fetchone()[0])

    @staticmethod
    def _row(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        d["payload"] = json.loads(d["payload"])
        return d

    def query(self, kind: str | None = None, audit_id: str | None = None, subject: str | None = None,
              limit: int | None = None, newest_first: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM records WHERE 1=1"
        args: list[Any] = []
        for col, val in (("kind", kind), ("audit_id", audit_id), ("subject", subject)):
            if val is not None:
                sql += f" AND {col} = ?"  # noqa: S608 - column names are fixed literals, values are bound
                args.append(val)
        sql += " ORDER BY seq " + ("DESC" if newest_first else "ASC")
        if limit is not None:
            sql += " LIMIT ?"
            args.append(int(limit))
        with self._lock:
            return [self._row(r) for r in self._db.execute(sql, args).fetchall()]

    def all_records(self) -> list[dict[str, Any]]:
        return self.query()

    def genesis(self) -> dict[str, Any]:
        rows = self.query(kind="store_initialized", limit=1)
        return rows[0] if rows else {}

    # ---- integrity ------------------------------------------------------------
    def verify_chain(self) -> dict[str, Any]:
        """Recompute every hash, check every link and every signature."""
        rows = self.all_records()
        problems: list[dict[str, Any]] = []
        genesis = rows[0] if rows else None
        if not genesis or genesis["kind"] != "store_initialized":
            problems.append({"seq": 1, "problem": "missing genesis record"})
            return {"valid": False, "records": len(rows), "problems": problems}
        pub = genesis["payload"]["signing_public_key_pem"].encode("ascii")
        key_matches = signing.public_fingerprint(pub) == self.signer.fingerprint
        if not key_matches:
            problems.append({"seq": 1, "problem": "the signing key on disk is not the key recorded at creation"})
        prev = GENESIS
        for expected_seq, r in enumerate(rows, start=1):
            if r["seq"] != expected_seq:
                problems.append({"seq": r["seq"], "problem": f"sequence gap (expected {expected_seq})"})
            if r["prev_hash"] != prev:
                problems.append({"seq": r["seq"], "problem": "previous-hash link broken"})
            h = record_hash(r["seq"], r["kind"], r["audit_id"], r["subject"], r["created_at"], r["payload"], r["prev_hash"])
            if h != r["hash"]:
                problems.append({"seq": r["seq"], "problem": "content does not match its hash (modified)"})
            if not signing.verify(pub, r["signature"], r["hash"].encode("ascii")):
                problems.append({"seq": r["seq"], "problem": "invalid signature"})
            prev = r["hash"]
        return {"valid": not problems, "records": len(rows), "head_hash": prev, "problems": problems[:200],
                "problem_count": len(problems), "signing_key_fingerprint": genesis["payload"]["signing_key_fingerprint"],
                "verified_at": utc_now()}
