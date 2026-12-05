"""Audit log: one append-only record per analysis, hash-chained.

Each record stores the hashes of the log and of the prompt, Ollama's receipt,
the model's raw reply, and the final verdict. It does NOT store the log itself:
the hash is enough to prove which log a result belongs to (re-hash the log and
look it up) without keeping sensitive log content a second time.

Each record's hash covers the previous record's hash, so editing or deleting
any stored record breaks every hash after it, and `verify_chain` reports where.
This makes tampering evident; it does not prevent someone with write access
from rebuilding the whole chain, which would need an external anchor (for
example, publishing the latest hash) and is out of scope here.
"""
import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .config import settings
from .models import AuditRef, ChainReport

GENESIS = "0" * 64
_lock = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT    NOT NULL UNIQUE,
    log_sha256 TEXT    NOT NULL,
    record     TEXT    NOT NULL,
    prev_hash  TEXT    NOT NULL,
    hash       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_sha256 ON audit (log_sha256);
"""


def canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(prev_hash: str, record_json: str) -> str:
    return hashlib.sha256((prev_hash + record_json).encode("utf-8")).hexdigest()


def _connect() -> sqlite3.Connection:
    path = Path(settings.audit_db)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None)  # explicit transactions below
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def append(record: dict) -> AuditRef:
    """Store `record` (must contain request_id and log_sha256) at the chain's end."""
    body = canonical({**record, "at": datetime.now(timezone.utc).isoformat()})
    with _lock:
        conn = _connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else GENESIS
            digest = chain_hash(prev, body)
            cur = conn.execute(
                "INSERT INTO audit (request_id, log_sha256, record, prev_hash, hash) "
                "VALUES (?, ?, ?, ?, ?)",
                (record["request_id"], record["log_sha256"], body, prev, digest))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
    return AuditRef(request_id=record["request_id"], seq=cur.lastrowid, hash=digest)


def _row(r: sqlite3.Row) -> dict:
    return {"seq": r["seq"], "prev_hash": r["prev_hash"], "hash": r["hash"],
            "record": json.loads(r["record"])}


def get(request_id: str) -> dict | None:
    conn = _connect()
    try:
        r = conn.execute("SELECT * FROM audit WHERE request_id = ?", (request_id,)).fetchone()
    finally:
        conn.close()
    return _row(r) if r else None


def find_by_log(log_sha256: str) -> list[dict]:
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM audit WHERE log_sha256 = ? ORDER BY seq",
                            (log_sha256,)).fetchall()
    finally:
        conn.close()
    return [_row(r) for r in rows]


def verify_chain() -> ChainReport:
    """Recompute every hash from the first record on."""
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
    finally:
        conn.close()
    prev = GENESIS
    for r in rows:
        if r["prev_hash"] != prev:
            return ChainReport(records=len(rows), ok=False, first_broken_seq=r["seq"],
                               reason="a record before this one was changed or removed")
        if chain_hash(prev, r["record"]) != r["hash"]:
            return ChainReport(records=len(rows), ok=False, first_broken_seq=r["seq"],
                               reason="this record was changed after it was written")
        prev = r["hash"]
    return ChainReport(records=len(rows), ok=True)
