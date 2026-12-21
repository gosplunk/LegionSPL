"""Durable, bounded Synthetic Data job ledger.

Only the dedicated worker advances a job through generation and ingestion.
HTTP handlers may enqueue and request control, but never mark a live run
successful. The SQLite transaction is the concurrency boundary across the
web and worker containers.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .upstream.legionlab.canonical import canonical, digest

JOB_ID = re.compile(r"sdj_[0-9a-f]{32}\Z")
ENV_ID = re.compile(r"(?:factory2|profile1)_[0-9a-f]{24}\Z")
INDEX = re.compile(r"legionbench_[a-z][a-z0-9_]{0,47}\Z")
CONNECTION = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
ACTIVE = {"PREPARING", "INGESTING", "VALIDATING", "PAUSED"}
TERMINAL = {"COMPLETE", "FAILED", "CANCELLED", "NEEDS_RECONCILIATION"}
STATE_LIMIT_BYTES = 512 * 1024 * 1024
MIN_FREE_BYTES = 3 * 1024 * 1024 * 1024
MAX_ATTEMPTS = 2
LEASE_SECONDS = 30


class JobError(ValueError):
    pass


def _root(state: str | Path) -> Path:
    root = Path(state)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink():
        raise JobError("Synthetic state directory cannot be a symlink")
    return root


@contextmanager
def _db(state: str | Path):
    root = _root(state)
    conn = sqlite3.connect(root / "jobs.sqlite3", timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS jobs (
      id TEXT PRIMARY KEY, environment_id TEXT NOT NULL, actor TEXT NOT NULL,
      connection_id TEXT NOT NULL, index_name TEXT NOT NULL,
      state TEXT NOT NULL, stage TEXT NOT NULL, control TEXT NOT NULL,
      created_at REAL NOT NULL, updated_at REAL NOT NULL,
      started_at REAL, finished_at REAL, anchor INTEGER,
      realization_id TEXT, manifest_hash TEXT, receipt_hash TEXT,
      events_total INTEGER NOT NULL DEFAULT 0,
      events_acked INTEGER NOT NULL DEFAULT 0,
      raw_bytes INTEGER NOT NULL DEFAULT 0,
      wire_bytes_acked INTEGER NOT NULL DEFAULT 0,
      attempt INTEGER NOT NULL, parent_id TEXT,
      owner TEXT, lease_until REAL, error_code TEXT,
      qualification_status TEXT NOT NULL DEFAULT 'NOT_RUN'
    );
    CREATE INDEX IF NOT EXISTS jobs_state_created ON jobs(state,created_at);
    CREATE TABLE IF NOT EXISTS batches (
      job_id TEXT NOT NULL, sequence INTEGER NOT NULL, payload_hash TEXT NOT NULL,
      event_count INTEGER NOT NULL, wire_bytes INTEGER NOT NULL,
      state TEXT NOT NULL, ack_id TEXT,
      PRIMARY KEY(job_id,sequence)
    );
    CREATE TABLE IF NOT EXISTS worker (
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), worker_id TEXT NOT NULL,
      pid INTEGER NOT NULL, at REAL NOT NULL, state TEXT NOT NULL, job_id TEXT
    );
    CREATE TABLE IF NOT EXISTS actions (
      id INTEGER PRIMARY KEY, at REAL NOT NULL, actor TEXT NOT NULL,
      job_id TEXT NOT NULL, action TEXT NOT NULL
    );
    """)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _public(row: sqlite3.Row) -> dict:
    return {key: row[key] for key in row.keys() if key not in {"owner", "lease_until"}}


def _get(conn: sqlite3.Connection, job_id: str) -> sqlite3.Row:
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise JobError("Invalid job ID")
    row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if row is None:
        raise JobError("Unknown job")
    return row


def storage_bytes(state: str | Path) -> int:
    root = _root(state)
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file() and not p.is_symlink())


def resource_gate(state: str | Path, *, free_override: int | None = None) -> dict:
    root = _root(state)
    stat = os.statvfs(root)
    free = stat.f_bavail * stat.f_frsize if free_override is None else free_override
    used = storage_bytes(root)
    if free < MIN_FREE_BYTES:
        raise JobError("DISK_PRESSURE: at least 3 GiB free is required")
    if used >= STATE_LIMIT_BYTES:
        raise JobError("STATE_QUOTA: Synthetic Data state exceeds 512 MiB")
    return {"free_bytes": free, "state_bytes": used, "state_limit_bytes": STATE_LIMIT_BYTES}


def enqueue(state: str | Path, environment_id: str, actor: str, connection_id: str,
            index_name: str, *, parent_id: str | None = None) -> dict:
    if not isinstance(environment_id, str) or not ENV_ID.fullmatch(environment_id):
        raise JobError("Invalid environment ID")
    if not isinstance(actor, str) or not 1 <= len(actor) <= 128 or any(ord(c) < 32 for c in actor):
        raise JobError("An attributable administrator is required")
    if not isinstance(connection_id, str) or not CONNECTION.fullmatch(connection_id):
        raise JobError("Invalid connection ID")
    if not isinstance(index_name, str) or not INDEX.fullmatch(index_name):
        raise JobError("Only an explicit dedicated laboratory index is allowed")
    resource_gate(state)
    now = time.time()
    with _db(state) as conn:
        conn.execute("BEGIN IMMEDIATE")
        attempt = 1
        if parent_id:
            parent = _get(conn, parent_id)
            if parent["state"] not in {"FAILED", "INTERRUPTED", "CANCELLED"}:
                raise JobError("Only a safe terminal run can be retried")
            if parent["attempt"] >= MAX_ATTEMPTS:
                raise JobError("Retry limit reached")
            if (parent["environment_id"], parent["connection_id"], parent["index_name"]) != (
                environment_id, connection_id, index_name):
                raise JobError("Retry cannot change environment or destination")
            if conn.execute("SELECT 1 FROM batches WHERE job_id=? AND state IN ('SENDING','ACK_PENDING','AMBIGUOUS') LIMIT 1", (parent_id,)).fetchone():
                raise JobError("Ambiguous delivery requires manual reconciliation")
            if conn.execute("SELECT 1 FROM batches WHERE job_id=? AND state='ACKED' LIMIT 1", (parent_id,)).fetchone():
                raise JobError("An indexed run cannot be retried into a second realization")
            attempt = parent["attempt"] + 1
        job_id = "sdj_" + uuid.uuid4().hex
        conn.execute("""INSERT INTO jobs(id,environment_id,actor,connection_id,index_name,
          state,stage,control,created_at,updated_at,attempt,parent_id)
          VALUES(?,?,?,?,?,'QUEUED','QUEUED','NONE',?,?,?,?)""",
          (job_id, environment_id, actor, connection_id, index_name, now, now, attempt, parent_id))
        conn.execute("INSERT INTO actions(at,actor,job_id,action) VALUES(?,?,?,'ENQUEUE')", (now, actor, job_id))
        return _public(_get(conn, job_id))


def list_jobs(state: str | Path, limit: int = 25) -> dict:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise JobError("Invalid job page bound")
    with _db(state) as conn:
        rows = conn.execute("SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        total = conn.execute("SELECT count(*) FROM jobs").fetchone()[0]
    return {"jobs": [_public(row) for row in rows], "total": total}


def aggregate(state: str | Path) -> dict:
    """All-time counters from the durable ledger, including partial delivery."""
    with _db(state) as conn:
        row = conn.execute("""SELECT count(*) AS jobs_total,
          coalesce(sum(events_acked),0) AS events_acknowledged,
          coalesce(sum(CASE WHEN state='COMPLETE' AND receipt_hash IS NOT NULL AND qualification_status IN
            ('ADMITTED','READY') THEN events_acked ELSE 0 END),0) AS events_validated,
          coalesce(sum(CASE WHEN state='COMPLETE' AND receipt_hash IS NOT NULL AND qualification_status IN
            ('ADMITTED','READY') THEN 1 ELSE 0 END),0) AS qualified_runs,
          coalesce(sum(CASE WHEN state='COMPLETE' AND receipt_hash IS NOT NULL AND qualification_status='REJECTED'
            THEN 1 ELSE 0 END),0) AS rejected_runs
          FROM jobs""").fetchone()
        live = conn.execute("""SELECT count(*) FROM jobs WHERE state IN
          ('PREPARING','INGESTING','VALIDATING','PAUSED') AND lease_until>?""",
          (time.time(),)).fetchone()[0]
    return {**dict(row), "active_runs": live}


def job_detail(state: str | Path, job_id: str) -> dict:
    with _db(state) as conn:
        job = _public(_get(conn, job_id))
        batches = [dict(r) for r in conn.execute(
            "SELECT sequence,event_count,wire_bytes,state,ack_id FROM batches WHERE job_id=? ORDER BY sequence", (job_id,))]
    root = _root(state)
    receipt_path = root / "jobs" / "receipts" / (job_id + ".json")
    receipt = None
    if receipt_path.exists():
        receipt = json.loads(receipt_path.read_text())
        actual_hash = digest(receipt)
        if job.get("receipt_hash") and actual_hash != job["receipt_hash"]:
            raise JobError("Immutable receipt integrity mismatch")
        if not job.get("receipt_hash"):
            if receipt.get("job_id") != job_id or job["state"] not in TERMINAL:
                raise JobError("Unbound completion receipt")
            _update(state, job_id, receipt_hash=actual_hash)
            job["receipt_hash"] = actual_hash
    return {**job, "batches": batches, "receipt": receipt}


def control(state: str | Path, job_id: str, action: str, actor: str) -> dict:
    if action not in {"PAUSE", "RESUME", "CANCEL", "RETRY"}:
        raise JobError("Unknown job action")
    if not isinstance(actor, str) or not actor:
        raise JobError("An attributable administrator is required")
    queued_cancel = False
    with _db(state) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = _get(conn, job_id)
        if action == "RETRY":
            values = (row["environment_id"], row["connection_id"], row["index_name"])
        else:
            now = time.time()
            if action == "PAUSE":
                if row["state"] not in ACTIVE - {"PAUSED"}:
                    raise JobError("Only an active run can be paused")
                conn.execute("UPDATE jobs SET control='PAUSE',updated_at=? WHERE id=?", (now, job_id))
            elif action == "RESUME":
                if row["state"] != "PAUSED":
                    raise JobError("Only a paused run can resume")
                if row["stage"] not in {"PREPARING", "INGESTING", "VALIDATING"}:
                    raise JobError("Paused run has no safe resume stage")
                conn.execute("UPDATE jobs SET control='NONE',state=stage,updated_at=? WHERE id=?", (now, job_id))
            else:
                if row["state"] in TERMINAL:
                    raise JobError("Run is already terminal")
                if row["state"] == "QUEUED":
                    conn.execute("UPDATE jobs SET state='CANCELLED',stage='CANCELLED',control='CANCEL',finished_at=?,updated_at=? WHERE id=?", (now, now, job_id))
                    queued_cancel = True
                else:
                    conn.execute("UPDATE jobs SET control='CANCEL',updated_at=? WHERE id=?", (now, job_id))
            conn.execute("INSERT INTO actions(at,actor,job_id,action) VALUES(?,?,?,?)", (now, actor, job_id, action))
            result = _public(_get(conn, job_id))
    if action == "RETRY":
        return enqueue(state, values[0], actor, values[1], values[2], parent_id=job_id)
    if queued_cancel:
        receipt = {"schema_version": "legionspl.synthetic-job-receipt/1", "job_id": job_id,
                   "environment_id": result["environment_id"], "connection_id": result["connection_id"],
                   "index_name": result["index_name"], "actor": result["actor"],
                   "status": "CANCELLED", "stage": "CANCELLED", "realization_id": None,
                   "manifest_hash": None, "events_total": 0, "events_acknowledged": 0,
                   "wire_bytes_acknowledged": 0, "qualification": {"status": "NOT_RUN"},
                   "error_code": "CANCELLED_BY_ADMIN", "finished_at": result["finished_at"]}
        _receipt(state, job_id, receipt)
        return job_detail(state, job_id)
    return result


def worker_status(state: str | Path) -> dict:
    with _db(state) as conn:
        row = conn.execute("SELECT * FROM worker WHERE singleton=1").fetchone()
        active = conn.execute("""SELECT count(*) FROM jobs WHERE state IN
          ('PREPARING','INGESTING','VALIDATING','PAUSED') AND lease_until>?""",
          (time.time(),)).fetchone()[0]
    now = time.time()
    live = bool(row and now - row["at"] < LEASE_SECONDS)
    return {"alive": live, "worker_id": row["worker_id"] if live else None,
            "heartbeat_age_seconds": round(now - row["at"], 2) if row else None,
            "state": row["state"] if live else "OFFLINE",
            "job_id": row["job_id"] if live else None,
            "active_runs": active if live else 0}


def _heartbeat(state: str | Path, worker_id: str, worker_state: str, job_id: str | None = None) -> None:
    now = time.time()
    with _db(state) as conn:
        conn.execute("""INSERT INTO worker(singleton,worker_id,pid,at,state,job_id)
          VALUES(1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET
          worker_id=excluded.worker_id,pid=excluded.pid,at=excluded.at,
          state=excluded.state,job_id=excluded.job_id
          WHERE worker.worker_id=excluded.worker_id OR worker.job_id IS NULL
            OR worker.at<?""",
          (worker_id, os.getpid(), now, worker_state, job_id, now - LEASE_SECONDS))
        if job_id:
            conn.execute("UPDATE jobs SET lease_until=?,updated_at=? WHERE id=? AND owner=?",
                         (now + LEASE_SECONDS, now, job_id, worker_id))


def recover(state: str | Path) -> dict:
    """Requeue only when no delivery could have become ambiguous."""
    now = time.time()
    recovered, uncertain = [], []
    with _db(state) as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("""SELECT * FROM jobs WHERE state IN
          ('PREPARING','INGESTING','VALIDATING','PAUSED')
          AND (lease_until IS NULL OR lease_until<?)""", (now,)).fetchall()
        for row in rows:
            ambiguous = conn.execute("""SELECT 1 FROM batches WHERE job_id=?
              AND state IN ('SENDING','ACK_PENDING','AMBIGUOUS') LIMIT 1""", (row["id"],)).fetchone()
            new_state = "NEEDS_RECONCILIATION" if ambiguous else "QUEUED"
            conn.execute("""UPDATE jobs SET state=?,stage=?,control='NONE',
              owner=NULL,lease_until=NULL,updated_at=?,finished_at=CASE WHEN ?='NEEDS_RECONCILIATION' THEN ? ELSE NULL END,
              error_code=CASE WHEN ?='NEEDS_RECONCILIATION' THEN 'AMBIGUOUS_DELIVERY' ELSE 'WORKER_RESTART' END
              WHERE id=?""", (new_state, new_state, now, new_state, now, new_state, row["id"]))
            (uncertain if ambiguous else recovered).append(row["id"])
    # A process may have stopped between the terminal DB transition and the
    # atomic receipt write. A missing native receipt can never count as an
    # admission, even if the last DB state said COMPLETE.
    with _db(state) as conn:
        terminal = conn.execute("SELECT * FROM jobs WHERE state IN ('COMPLETE','FAILED','CANCELLED','NEEDS_RECONCILIATION') AND receipt_hash IS NULL").fetchall()
    for row in terminal:
        job_id = row["id"]
        path = _root(state) / "jobs" / "receipts" / (job_id + ".json")
        if path.exists():
            job_detail(state, job_id)  # Binds an already durable receipt hash.
            continue
        if row["state"] == "COMPLETE":
            _update(state, job_id, state="NEEDS_RECONCILIATION", stage="NEEDS_RECONCILIATION",
                    error_code="QUALIFICATION_RECEIPT_MISSING")
        current = job_detail(state, job_id)
        receipt = {"schema_version": "legionspl.synthetic-job-receipt/1", "job_id": job_id,
                   "environment_id": current["environment_id"], "connection_id": current["connection_id"],
                   "index_name": current["index_name"], "actor": current["actor"],
                   "status": current["state"], "stage": current["stage"],
                   "realization_id": current["realization_id"], "manifest_hash": current["manifest_hash"],
                   "events_total": current["events_total"], "events_acknowledged": current["events_acked"],
                   "wire_bytes_acknowledged": current["wire_bytes_acked"],
                   "qualification": {"status": "NOT_RUN_OR_RECEIPT_MISSING"},
                   "error_code": current["error_code"] or "INTERRUPTED_BEFORE_RECEIPT",
                   "finished_at": current["finished_at"]}
        _receipt(state, job_id, receipt)
    return {"requeued": recovered, "needs_reconciliation": uncertain}


def _claim(state: str | Path, worker_id: str) -> dict | None:
    now = time.time()
    with _db(state) as conn:
        conn.execute("BEGIN IMMEDIATE")
        busy = conn.execute("SELECT 1 FROM jobs WHERE state IN ('PREPARING','INGESTING','VALIDATING','PAUSED') AND lease_until>? LIMIT 1", (now,)).fetchone()
        if busy:
            return None
        row = conn.execute("SELECT * FROM jobs WHERE state='QUEUED' ORDER BY created_at LIMIT 1").fetchone()
        if not row:
            return None
        conn.execute("""UPDATE jobs SET state='PREPARING',stage='PREPARING',owner=?,
          lease_until=?,started_at=coalesce(started_at,?),updated_at=? WHERE id=? AND state='QUEUED'""",
          (worker_id, now + LEASE_SECONDS, now, now, row["id"]))
        return _public(_get(conn, row["id"]))


def _update(state_root: str | Path, job_id: str, **values) -> dict:
    allowed = {"state", "stage", "control", "anchor", "realization_id", "manifest_hash",
               "events_total", "events_acked", "raw_bytes", "wire_bytes_acked",
               "finished_at", "error_code", "qualification_status", "receipt_hash"}
    if not values or set(values) - allowed:
        raise JobError("Invalid job transition fields")
    with _db(state_root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        _get(conn, job_id)
        values["updated_at"] = time.time()
        keys = list(values)
        conn.execute("UPDATE jobs SET " + ",".join(k + "=?" for k in keys) + " WHERE id=?",
                     [values[k] for k in keys] + [job_id])
        return _public(_get(conn, job_id))


def _batch(state: str | Path, job_id: str, sequence: int, payload_hash: str,
           event_count: int, wire_bytes: int) -> str:
    with _db(state) as conn:
        conn.execute("BEGIN IMMEDIATE")
        prior = conn.execute("SELECT * FROM batches WHERE job_id=? AND sequence=?", (job_id, sequence)).fetchone()
        if prior:
            if (prior["payload_hash"], prior["event_count"], prior["wire_bytes"]) != (payload_hash, event_count, wire_bytes):
                raise JobError("Batch identity mismatch after recovery")
            if prior["state"] == "ACKED":
                return "ACKED"
            raise JobError("Ambiguous prior batch requires manual reconciliation")
        conn.execute("""INSERT INTO batches(job_id,sequence,payload_hash,event_count,wire_bytes,state)
          VALUES(?,?,?,?,?,'SENDING')""", (job_id, sequence, payload_hash, event_count, wire_bytes))
        return "NEW"


def _ack(state: str | Path, job_id: str, sequence: int, ack_id: str) -> None:
    with _db(state) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM batches WHERE job_id=? AND sequence=?", (job_id, sequence)).fetchone()
        if not row or row["state"] != "SENDING":
            raise JobError("Unreserved batch acknowledgement")
        conn.execute("UPDATE batches SET state='ACKED',ack_id=? WHERE job_id=? AND sequence=?",
                     (str(ack_id)[:128], job_id, sequence))
        conn.execute("""UPDATE jobs SET events_acked=events_acked+?,
          wire_bytes_acked=wire_bytes_acked+?,updated_at=? WHERE id=?""",
          (row["event_count"], row["wire_bytes"], time.time(), job_id))


def _ambiguous(state: str | Path, job_id: str, sequence: int) -> None:
    with _db(state) as conn:
        conn.execute("UPDATE batches SET state='AMBIGUOUS' WHERE job_id=? AND sequence=? AND state='SENDING'",
                     (job_id, sequence))


def _receipt(state: str | Path, job_id: str, receipt: dict) -> str:
    root = _root(state)
    path = root / "jobs" / "receipts" / (job_id + ".json")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Link a fsynced temporary file into place. A competing recovery writer
    # cannot replace an already-published receipt.
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".receipt-", dir=path.parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical(receipt) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except FileExistsError:
            if json.loads(path.read_text()) != receipt:
                raise JobError("Immutable completion receipt conflict")
    finally:
        if temporary is not None and os.path.exists(temporary):
            os.unlink(temporary)
    value = digest(receipt)
    _update(state, job_id, receipt_hash=value)
    return value
