"""Durable experiment ledger. SQLite is the receipt store, not a mutable cache.

Every worker mutation is fenced by an expiring lease token. Recovery retries
only unfinished cases; a completed task and its receipt commit together.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import sqlite3
import time
import uuid


class Conflict(ValueError):
    pass


class CapacityError(OSError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


class Ledger:
    def __init__(self, path, *, min_free_bytes=512 * 1024 * 1024, max_store_bytes=1024*1024*1024, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self.min_free_bytes = min_free_bytes
        self.max_store_bytes = max_store_bytes
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._capacity()
        with self._connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS entities (
                    kind TEXT NOT NULL, id TEXT NOT NULL, digest TEXT NOT NULL,
                    body TEXT NOT NULL, created REAL NOT NULL,
                    PRIMARY KEY(kind,id));
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL,
                    checkpoint_id TEXT NOT NULL, state TEXT NOT NULL,
                    created REAL NOT NULL, updated REAL NOT NULL,
                    completion_digest TEXT, reason TEXT NOT NULL DEFAULT '');
                CREATE TABLE IF NOT EXISTS tasks (
                    run_id TEXT NOT NULL REFERENCES runs(id), case_id TEXT NOT NULL,
                    state TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
                    available REAL NOT NULL, lease TEXT, owner TEXT,
                    heartbeat REAL, lease_until REAL, reason TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(run_id,case_id));
                CREATE TABLE IF NOT EXISTS receipts (
                    run_id TEXT NOT NULL, case_id TEXT NOT NULL,
                    digest TEXT NOT NULL, body TEXT NOT NULL, created REAL NOT NULL,
                    PRIMARY KEY(run_id,case_id),
                    FOREIGN KEY(run_id,case_id) REFERENCES tasks(run_id,case_id));
                CREATE TABLE IF NOT EXISTS attempts (
                    seq INTEGER PRIMARY KEY, run_id TEXT NOT NULL, case_id TEXT NOT NULL,
                    attempt INTEGER NOT NULL, category TEXT NOT NULL,
                    created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY, run_id TEXT, event TEXT NOT NULL,
                    body TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS workers (
                    id TEXT PRIMARY KEY, pid INTEGER NOT NULL, heartbeat REAL NOT NULL);
                CREATE TRIGGER IF NOT EXISTS entities_no_update BEFORE UPDATE ON entities
                    BEGIN SELECT RAISE(ABORT,'immutable entity'); END;
                CREATE TRIGGER IF NOT EXISTS entities_no_delete BEFORE DELETE ON entities
                    BEGIN SELECT RAISE(ABORT,'immutable entity'); END;
                CREATE TRIGGER IF NOT EXISTS receipts_no_update BEFORE UPDATE ON receipts
                    BEGIN SELECT RAISE(ABORT,'immutable receipt'); END;
                CREATE TRIGGER IF NOT EXISTS receipts_no_delete BEFORE DELETE ON receipts
                    BEGIN SELECT RAISE(ABORT,'immutable receipt'); END;
                CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
                    BEGIN SELECT RAISE(ABORT,'append-only event'); END;
                CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
                    BEGIN SELECT RAISE(ABORT,'append-only event'); END;
                CREATE TRIGGER IF NOT EXISTS attempts_no_update BEFORE UPDATE ON attempts
                    BEGIN SELECT RAISE(ABORT,'append-only attempt'); END;
                CREATE TRIGGER IF NOT EXISTS attempts_no_delete BEFORE DELETE ON attempts
                    BEGIN SELECT RAISE(ABORT,'append-only attempt'); END;
            """)

    def _capacity(self):
        if shutil.disk_usage(self.path.parent).free < self.min_free_bytes:
            raise CapacityError("protected pause: controller disk reserve exhausted")
        if self._store_bytes() >= self.max_store_bytes:
            raise CapacityError("protected pause: experiment store quota exhausted")

    def _store_bytes(self):
        paths = (self.path, Path(str(self.path)+"-wal"), Path(str(self.path)+"-shm"))
        return sum(p.stat().st_size for p in paths if p.exists())

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @contextlib.contextmanager
    def transaction(self):
        self._capacity()
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _event(self, db, run_id, event, body=None):
        db.execute("INSERT INTO events(run_id,event,body,created) VALUES(?,?,?,?)",
                   (run_id, event, canonical(body or {}), self.clock()))

    def _known_dead(self, db, owner):
        row = db.execute("SELECT pid,heartbeat FROM workers WHERE id=?", (owner,)).fetchone()
        if row is None:
            return False  # external/unknown leases expire through normal recovery
        try:
            os.kill(row[0], 0)
        except ProcessLookupError:
            return True
        except (PermissionError, OSError, ValueError):
            return self.clock() - row[1] >= 30
        return self.clock() - row[1] >= 30

    def put(self, kind, entity_id, body):
        payload = canonical(body)
        sha = digest(body)
        with self.transaction() as db:
            prior = db.execute("SELECT digest FROM entities WHERE kind=? AND id=?", (kind, entity_id)).fetchone()
            if prior and prior[0] != sha:
                raise Conflict("immutable identity already registered with another digest")
            db.execute("INSERT OR IGNORE INTO entities VALUES(?,?,?,?,?)", (kind, entity_id, sha, payload, self.clock()))
        return sha

    def get(self, kind, entity_id):
        with self._connect() as db:
            row = db.execute("SELECT body,digest FROM entities WHERE kind=? AND id=?", (kind, entity_id)).fetchone()
        if row is None:
            raise KeyError(f"unknown {kind}: {entity_id}")
        body = json.loads(row[0])
        if digest(body) != row[1]:
            raise Conflict("entity integrity check failed")
        return body

    def list(self, kind):
        with self._connect() as db:
            return [json.loads(r[0]) for r in db.execute("SELECT body FROM entities WHERE kind=? ORDER BY created,id", (kind,))]

    def create_run(self, run_id, campaign_id, checkpoint_id, case_ids):
        if not case_ids or len(case_ids) != len(set(case_ids)):
            raise ValueError("nonempty unique case_ids required")
        now = self.clock()
        with self.transaction() as db:
            prior = db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if prior:
                cases = {r[0] for r in db.execute("SELECT case_id FROM tasks WHERE run_id=?", (run_id,))}
                if prior["campaign_id"] == campaign_id and prior["checkpoint_id"] == checkpoint_id and cases == set(case_ids):
                    return self.run(run_id)
                raise Conflict("run id reused with different inputs")
            db.execute("INSERT INTO runs(id,campaign_id,checkpoint_id,state,created,updated) VALUES(?,?,?,'QUEUED',?,?)",
                       (run_id, campaign_id, checkpoint_id, now, now))
            db.executemany("INSERT INTO tasks(run_id,case_id,state,available) VALUES(?,?,'QUEUED',?)",
                           [(run_id, c, now) for c in case_ids])
            self._event(db, run_id, "QUEUED", {"case_ids": case_ids, "checkpoint_id": checkpoint_id})
        return self.run(run_id)

    def _recover(self, db, max_attempts=3):
        now = self.clock()
        rows = [row for row in db.execute("SELECT * FROM tasks WHERE state='RUNNING'").fetchall()
                if row["lease_until"] <= now or self._known_dead(db, row["owner"])]
        for row in rows:
            state = "BLOCKED" if row["attempt"] >= max_attempts else "QUEUED"
            db.execute("UPDATE tasks SET state=?,lease=NULL,owner=NULL,lease_until=NULL,reason='LEASE_EXPIRED',available=? WHERE run_id=? AND case_id=?",
                       (state, now, row["run_id"], row["case_id"]))
            db.execute("INSERT INTO attempts(run_id,case_id,attempt,category,created) VALUES(?,?,?,'LEASE_EXPIRED',?)",
                       (row["run_id"], row["case_id"], row["attempt"], now))
            self._event(db, row["run_id"], "LEASE_EXPIRED", {"case_id": row["case_id"]})
            self._refresh(db, row["run_id"])

    def recover(self):
        with self.transaction() as db:
            self._recover(db)

    def claim(self, owner, *, lease_seconds=120, max_attempts=3, operations=False):
        now = self.clock()
        with self.transaction() as db:
            self._recover(db, max_attempts)
            now = self.clock()  # Recovery makes tasks available at its own later timestamp.
            row = db.execute("""SELECT t.* FROM tasks t JOIN runs r ON r.id=t.run_id
                WHERE t.state='QUEUED' AND t.available<=? AND t.attempt<?
                AND r.state IN ('QUEUED','RUNNING')
                AND (r.checkpoint_id='LEGION_OPERATION_V1')=?
                ORDER BY r.created,t.case_id LIMIT 1""", (now, max_attempts, int(operations))).fetchone()
            if not row:
                return None
            token = uuid.uuid4().hex
            db.execute("UPDATE tasks SET state='RUNNING',attempt=attempt+1,lease=?,owner=?,heartbeat=?,lease_until=? WHERE run_id=? AND case_id=?",
                       (token, owner, now, now + lease_seconds, row["run_id"], row["case_id"]))
            db.execute("UPDATE runs SET state='RUNNING',updated=? WHERE id=?", (now, row["run_id"]))
            self._event(db, row["run_id"], "CLAIMED", {"case_id": row["case_id"], "attempt": row["attempt"] + 1})
            return dict(row) | {"lease": token, "attempt": row["attempt"] + 1, "owner": owner}

    def _fence(self, db, task):
        row = db.execute("SELECT t.*,r.state AS run_state FROM tasks t JOIN runs r ON r.id=t.run_id WHERE run_id=? AND case_id=?",
                         (task["run_id"], task["case_id"])).fetchone()
        if not row or row["state"] != "RUNNING" or row["run_state"] != "RUNNING" or row["lease"] != task["lease"] or row["lease_until"] <= self.clock():
            raise Conflict("stale, expired, or revoked worker lease")
        return row

    def finish_operation(self, task, receipt):
        """Operational receipts share the existing lease/receipt authority.

        They cannot be accepted as model evaluation receipts, checkpoints, or
        curriculum truth. Native/model grading still uses finish().
        """
        from services.lab_orchestrator.contracts import validate_receipt
        validate_receipt(receipt, task)
        body, sha = canonical(receipt), digest(receipt)
        with self.transaction() as db:
            self._fence(db, task)
            run = db.execute('SELECT checkpoint_id FROM runs WHERE id=?', (task['run_id'],)).fetchone()
            if run[0] != 'LEGION_OPERATION_V1':
                raise Conflict('operational receipt requires an operational run')
            spec = db.execute("SELECT body,digest FROM entities WHERE kind='lab_operation' AND id=?",
                              (task['run_id'],)).fetchone()
            if not spec or digest(json.loads(spec[0])) != spec[1]:
                raise Conflict('operational request identity is missing or corrupt')
            frozen = json.loads(spec[0])
            if any(receipt.get(k) != frozen[k] for k in ('operation','arguments','actor','registry_sha256')):
                raise Conflict('operational receipt differs from its immutable request')
            db.execute('INSERT INTO receipts VALUES(?,?,?,?,?)',
                       (task['run_id'], task['case_id'], sha, body, self.clock()))
            db.execute("UPDATE tasks SET state='COMPLETED',lease=NULL,owner=NULL,lease_until=NULL WHERE run_id=? AND case_id=?",
                       (task['run_id'], task['case_id']))
            self._event(db, task['run_id'], 'OPERATION_RECEIPT', {'digest': sha, 'outcome': receipt['outcome']})
            self._refresh(db, task['run_id'])
        return sha

    def heartbeat(self, task, *, lease_seconds=120):
        with self.transaction() as db:
            self._fence(db, task)
            db.execute("UPDATE tasks SET heartbeat=?,lease_until=? WHERE run_id=? AND case_id=?",
                       (self.clock(), self.clock() + lease_seconds, task["run_id"], task["case_id"]))

    def finish(self, task, receipt):
        """Commit final evidence and completion state in one transaction."""
        from .contracts import Receipt, Scenario
        receipt = Receipt.from_dict(receipt).to_dict()
        body = canonical(receipt)
        sha = digest(receipt)
        if receipt.get("case_id") != task["case_id"]:
            raise Conflict("receipt case identity mismatch")
        with self.transaction() as db:
            self._fence(db, task)
            run = db.execute("SELECT checkpoint_id FROM runs WHERE id=?", (task["run_id"],)).fetchone()
            if receipt.get("checkpoint_id") != run[0]:
                raise Conflict("receipt checkpoint identity mismatch")
            scenario_row = db.execute("SELECT body FROM entities WHERE kind='scenario' AND id=?", (task["case_id"],)).fetchone()
            if scenario_row:
                case = Scenario.from_dict(json.loads(scenario_row[0]))
                identities = {"scenario_digest": case.digest, "benchmark_digest": case.benchmark_digest,
                              "fixture_digest": case.fixture_digest, "oracle_digest": case.oracle_digest, "use_class": case.use_class}
                if any(receipt.get(key) != value for key, value in identities.items()):
                    raise Conflict("receipt evidence differs from frozen scenario")
            checkpoint_row = db.execute("SELECT body FROM entities WHERE kind='checkpoint' AND id=?", (run[0],)).fetchone()
            if checkpoint_row and receipt["inference_digest"] != json.loads(checkpoint_row[0])["inference_digest"]:
                raise Conflict("receipt inference differs from frozen checkpoint")
            db.execute("INSERT INTO receipts VALUES(?,?,?,?,?)", (task["run_id"], task["case_id"], sha, body, self.clock()))
            db.execute("UPDATE tasks SET state='COMPLETED',lease=NULL,owner=NULL,lease_until=NULL WHERE run_id=? AND case_id=?", (task["run_id"], task["case_id"]))
            self._event(db, task["run_id"], "RECEIPT_COMMITTED", {"case_id": task["case_id"], "digest": sha})
            self._refresh(db, task["run_id"])
        return sha

    def retry(self, task, category, *, max_attempts=3, delay=1):
        with self.transaction() as db:
            row = self._fence(db, task)
            state = "BLOCKED" if row["attempt"] >= max_attempts else "QUEUED"
            available = self.clock() + min(60, delay * 2 ** (row["attempt"] - 1)) * random.uniform(.8, 1.2)
            db.execute("UPDATE tasks SET state=?,available=?,lease=NULL,owner=NULL,lease_until=NULL,reason=? WHERE run_id=? AND case_id=?",
                       (state, available, category, task["run_id"], task["case_id"]))
            db.execute("INSERT INTO attempts(run_id,case_id,attempt,category,created) VALUES(?,?,?,?,?)",
                       (task["run_id"], task["case_id"], row["attempt"], category, self.clock()))
            self._event(db, task["run_id"], state, {"case_id": task["case_id"], "category": category})
            self._refresh(db, task["run_id"])

    def _refresh(self, db, run_id):
        run = db.execute("SELECT state FROM runs WHERE id=?", (run_id,)).fetchone()
        if run[0] in ("PAUSED", "CANCELLED"):
            return
        counts = dict(db.execute("SELECT state,count(*) FROM tasks WHERE run_id=? GROUP BY state", (run_id,)))
        completion = None
        if counts.get("COMPLETED", 0) == sum(counts.values()):
            hashes = list(db.execute("SELECT case_id,digest FROM receipts WHERE run_id=? ORDER BY case_id", (run_id,)))
            if len(hashes) != counts["COMPLETED"]:
                raise Conflict("cannot complete without every immutable receipt")
            completion = digest([list(r) for r in hashes])
            state = "COMPLETED"
        elif counts.get("RUNNING"):
            state = "RUNNING"
        elif counts.get("QUEUED"):
            state = "QUEUED"
        else:
            state = "BLOCKED"
        db.execute("UPDATE runs SET state=?,updated=?,completion_digest=? WHERE id=?", (state, self.clock(), completion, run_id))

    def action(self, run_id, action):
        if action not in ("pause", "resume", "cancel"):
            raise ValueError("unsupported run action")
        with self.transaction() as db:
            row = db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if not row:
                raise KeyError(run_id)
            if row["state"] in ("COMPLETED", "CANCELLED"):
                raise Conflict("terminal run cannot be changed")
            if action == "resume" and row["state"] not in ("BLOCKED", "PAUSED"):
                raise Conflict("only paused or blocked runs can resume")
            state = {"pause": "PAUSED", "resume": "QUEUED", "cancel": "CANCELLED"}[action]
            # Fence outstanding inference immediately; resume never resets retry history.
            db.execute("UPDATE tasks SET state='QUEUED',lease=NULL,owner=NULL,lease_until=NULL,available=? WHERE run_id=? AND state='RUNNING'", (self.clock(), run_id))
            if action == "resume":
                db.execute("UPDATE tasks SET state='QUEUED',available=? WHERE run_id=? AND state='BLOCKED' AND attempt<3", (self.clock(), run_id))
            db.execute("UPDATE runs SET state=?,updated=? WHERE id=?", (state, self.clock(), run_id))
            self._event(db, run_id, state)
            if action == "resume":
                self._refresh(db, run_id)
        return self.run(run_id)

    def run(self, run_id):
        with self._connect() as db:
            row = db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if row is None:
                raise KeyError(run_id)
            result = dict(row)
            result["tasks"] = [dict(r) for r in db.execute("SELECT case_id,state,attempt,reason,heartbeat,lease_until,owner FROM tasks WHERE run_id=? ORDER BY case_id", (run_id,))]
            for task in result["tasks"]:
                task["owner_dead"] = self._known_dead(db, task["owner"]) if task["state"] == "RUNNING" else False
        # Liveness projection never reports an expired RUNNING lease as live.
        for task in result["tasks"]:
            if task["state"] == "RUNNING" and (task["lease_until"] <= self.clock() or task["owner_dead"]):
                task["state"] = "RECOVERY_REQUIRED"
        if result["state"] == "RUNNING" and not any(t["state"] == "RUNNING" for t in result["tasks"]):
            result["state"] = "RECOVERY_REQUIRED"
        return result

    def runs(self, *, campaign_id=None, operations=False):
        with self._connect() as db:
            if campaign_id is not None:
                ids = [r[0] for r in db.execute("SELECT id FROM runs WHERE campaign_id=? AND (checkpoint_id='LEGION_OPERATION_V1')=? ORDER BY created DESC", (campaign_id,int(operations)))]
            else:
                ids = [r[0] for r in db.execute("SELECT id FROM runs WHERE (checkpoint_id='LEGION_OPERATION_V1')=? ORDER BY created DESC LIMIT 500",(int(operations),))]
        return [self.run(r) for r in ids]

    def receipts(self, run_id, *, limit=None, offset=0, metadata_only=False):
        result = []
        with self._connect() as db:
            query = "SELECT body,digest FROM receipts WHERE run_id=? ORDER BY case_id"
            params = [run_id]
            if limit is not None:
                query += " LIMIT ? OFFSET ?"
                params.extend((int(limit), int(offset)))
            for row in db.execute(query, params):
                body = json.loads(row[0])
                if digest(body) != row[1]:
                    raise Conflict("receipt integrity check failed")
                if metadata_only:
                    body["details"] = {}
                result.append(body)
        return result

    def receipt_count(self, run_id):
        with self._connect() as db:
            return db.execute("SELECT count(*) FROM receipts WHERE run_id=?", (run_id,)).fetchone()[0]

    def attempts(self, run_id):
        with self._connect() as db:
            return [dict(r) for r in db.execute("SELECT * FROM attempts WHERE run_id=? ORDER BY seq", (run_id,))]

    def worker_heartbeat(self, worker_id):
        with self.transaction() as db:
            db.execute("INSERT INTO workers VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET pid=excluded.pid,heartbeat=excluded.heartbeat",
                       (worker_id, os.getpid(), self.clock()))

    def health(self):
        with self._connect() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM workers")]
        for row in rows:
            try:
                os.kill(row["pid"], 0)
                alive = True
            except (OSError, ValueError):
                alive = False
            row["alive"] = alive and self.clock() - row["heartbeat"] < 30
        free = shutil.disk_usage(self.path.parent).free
        used = self._store_bytes()
        ready = free >= self.min_free_bytes and used < self.max_store_bytes
        return {"status": "ok" if ready else "protected_pause", "storage": "sqlite/WAL", "workers": rows,
                "worker_running": any(r["alive"] for r in rows),
                "accepting_work": ready, "used_bytes": used, "max_store_bytes": self.max_store_bytes,
                "free_bytes": free,
                "min_free_bytes": self.min_free_bytes}
