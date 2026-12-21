"""Durable run/object/batch/receipt ledger with atomic quotas and interruption states."""
import contextlib
import json
import sqlite3
import time
import os
import re
from pathlib import Path
from .canonical import canonical
from .models import GateError
from .safety import namespace


class Ledger:
    def __init__(self, root: Path):
        root.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.root=root.resolve()
        self.db=sqlite3.connect(root/'ledger.sqlite3',timeout=10,isolation_level=None)
        os.chmod(root/'ledger.sqlite3',0o600)
        self.db.row_factory=sqlite3.Row
        self.db.executescript('''
          PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
          CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, created REAL, expires REAL, state TEXT, events INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, stopped INTEGER DEFAULT 0);
          CREATE TABLE IF NOT EXISTS objects(id INTEGER PRIMARY KEY, run TEXT REFERENCES runs(id), kind TEXT, name TEXT, proof TEXT, retired INTEGER DEFAULT 0, UNIQUE(kind,name));
          CREATE TABLE IF NOT EXISTS batches(key TEXT PRIMARY KEY, run TEXT REFERENCES runs(id), state TEXT, ack TEXT, events INTEGER, bytes INTEGER);
          CREATE TABLE IF NOT EXISTS receipts(id INTEGER PRIMARY KEY, run TEXT, kind TEXT, body TEXT, created REAL);
          CREATE TABLE IF NOT EXISTS seeds(seed TEXT PRIMARY KEY, pool TEXT, scenario TEXT);
          CREATE TABLE IF NOT EXISTS rate_limits(name TEXT PRIMARY KEY,next_at REAL);
          CREATE TABLE IF NOT EXISTS locks(name TEXT PRIMARY KEY, owner TEXT, expires REAL);
        ''')

    @contextlib.contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:yield;self.db.execute('COMMIT')
        except BaseException:self.db.execute('ROLLBACK');raise

    def create_run(self, run: str, ttl: int, max_active: int=1, now: float|None=None):
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}',run):raise GateError('Unsafe run identifier')
        now=time.time() if now is None else now
        if not 60<=ttl<=604800:raise GateError('Invalid run TTL')
        with self.transaction():
            active=self.db.execute("SELECT count(*) FROM runs WHERE stopped=0 AND state NOT IN ('CLEANED','CANCELLED','COMPLETE')").fetchone()[0]
            if active>=max_active:raise GateError('Active-run quota exceeded; expiry does not prove cleanup')
            self.db.execute('INSERT INTO runs(id,created,expires,state) VALUES(?,?,?,?)',(run,now,now+ttl,'PREPARED'))

    def run(self, run: str) -> dict:
        row=self.db.execute('SELECT * FROM runs WHERE id=?',(run,)).fetchone()
        if row is None:raise GateError('Unknown owned run')
        return dict(row)

    def register(self, run: str, kind: str, name: str, proof: dict):
        self.run(run)
        if proof.get('owner')!='synthetic_splunk_lab_v1' or proof.get('run')!=run:raise GateError('Ownership proof absent')
        if kind=='index':namespace(name)
        elif kind=='staging':
            path=Path(name)
            if path.is_symlink() or not path.resolve().is_relative_to(self.root/'staging'/run):raise GateError('Staging path outside owned run')
        elif kind not in ('search','temporary_credential'):raise GateError('Unsupported owned object')
        if kind=='temporary_credential':raise GateError('Credential deletion requires an explicit verified backend; unsupported in V1')
        self.db.execute('INSERT INTO objects(run,kind,name,proof) VALUES(?,?,?,?)',(run,kind,name,canonical(proof).decode()))

    def reserve(self, key: str, run: str, count: int, size: int, limits: dict) -> str:
        with self.transaction():
            r=self.run(run)
            if r['stopped'] or r['expires']<=time.time():raise GateError('Run stopped or expired')
            existing=self.db.execute('SELECT state FROM batches WHERE key=? AND run=?',(key,run)).fetchone()
            if existing:return existing[0]
            if count<=0 or size<=0:raise GateError('Invalid reservation')
            if r['events']+count>limits['events_per_run'] or r['bytes']+size>limits['raw_bytes_per_run']:raise GateError('Run quota exceeded')
            self.db.execute("INSERT INTO batches VALUES(?,?,'RESERVED',NULL,?,?)",(key,run,count,size))
            self.db.execute("UPDATE runs SET events=events+?,bytes=bytes+?,state='INGESTING' WHERE id=?",(count,size,run))
        return 'NEW'

    def throttle(self,count: int,rate: float):
        with self.transaction():
            now=time.time();row=self.db.execute("SELECT next_at FROM rate_limits WHERE name='hec'").fetchone()
            start=max(now,row[0] if row else now)
            if start-now>30:raise GateError('HEC backpressure limit exceeded')
            self.db.execute("INSERT OR REPLACE INTO rate_limits VALUES('hec',?)",(start+count/rate,))
        time.sleep(max(0,start-time.time()))

    def batch_state(self,key: str,state: str,ack: str|None=None):
        if state not in ('SENDING','ACK_PENDING','ACKED','AMBIGUOUS','REJECTED'):raise GateError('Unknown batch state')
        self.db.execute('UPDATE batches SET state=?,ack=? WHERE key=?',(state,ack,key))

    def receipt(self, run: str|None, kind: str, body: dict):
        self.db.execute('INSERT INTO receipts(run,kind,body,created) VALUES(?,?,?,?)',(run,kind,canonical(body).decode(),time.time()))

    def objects(self,run: str) -> list[dict]:
        self.run(run)
        return [dict(r) for r in self.db.execute('SELECT * FROM objects WHERE run=?',(run,))]

    def complete(self,run: str):
        self.run(run)
        self.db.execute("UPDATE runs SET stopped=1,state='COMPLETE' WHERE id=?",(run,))

    def stop(self,run: str):
        with self.transaction():
            self.run(run);self.db.execute("UPDATE runs SET stopped=1,state='CLEANUP_PENDING' WHERE id=?",(run,))

    def claim_seed(self,seed: str,pool: str,scenario: str):
        if not seed.startswith(pool+':'):raise GateError('Pool and seed namespace disagree')
        row=self.db.execute('SELECT pool,scenario FROM seeds WHERE seed=?',(seed,)).fetchone()
        if row and tuple(row)!=(pool,scenario):raise GateError('Explicit seed identity already assigned')
        self.db.execute('INSERT OR IGNORE INTO seeds VALUES(?,?,?)',(seed,pool,scenario))

    @contextlib.contextmanager
    def worker_lock(self,owner: str,seconds: int=120,slot: int=0):
        if slot not in (0,1):raise GateError('Invalid worker slot')
        name='native' if slot==0 else 'native-1'
        with self.transaction():
            r=self.db.execute('SELECT expires FROM locks WHERE name=?',(name,)).fetchone()
            if r and r[0]>time.time():raise GateError('Another native worker holds the global lease')
            self.db.execute('INSERT OR REPLACE INTO locks VALUES(?,?,?)',(name,owner,time.time()+seconds))
        try:yield
        finally:self.db.execute('DELETE FROM locks WHERE name=? AND owner=?',(name,owner))
