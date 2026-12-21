"""Insert-only KV objects, an OS writer lock and protected blob storage."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from .contracts import Error, canonical, digest, require

COLLECTIONS = {'cases':'legion_cases_v1', 'evidence':'legion_evidence_v1', 'activity':'legion_activity_v1'}


class KVStore:
    kind="kv_store"
    """All calls use the backend/system token, never the browser's token."""
    def __init__(self, http, prefix='/servicesNS/nobody/agent_smith/storage/collections/data/', collections=None):
        self.http, self.prefix = http, prefix
        self.collections=dict(collections or COLLECTIONS)

    def get(self, collection, key):
        try: return self.http.request('GET', self.prefix + self.collections[collection] + '/' + key)
        except Error as exc:
            if exc.status == 404: return None
            raise

    def insert(self, collection, key, value):
        existing = self.get(collection, key)
        doc = dict(_key=key, value=value, sha256=digest(value), case_key=value.get('case_key'), kind=value.get('kind'))
        if existing:
            require(existing['sha256'] == doc['sha256'], 'Immutable key has a different payload.', 'immutable_conflict', 409)
            return existing
        try: self.http.request('POST', self.prefix + self.collections[collection], doc)
        except Error as exc:
            # A timed-out INSERT may have committed. Verify this exact key; never change it.
            existing = self.get(collection, key)
            if not existing: raise exc
            require(existing.get('sha256') == doc['sha256'], 'Immutable insert conflict.', 'immutable_conflict', 409)
        stored = self.get(collection, key)
        require(stored and stored.get('sha256') == doc['sha256'] and digest(stored['value']) == doc['sha256'],
                'KV write outcome is uncertain.', 'storage_uncertain', 503)
        return stored

    def scan(self, collection, query=None):
        from urllib.parse import urlencode
        offset = 0
        while True:
            params = {'limit':100, 'skip':offset, 'sort':'_key:1'}
            if query: params['query'] = json.dumps(query)
            batch = self.http.request('GET', self.prefix + self.collections[collection] + '?' + urlencode(params))
            require(isinstance(batch, list), 'KV response is unavailable.', 'storage_unavailable', 503)
            for doc in batch: yield doc
            if len(batch) < 100: break
            offset += len(batch)
            require(offset <= 100000, 'Storage scan limit reached.', 'scan_limit', 503)

    def delete(self, collection, key):
        try: self.http.request('DELETE', self.prefix + self.collections[collection] + '/' + key)
        except Error as exc:
            if exc.status != 404: raise


class SQLiteObjects:
    kind="isolated_sqlite"
    """Durable isolated contract harness only. Native installations use KVStore."""
    def __init__(self, path):
        self.path = str(path)
        with self.connection() as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS objects (collection TEXT, key TEXT, doc TEXT, PRIMARY KEY(collection,key))')

    def connection(self): return sqlite3.connect(self.path, timeout=30)

    def get(self, collection, key):
        with self.connection() as conn:
            row=conn.execute('SELECT doc FROM objects WHERE collection=? AND key=?',(collection,key)).fetchone()
        return json.loads(row[0]) if row else None

    def insert(self, collection, key, value):
        doc=dict(_key=key,value=value,sha256=digest(value),case_key=value.get('case_key'),kind=value.get('kind'))
        with self.connection() as conn:
            conn.execute('INSERT OR IGNORE INTO objects VALUES (?,?,?)',(collection,key,canonical(doc).decode()))
        saved=self.get(collection,key)
        require(saved['sha256']==doc['sha256'],'Immutable key conflict.','immutable_conflict',409)
        return saved

    def scan(self, collection, query=None):
        with self.connection() as conn:
            rows=conn.execute('SELECT doc FROM objects WHERE collection=? ORDER BY key',(collection,)).fetchall()
        for row in rows:
            doc=json.loads(row[0])
            if all(doc.get(k)==v for k,v in (query or {}).items()): yield doc

    def delete(self, collection, key):
        with self.connection() as conn: conn.execute('DELETE FROM objects WHERE collection=? AND key=?',(collection,key))


class ProtectedFiles:
    def __init__(self, root, quota=1024*1024*1024):
        self.root=Path(root)
        require(not self.root.is_symlink(), 'Storage root must not be a symlink.', 'storage_config', 503)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        require(self.root.stat().st_mode & 0o077 == 0, 'Storage root must have mode 0700.', 'storage_config', 503)
        require(self.root.stat().st_uid == os.geteuid(), 'Storage root must belong to the Splunk process user.', 'storage_config', 503)
        self.quota=quota
        (self.root/'blobs').mkdir(exist_ok=True,mode=0o700)

    @contextlib.contextmanager
    def lock(self):
        fd=os.open(str(self.root/'writer.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            # Bounded wait; requests return busy instead of waiting indefinitely.
            import time
            deadline=time.monotonic()+10
            while True:
                try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); break
                except BlockingIOError:
                    if time.monotonic()>deadline: raise Error('writer_busy','Companion writer is busy.',429)
                    time.sleep(.05)
            yield
        finally: fcntl.flock(fd,fcntl.LOCK_UN); os.close(fd)

    def path(self, case, sha):
        require(len(case)==64 and len(sha)==64 and all(c in '0123456789abcdef' for c in case+sha),'Invalid blob reference.')
        return self.root/'blobs'/case/sha

    def put(self, case, data):
        sha=hashlib.sha256(data).hexdigest(); target=self.path(case,sha)
        target.parent.mkdir(mode=0o700,exist_ok=True)
        if target.exists():
            require(self.read(case,sha)==data,'Blob integrity failure.','integrity_unavailable',503)
            return sha
        used=sum(p.stat().st_size for p in (self.root/'blobs').glob('*/*') if p.is_file())
        require(used+len(data)<=self.quota,'Attachment volume quota exhausted.','quota_exceeded',413)
        fd,tmp=tempfile.mkstemp(dir=str(target.parent),prefix='.stage-')
        try:
            with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
            os.link(tmp,target)  # immutable create, no replacement
            d=os.open(str(target.parent),os.O_RDONLY);os.fsync(d);os.close(d)
        finally: os.unlink(tmp)
        return sha

    def read(self, case, sha):
        try:
            fd=os.open(str(self.path(case,sha)),os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as f: data=f.read(10*1024*1024+1)
        except FileNotFoundError as exc: raise Error('integrity_unavailable','Attachment bytes are unavailable.',503) from exc
        require(hashlib.sha256(data).hexdigest()==sha,'Attachment integrity check failed.','integrity_unavailable',503)
        return data

    def purge(self, case):
        directory=self.root/'blobs'/case
        if directory.exists():
            for p in directory.iterdir(): p.unlink()
            directory.rmdir()
