"""Revision and operation contracts in the existing case database.

Evidence remains in case_nodes. Reads never create revisions, execute searches,
or backfill historical authorship. SQL transactions serialize case mutations;
expected revisions protect analyst edits and unique submission keys fence work.
"""
from __future__ import annotations
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
import secrets
import time

SCHEMA = (
    '''CREATE TABLE IF NOT EXISTS case_workspaces (
        case_id TEXT PRIMARY KEY REFERENCES cases(case_id), revision BIGINT NOT NULL,
        document_json TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS case_workspace_revisions (
        case_id TEXT NOT NULL REFERENCES cases(case_id), revision BIGINT NOT NULL,
        document_json TEXT NOT NULL, PRIMARY KEY(case_id, revision))''',
    '''CREATE TABLE IF NOT EXISTS case_operations (
        operation_id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id),
        actor TEXT NOT NULL, submission_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
        kind TEXT NOT NULL, status TEXT NOT NULL, document_json TEXT NOT NULL,
        UNIQUE(actor, submission_id))''',
    'CREATE INDEX IF NOT EXISTS idx_case_operations_case ON case_operations(case_id)',
)

class WorkspaceConflict(ValueError):
    pass


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def digest(value):
    return hashlib.sha256(wire(value).encode()).hexdigest()


def _store():
    import case_store
    if case_store.case_store_backend() == 'kvstore':
        raise ValueError('Case workspace revisions require the local SQL case store. Existing companion cases remain readable.')
    return case_store


@contextmanager
def transaction(case_id):
    store = _store()
    conn = store._connect()
    postgres = store.case_store_backend() == 'postgres'
    try:
        with store.CASE_STORE_LOCK:
            cur = conn.cursor()
            def execute(sql, args=()):
                return cur.execute(sql.replace('?', '%s') if postgres else sql, args)
            if not postgres:
                execute('BEGIN IMMEDIATE')
            execute('SELECT root_question,created_at FROM cases WHERE case_id=?' + (' FOR UPDATE' if postgres else ''), (case_id,))
            case = cur.fetchone()
            if not case:
                raise ValueError('Case not found')
            yield execute, cur, case
            conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _baseline(case_id, case, execute, cur):
    execute('SELECT node_id,parent_node_id,node_type,question,created_at FROM case_nodes WHERE case_id=? ORDER BY created_at,node_id', (case_id,))
    nodes = [{'node_id': r[0], 'parent_node_id': r[1] or '', 'kind': r[2], 'question': r[3], 'created_at': r[4],
              'provenance': 'saved_case_node'} for r in cur.fetchall()]
    return {'version': '1.0', 'case_id': case_id, 'revision': 0, 'title': case[0] or case_id,
        'status': 'open', 'owner': '', 'notes': '', 'open_questions': '', 'original_question': case[0] or '',
        'created_at': case[1], 'updated_at': case[1], 'nodes': nodes, 'activities': [],
        'legacy': True, 'lifecycle_provenance': 'No case lifecycle was recorded; open is the workspace default.',
        'ownership_provenance': 'Not recorded'}


def _current(case_id, case, execute, cur):
    execute('SELECT document_json FROM case_workspaces WHERE case_id=?', (case_id,))
    row = cur.fetchone()
    return json.loads(row[0]) if row else _baseline(case_id, case, execute, cur)


def _commit(doc, execute, *, actor, kind, detail, operation_id='', event_key=''):
    doc = deepcopy(doc)
    if event_key and any(a.get('event_key') == event_key for a in doc['activities']):
        return doc
    # Preserve the pre-mutation revision, including a legacy revision zero.
    execute('INSERT INTO case_workspace_revisions(case_id,revision,document_json) VALUES(?,?,?) ON CONFLICT(case_id,revision) DO NOTHING',
        (doc['case_id'], doc['revision'], wire(doc)))
    doc['revision'] += 1
    doc['updated_at'] = int(time.time())
    doc['activities'].append({'id': 'activity_' + secrets.token_hex(12), 'revision': doc['revision'],
        'at': doc['updated_at'], 'actor': actor or '', 'kind': kind, 'detail': detail,
        'operation_id': operation_id, 'event_key': event_key})
    execute('INSERT INTO case_workspaces(case_id,revision,document_json) VALUES(?,?,?) ON CONFLICT(case_id) DO UPDATE SET revision=excluded.revision,document_json=excluded.document_json',
        (doc['case_id'], doc['revision'], wire(doc)))
    execute('INSERT INTO case_workspace_revisions(case_id,revision,document_json) VALUES(?,?,?)',
        (doc['case_id'], doc['revision'], wire(doc)))
    return doc


def load_workspace(case_id, revision=None):
    # This takes a short read transaction but performs no INSERT/UPDATE.
    with transaction(case_id) as (execute, cur, case):
        current = _current(case_id, case, execute, cur)
        if revision is None or revision == current['revision']:
            return current
        execute('SELECT document_json FROM case_workspace_revisions WHERE case_id=? AND revision=?', (case_id, revision))
        row = cur.fetchone()
        if not row:
            raise ValueError('Saved case revision not found')
        return json.loads(row[0])


def update_metadata(case_id, *, expected_revision, changes, actor):
    allowed = {'title', 'status', 'owner', 'notes', 'open_questions'}
    if not isinstance(changes, dict) or not changes or set(changes) - allowed:
        raise ValueError('Provide title, status, owner, notes or open_questions')
    for key, value in changes.items():
        if not isinstance(value, str) or len(value) > (16000 if key in {'notes', 'open_questions'} else 256):
            raise ValueError('Case metadata must be bounded text')
    if 'title' in changes and not changes['title'].strip():
        raise ValueError('Case title is required')
    if 'status' in changes and changes['status'] not in {'open', 'investigating', 'resolved', 'closed'}:
        raise ValueError('Unknown case lifecycle status')
    with transaction(case_id) as (execute, cur, case):
        doc = _current(case_id, case, execute, cur)
        if type(expected_revision) is not int or expected_revision != doc['revision']:
            raise WorkspaceConflict('This case changed. Reload the saved case before applying your edits; your draft is still available.')
        if all(doc.get(k) == v for k, v in changes.items()):
            return doc
        execute('INSERT INTO case_workspace_revisions(case_id,revision,document_json) VALUES(?,?,?) ON CONFLICT(case_id,revision) DO NOTHING',
            (case_id, doc['revision'], wire(doc)))
        doc.update(changes)
        doc['legacy'] = False
        if 'owner' in changes:
            doc['ownership_provenance'] = 'Analyst assignment'
        if 'status' in changes:
            doc['lifecycle_provenance'] = 'Analyst decision; independent of request completion'
        return _commit(doc, execute, actor=actor, kind='metadata', detail='Updated ' + ', '.join(changes))


def record_node(case_id, node_id, result):
    """Called only after a normal case node was committed, never during replay."""
    if _store().case_store_backend() == 'kvstore':
        return
    context = result.get('case_context') or {}
    with transaction(case_id) as (execute, cur, case):
        doc = _current(case_id, case, execute, cur)
        key = 'node:' + node_id + ':' + digest({k: result.get(k) for k in ('request_id', 'execution_status', 'outcome')})
        if any(a.get('event_key') == key for a in doc['activities']):
            return doc
        if not any(n['node_id'] == node_id for n in doc['nodes']):
            doc['nodes'].append({'node_id': node_id, 'parent_node_id': context.get('parent_node_id', ''),
                'kind': context.get('node_type', 'investigation'), 'question': result.get('active_question') or result.get('question', ''),
                'created_at': int(time.time()), 'provenance': 'saved_case_node'})
        actor = result.get('recorded_actor', '')
        if len(doc['nodes']) == 1 and doc['revision'] == 0:
            doc.update(legacy=False, owner=actor, ownership_provenance='Recorded authenticated creator' if actor else 'Not recorded',
                lifecycle_provenance='Open on creation; completing a request does not close the case')
        return _commit(doc, execute, actor=actor, kind='investigation', detail='Saved investigation step', event_key=key)


def list_operations(case_id):
    with transaction(case_id) as (execute, cur, case):
        execute('SELECT document_json FROM case_operations WHERE case_id=?', (case_id,))
        return sorted([json.loads(r[0]) for r in cur.fetchall()], key=lambda o: (o['created_at'], o['id']))


def load_operation(case_id, operation_id):
    with transaction(case_id) as (execute, cur, case):
        execute('SELECT document_json FROM case_operations WHERE case_id=? AND operation_id=?', (case_id, operation_id))
        row = cur.fetchone()
        if not row:
            raise ValueError('Saved case operation not found')
        return json.loads(row[0])


def create_operation(case_id, *, kind, actor, submission_id, expected_revision, payload, plan):
    if kind not in {'collection', 'review'}:
        raise ValueError('Unsupported case operation')
    import re
    if not actor or not isinstance(submission_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,128}', submission_id):
        raise ValueError('Authenticated actor and unique submission identifier are required')
    fingerprint = digest({'case_id': case_id, 'kind': kind, 'payload': payload})
    with transaction(case_id) as (execute, cur, case):
        execute('SELECT document_json,payload_sha256 FROM case_operations WHERE actor=? AND submission_id=?', (actor, submission_id))
        existing = cur.fetchone()
        if existing:
            if existing[1] != fingerprint:
                raise WorkspaceConflict('Submission identifier belongs to different content')
            return json.loads(existing[0]), False
        doc = _current(case_id, case, execute, cur)
        if type(expected_revision) is not int or doc['revision'] != expected_revision:
            raise WorkspaceConflict('Case revision changed. Review the current plan before starting.')
        operation_id = ('collection_' if kind == 'collection' else 'review_') + secrets.token_hex(12)
        operation = {'version': '1.0', 'id': operation_id, 'case_id': case_id, 'kind': kind,
            'actor': actor, 'submission_id': submission_id, 'input_revision': doc['revision'],
            'status': 'queued', 'created_at': int(time.time()), 'updated_at': int(time.time()),
            'plan': deepcopy(plan), 'checks': [], 'attempt': 0, 'result': {}, 'limitations': [],
            'cancel_requested': False, 'worker_id': '', 'budget': {}}
        # Capture a legacy revision explicitly only on this authorized action.
        execute('INSERT INTO case_workspace_revisions(case_id,revision,document_json) VALUES(?,?,?) ON CONFLICT(case_id,revision) DO NOTHING',
            (case_id, doc['revision'], wire(doc)))
        doc = _commit(doc, execute, actor=actor, kind=kind + '_queued', detail='Queued ' + kind,
            operation_id=operation_id)
        operation['case_revision'] = doc['revision']
        execute('INSERT INTO case_operations(operation_id,case_id,actor,submission_id,payload_sha256,kind,status,document_json) VALUES(?,?,?,?,?,?,?,?)',
            (operation_id, case_id, actor, submission_id, fingerprint, kind, 'queued', wire(operation)))
        return operation, True


def mutate_operation(case_id, operation_id, update, *, event=None):
    with transaction(case_id) as (execute, cur, case):
        execute('SELECT document_json FROM case_operations WHERE case_id=? AND operation_id=?', (case_id, operation_id))
        row = cur.fetchone()
        if not row:
            raise ValueError('Saved operation not found')
        op = json.loads(row[0])
        update(op)
        op['updated_at'] = int(time.time())
        if event:
            doc = _current(case_id, case, execute, cur)
            doc = _commit(doc, execute, actor=op['actor'], kind=op['kind'] + '_' + event,
                detail=event.replace('_', ' '), operation_id=operation_id)
            op['case_revision'] = doc['revision']
        execute('UPDATE case_operations SET status=?,document_json=? WHERE operation_id=?',
            (op['status'], wire(op), operation_id))
        return op


def case_summaries():
    conn = _store()._connect()
    try:
        cur = conn.cursor()
        cur.execute('SELECT case_id,document_json FROM case_workspaces')
        result = {}
        for cid, raw in cur.fetchall():
            doc = json.loads(raw)
            result[cid] = {'case_title': doc['title'], 'case_status': doc['status'], 'revision': doc['revision'], 'owner': doc['owner']}
        return result
    finally:
        conn.close()
