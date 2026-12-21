"""Durable request graphs and at-most-once external actions on this controller.

Case history remains in case_store. These private files contain request state,
bounded tool results and LangGraph checkpoints, never authentication headers.
An interrupted dispatch without a saved response is *unknown*, not retried.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid
import sys
import re
from functools import wraps

ROOT = Path(__file__).resolve().parents[1] / 'artifacts' / 'investigation_checkpoints'
CONTRACT_VERSION = '1.0'
if __name__ == 'scripts.investigation_checkpoint':
    sys.modules.setdefault('investigation_checkpoint', sys.modules[__name__])
elif __name__ == 'investigation_checkpoint':
    sys.modules.setdefault('scripts.investigation_checkpoint', sys.modules[__name__])
_REQUEST = ContextVar('legion_durable_request', default=None)
_RUN = ContextVar('legion_durable_graph_run', default=None)


class CheckpointRecoveryError(RuntimeError):
    """Recovery cannot establish a safe next action without redispatch."""


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode()).hexdigest()


def _root():
    path = Path(os.getenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(ROOT))).expanduser()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def _compatibility_digest():
    """Fail closed across changed code, connection/role policy or source schema."""
    root = Path(__file__).resolve().parents[1]
    from environment_profile import PROFILE_PATH_DEFAULT
    from windows_event_code_catalog import catalog_provenance
    paths = [*root.glob('*.py'), * (root / 'scripts').glob('*.py'),
             * (root / 'config').glob('*.json'), * (root / 'config').glob('*.yaml'),
             * (root / 'config').glob('*.yml'), * (root / 'data/attack').glob('*.json'),
             * (root / 'data/windows_event_codes').glob('*'),
             root / 'config/ui.env', PROFILE_PATH_DEFAULT]
    hashes = [(str(path.relative_to(root)) if path.is_relative_to(root) else 'environment_profile',
               hashlib.sha256(path.read_bytes()).hexdigest()) for path in sorted(set(paths)) if path.is_file()]
    settings = {key: value for key, value in os.environ.items()
                if key.startswith(('AGTSMITH_', 'LANGGRAPH_', 'OLLAMA_', 'SPLUNK_'))
                and key not in {'AGTSMITH_BUILD_ID', 'AGTSMITH_IMAGE_BUILD_ID', 'AGTSMITH_IMAGE_SOURCE_REVISION'}}
    # An explicit operator catalog may live outside this repository. Its content
    # and availability, not merely the configured path, bind recovered authority.
    # Unavailable optional knowledge is an identity too; it must not prevent a
    # fresh investigation that can use independently supported source semantics.
    return _digest([hashes, settings, catalog_provenance()])


@contextmanager
def request_scope(username='', submission_id='', payload=None):
    """Bind server-authenticated identity and exclude another active worker.

    A stable submission ID never shares state across users. Legacy/backend calls
    get a fresh private identity. The OS releases this lock when a worker dies.
    This deployment uses one controller's persistent artifacts volume.
    """
    key = _digest(['request-v1', username, submission_id]) if username and submission_id else uuid.uuid4().hex
    path = _root() / (key + '.sqlite3')
    fd = os.open(str(path) + '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    token = None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise CheckpointRecoveryError('request_worker_active: this submission is already running; no duplicate action started') from exc
        scope = {'key': key, 'path': path, 'payload_sha256': _digest(payload or {}),
                 'stable': bool(username and submission_id), 'lock_held': True,
                 'authorization_context': _digest(['requesting-identity', username]) if username else key}
        token = _REQUEST.set(scope)
        yield scope
    finally:
        if token is not None:
            _REQUEST.reset(token)
        os.close(fd)


def recovery_available():
    """A held worker lock plus bound saved context permits reconciliation only."""
    scope = _REQUEST.get()
    if not scope or not scope['stable'] or not scope['path'].is_file():
        return False
    with sqlite3.connect(scope['path']) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'legion_run' not in tables:
            return bool(saved_request_context()) and tables == {'legion_request'}  # Died after validated ingest, before graph creation.
        row = conn.execute('SELECT payload_sha256, version FROM legion_run WHERE id=1').fetchone()
        if row != (scope['payload_sha256'], CONTRACT_VERSION):return False
        if 'legion_operations' not in tables:return False
        if not conn.execute('SELECT 1 FROM legion_operations LIMIT 1').fetchone() and saved_request_context():return True
        return 'checkpoints' in tables and bool(conn.execute('SELECT 1 FROM checkpoints LIMIT 1').fetchone())


def saved_request_context(parsed=None):
    """Retain only the server-validated request, for reconnect after worker death."""
    scope = _REQUEST.get()
    if scope is None:
        return None
    fd = os.open(scope['path'], os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    with sqlite3.connect(scope['path']) as conn:
        conn.execute('CREATE TABLE IF NOT EXISTS legion_request (id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT, parsed TEXT)')
        if parsed is not None:
            safe = {key: value for key, value in parsed.items() if key != '_request_checkpoint'}
            conn.execute('INSERT OR IGNORE INTO legion_request VALUES (1,?,?)', (scope['payload_sha256'], _json(safe)))
        row = conn.execute('SELECT digest,parsed FROM legion_request WHERE id=1').fetchone()
        if row and row[0] == scope['payload_sha256']:
            return json.loads(row[1])
        return None


class DurableGraphRun:
    def __init__(self, scope, execution_time=None):
        from langgraph.checkpoint.sqlite import SqliteSaver
        self.scope = scope
        self.path = scope['path']
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=15)
        self.conn.execute('PRAGMA synchronous=FULL')
        self.saver = SqliteSaver(self.conn)
        self.saver.setup()
        self.conn.executescript('''
            CREATE TABLE IF NOT EXISTS legion_run (
                id INTEGER PRIMARY KEY CHECK(id=1), payload_sha256 TEXT NOT NULL,
                version TEXT NOT NULL, investigation_id TEXT NOT NULL, created_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS legion_operations (
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL,
                result_json TEXT, started_at REAL NOT NULL, finished_at REAL);
            CREATE TABLE IF NOT EXISTS legion_signature (id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS legion_execution_time (id INTEGER PRIMARY KEY CHECK(id=1), context_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS legion_recovery (id INTEGER PRIMARY KEY, at REAL, reason TEXT, prior_signature TEXT, thread_id TEXT);
        ''')
        self.conn.execute('INSERT OR IGNORE INTO legion_run VALUES (1,?,?,?,?)',
            (scope['payload_sha256'], CONTRACT_VERSION, uuid.uuid4().hex, time.time()))
        self.conn.commit()
        row = self.conn.execute('SELECT payload_sha256,version,investigation_id,created_at FROM legion_run WHERE id=1').fetchone()
        if row[:2] != (scope['payload_sha256'], CONTRACT_VERSION):
            self.conn.close()
            raise CheckpointRecoveryError('graph_checkpoint_identity_mismatch')
        signature = _compatibility_digest()
        self.conn.execute('INSERT OR IGNORE INTO legion_signature VALUES (1,?)', (signature,))
        self.conn.commit()
        recorded = self.conn.execute('SELECT digest FROM legion_signature WHERE id=1').fetchone()[0]
        from scripts.runtime_config import get_runtime_setting
        budget = float(get_runtime_setting('AGTSMITH_INVESTIGATION_TIMEOUT_SEC', '600'))
        no_dispatch = not self.conn.execute('SELECT 1 FROM legion_operations LIMIT 1').fetchone()
        prior_recovery = self.conn.execute('SELECT at FROM legion_recovery ORDER BY id DESC LIMIT 1').fetchone()
        expired_before_dispatch = no_dispatch and time.time() - (prior_recovery[0] if prior_recovery else row[3]) >= budget
        if recorded != signature or expired_before_dispatch:
            if not no_dispatch or not saved_request_context():
                self.conn.close()
                raise CheckpointRecoveryError('graph_checkpoint_runtime_changed: inspect saved evidence before an explicit new attempt')
            # No external intent was ever reserved. Revalidate from the original
            # request under current policy, retaining old checkpoints for audit.
            # Renew only unused wall time, never dispatch/model budgets or scope.
            reason = 'runtime_changed_before_dispatch' if recorded != signature else 'deadline_expired_before_dispatch'
            self.conn.execute('INSERT INTO legion_recovery(at,reason,prior_signature,thread_id) VALUES(?,?,?,?)',
                (time.time(), reason, recorded, scope['key'] + ':' + uuid.uuid4().hex))
            self.conn.execute('UPDATE legion_signature SET digest=? WHERE id=1', (signature,))
            self.conn.commit()
        self.investigation_id, self.created_at = row[2:]
        proposed_time = execution_time or {'mode': 'request_start', 'request_anchor_epoch': int(self.created_at)}
        self.conn.execute('INSERT OR IGNORE INTO legion_execution_time VALUES (1,?)', (_json(proposed_time),))
        self.conn.commit()
        self.execution_time = json.loads(self.conn.execute('SELECT context_json FROM legion_execution_time WHERE id=1').fetchone()[0])
        if execution_time is not None and self.execution_time != execution_time:
            self.conn.close()
            raise CheckpointRecoveryError('graph_checkpoint_time_anchor_changed: no search was dispatched')
        self.execution_anchor = self.execution_time.get('request_anchor_epoch')
        from scripts.runtime_config import get_runtime_setting
        try:
            graph_steps = max(1, min(256, int(get_runtime_setting('AGTSMITH_MAX_INVESTIGATION_GRAPH_STEPS', '100'))))
        except ValueError:
            graph_steps = 100
        recovery = self.conn.execute('SELECT thread_id,at FROM legion_recovery ORDER BY id DESC LIMIT 1').fetchone()
        self.deadline_started_at = recovery[1] if recovery else self.created_at
        self.config = {'configurable': {'thread_id': recovery[0] if recovery else scope['key']}, 'recursion_limit': graph_steps}
        self.replayed = []
        self.lock = threading.Lock()
        self.model_action_ordinals = {}

    def operation(self, kind, payload, invoke, *, recover=None, preflight=None):
        identity = _digest([kind, payload])
        with self.lock, sqlite3.connect(self.path, timeout=15) as conn:
            conn.execute('PRAGMA synchronous=FULL')
            row = conn.execute('SELECT status,result_json FROM legion_operations WHERE id=?', (identity,)).fetchone()
            if row:
                if row[0] == 'completed':
                    self.replayed.append({'kind': kind, 'action_sha256': identity})
                    return json.loads(row[1])
                if row[0] == 'failed':
                    error = CheckpointRecoveryError('external_action_failed: the earlier '+kind+
                        ' action reported terminal failure; this same action was not dispatched again')
                    error.action_kind = kind
                    raise error
                if kind == 'delivery' and recover is not None:
                    try:
                        recovered = recover()
                    except Exception as exc:
                        error = CheckpointRecoveryError('delivery_recovery_unavailable: the case save may have committed; no replacement case was created')
                        error.action_kind = 'delivery'
                        raise error from exc
                    if recovered is not None:
                        conn.execute("UPDATE legion_operations SET status='completed',result_json=?,finished_at=? WHERE id=?",
                                     (_json(recovered), time.time(), identity))
                        self.replayed.append({'kind': kind, 'action_sha256': identity, 'source': 'committed_case'})
                        return recovered
                error = CheckpointRecoveryError('external_action_outcome_unknown: a previous '+kind+
                    ' action has no durable response; it was not dispatched again')
                error.action_kind = kind
                raise error
            # An unresolved search must not be repeated under different args.
            # Model availability is a separate concern: optional analysis can
            # fail while an independently authorized search and truthful case
            # delivery remain valid. Each operation still has its own fence
            # above, including delivery's committed-case recovery protocol.
            pending = (conn.execute("SELECT kind FROM legion_operations WHERE status='started' AND kind='mcp' LIMIT 1").fetchone()
                       if kind == 'mcp' else None)
            if pending:
                error = CheckpointRecoveryError('external_action_outcome_unknown: an earlier '+pending[0]+
                    ' action has no durable response; no further search was dispatched')
                error.action_kind = pending[0]
                raise error
            if kind == 'model':
                from scripts.runtime_config import get_runtime_setting
                try:
                    limit = max(1, min(32, int(get_runtime_setting('AGTSMITH_MAX_INVESTIGATION_MODEL_CALLS', '12'))))
                except ValueError:
                    limit = 12
                if conn.execute("SELECT count(*) FROM legion_operations WHERE kind='model'").fetchone()[0] >= limit:
                    raise CheckpointRecoveryError('investigation_model_call_budget_exhausted')
            if preflight is not None:
                preflight()
            if kind in {'model', 'mcp'}:
                from scripts.runtime_config import get_runtime_setting, InvestigationTimeout
                budget = float(get_runtime_setting('AGTSMITH_INVESTIGATION_TIMEOUT_SEC', '600'))
                if time.time() - self.deadline_started_at >= budget:
                    raise InvestigationTimeout('investigation_checkpoint_runtime_budget_exhausted')
            conn.execute('INSERT INTO legion_operations VALUES (?,?,?,NULL,?,NULL)',
                (identity, kind, 'started', time.time()))
            conn.commit()  # The durable intent always precedes external I/O.
        from scripts.runtime_config import get_runtime_setting, InvestigationTimeout
        from scripts.investigation_context import DEADLINE
        budget = float(get_runtime_setting('AGTSMITH_INVESTIGATION_TIMEOUT_SEC', '600'))
        remaining = budget - (time.time() - self.deadline_started_at)
        if kind in {'model', 'mcp'} and remaining <= 0:
            raise InvestigationTimeout('investigation_checkpoint_runtime_budget_exhausted')
        inherited = DEADLINE.get()
        deadline = time.monotonic() + max(0, remaining)
        token = DEADLINE.set(min(deadline, inherited) if inherited is not None else deadline) if kind in {'model', 'mcp'} else None
        try:
            value = invoke()
        finally:
            if token is not None:
                DEADLINE.reset(token)
        wire = _json(value)
        if len(wire.encode()) > 16 * 1024 * 1024:
            raise CheckpointRecoveryError('external_action_receipt_size_limit')
        with self.lock, sqlite3.connect(self.path, timeout=15) as conn:
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute("UPDATE legion_operations SET status='completed',result_json=?,finished_at=? WHERE id=?",
                         (wire, time.time(), identity))
        return value

    def close(self):
        self.conn.close()

    def receipts(self, kind):
        with sqlite3.connect(self.path) as conn:
            rows = conn.execute("SELECT result_json FROM legion_operations WHERE kind=? AND result_json IS NOT NULL ORDER BY started_at", (kind,)).fetchall()
        return [receipt for row in rows for receipt in json.loads(row[0]).get('receipts', [])]

    def retain_failure(self, kind, identity, observations, exc, *, terminal=False):
        """Keep actual attempts without inventing a reusable successful result."""
        wire = _json({**observations, 'response_saved': False, 'exception_type': type(exc).__name__})
        if len(wire.encode()) > 16 * 1024 * 1024:
            raise CheckpointRecoveryError('external_action_receipt_size_limit')
        with self.lock, sqlite3.connect(self.path, timeout=15) as conn:
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute("UPDATE legion_operations SET result_json=?,status=?,finished_at=? WHERE id=? AND status='started'",
                         (wire, 'failed' if terminal else 'started', time.time() if terminal else None,
                          _digest([kind, identity])))


@contextmanager
def graph_run(execution_time=None):
    active = _RUN.get()
    if active is not None:
        if execution_time is not None and active.execution_time != execution_time:
            raise CheckpointRecoveryError('graph_checkpoint_time_anchor_changed: no search was dispatched')
        yield active
        return
    scope = _REQUEST.get()
    if scope is None:
        with request_scope():
            with graph_run(execution_time=execution_time) as run:
                yield run
        return
    try:
        run = DurableGraphRun(scope, execution_time=execution_time)
    except CheckpointRecoveryError as exc:
        from scripts.investigation_recovery import attach, snapshot
        attach(exc, snapshot(scope['path'], payload_sha256=scope['payload_sha256']))
        raise
    token = _RUN.set(run)
    try:
        yield run
    finally:
        _RUN.reset(token)
        run.close()


def durable_tool_call(tool, arguments, purpose, invoke):
    run = _RUN.get()
    if run is None:
        return invoke()
    identity = {'tool': tool, 'arguments': arguments, 'purpose': purpose}
    def dispatch():
        from scripts.mcp_dispatch_ledger import _ACTIVE
        active = _ACTIVE.get()
        calls = active[0]['calls'] if active else []
        before = len(calls)
        try:
            value = invoke()
        except BaseException as exc:
            receipts = deepcopy(calls[before:])
            # A structured backend 400 is an explicit query rejection, unlike
            # a timeout, lost response, authentication denial or gateway error.
            # Keep its failed identity fenced while allowing a distinct,
            # independently validated correction within the original budget.
            terminal = bool(receipts) and all(
                row.get('response_received') is True and row.get('status') == 'backend_error'
                and (row.get('backend_failure') or {}).get('status_code') == 400 for row in receipts)
            try:
                run.retain_failure('mcp', identity, {'receipts': receipts}, exc, terminal=terminal)
            except Exception:
                pass  # Missing receipt remains unknown; preserve the exception.
            raise
        return {'value': value, 'receipts': deepcopy(calls[before:])}
    from scripts.investigation_search_budget import check_search_dispatch
    def preflight():
        check_search_dispatch(tool)
        if tool == 'splunk_run_query':
            pin_rolling_time(arguments)  # A deterministic mismatch precedes any durable I/O intent.
    result = run.operation('mcp', identity, dispatch, preflight=preflight)
    return tuple(result['value'])  # _run_mcp_tool returns (raw, structured).


def durable_model_call(identity, invoke):
    run = _RUN.get()
    if run is None:
        return invoke()
    from scripts.inference_tasks import _REPAIR_BUDGET, _REPAIR_LOCK

    def restore_consumed_allowance(saved):
        if not isinstance(saved, dict):
            return
        with _REPAIR_LOCK:
            current = _REPAIR_BUDGET.get()
            if current is None:
                return
            used = saved.get('used')
            if type(used) is not int or used < 0:
                raise CheckpointRecoveryError('model_recovery_allowance_receipt_invalid')
            # Replaying an older observation must never refund later work.
            current['used'] = max(current.get('used', 0), used)
            if saved.get('writer_response_recovery_used') is True:
                current['writer_response_recovery_used'] = True

    def dispatch():
        from scripts.inference_tasks import TASK_TRACKER, current_investigation_id
        # A resumed graph may skip the node that consumed its allowance. This
        # runs only for a new external action, never before a saved response is
        # replayed; the provider's existing claim functions still enforce it.
        with run.lock, sqlite3.connect(run.path) as conn:
            prior = conn.execute("SELECT result_json FROM legion_operations WHERE kind='model' AND id!=?",
                                 (_digest(['model', identity]),)).fetchall()
        for row in prior:
            if row[0] is None:
                # A worker that died inside a provider may have spent its
                # recovery allowance before recording it. Only another model
                # is uncertain; authorized search and delivery remain usable.
                error = CheckpointRecoveryError('model_recovery_allowance_unknown: an interrupted model has no durable allowance receipt')
                error.action_kind = 'model'
                raise error
            restore_consumed_allowance(json.loads(row[0]).get('recovery_allowance'))
        investigation = current_investigation_id()
        before = {r['id'] for r in TASK_TRACKER.for_investigation(investigation).get('recent', [])}

        def observations():
            receipts = [r for r in TASK_TRACKER.for_investigation(investigation).get('recent', []) if r['id'] not in before]
            with _REPAIR_LOCK:
                allowance = deepcopy(_REPAIR_BUDGET.get())
            return {'receipts': receipts, 'recovery_allowance': allowance}

        try:
            value = invoke()
        except BaseException as exc:
            # Failure is not a reusable response. Retain the consumed budget
            # and actual attempt receipts without changing the started fence.
            # If saving fails, the missing receipt fences later model work.
            try:
                saved = observations()
                if hasattr(exc, 'writer_candidate_provenance'):
                    saved['writer_candidate_provenance'] = exc.writer_candidate_provenance
                run.retain_failure('model', identity, saved, exc)
            except Exception:
                pass  # Preserve the provider/cancellation exception itself.
            raise
        return {'value': value, **observations()}
    result = run.operation('model', identity, dispatch)
    restore_consumed_allowance(result.get('recovery_allowance'))
    return result['value']


def checkpoint_generation(function):
    @wraps(function)
    def call(**kwargs):
        # Transient remaining deadline and UI previews do not change the prompt.
        identity = {key: value for key, value in kwargs.items()
                    if key not in {'timeout', 'raw_text_preview_limit', 'context_manifest'}}
        try:
            from langgraph.config import get_config
            task_id = get_config().get('configurable', {}).get('__pregel_task_id')
        except RuntimeError:
            task_id = None
        if task_id:
            # The same persisted graph task owns its original model response,
            # even if a diagnostic timestamp is recomputed during recovery.
            identity = {'graph_task': str(task_id), 'role': kwargs.get('call_role'), 'model': kwargs.get('model')}
            run = _RUN.get()
            if run is not None:
                # A node may generate multiple extraction slots with one role.
                # Its deterministic call order is replayed from zero on resume.
                key = _digest(identity)
                with run.lock:
                    ordinal = run.model_action_ordinals.get(key, 0)
                    run.model_action_ordinals[key] = ordinal + 1
                identity['action_ordinal'] = ordinal
        return durable_model_call(identity, lambda: function(**kwargs))
    return call


def graph_config():
    run = _RUN.get()
    return deepcopy(run.config) if run else None


def current_run():
    return _RUN.get()


def pin_rolling_time(arguments):
    """Resolve simple rolling durations once per request, including recovery."""
    run = _RUN.get()
    if run is None:
        return arguments
    return pin_time_arguments(arguments, execution_anchor=run.execution_anchor,
                              execution_time=run.execution_time)


def pin_time_arguments(arguments, *, execution_anchor, execution_time):
    """Pure replay of saved execution-time semantics; never reads a fresh clock."""
    normalized = dict(arguments)
    replacements = {}
    from request_time_contract import rolling_offset_seconds
    from question_intelligence import spl_time_values_equivalent
    saved_bounds = execution_time.get('execution_bounds')
    if execution_time.get('mode') in {'saved_parent_anchor', 'saved_dispatch_bounds'}:
        requested = execution_time['requested_bounds']
        for key in ('earliest_time', 'latest_time'):
            if spl_time_values_equivalent(arguments.get(key), requested[key]):
                continue
            # Proof and final search already lower the authorized window. A
            # second transport check accepts only the same frozen endpoint.
            offset = rolling_offset_seconds(requested[key])
            fixed = saved_bounds[key] if saved_bounds else (
                int(execution_anchor) + offset if execution_anchor is not None and offset is not None else None)
            if fixed is None or not spl_time_values_equivalent(arguments.get(key), str(fixed)):
                raise CheckpointRecoveryError('clarification_execution_time_mismatch: no search was dispatched')
            replacements[key.removesuffix('_time')] = (str(requested[key]), str(fixed))
    for key in ('earliest_time', 'latest_time'):
        value = str(arguments.get(key, ''))
        offset = rolling_offset_seconds(value)
        if saved_bounds:
            absolute = saved_bounds[key]
        elif offset is not None:
            absolute = int(execution_anchor) + offset
        else:
            continue  # Calendar/snapped forms retain their native semantics.
        normalized[key] = str(absolute)
        replacements[key.removesuffix('_time')] = (value, str(absolute))
    # Skip quoted log literals; change only matching native time selectors.
    token = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?P<key>\b(?:earliest|latest))\s*=\s*(?P<value>"[^"\n]*"|'[^'\n]*'|[^\s|\]]+)''')
    def replace(match):
        if not match['key']:
            return match[0]
        value = match['value'].strip('"\'')
        expected = replacements.get(match['key'])
        if not expected:return match[0]
        original, absolute = expected
        if not (spl_time_values_equivalent(value, original) or spl_time_values_equivalent(value, absolute)):
            raise CheckpointRecoveryError('query_inline_time_mismatch: no search was dispatched')
        return match['key'] + '=' + absolute
    if isinstance(normalized.get('query'), str):
        normalized['query'] = token.sub(replace, normalized['query'])
    return normalized


def checkpoint_investigation(function):
    @wraps(function)
    def call(*args, **kwargs):
        from investigation_clarification import execution_time_from_clarification, validate_execution_time_context
        # Internal server keyword, consumed here rather than sent to the graph,
        # a model, or accepted as client-provided request authority.
        execution_time = validate_execution_time_context(kwargs.pop('execution_time_context', None), kwargs.get('request_time_bounds'))
        clarified_time = execution_time_from_clarification(kwargs.get('clarification_context'), kwargs.get('request_time_bounds'))
        if clarified_time is not None:
            if execution_time is not None and execution_time != clarified_time:
                raise CheckpointRecoveryError('graph_checkpoint_time_anchor_changed: no search was dispatched')
            execution_time = clarified_time
        with graph_run(execution_time=execution_time) as run:
            try:
                result = function(*args, **kwargs)
            except Exception as exc:
                # A resumed graph can fail before making any new calls. Retain
                # prior durable receipts rather than reporting zero activity.
                receipts = merge_receipts(run, {
                    'actual_model_calls': getattr(exc, 'actual_model_calls', []),
                    'actual_mcp_dispatches': getattr(exc, 'actual_mcp_dispatches', {})})
                exc.actual_model_calls = receipts['actual_model_calls']
                exc.actual_mcp_dispatches = receipts['actual_mcp_dispatches']
                raise
            body = result.get('result', {})
            body['graph_checkpoint'] = {'version': CONTRACT_VERSION, 'persistent': True,
                'max_graph_steps': run.config['recursion_limit'],
                'replayed_actions': deepcopy(run.replayed), 'request_anchor_epoch': run.execution_anchor,
                'worker_started_at_epoch': int(run.deadline_started_at), 'execution_time': deepcopy(run.execution_time),
                'pre_dispatch_recovery': [{'at': r[0], 'reason': r[1]} for r in run.conn.execute('SELECT at,reason FROM legion_recovery ORDER BY id')],
                'recovery_policy': 'saved_results_replayed_unknown_dispatches_never_repeated'}
            body.update(merge_receipts(run, body))
            return result
    return call


def merge_receipts(run, body):
    models = run.receipts('model')
    seen = {r.get('id') for r in models}
    models += [r for r in body.get('actual_model_calls', []) if r.get('id') not in seen]
    calls = run.receipts('mcp')
    seen = {(r.get('started_at'), r.get('query_sha256')) for r in calls}
    calls += [r for r in (body.get('actual_mcp_dispatches') or {}).get('calls', [])
              if (r.get('started_at'), r.get('query_sha256')) not in seen]
    return {'actual_model_calls': models, 'actual_model_call_count': len(models),
            'actual_mcp_dispatches': {'total_dispatched': len(calls), 'retained': len(calls), 'dropped': 0, 'calls': calls}}
