"""Read durable request evidence without resuming a graph or dispatching work.

Historical failure envelopes may predate receipt recovery. Their stored bytes
remain unchanged; the read view identifies the checkpoint supplying evidence.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3

REASONS = {'graph_checkpoint_runtime_changed', 'graph_checkpoint_identity_mismatch',
    'graph_checkpoint_time_anchor_changed', 'external_action_outcome_unknown',
    'external_action_failed', 'delivery_recovery_unavailable', 'request_worker_active',
    'investigation_model_call_budget_exhausted', 'model_recovery_allowance_unknown'}


def snapshot(path, *, payload_sha256=None, request_id=None):
    """Private trusted file only; enforce request binding before reading state."""
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        return None
    try:
        with sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True) as conn:
            row = conn.execute('SELECT digest,parsed FROM legion_request WHERE id=1').fetchone()
            if not row or payload_sha256 and row[0] != payload_sha256:
                return None
            parsed = json.loads(row[1])
            if request_id and parsed.get('request_id') != request_id:
                return None
            run = conn.execute('SELECT payload_sha256,version,investigation_id,created_at FROM legion_run WHERE id=1').fetchone()
            if not run or run[:2] != (row[0], '1.0'):
                return None
            operations = [{'id': r[0], 'kind': r[1], 'status': r[2],
                'result': json.loads(r[3]) if r[3] else {}, 'started_at': r[4]}
                for r in conn.execute('SELECT id,kind,status,result_json,started_at FROM legion_operations ORDER BY started_at')]
            timing = conn.execute('SELECT context_json FROM legion_execution_time WHERE id=1').fetchone()
            from langgraph.checkpoint.sqlite import SqliteSaver
            saver = SqliteSaver(conn)
            saver.is_setup = True  # Read-only: never run saver.setup() on a GET.
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            recovered = conn.execute('SELECT thread_id FROM legion_recovery ORDER BY id DESC LIMIT 1').fetchone() if 'legion_recovery' in tables else None
            saved = saver.get_tuple({'configurable': {'thread_id': recovered[0] if recovered else path.stem}}) if 'checkpoints' in tables else None
            state = saved.checkpoint.get('channel_values', {}) if saved else {}
            return {'parsed': parsed, 'investigation_id': run[2], 'created_at': run[3],
                'execution_time': json.loads(timing[0]) if timing else {}, 'state': state,
                'operations': operations, 'checkpoint_id': saved.config['configurable']['checkpoint_id'] if saved else None}
    except (sqlite3.Error, ValueError, TypeError, KeyError):
        return None


def attach(exc, saved):
    if not saved:
        return
    exc.investigation_id = saved['investigation_id']
    exc.last_state = {**saved['state'], **getattr(exc, 'last_state', {})}
    models, calls = [], []
    for op in saved['operations']:
        receipts = op['result'].get('receipts', [])
        if op['kind'] == 'model':models.extend(receipts)
        if op['kind'] == 'mcp':calls.extend(receipts)
    # Durable receipts are recorded producers, not current role assignments.
    if models:exc.actual_model_calls = models
    if calls or not saved['operations']:
        exc.actual_mcp_dispatches = {'total_dispatched': len(calls), 'retained': len(calls), 'dropped': 0, 'calls': calls}
    reason = str(exc).split(':', 1)[0]
    exc.recovery_reason = reason if reason in REASONS else 'saved_request_interrupted'
    exc.failed_stage = 'request_recovery'
    exc.recovery_snapshot = saved


def result_view(result, saved, *, reason='saved_request_interrupted'):
    """Supplement a failed request with confirmed receipts; never call it success."""
    from scripts.investigation_checkpoint import CheckpointRecoveryError
    from investigation_failure_diagnostics import public_failure_diagnostics
    from spl_candidate_validation import result_evidence_completeness
    exc = CheckpointRecoveryError(reason)
    attach(exc, saved)
    out = deepcopy(result)
    out.update(investigation_id=saved['investigation_id'], **public_failure_diagnostics(exc))
    out['actual_model_calls'] = getattr(exc, 'actual_model_calls', [])
    out['actual_model_call_count'] = len(out['actual_model_calls'])
    out['actual_mcp_dispatches'] = getattr(exc, 'actual_mcp_dispatches', {})
    out['graph_checkpoint'] = {'version': '1.0', 'persistent': True,
        'request_anchor_epoch': saved['execution_time'].get('request_anchor_epoch'),
        'execution_time': saved['execution_time']}
    unresolved = [o for o in saved['operations'] if o['status'] == 'started']
    recovery = {'version': '1.0', 'reason': reason, 'source': 'saved_graph_checkpoint',
        'checkpoint_id': saved['checkpoint_id'], 'search_redispatched': False,
        'model_redispatched': False, 'original_failure_preserved': True,
        'unresolved_operations': [{'kind': o['kind'], 'started_at': o['started_at']} for o in unresolved],
        'evidence_available': False, 'no_dispatch_proven': not saved['operations']}
    data = saved['state'].get('splunk_data') or {}
    status = result_evidence_completeness(data)
    if status in {'complete', 'incomplete'} and data.get('selected_tool') and data.get('mapped_query'):
        structured = data.get('structured') or {}
        rows = structured.get('results') or []
        out.update(selected_tool=data['selected_tool'], query_args=deepcopy(data['mapped_query']),
            spl_results_preview=deepcopy(rows), rows_returned=len(rows),
            total_rows=structured.get('total_rows', len(rows)), results_complete=status == 'complete',
            execution_status=status, requested_answer_complete=False)
        # The normal projection validates executed SPL against durable call hashes.
        from public_result_projection import project_public_result
        projected = project_public_result(out)
        if projected.get('execution_reproduction', {}).get('status') == 'available':
            recovery['evidence_available'] = True
            from investigation_evidence import build_evidence_packet
            out['investigation'] = {'version': '2.0', 'evidence': build_evidence_packet(out.get('question', ''), out),
                'analysis': {'status': 'not_run', 'reason': 'Request interrupted; no completed security assessment was saved.',
                    'interpretations': [], 'hypotheses': [], 'gaps': [], 'limitations': []}, 'pivots': []}
    if recovery['evidence_available']:
        message = 'The investigation stopped before it finished. Saved search results and recorded calls are available below; no search was repeated.'
    elif recovery['no_dispatch_proven']:
        out['execution_status'] = 'not_executed'
        message = 'The investigation stopped before any model or search was dispatched. No search evidence was collected. Start a new linked attempt to try again.'
    else:
        message = 'The investigation stopped with an unverified outcome. No verified search evidence is available. The saved request and any recorded call receipts remain available; an uncertain operation was not repeated. Inspect the details before starting another attempt.'
    out.update(request_recovery=recovery, failure_message=message, summary=message)
    return out


def enrich_saved_failure(result):
    if result.get('failure_code') != 'REQUEST_RECOVERY_BLOCKED' or result.get('request_recovery'):
        return result
    import case_store
    if case_store.case_store_backend() == 'kvstore':return result
    context = result.get('case_context') or {}
    conn = case_store._connect()
    try:
        pg = case_store.case_store_backend() == 'postgres'
        with conn.cursor() if pg else case_store._sqlite_cursor(conn) as cur:
            query = 'SELECT username,client_submission_id FROM investigation_request_checkpoints WHERE request_id=? AND case_id=? AND node_id=?'
            cur.execute(query.replace('?', '%s') if pg else query,
                (result.get('request_id'), context.get('case_id'), context.get('node_id')))
            identities = cur.fetchall()
    finally:conn.close()
    if len(identities) != 1:return result
    username, submission = identities[0]
    from scripts.investigation_checkpoint import ROOT, _digest
    path = Path(os.environ.get('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(ROOT))) / (_digest(['request-v1', username, submission]) + '.sqlite3')
    saved = snapshot(path, request_id=result.get('request_id'))
    if not saved:return result
    return result_view(result, saved)
