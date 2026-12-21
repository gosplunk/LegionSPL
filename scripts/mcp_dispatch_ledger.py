"""Request-owned, bounded receipts for actual MCP tools/call dispatches.

Initialization/retry reservations are deliberately not dispatches. Query bodies
are fingerprinted, never copied into this diagnostic ledger.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import re
import time

_ACTIVE = ContextVar('agtsmith_mcp_dispatch_ledger', default=None)


@contextmanager
def tracked_mcp_dispatches(limit=200):
    ledger = {'total_dispatched': 0, 'retained': 0, 'dropped': 0, 'calls': []}
    token = _ACTIVE.set((ledger, max(1, int(limit))))
    try:
        yield ledger
    finally:
        _ACTIVE.reset(token)


def dispatch_snapshot():
    active = _ACTIVE.get()
    if active is None:
        return {}
    ledger, _ = active
    return {**ledger, 'calls': [dict(call) for call in ledger['calls']]}


def begin_dispatch(tool, arguments, purpose=''):
    from scripts.investigation_search_budget import claim_search_dispatch
    claim_search_dispatch(tool)
    active = _ACTIVE.get()
    if active is None:
        return None
    ledger, limit = active
    ledger['total_dispatched'] += 1
    if len(ledger['calls']) >= limit:
        ledger['dropped'] += 1
        return None
    query = str(arguments.get('query', ''))
    record = {
        'sequence': ledger['total_dispatched'], 'tool': str(tool),
        'purpose': str(purpose or tool)[:100],
        'query_sha256': hashlib.sha256(query.encode()).hexdigest() if query else None,
        'query_chars': len(query),
        'started_at': datetime.now(timezone.utc).isoformat(),
        'status': 'dispatched', 'response_received': False,
    }
    from playbook_observation import current_graph_node, begin_operation
    node = current_graph_node()
    if isinstance(node, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,100}', node):
        record['graph_node'] = node
    for key in ('earliest_time', 'latest_time', 'row_limit'):
        value = arguments.get(key)
        if isinstance(value, (str, int, float, bool)):
            record[key] = value if not isinstance(value, str) else value[:100]
    ledger['calls'].append(record)
    ledger['retained'] = len(ledger['calls'])
    finish = None
    if node and str(tool).startswith('splunk_'):
        from uuid import uuid4
        record['operation_id'] = uuid4().hex
        finish = begin_operation('splunk', str(tool), operation_id=record['operation_id'])
    return record, time.monotonic(), finish


def received_dispatch(handle, status):
    if handle:
        handle[0].update(response_received=True, http_status=status)


def finish_dispatch(handle, status, error_type='', failure_metadata=None):
    if handle:
        record, started, finish = handle
        record.update(status=status, duration_ms=round((time.monotonic()-started)*1000),
                      completed_at=datetime.now(timezone.utc).isoformat())
        if finish:
            phase = {'cancelled': 'cancelled', 'outcome_unknown': 'unknown'}.get(status)
            finish(status == 'completed', status=phase)
        if error_type:
            record['error_type'] = str(error_type)[:100]
        if isinstance(failure_metadata, dict):
            from scripts.mcp_result_status import bounded_backend_metadata
            record['backend_failure'] = bounded_backend_metadata(failure_metadata)
