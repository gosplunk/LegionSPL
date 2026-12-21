"""Failure facts only: retain graph attribution without exposing model contents."""
from __future__ import annotations

from functools import wraps
import re
from urllib.parse import urlsplit, urlunsplit


def retain_node_failure(name, function):
    """Capture the node actually invoked, including non-streaming investigations."""
    @wraps(function)
    def invoke(state):
        try:
            return function(state)
        except Exception as exc:
            exc.failed_stage = name
            prior = getattr(exc, 'last_state', {})
            exc.last_state = {**dict(state), **(prior if isinstance(prior, dict) else {})}
            raise
    return invoke


def _stage(value):
    return value if isinstance(value, str) and re.fullmatch(r'[a-z][a-z0-9_]{0,79}', value) else ''


def safe_model_endpoint(value):
    """Never publish URL credentials, query parameters or arbitrary path tokens."""
    if not isinstance(value, str):
        return ''
    try:
        url = urlsplit(value)
        if url.scheme not in {'http', 'https'} or not url.hostname:
            return ''
        host = '[' + url.hostname + ']' if ':' in url.hostname else url.hostname
        netloc = host + (':' + str(url.port) if url.port else '')
        path = url.path if url.path in {'/api/chat', '/api/generate', '/v1/chat/completions', '/v1/responses'} else ''
        return urlunsplit((url.scheme, netloc, path, '', ''))
    except ValueError:
        return ''


def public_failure_diagnostics(exc):
    state = getattr(exc, 'last_state', {})
    state = state if isinstance(state, dict) else {}
    failed = _stage(getattr(exc, 'failed_stage', '')) or _stage(getattr(exc, 'failed_node', ''))
    completed = []
    seen = set()
    for entry in (state.get('stage_logs') or [])[-100:]:
        if not isinstance(entry, dict):
            continue
        name = _stage(entry.get('stage'))
        if not name or name == failed or name in seen:
            continue
        seen.add(name)
        item = {'stage': name}
        duration = entry.get('duration_ms')
        if isinstance(duration, (int, float)) and not isinstance(duration, bool) and 0 <= duration <= 2**53 - 1:
            item['duration_ms'] = duration
        completed.append(item)
    calls = getattr(exc, 'actual_model_calls', [])
    models = []
    for call in calls[-200:] if isinstance(calls, list) else []:
        if not isinstance(call, dict):
            continue
        item = {k: call[k][:300] for k in ('role', 'model', 'node_id')
                if isinstance(call.get(k), str)}
        metrics = call.get('metrics') if isinstance(call.get('metrics'), dict) else {}
        endpoint = safe_model_endpoint(call.get('endpoint') or metrics.get('endpoint') or metrics.get('endpoint_url'))
        if endpoint:
            item['endpoint'] = endpoint
        if isinstance(call.get('success'), bool):
            item['success'] = call['success']
        models.append(item)
    result = {'failed_stage': failed or 'unknown', 'completed_stages': completed,
              'failure_model_calls': models}
    journal = getattr(exc, 'execution_journal', None)
    if isinstance(journal, dict):
        from playbook_observation import public_receipt
        events = journal.get('events') if isinstance(journal.get('events'), list) else []
        result['execution_journal'] = {'version': '1.0',
            'events': [receipt for event in events[:512] if (receipt := public_receipt(event))],
            'truncated': bool(journal.get('truncated') or len(events) > 512)}
    planner = state.get('planner_output')
    if isinstance(planner, dict) and _stage(planner.get('intent')):
        result['intent'] = planner['intent']
    return result
