"""Case workspace actions built on saved evidence and the existing investigation graph.

There is no search implementation here. Collection dispatches the same signed
pivot requests as the Investigation controller. Review calls the existing typed
security review node with a frozen saved-evidence packet and a zero-search budget.
"""
from __future__ import annotations
from copy import deepcopy
import secrets
import threading
import time

import case_workspace_store as store
from scripts.case_operation_budget import configured_limits, operation_budget
from scripts.investigation_context import CANCEL, InvestigationCancelled, check_investigation_cancelled

_WORKER_ID = secrets.token_hex(16)
_ACTIVE = {}
_LOCK = threading.RLock()


def _saved(case_id, node_id):
    from case_store import load_case_node
    from public_result_projection import project_public_result
    saved = load_case_node(case_id, node_id)
    if not saved:
        raise ValueError('Saved evidence step not found')
    return project_public_result(saved)


def workspace(case_id):
    doc = store.load_workspace(case_id)
    operations = store.list_operations(case_id)
    for op in operations:
        if op['status'] in {'running', 'queued'} and op.get('worker_id') != _WORKER_ID:
            op['status'] = 'interrupted'
            op['limitations'] = [*op['limitations'], 'Worker stopped. No automatic redispatch; inspect saved checks before explicitly resuming.']
    return {'case': doc, 'operations': operations}


def _has_saved_search_evidence(saved, *, require_complete=False):
    """Accept verified child receipts without inventing a dispatched parent.

    Call only after the normal saved-result public projection has revalidated
    the query hashes and wire bounds. Every successful branch and retained
    record must be accounted for; a partial step is reviewable, not collectible
    as though its whole answer succeeded.
    """
    reproduction = saved.get('execution_reproduction') or {}
    if reproduction.get('status') == 'available':
        return True  # Preserve the existing single-search admission contract.
    if reproduction.get('status') != 'source_branches_available':
        return False
    execution = saved.get('source_execution') or {}
    branches = execution.get('branches') or []
    successful = [b for b in branches if b.get('status') in {'complete', 'incomplete'}]
    packet = (saved.get('investigation') or {}).get('evidence') or {}
    if not 1 < len(branches) <= 4 or not successful or not (packet.get('query') or {}).get('executed'):
        return False
    if require_complete and any(b.get('status') != 'complete' for b in branches):
        return False
    for branch in successful:
        if not any(receipt.get('dataset') == branch.get('dataset')
                and receipt.get('status') == branch.get('status')
                and receipt.get('query_args') == branch.get('query_args')
                for receipt in reproduction.get('source_queries', [])):
            return False
    sources = {((b.get('dataset') or {}).get('index'), (b.get('dataset') or {}).get('sourcetype'))
        for b in successful}
    if any(not all(isinstance(v, str) and v for v in pair) for pair in sources):
        return False
    return all((record.get('fields', {}).get('index'), record.get('fields', {}).get('sourcetype')) in sources
        for record in packet.get('records', []))


def collection_plan(case_id, node_id, seed_refs=None):
    from case_store import load_case_node
    from investigation_pivots import resolve_investigation_pivot
    saved = _saved(case_id, node_id)
    inv = saved.get('investigation') or {}
    packet = inv.get('evidence') or {}
    query = packet.get('query') or {}
    if not _has_saved_search_evidence(saved, require_complete=True) or not query.get('answer_supported'):
        raise ValueError('Collection requires a saved supported search with verified execution receipts')
    known = {r['id'] for group in ('records', 'facts') for r in packet.get(group, [])}
    if query.get('id'):
        known.add(query['id'])
    refs = seed_refs if seed_refs is not None else [query.get('id')]
    if not isinstance(refs, list) or not refs or len(refs) > 100 or any(not isinstance(r, str) or r not in known for r in refs):
        raise ValueError('Select evidence references from the saved parent step')
    candidates = [p for p in inv.get('pivots', []) if p.get('version') == '2.0']
    if query.get('id') not in refs:
        facts = {f['id']: f for f in packet.get('facts', [])}
        def records_for(values):
            return {record for ref in values for record in ([ref] if ref not in facts else facts[ref].get('source_refs', []))}
        seed_records = records_for(refs)
        candidates = [p for p in candidates if seed_records & (
            set((p.get('provenance') or {}).get('record_refs') or [])
            or records_for(p.get('evidence_refs', [])))]

    # Related activity adds context first, while entity checks and explicit time
    # expansion remain available. Ranking does not alter the signed candidate.
    candidates.sort(key=lambda p: (p.get('pivot_kind') != 'related_events', p.get('index', 0)))
    checks = []
    raw = load_case_node(case_id, node_id)
    for candidate in candidates[:3]:
        availability = deepcopy(candidate.get('availability') or {})
        try:
            resolve_investigation_pivot(raw, candidate['signature'])
            availability = {'status': 'available', 'reason': 'Saved evidence and read-only policy support this proposed check; the graph rechecks accessible sources, semantics and SPL before execution.'}
        except (ValueError, PermissionError) as exc:
            availability = {'status': 'unavailable', 'reason': str(exc)[:600]}
        question = candidate['next_question']
        legacy_related = candidate.get('pivot_kind') == 'related_events' and question.startswith('Show records where ')
        preview_limit = 100 if legacy_related or candidate.get('record_preview_limit') == 100 else None
        scope_change = deepcopy(candidate['scope_change'])
        if legacy_related:
            question = 'Show up to 100 records' + question[len('Show records'):]
            scope_change['description'] += ' Returns a bounded preview of up to 100 records; this is not a total activity count.'
        checks.append({'id': candidate['id'], 'signature': candidate['signature'], 'title': candidate['title'],
            'question': question, 'original_question': candidate['next_question'], 'record_preview_limit': preview_limit, 'reason': candidate['reason'],
            'seed_evidence_refs': candidate.get('evidence_refs', []), 'entities': candidate.get('target_values', []),
            'sources': candidate['required_data'], 'time': candidate.get('effective_time', {}),
            'scope_change': scope_change, 'availability': availability})
    limits = configured_limits()
    doc = store.load_workspace(case_id)
    plan = {'version': '1.0', 'case_id': case_id, 'input_revision': doc['revision'], 'parent_node_id': node_id,
        'parent_packet_id': packet['packet_id'], 'seed_evidence_refs': refs,
        'entities': [{'field': f['field'], 'value': f['value'], 'evidence_ref': f['id']}
            for f in packet.get('facts', []) if f.get('kind') == 'entity' and
            (query.get('id') in refs or f['id'] in refs or set(f.get('source_refs', [])) & set(refs))],
        'sources': query.get('scope', []), 'time': query.get('effective_time', {}), 'checks': checks,
        'limits': limits, 'unavailable_checks': [
            {'title': 'Other sources and unverified fields', 'reason': 'No authorized, schema-grounded saved check is available. Ask a new bounded question to discover applicable sources.'}],
        'limitations': ['Read-only evidence collection. No response actions.',
            'All checks share the displayed search, model-call and elapsed-time allowance, including discovery and failed calls.',
            'Only recorded source fields and validated pivots are eligible. Completed checks survive failures and cancellation.',
            'Search results remain bounded previews; neither unique activities nor complete fleet coverage is established.']}
    plan['fingerprint'] = store.digest(plan)
    return plan


def _review_snapshot(case_id, revision):
    doc = store.load_workspace(case_id, revision)
    packet = {'version': '1.0', 'packet_id': 'evidence:' + store.digest([case_id, revision])[:24],
        'question': doc['original_question'], 'facts': [], 'records': [], 'source_definitions': [],
        'derived_evidence': [], 'limitations': [], 'queries': [],
        'query': {'executed': True, 'execution_status': 'complete', 'answer_supported': True}}
    included, omitted, source_limitations = [], [], []
    seen = {key: set() for key in ('facts', 'records', 'source_definitions', 'derived_evidence')}
    # Prefer recent evidence but keep every saved record identity. Review prompt
    # selection is further bounded by the existing two-unit specialist budget.
    for node in reversed(doc['nodes']):
        result = _saved(case_id, node['node_id'])
        source = (result.get('investigation') or {}).get('evidence') or {}
        if not _has_saved_search_evidence(result):
            omitted.append({'node_id': node['node_id'], 'reason': 'Verified saved search receipt unavailable; historical content remains readable.'})
            continue
        if len(packet['records']) + len(source.get('records', [])) > 1000 or len(included) >= 30:
            omitted.append({'node_id': node['node_id'], 'reason': 'Case review snapshot bound (30 steps / 1000 retained records)'})
            continue
        included.append({'node_id': node['node_id'], 'request_id': result.get('request_id'),
            'packet_id': source.get('packet_id'), 'sha256': store.digest(source)})
        packet['queries'].append(deepcopy(source.get('query') or {}))
        if (result.get('source_execution') or {}).get('partial_sources'):
            source_limitations.append('Saved step ' + str(result.get('request_id') or node['node_id'])
                + ' contains partial source results. Review includes only retained records from verified successful branches; failed sources are not evidence of zero activity.')
        for key in seen:
            for item in source.get(key, []):
                identity = item.get('id') or store.digest(item)
                if identity not in seen[key]:
                    packet[key].append(deepcopy(item)); seen[key].add(identity)
    packet['limitations'] = ['This is a snapshot of retained evidence, not the complete Splunk dataset. Source searches may themselves be capped; omitted source records are not counted by this review.',
        'Only the explicitly recorded selected units are supplied to the configured security model.',
        'Shared entity values and event timestamps describe recorded relationships; they do not establish causation or unique activities.',
        *source_limitations]
    return doc, packet, included, omitted


def review_plan(case_id, revision):
    from investigation_evidence import build_specialist_prompts
    doc, packet, included, omitted = _review_snapshot(case_id, revision)
    prompts = build_specialist_prompts(packet, doc['original_question'], kind='security')
    selected = [{'record_id': u['record_id'], 'fact_id': u['id'], 'packet_hash': p.manifest['packet_hash']}
        for u, system, p in prompts]
    return {'version': '1.0', 'case_id': case_id, 'input_revision': revision,
        'included_steps': included, 'omitted_steps': omitted, 'retained_records': len(packet['records']),
        'selected_units': selected, 'omitted_record_ids': [r['id'] for r in packet['records'] if r['id'] not in {u['record_id'] for u in selected}],
        'limits': {**configured_limits(), 'searches': 0, 'checks': 1}, 'limitations': packet['limitations'],
        'snapshot_sha256': store.digest(packet), 'available': bool(selected)}


def start_collection(service, user, data):
    case_id = str(data.get('case_id') or '')
    # Replay is checked in the store against the original immutable payload;
    # starting a duplicate must not depend on a now-advanced case revision.
    for op in store.list_operations(case_id):
        if op['actor'] == user['username'] and op['submission_id'] == data.get('client_submission_id'):
            _, fresh = store.create_operation(case_id, kind='collection', actor=user['username'],
                submission_id=data['client_submission_id'], expected_revision=data.get('revision'), payload=data, plan={})
            return op
    plan = collection_plan(case_id, str(data.get('parent_node_id') or ''), data.get('seed_evidence_refs'))
    if data.get('plan_fingerprint') != plan['fingerprint']:
        raise store.WorkspaceConflict('The displayed collection plan changed. Reopen it before starting.')
    selected = data.get('check_ids')
    if not isinstance(selected, list) or not selected or len(selected) > 3 or len(set(selected)) != len(selected):
        raise ValueError('Select one to three displayed checks')
    available = {c['id']: c for c in plan['checks'] if c['availability']['status'] == 'available'}
    if any(i not in available for i in selected):
        raise ValueError('A selected check is unavailable')
    plan['selected_check_ids'] = selected
    op, fresh = store.create_operation(case_id, kind='collection', actor=user['username'],
        submission_id=data.get('client_submission_id'), expected_revision=data.get('revision'), payload=data, plan=plan)
    if fresh:
        _launch(service, user, op)
    return op


def start_review(service, user, data):
    case_id = str(data.get('case_id') or '')
    for op in store.list_operations(case_id):
        if op['actor'] == user['username'] and op['submission_id'] == data.get('client_submission_id'):
            store.create_operation(case_id, kind='review', actor=user['username'], submission_id=data['client_submission_id'],
                expected_revision=data.get('revision'), payload=data, plan={})
            return op
    revision = data.get('revision')
    if type(revision) is not int:
        raise ValueError('A saved case revision is required')
    plan = review_plan(case_id, revision)
    if not plan['available']:
        raise ValueError('This revision has no complete saved record suitable for the configured bounded security review. Evidence and scoped zero results remain available.')
    op, fresh = store.create_operation(case_id, kind='review', actor=user['username'],
        submission_id=data.get('client_submission_id'), expected_revision=revision, payload=data, plan=plan)
    if fresh:
        _launch(service, user, op)
    return op


def cancel(case_id, operation_id, actor):
    op = store.load_operation(case_id, operation_id)
    if op['actor'] != actor:
        raise PermissionError('Only the operation owner may cancel it')
    if op['status'] not in {'running', 'queued'}:
        return op
    op = store.mutate_operation(case_id, operation_id, lambda o: o.update(cancel_requested=True), event='cancellation_requested')
    with _LOCK:
        if operation_id in _ACTIVE:
            _ACTIVE[operation_id].set()
    return op


def retry(service, user, case_id, operation_id):
    op = store.load_operation(case_id, operation_id)
    if op['actor'] != user['username']:
        raise PermissionError('Only the operation owner may resume it')
    if op['kind'] != 'collection':
        raise ValueError('Review retries require an explicit new review of a saved revision')
    with _LOCK:
        if operation_id in _ACTIVE:
            raise store.WorkspaceConflict('Operation is still running; wait for cancellation to finish')
    if op['status'] == 'complete':
        return op
    # Completed checks are immutable; pending checks retain their unique request
    # keys. Failed/uncertain dispatched checks are not automatically repeated.
    _launch(service, user, op)
    return store.load_operation(case_id, operation_id)


def _launch(service, user, op):
    with _LOCK:
        if op['id'] in _ACTIVE:
            return
        event = threading.Event()
        _ACTIVE[op['id']] = event
    def claim(o):
        if o['status'] == 'complete':
            raise store.WorkspaceConflict('Operation already completed')
        o.update(status='running', worker_id=_WORKER_ID, cancel_requested=False, attempt=o['attempt'] + 1)
    try:
        op = store.mutate_operation(op['case_id'], op['id'], claim, event='started')
    except BaseException:
        with _LOCK:
            _ACTIVE.pop(op['id'], None)
        raise
    threading.Thread(target=_worker, args=(service, deepcopy(user), op, event), daemon=True,
        name='legion-' + op['id']).start()


def _worker(service, user, op, event):
    cid, oid = op['case_id'], op['id']
    token = CANCEL.set(event)
    def budget_saved(receipt):
        store.mutate_operation(cid, oid, lambda o: o.update(budget=receipt))
    status = 'failed'
    try:
        with service.investigation_model_assignments(), operation_budget(op['plan']['limits'], op.get('budget') or {}, started_at=op['created_at'], persist=budget_saved):
            if op['kind'] == 'collection':
                status = _collect(service, user, op)
            else:
                status = _review(service, op)
    except InvestigationCancelled:
        status = 'cancelled'
    except Exception as exc:
        # Provider/server details and secrets do not enter the public operation.
        store.mutate_operation(cid, oid, lambda o: o['limitations'].append('Operation stopped: ' + type(exc).__name__ + '. Completed evidence is preserved.'))
    finally:
        try:
            store.mutate_operation(cid, oid, lambda o: o.update(status=status, finished_at=int(time.time())), event=status)
        finally:
            CANCEL.reset(token)
            with _LOCK:
                _ACTIVE.pop(oid, None)


def _collect(service, user, op):
    cid, oid, plan = op['case_id'], op['id'], op['plan']
    for check in plan['checks']:
        if check['id'] not in plan['selected_check_ids']:
            continue
        check_investigation_cancelled()
        latest = store.load_operation(cid, oid)
        previous = next((c for c in latest['checks'] if c['id'] == check['id']), None)
        if previous and previous['status'] != 'running':
            continue
        submission = 'collect_' + store.digest([oid, check['id']])[:40]
        def started(o):
            if not any(c['id'] == check['id'] for c in o['checks']):
                o['checks'].append({'id': check['id'], 'title': check['title'], 'status': 'running',
                    'client_submission_id': submission, 'started_at': int(time.time()), 'request_id': '', 'node_id': ''})
        store.mutate_operation(cid, oid, started)
        parent = _saved(cid, plan['parent_node_id'])
        payload = {'question': check['question'], 'case_id': cid, 'parent_node_id': plan['parent_node_id'],
            'client_submission_id': submission, 'pipeline': 'multi_model', 'write_artifact': True,
            'mode': (parent.get('request_context') or {}).get('mode', 'live'),
            'pivot_context': {'case_id': cid, 'current_node_id': plan['parent_node_id']},
            'pivot_candidate': {'version': '2.0', 'signature': check['signature']}}
        result, failure = {}, None
        try:
            if check.get('record_preview_limit'):
                # The displayed plan adds an explicit row bound to the saved
                # surrounding-activity question. Revalidate its signed seed,
                # then use the normal bounded native follow-up contract.
                from case_store import load_case_node
                from investigation_pivots import resolve_investigation_pivot
                resolved = resolve_investigation_pivot(load_case_node(cid, plan['parent_node_id']), check['signature'])
                if resolved['question'] != check['original_question']:
                    raise ValueError('Saved collection seed changed')
                payload.pop('pivot_candidate'); payload.pop('pivot_context')
                payload.update(result_row_limit=check['record_preview_limit'],
                    earliest_time=check['time']['earliest_time'], latest_time=check['time']['latest_time'])
            parsed, error = service._parse_ask_request_data(payload, user=user)
            if error:
                raise ValueError(error)
            response = service._execute_ask_request(parsed, user)
            result = response.get('result') or {}
        except Exception as exc:
            failure = exc
            result = getattr(exc, 'failed_case_result', None) or (getattr(exc, 'payload', {}) or {}).get('result') or {}
        outcome = service._investigation_result_outcome(result) if result else {}
        check_status = ('cancelled' if isinstance(failure, InvestigationCancelled) else 'failed' if failure else
            'complete' if outcome.get('success') else 'clarification' if outcome.get('code') == 'clarification' else 'partial')
        receipt = {'status': check_status, 'finished_at': int(time.time()), 'request_id': result.get('request_id', ''),
            'node_id': (result.get('case_context') or {}).get('node_id', ''),
            'outcome': outcome, 'rows_returned': result.get('rows_returned'),
            'collection_extent': {'kind': 'bounded_preview' if check.get('record_preview_limit') else 'saved_query_result',
                'record_limit': check.get('record_preview_limit'), 'population_complete': False,
                'at_record_limit': bool(check.get('record_preview_limit') and (result.get('rows_returned') or 0) >= check['record_preview_limit']),
                'omitted_source_records': None},
            'result_meaning': ((result.get('investigation') or {}).get('evidence') or {}).get('query', {}).get('result_meaning', {}),
            'executed_query_args': result.get('executed_query_args', {}),
            'execution_reproduction': result.get('execution_reproduction', {}),
            'search_receipts': result.get('actual_mcp_dispatches', {}),
            'evidence_refs': [r['id'] for r in ((result.get('investigation') or {}).get('evidence') or {}).get('records', [])],
            'limitation': type(failure).__name__ if failure else ''}
        def finished(o):
            next(c for c in o['checks'] if c['id'] == check['id']).update(receipt)
        store.mutate_operation(cid, oid, finished, event='check_saved')
        if isinstance(failure, InvestigationCancelled):
            raise failure
    checks = store.load_operation(cid, oid)['checks']
    return 'complete' if checks and all(c['status'] == 'complete' for c in checks) else 'partial'


def _review(service, op):
    from langgraph_multi_model_soc import security_evidence_review_node
    from investigation_behaviors import build_attack_context
    from scripts.inference_tasks import TASK_TRACKER, tracked_investigation
    from runtime_config import investigation_model_assignments
    cid, oid, plan = op['case_id'], op['id'], op['plan']
    doc, packet, included, omitted = _review_snapshot(cid, op['input_revision'])
    if store.digest(packet) != plan['snapshot_sha256']:
        raise ValueError('Saved revision evidence changed; prepare a new review')
    state = {'question': doc['original_question'], 'investigation_evidence': packet,
        'validation_ok': True, 'supported': True, 'stage_logs': [], 'investigation_id': oid}
    try:
        with investigation_model_assignments(), tracked_investigation(oid):
            state.update(security_evidence_review_node(state))
            attacks = [build_attack_context((_saved(cid, n['node_id']).get('investigation') or {}).get('evidence') or {},
                state.get('investigation_analysis') or {}) for n in included]
            combined = {'status': 'available', 'supported': [], 'candidates': [], 'dataset': {},
                'reviewed_record_ids': [], 'limitations': packet['limitations']}
            statuses = {attack.get('review_status') for attack in attacks}
            combined['review_status'] = next((status for status in ('mapped', 'insufficient_evidence', 'unavailable')
                if status in statuses), 'not_assessed')
            for attack in attacks:
                combined['dataset'] = attack.get('dataset', {})
                for key in ('supported', 'candidates', 'reviewed_record_ids'):
                    combined[key].extend(attack.get(key, []))
            state['investigation_attack'] = combined
    finally:
        calls = service.project_public_result({'actual_model_calls': TASK_TRACKER.for_investigation(oid).get('recent', [])}).get('actual_model_calls', [])
        store.mutate_operation(cid, oid, lambda o: o.update(actual_model_calls=calls))
    analysis = state.get('investigation_analysis') or {}
    # Chronology/relationships are deterministic, visibly distinct from the
    # model-selected assessment. Every entry points back to a retained record.
    chronology = [{'time': r['fields'].get('_time'), 'evidence_ref': r['id'],
        'entities': {k: r['fields'][k] for k in ('host','user','src','src_ip') if k in r['fields']}}
        for r in packet['records'] if r['fields'].get('_time') is not None]
    chronology.sort(key=lambda row: str(row['time']))
    relations = {}
    for f in packet['facts']:
        if f.get('kind') == 'entity':
            key = (f['field'], str(f['value']))
            relations.setdefault(key, set()).update(f.get('source_refs', []))
    result = {'assessment': analysis, 'attack': state.get('investigation_attack'),
        'evidence': packet, 'chronology': chronology[:100],
        'chronology_omitted': max(0, len(chronology) - 100),
        'relationships': [{'field': k[0], 'value': k[1], 'evidence_refs': sorted(v)} for k,v in relations.items() if len(v)>1][:40],
        'searches_dispatched': 0, 'input_revision': op['input_revision'],
        'producer': {'method': 'existing_typed_security_review', 'model_calls': calls},
        'limitations': packet['limitations']}
    store.mutate_operation(cid, oid, lambda o: o.update(result=result))
    return 'complete' if analysis.get('status') == 'complete' else 'partial' if analysis.get('status') == 'partial' else 'failed'
