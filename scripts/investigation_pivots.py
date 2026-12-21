"""Analyst-selected child questions, resolved from durable server evidence.

Suggestions have no execution authority. Selection only prepares a new bounded
question for the existing planner/writer/validation graph; it never returns SPL
to execute directly.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import hmac
import json
import re


def _signature(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=False).encode()).hexdigest()


def _scopes(packet, parent_query):
    scopes = (packet.get('query') or {}).get('scope') or []
    if not scopes:
        from environment_profile import query_dataset_provenance
        receipt = query_dataset_provenance(str(parent_query.get('query', '')))
        scopes = [row['dataset'] for row in receipt.get('datasets', [])]
    return [dict(row) for row in scopes if isinstance(row, dict)
            and row.get('index') and row.get('sourcetype')]


def _available(scope, inventory):
    if not isinstance(inventory, dict):
        return False
    return any(row.get('index') == scope.get('index') and scope.get('sourcetype') in row.get('sourcetypes', [])
               for row in inventory.get('indexes', []) if isinstance(row, dict))


def _question_scope(scope):
    from spl_field_strategy import _safe_spl_literal
    return f' in index="{_safe_spl_literal(scope["index"])}" sourcetype="{_safe_spl_literal(scope["sourcetype"])}"'


def build_investigation_pivots(question, packet, analysis, *, parent_query, inventory, related_record_limit=100):
    if related_record_limit not in {None, 100}:
        raise ValueError('Unsupported surrounding record preview bound')
    query = packet.get('query') or {}
    if not query.get('executed') or query.get('execution_status') != 'complete' or not query.get('answer_supported'):
        return []
    scopes = _scopes(packet, parent_query)
    if not scopes:
        return []
    # Multi-source evidence offers explicit source choices. Each choice keeps
    # only facts witnessed in that source; no first-source inference or invented
    # cross-source entity identity is used. Selection still creates a new graph.
    if len(scopes) > 1:
        choices = []
        for scope in scopes:
            subset = deepcopy(packet)
            records = [r for r in packet.get('records', [])
                if all((r.get('fields') or {}).get(k) == scope[k] for k in ('index', 'sourcetype'))]
            if not records:
                continue  # Missing per-source attribution is not a zero witness.
            ids = {r['id'] for r in records}
            subset['records'] = records
            subset['facts'] = []
            for fact in packet.get('facts', []):
                refs = [ref for ref in fact.get('source_refs', []) if ref in ids]
                if fact.get('kind') == 'entity' and refs:
                    subset['facts'].append({**deepcopy(fact), 'source_refs': refs,
                        'returned_record_count': len(refs)})
            subset['query']['scope'] = [scope]
            for row in build_investigation_pivots(question, subset, analysis,
                    parent_query=parent_query, inventory=inventory,
                    related_record_limit=related_record_limit):
                row['title'] += ' · ' + scope['index'] + '/' + scope['sourcetype']
                # Title is presentation only; preserve the signed source meaning.
                row.pop('signature', None); row.pop('id', None); row.pop('index', None)
                row['signature'] = _signature(row)
                row['id'] = 'pivot:' + row['signature'][:24]
                row['index'] = len(choices)
                choices.append(row)
        return choices
    fresh_inventory = (inventory or {}).get('inventory_receipt', {}).get('version') == 'source-inventory/2'
    proposed_time = {key: parent_query.get(key) for key in ('earliest_time', 'latest_time')}
    if any(value is None for value in proposed_time.values()):
        return []
    pivots = []
    from investigation_clarification import pivot_effective_time_metadata
    # The evidence packet carries exact execution endpoints independently of
    # the logical relative request. Resolution re-derives these from the saved
    # server result before accepting any selected candidate.
    time_parent = {'request_time_bounds': proposed_time,
        'graph_checkpoint': {'version': '1.0', 'persistent': True,
            'execution_time': {'mode': 'saved_dispatch_bounds',
                'requested_bounds': proposed_time, 'execution_bounds': query.get('effective_time') or {}}}}
    from spl_field_strategy import _safe_spl_literal
    from query_policy import validate_query_args

    def add(kind, title, reason, refs, *, entity=None, next_question='', time=None, broadens=False,
            scope_kind=None, scope_description=None):
        available = len(scopes) == 1 and _available(scopes[0], inventory)
        why = 'Returned evidence supports this bounded follow-up.' if available else (
            'Choose which evidenced source to investigate.' if len(scopes) != 1
            else 'The required source is not present in current connection inventory.')
        # Permission remains separate from source availability and analyst intent.
        try:
            permitted, policy_reason = validate_query_args({**parent_query, **(time or proposed_time)}, question=question)
        except (ValueError, TypeError):
            permitted, policy_reason = False, 'invalid_parent_scope'
        if not permitted:
            available, why = False, 'Current access/search policy blocks this scope: ' + str(policy_reason)
        timing = pivot_effective_time_metadata(time_parent, time or proposed_time)
        if available and not timing['effective_time']:
            available, why = False, 'The original effective time window is unavailable. Choose an explicit new time window.'
        row = {'version': '2.0', 'pivot_kind': kind, 'title': title, 'recommendation': reason,
            'reason': reason, 'evidence_refs': list(refs), 'parent_packet_id': packet['packet_id'],
            'proposed_time': deepcopy(time or proposed_time), **timing, 'required_data': deepcopy(scopes),
            'scope_change': {'kind': scope_kind or ('time_extension' if broadens else 'narrow'), 'broadens': broadens,
                'description': scope_description or ('Explicitly expands the start of the original effective window while retaining its end; no new sources are selected.' if broadens
                else 'Keeps the evidenced source and original effective time window. Narrows to the selected returned value.')},
            'availability': {'status': 'available' if available else 'conditional', 'reason': why},
            'execution_mode': 'validated_graph_question', 'next_question': next_question,
            'base_question': question, 'target_values': [], 'target_type': 'scope',
            'provenance': {'source': 'executed_search', 'packet_id': packet['packet_id']}}
        if fresh_inventory:
            row['source_discovery_contract'] = 'fresh_child_inventory/1'
            if available:
                row['availability']['reason'] = 'Saved evidence supports this source choice. The new investigation rechecks accessible sources and semantics before searching.'
        if entity:
            field, value = entity['field'], entity['value']
            row.update(target_field=field, target_type='field', target_label=field, target_values=[value])
            row['provenance'].update(source='returned_evidence', source_field=field, target_field=field,
                fact_id=entity['id'], record_refs=deepcopy(entity.get('source_refs', [])))
        if kind == 'related_events' and related_record_limit is not None:
            row['record_preview_limit'] = related_record_limit
        row['signature'] = _signature(row)
        row['id'] = 'pivot:' + row['signature'][:24]
        row['index'] = len(pivots)
        pivots.append(row)

    # Rank a small set using actual returned entities, not generic playbook text.
    entities = [f for f in packet.get('facts', []) if isinstance(f, dict) and f.get('kind') == 'entity'
        and isinstance(f.get('field'), str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', f['field'])]
    suggested = {p.get('fact_id') for p in analysis.get('pivot_requests', []) if isinstance(p, dict)}
    entities.sort(key=lambda f: (f.get('id') not in suggested, -f.get('returned_record_count', 0), f['field'], str(f['value'])))
    from analyst_requirements import build_analyst_requirement_contract
    requirements = build_analyst_requirement_contract(question)
    required_entities = set()
    if not any(item.kind == 'unsupported_boolean_expression' for item in requirements.required_literals):
        exact = {}
        for predicate in requirements.population_authority.predicates:
            if predicate.operator in {'=', '=='} and predicate.authority == 'USER_EXPLICIT' and '*' not in str(predicate.value):
                exact.setdefault(predicate.field, set()).add(str(predicate.value))
        required_entities = {(field, next(iter(values))) for field, values in exact.items() if len(values) == 1}
    used_fields = set()
    for fact in entities:
        if len(pivots) >= 2:
            break
        if fact['field'] in used_fields:
            continue
        if (fact['field'], str(fact['value'])) in required_entities:
            continue  # Already required; repeating it is not a new investigation.
        used_fields.add(fact['field'])
        value = str(fact['value'])
        try:
            literal = _safe_spl_literal(value)
            suffix = _question_scope(scopes[0]) if len(scopes) == 1 else ''
        except ValueError:
            continue
        child = question.rstrip().rstrip('.?') + f' where {fact["field"]}="{literal}"' + suffix
        add('inspect_entity', f'Inspect {fact["field"]}: {value}',
            f'This value occurs in {fact["returned_record_count"]} retained result rows. Examine its records within the same requested scope.',
            [fact['id']], entity=fact, next_question=child)
    if entities and len(scopes) == 1:
        fact = entities[0]
        # An explicit analyst-selected filter expansion can reveal surrounding
        # activity; do not silently run it or preserve a failure-only predicate.
        literal = _safe_spl_literal(str(fact['value']))
        prefix = 'Show up to 100 records' if related_record_limit else 'Show records'
        child = prefix + f' where {fact["field"]}="{literal}"' + _question_scope(scopes[0])
        add('related_events', f'Examine other records for {fact["field"]}: {fact["value"]}',
            'Check surrounding activity for this returned value. This removes the prior event filters, while keeping the same source and time window.',
            [fact['id']], entity=fact, next_question=child, broadens=True,
            scope_kind='filter_extension', scope_description='Explicitly removes the parent event filters. Keeps the same source, selected entity and original effective time window.' + (' Returns up to 100 records, not a total activity count.' if related_record_limit else ''))
    # Zero does not imply suspicious activity. An explicit time expansion is a
    # useful optional next action only when the original time phrase is bound.
    if not packet.get('records') and len(scopes) == 1:
        match = re.fullmatch(r'-(\d+)([mh])', str(proposed_time.get('earliest_time', '')))
        if match and proposed_time.get('latest_time') == 'now':
            minutes = int(match[1]) * (60 if match[2] == 'h' else 1)
            extended = minutes * 4
            if 0 < extended <= 1440:
                # The time contract's source_span may cover the entire sentence.
                # Rewrite only one identifiable relative phrase; keep every
                # population/filter word and verify the resulting time contract.
                phrases = list(re.finditer(r'\b(?:last|past)\s+(?:(?:\d+|one|an?)\s+)?(?:hours?|minutes?)\b', question, re.I))
                if len(phrases) == 1:
                    start, end = phrases[0].span()
                    phrase = f'last {extended // 60} hours' if extended % 60 == 0 else f'last {extended} minutes'
                    bound = f'-{extended // 60}h' if extended % 60 == 0 else f'-{extended}m'
                    child = question[:start] + phrase + question[end:]
                    child = child.rstrip().rstrip('.?') + _question_scope(scopes[0])
                    from analyst_requirements import build_analyst_requirement_contract
                    child_time = build_analyst_requirement_contract(child).time
                    if child_time.earliest != bound or child_time.latest != 'now':
                        return pivots
                    query_fact = next((f['id'] for f in packet.get('facts', []) if f.get('kind') == 'query_result'), '')
                    add('extend_time', f'Check the {phrase}',
                        'No matching records were returned. This optionally checks a wider window; it does not imply suspicious activity.',
                        [query_fact] if query_fact else [], next_question=child,
                        time={'earliest_time': bound, 'latest_time': 'now'}, broadens=True)
    return pivots


def resolve_investigation_pivot(saved_result, signature):
    """Resolve only a persisted v2 candidate; client-provided SPL is ignored."""
    from environment_profile import load_environment_profile
    envelope = saved_result.get('investigation') or {}
    packet = deepcopy(envelope.get('evidence') or {})
    candidates = envelope.get('pivots') or []
    selected = next((row for row in candidates if isinstance(row, dict)
        and isinstance(row.get('signature'), str) and isinstance(signature, str)
        and hmac.compare_digest(row['signature'], signature)), None)
    if not selected or selected.get('version') != '2.0':
        raise ValueError('pivot_context_expired: Reopen the parent investigation and choose a current suggested pivot.')
    from investigation_clarification import pivot_effective_time_metadata, parent_execution_time_context
    bounds = {key: (saved_result.get('query_args') or {}).get(key) for key in ('earliest_time', 'latest_time')}
    packet.setdefault('query', {})['effective_time'] = pivot_effective_time_metadata(saved_result, bounds)['effective_time']
    inventory = load_environment_profile()
    if selected.get('source_discovery_contract') == 'fresh_child_inventory/1':
        # A saved suggestion is not a current permission attestation. Preparing
        # it must not depend on an unrelated administrative/global catalog.
        # Child graphs always perform fresh identity-scoped discovery before
        # any answer execution; this function performs no tool dispatch.
        inventory = {'indexes': [{'index': scope['index'], 'sourcetypes': [scope['sourcetype']]}
            for scope in _scopes(packet, saved_result.get('query_args') or {})],
            'inventory_receipt': {'version': 'source-inventory/2'}}
    fresh = build_investigation_pivots(str(selected.get('base_question', '')), packet,
        envelope.get('analysis') or {}, parent_query=saved_result.get('query_args') or {},
        inventory=inventory, related_record_limit=selected.get('record_preview_limit'))
    # Inventory/policy can change after suggestion. Revalidate its exact meaning,
    # rather than accepting the stored availability or arbitrary client text.
    meaning = ('pivot_kind', 'parent_packet_id', 'evidence_refs', 'next_question', 'proposed_time', 'required_data', 'target_field', 'target_values', 'record_preview_limit', 'source_discovery_contract')
    current = next((row for row in fresh if all(row.get(k) == selected.get(k) for k in meaning)), None)
    if not current or current['availability']['status'] != 'available':
        raise ValueError('pivot_data_unavailable: The selected scope is no longer available; reopen the parent investigation.')
    return {'question': current['next_question'], 'request_time_bounds': deepcopy(current['proposed_time']),
        'execution_time_context': parent_execution_time_context(saved_result, bounds, proposed_bounds=current['proposed_time']),
        'parent_investigation': deepcopy(envelope), 'pivot': deepcopy(current),
        'scope_change': deepcopy(current['scope_change'])}
