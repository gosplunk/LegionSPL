"""Exact-population witnesses for omitted presence on a scalar stats BY field.

A source census and an actual grouping census establish the conditional proof.
They never alter executable SPL or supply an analytical answer.
"""
from __future__ import annotations
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import re
import time

from conditional_negation_proof import _absolute_epoch, _active_binding


def structural_spec(contract, args):
    from query_templates import _split_pipeline
    from spl_query_normalize import normalize_search_prefix
    from selection_ast import parse_selection, SelectionSyntaxError
    if contract is None:
        return None
    query = normalize_search_prefix(str(args.get('query', '')))
    stages = _split_pipeline(query)
    positions = [i for i, stage in enumerate(stages) if re.match(r'(?i:stats|chart|timechart|tstats)\b', stage)]
    if len(positions) != 1:
        return None
    position = positions[0]
    # Keep this proof to scalar all-event counts without aliases or derivations.
    match = re.fullmatch(r'(?i:stats\s+count\s+as)\s+([A-Za-z_][\w.:]*)\s+(?i:by)\s+([A-Za-z_][\w.:]*(?:\s*,?\s+[A-Za-z_][\w.:]*)*)', stages[position])
    if not match or not position:
        return None
    groups = re.findall(r'[A-Za-z_][\w.:]*', match.group(2))
    if not groups or len(groups) > 4 or len(set(groups)) != len(groups):
        return None
    if any(not re.match(r'(?i:sort|head|fields|table)\b', stage) for stage in stages[position+1:]):
        return None
    branches = [[]]
    try:
        for stage in stages[:position]:
            source = re.fullmatch(r'(?is:search)\s+(.+)', stage)
            if not source:
                return None
            parsed = parse_selection(source.group(1)).branches()
            branches = [a+b for a in branches for b in parsed]
            if len(branches) > 32:
                return None
    except SelectionSyntaxError:
        return None
    missing = sorted({p.field for p in contract.population_authority.predicates
        if p.operator == '=' and p.value == '*' and p.field in groups and not all(
            any(field == p.field and op in {'=', '!=', '<', '<=', '>', '>='} for field, op, _ in branch)
            for branch in branches)})
    if not missing:
        return None
    return {'query': query, 'prefix': ' | '.join(stages[:position]), 'groups': groups, 'missing': missing}


def probe_spec(contract, args):
    spec = structural_spec(contract, args)
    binding = _active_binding()
    start, end = (_absolute_epoch(args.get(key)) for key in ('earliest_time', 'latest_time'))
    if not spec or not binding or start is None or end is None or start >= end:
        return None
    from question_intelligence import spl_time_values_equivalent
    def instant(key, requested):
        value = args.get(key)
        return requested if spl_time_values_equivalent(str(value), str(requested)) else value
    identity = {**binding, 'question_sha256': contract.population_authority.question_sha256,
        'query': spec['query'], 'groups': spec['groups'], 'missing': spec['missing'], 'row_limit': args.get('row_limit'),
        'earliest_time': instant('earliest_time', contract.time.earliest), 'latest_time': instant('latest_time', contract.time.latest)}
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    present = ' AND '.join(f"isnotnull('{field}')" for field in spec['groups'])
    measures = ['count as _gp_events', f'count(eval({present})) as _gp_present']
    for i, field in enumerate(spec['groups']):
        measures += [f"count(eval(isnotnull('{field}'))) as _gp_present_{i}", f"count(eval(mvcount('{field}')>1)) as _gp_multi_{i}",
                     f"count(eval('{field}'=\"\")) as _gp_empty_{i}"]
    null_groups = ' OR '.join(f"isnull('{field}')" for field in spec['groups'])
    source = spec['prefix'] + ' | stats ' + ' '.join(measures)
    grouped = (spec['prefix'] + ' | stats count as _gp_count by ' + ' '.join(spec['groups'])
        + f' | stats sum(_gp_count) as _gp_grouped_events count as _gp_groups count(eval({null_groups})) as _gp_null_groups')
    return {**spec, 'identity': identity, 'fingerprint': fingerprint, 'args': [
        dict(query=query, earliest_time=args.get('earliest_time'), latest_time=args.get('latest_time'), row_limit=1)
        for query in (source, grouped)]}


def _count(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r'0|[1-9]\d{0,19}', value):
        return int(value)
    raise ValueError('malformed_population_count')


def _valid_counts(spec, witness):
    try:
        source, grouped = witness['source_counts'], witness['group_counts']
        events, present = _count(source['_gp_events']), _count(source['_gp_present'])
        if not 0 < present <= events:
            return False
        if any(not present <= _count(source[f'_gp_present_{i}']) <= events or _count(source[f'_gp_multi_{i}']) != 0
               for i in range(len(spec['groups']))):
            return False
        if any(_count(source[f'_gp_empty_{i}']) != 0 for i, field in enumerate(spec['groups']) if field in spec['missing']):
            return False
        return (_count(grouped['_gp_grouped_events']) == present and _count(grouped['_gp_null_groups']) == 0
                and 0 < _count(grouped['_gp_groups']) <= present)
    except (KeyError, TypeError, ValueError):
        return False


def proven_group_presence_fields(contract, args, strategy):
    spec = probe_spec(contract, args)
    witness = (strategy or {}).get('group_presence_witness', {})
    if (not spec or not isinstance(witness, dict) or witness.get('source') != 'native_complete_group_population_probe'
        or witness.get('fingerprint') != spec['fingerprint'] or witness.get('identity') != spec['identity']
        or witness.get('complete') is not True or not _valid_counts(spec, witness)):
        return set()
    return set(spec['missing'])


def eligible_probe(contract, args, strategy=None, analytical_plan=None):
    from analyst_requirements import parse_analyst_requirement_contract
    from intent_scope import evaluate_candidate_intent
    from numeric_sort_proof import probe_spec as sort_spec, _missing_proof_failures
    from query_policy import validate_query_args
    from spl_query_normalize import normalize_search_prefix
    contract = parse_analyst_requirement_contract(contract)
    args = dict(args or {}, query=normalize_search_prefix(str((args or {}).get('query', ''))))
    if type(args.get('row_limit')) is not int or not validate_query_args(args)[0]:
        return None
    spec = probe_spec(contract, args)
    if not spec:
        return None
    # A hypothetical obligation tests eligibility only; it cannot grant authority.
    projected = replace(contract, population_authority=replace(contract.population_authority, predicates=tuple(
        p for p in contract.population_authority.predicates if not (p.field in spec['missing'] and p.operator == '=' and p.value == '*'))))
    report = evaluate_candidate_intent(projected, args, field_strategy=strategy, analytical_plan=analytical_plan)
    sort = sort_spec(contract, args)
    allowed = _missing_proof_failures(sort) if sort else set()
    return spec if set(report.get('failures', [])) <= allowed else None


def pending_group_presence_probe(contract, args, report, strategy=None, analytical_plan=None):
    return not report.get('passed') and eligible_probe(contract, args, strategy, analytical_plan) is not None


def verify_group_presence(state, runner):
    from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract
    from environment_profile import validate_query_against_environment
    from query_policy import validate_query_args
    from semantic_candidate_select import new_query_budget, reserve_query, _bounded_env_float
    from spl_candidate_validation import result_evidence_completeness
    from result_collection_budget import require_collection_within_budget
    if state.get('supported') is False:
        return {}
    binding = _active_binding()
    if not binding or (state.get('investigation_id') and state['investigation_id'] != binding['investigation_id']):
        return {}
    question = str(state.get('question', ''))
    contract = parse_analyst_requirement_contract(state.get('analyst_requirement_contract'))
    if contract is None or contract.to_dict() != build_analyst_requirement_contract(question).to_dict():
        return {}
    candidate = state.get('final_plan', {}) or {}
    args, strategy = candidate.get('tool_args', {}) or {}, state.get('field_strategy_output', {}) or {}
    if candidate.get('selected_tool') != 'splunk_run_query' or proven_group_presence_fields(contract, args, strategy):
        return {}
    spec = eligible_probe(contract, args, strategy, candidate.get('analytical_plan'))
    if not spec:
        return {}
    for probe in spec['args']:
        if not validate_query_args(probe, question=question)[0] or not validate_query_against_environment(probe)[0]:
            return {}
        try:
            require_collection_within_budget(probe, state.get('result_collection_budget'))
        except PermissionError:
            return {}
    budget = deepcopy(state.get('query_budget_output') or new_query_budget())
    purposes = ['group_presence_population_probe', 'group_presence_aggregation_probe']
    if any(event.get('purpose') in purposes and event.get('candidate_id') == spec['fingerprint'] for event in budget.get('events', [])):
        return {}
    witness = {'source': 'native_complete_group_population_probe', 'fingerprint': spec['fingerprint'], 'identity': spec['identity'],
        'candidate_input_query': args.get('query'), 'candidate_query_normalizations': deepcopy(candidate.get('query_normalizations', [])),
        'probe_args': spec['args'], 'complete': False, 'attempts': []}
    for purpose, probe, key in zip(purposes, spec['args'], ['source_counts', 'group_counts']):
        remaining = _bounded_env_float('AGTSMITH_TOTAL_PROBE_BUDGET_SEC', 45, 45) - float(budget.get('evidence_probe_seconds', 0))
        timeout = min(_bounded_env_float('AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC', 15, 15), remaining)
        if timeout <= 0:
            witness['error'] = 'group_presence_time_budget_exhausted'; break
        reserved, budget = reserve_query(budget, purpose=purpose, candidate_id=spec['fingerprint'])
        if not reserved:
            witness['error'] = 'group_presence_query_budget_exhausted'; break
        started = time.monotonic()
        attempt = {'purpose': purpose, 'complete': False}
        try:
            data = runner(probe, timeout)
            rows = (data.get('structured') or {}).get('results', [])
            if result_evidence_completeness(data) == 'complete' and len(rows) == 1 and isinstance(rows[0], dict):
                witness[key] = dict(rows[0]); attempt['complete'] = True
            else:
                witness['error'] = 'group_presence_evidence_incomplete'
        except Exception as exc:
            from scripts.investigation_context import InvestigationCancelled
            if isinstance(exc, InvestigationCancelled):
                raise
            witness['error'] = type(exc).__name__
        elapsed = time.monotonic() - started
        budget['evidence_probe_seconds'] = float(budget.get('evidence_probe_seconds', 0)) + elapsed
        attempt['duration_ms'] = int(elapsed * 1000); witness['attempts'].append(attempt)
        if not attempt['complete']:
            break
        if key == 'source_counts':
            try:
                counts = witness[key]
                if _count(counts['_gp_present']) <= 0 or any(_count(counts[f'_gp_multi_{i}']) != 0 for i in range(len(spec['groups']))):
                    witness['error'] = 'group_presence_scalar_domain_unproved'; break
            except (KeyError, TypeError, ValueError):
                witness['error'] = 'group_presence_counts_malformed'; break
    witness['complete'] = len(witness['attempts']) == 2 and all(a['complete'] for a in witness['attempts']) and _valid_counts(spec, witness)
    strategy = deepcopy(strategy); strategy['group_presence_witness'] = witness
    return {'field_strategy_output': strategy, 'query_budget_output': budget}
