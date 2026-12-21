"""Materialize an already-proven analytical top-K before result collection.

A transport cap is not evidence that a backend search finished. When the
request explicitly asks for K globally ordered rows, a separately recorded
controller step may append that exact head after full semantic authorization.
The original proposal remains available; no incomplete response is certified.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import re


def materialize_ranked_result(state, candidate):
    from analyst_execution_gate import require_analyst_query_authorized
    from analyst_requirements import build_analyst_requirement_contract, _query_preserves_ranking_limit, _query_sort_specs
    from query_templates import _split_pipeline
    from result_collection_budget import require_collection_within_budget
    if state.get('supported') is False or candidate.get('selected_tool') != 'splunk_run_query':
        return candidate
    question = state.get('question', '')
    if not isinstance(question, str) or not question.strip():
        return candidate
    try:
        contract = build_analyst_requirement_contract(question)
        required = dict(contract.ranking or ()).get('limit')
    except (TypeError, ValueError):
        return candidate
    args = candidate.get('tool_args')
    if type(required) is not int or not 1 <= required <= 200 or not isinstance(args, dict):
        return candidate
    cap = args.get('row_limit')
    if type(cap) is not int or cap < required:
        return candidate
    query = args.get('query')
    if not isinstance(query, str) or not _query_sort_specs(query):
        return candidate
    stages = _split_pipeline(query)
    # An existing explicit head is never overridden or silently composed with
    # another bound. An exact query-level sort bound needs no materialization.
    if any(re.match(r'(?i:head|tail|sample)\b', stage) for stage in stages):
        return candidate
    if _query_preserves_ranking_limit(query, 0, required):
        return candidate
    sort_positions = [i for i, stage in enumerate(stages) if re.match(r'(?i:sort)\b', stage)]
    aggregate_positions = [i for i, stage in enumerate(stages) if re.match(r'(?i:stats|chart|timechart|tstats)\b', stage)]
    if len(aggregate_positions) != 1 or not sort_positions or aggregate_positions[0] >= sort_positions[-1]:
        return candidate
    if any(not re.match(r'(?i:table|fields)\b', stage) for stage in stages[sort_positions[-1]+1:]):
        return candidate
    authority = {'requirement_contract': state.get('analyst_requirement_contract'),
                 'analytical_plan': candidate.get('analytical_plan'),
                 'field_strategy': state.get('field_strategy_output', {}) or {}}
    changed_args = dict(args, query=query.rstrip() + f' | head {required}')
    try:
        require_collection_within_budget(args, state.get('result_collection_budget'))
        before = require_analyst_query_authorized(question, args, **authority)
        after = require_analyst_query_authorized(question, changed_args, **authority)
    except (PermissionError, TypeError, ValueError):
        return candidate
    # The original candidate's authority must be sufficient on its own. This
    # step cannot manufacture a missing ranking, population, or output proof.
    if not before.get('passed') or not after.get('passed'):
        return candidate
    output = deepcopy(candidate)
    output['tool_args'] = changed_args
    output['ranked_result_materialization'] = {
        'version': 1, 'owner': 'native_request_controller',
        'reason': 'explicit_requested_ranked_prefix_requires_query_level_materialization',
        'requested_limit': required,
        'original_tool_args': deepcopy(args),
        'original_query_sha256': hashlib.sha256(query.encode()).hexdigest(),
        'materialized_query_sha256': hashlib.sha256(changed_args['query'].encode()).hexdigest(),
        'contract_question_sha256': contract.population_authority.question_sha256,
        'original_semantics_proven': True, 'materialized_semantics_proven': True,
        'transport_cap_changed': False, 'backend_completeness_required': True,
    }
    return output
