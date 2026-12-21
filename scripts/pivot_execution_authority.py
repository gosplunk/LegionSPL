"""Bounded child authority for a user-selected, server-resolved scalar pivot.

A persisted candidate identifier is not a signature over analyst semantics.
Legacy playbook pivots outside this proof remain unavailable for execution.
"""
from __future__ import annotations

from typing import Any


def require_pivot_query_authorized(
    question: str, context: dict[str, Any], candidate: dict[str, Any],
) -> dict[str, Any]:
    from analyst_execution_gate import require_analyst_query_authorized
    from analyst_requirements import build_analyst_requirement_contract

    parent_question = str(context.get('root_question', '')).strip()
    parent_args = context.get('base_query_args')
    args = candidate.get('query_args')
    if not parent_question or not isinstance(parent_args, dict) or not isinstance(args, dict):
        raise PermissionError('execution_blocked:pivot_parent_authority_missing')
    parent = build_analyst_requirement_contract(parent_question)
    child = build_analyst_requirement_contract(question)
    if not parent.population_authority.scalar_population_complete or not child.population_authority.scalar_population_complete:
        raise PermissionError('execution_blocked:pivot_scope_proof_unavailable')
    parent_proof = require_analyst_query_authorized(parent_question, parent_args)
    child_proof = require_analyst_query_authorized(question, args)
    if any(parent_args.get(k) != args.get(k) for k in ('earliest_time', 'latest_time')):
        raise PermissionError('execution_blocked:pivot_time_scope_changed')
    p, c = parent.to_dict(), child.to_dict()
    for key in ('measures', 'dimensions', 'dimensions_exact', 'predicate_groups', 'ratio_intents', 'multi_dataset_intents', 'ranking', 'thresholds', 'required_outputs'):
        if p.get(key) != c.get(key):
            raise PermissionError('execution_blocked:pivot_analytical_operation_changed')
    def predicates(contract):
        return {(x.field, x.operator, str(x.value)) for x in contract.population_authority.predicates}
    before, after = predicates(parent), predicates(child)
    if not before <= after:
        raise PermissionError('execution_blocked:pivot_parent_scope_removed')
    # Only literal identity of a selected entity is supported. Aliases and
    # directional field binding require a separate independently proven step.
    field = {'host': 'host', 'username': 'user', 'source_ip': 'src_ip', 'destination_ip': 'dest_ip'}.get(str(candidate.get('target_type', '')))
    values = candidate.get('target_values')
    if not field or not isinstance(values, list) or len(values) != 1:
        raise PermissionError('execution_blocked:pivot_entity_authority_unproven')
    extra = after - before
    if extra != {(field, '=', str(values[0]))}:
        raise PermissionError('execution_blocked:pivot_selected_entity_mismatch')
    return {'version': '1.0', 'authority': 'USER_SELECTED_EXPLICIT_CHILD',
            'parent_query_sha256': parent_proof['execution_query_sha256'],
            'execution_query_sha256': child_proof['execution_query_sha256'],
            'parent_question_sha256': parent.population_authority.question_sha256,
            'child_question_sha256': child.population_authority.question_sha256,
            'selected_predicates': [list(x) for x in sorted(extra)]}
