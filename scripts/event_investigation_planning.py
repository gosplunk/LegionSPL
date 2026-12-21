"""Bounded tool recovery from trusted population and scoped semantic evidence.

Ranked profile candidates, model hints and successful metadata inventory cannot
authorize an event population. Reuse reviewed coverage or request-local live
semantic evidence and the ordinary writer; never manufacture SPL or retry the
planner here.
"""
from __future__ import annotations

from typing import Any
import re

METADATA_TOOLS = frozenset({'splunk_get_info', 'splunk_get_indexes', 'splunk_get_metadata'})


def authentication_record_count_needs_scope(question: str, contract: Any) -> bool:
    """Stop a bounded unscoped record question before speculative planning.

    Existing reviewed authentication claims defer to the normal grounding path;
    their presence here never authorizes a dataset, predicate, or execution.
    This early clarification deliberately does not consume relevance hints.
    """
    from analyst_requirements import parse_analyst_requirement_contract
    parsed = parse_analyst_requirement_contract(contract)
    if parsed is None or parsed.dataset_locks.indexes or parsed.dataset_locks.sourcetypes:
        return False
    text = str(question).strip().rstrip('.?!')
    if not re.fullmatch(
        r'how many (?:failed|successful) (?:(?:linux|windows) )?authentication records '
        r'(?:were logged|have been logged) (?:in|over|during) the (?:last|past) '
        r'\d+ (?:hours?|days?|weeks?)(?:,?\s+(?:broken down|grouped) by host)?', text, re.I,
    ):
        return False
    # Only the administrator-authenticated local registry may defer this early
    # question. Model output, Data Domain candidates, and sample rows cannot.
    from coverage_registry_store import load_reviewed_registry
    from environment_coverage_authority import CoverageCompleteness
    try:
        loaded = load_reviewed_registry()
    except (OSError, ValueError, TypeError):
        return True
    return not any(claim.concept == 'AUTHENTICATION_ACTIVITY' and
                   claim.completeness is CoverageCompleteness.COMPLETE
                   for claim in loaded.registry.reviewed_claims)


def authentication_event_scope(contract: Any, strategy: dict[str, Any] | None = None) -> dict[str, Any]:
    from analyst_requirements import parse_analyst_requirement_contract
    from coverage_runtime import resolve_coverage

    parsed = parse_analyst_requirement_contract(contract)
    request = dict(parsed.coverage_request) if parsed else {}
    if (request.get('concept_id') != 'AUTHENTICATION_ACTIVITY'
            or request.get('operation') not in {'show', 'find'}
            or request.get('qualifier') not in {'failed', 'successful'}):
        return {}
    resolution = resolve_coverage(parsed, field_strategy=strategy)
    proof = resolution['proof']
    return {
        'selected_tool': 'splunk_run_query',
        'authority': proof.get('authority', 'reviewed_coverage') if proof['authorized'] else 'unresolved',
        'authorized': proof['authorized'],
        'reason': proof['reason'],
        'datasets': proof.get('datasets', []),
        'earliest_time': parsed.time.earliest,
        'latest_time': parsed.time.latest,
        'predicate_authority': 'requires_scoped_authentication_binding',
    }


def recover_metadata_event_tool(planner: dict[str, Any], contract: Any,
                                strategy: dict[str, Any]) -> dict[str, Any]:
    """One deterministic handoff to the existing writer; no inference retry."""
    from question_intelligence import spl_time_values_equivalent

    scope = authentication_event_scope(contract, strategy)
    if planner.get('selected_tool') not in METADATA_TOOLS or not scope:
        return planner
    recovery = {'attempts': 0, 'max_attempts': 1, 'status': 'clarification',
                'original_tool': planner['selected_tool'], 'reason': scope['reason'],
                'authorized': scope['authorized'], 'datasets': scope['datasets']}
    binding = (strategy.get('roles') or {}).get('authentication_outcome') or {}
    bound_scope = binding.get('scope') or {}
    expected = {(d['index'], d['sourcetype']) for d in scope['datasets']}
    observed = {(d.get('index'), d.get('sourcetype')) for d in bound_scope.get('domains', [])}
    verified = (
        scope['authorized'] and bool(expected) and observed == expected
        and binding.get('binding_status') == 'verified'
        and binding.get('evidence_level') == 'live_verified'
        and bool(binding.get('predicate_projection'))
        and spl_time_values_equivalent(bound_scope.get('earliest', ''), scope['earliest_time'])
        and spl_time_values_equivalent(bound_scope.get('latest', ''), scope['latest_time'])
    )
    if strategy.get('source_bindings'):
        from coverage_runtime import resolve_coverage
        from analyst_requirements import parse_analyst_requirement_contract
        # The shared final scope resolver validates every independent source
        # receipt. Never require heterogeneous sources to fabricate one alias.
        proof = resolve_coverage(parse_analyst_requirement_contract(contract),
                                 field_strategy=strategy)['proof']
        verified = bool(proof.get('authorized') and proof.get('status') == 'REQUEST_SCOPED')
    output = dict(planner)
    if verified:
        recovery.update(attempts=1, status='grounded_writer',
                        reason='authorized_scope_and_live_authentication_binding',
                        selected_tool='splunk_run_query')
        output.update(selected_tool='splunk_run_query', tool_args={
            'earliest_time': scope['earliest_time'], 'latest_time': scope['latest_time'],
            'row_limit': 100,
        })
    elif scope['authorized']:
        recovery['reason'] = 'authentication_binding_unverified_or_inaccessible'
    output['event_tool_recovery'] = recovery
    return output


def authentication_scope_question(scope: dict[str, Any]) -> str:
    """Ask for the missing authority once, without claiming data is absent."""
    if scope.get('authorized') and scope.get('datasets'):
        datasets = ', '.join(f'{d["index"]}/{d["sourcetype"]}' for d in scope['datasets'])
        return (
            f'Can you confirm the authentication outcome field/value and read access for {datasets} '
            'over the requested time range? '
            'No event query ran and no alternate dataset was used.'
        )
    return (
        'Which index and sourcetype should I search, and what event-type and outcome filters '
        'identify the requested authentication records? '
        'For a one-time scoped count, provide those exact filters in your question and keep the requested time range. '
        'This counts records; multiple records may describe one attempt. '
        'The result will cover only the selected data and will not establish coverage of every machine. '
        "No event query ran and no alternate dataset was used."
    )
