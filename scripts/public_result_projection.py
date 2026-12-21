"""Public investigation view, separate from immutable raw diagnostic evidence.

This module never changes execution authority or the original result. Only
result facts and explicit runtime metadata cross the presentation boundary.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
from typing import Any
import re
from urllib.parse import urlencode

PUBLIC_FIELDS = frozenset('''scalar_family_discovery environment_interpretation environment_verification request_id clarification_context request_context request_time_bounds question active_question root_question effective_question supported
execution_status execution_reused execution_origin results_complete transport_results_complete requested_answer_complete executed_scope_answer_complete
result_completeness_scope result_collection_budget intent selected_tool query_args rows_returned
total_rows catalog_rows_returned catalog_reported_total generated_spl selected_spl_details spl_results_preview sample_rows sample_rows_source
sample_rows_error platform_coverage time_interpretation semantic_disposition semantic_clarification partial_findings_supported
candidate_display_allowed candidate_execution_allowed candidate_repair_needed candidate_warning_reasons
outcome mode pipeline splunk_search_url_base investigation_id actual_model_calls actual_model_call_count
actual_model_switch_count actual_mcp_dispatches search_dispatch_budget model_call_ledger_scope request_lifecycle_status
node_timings_ms stage_timings_ms skipped_nodes case_context pivot_context graph_case_state pivot_source
failed_stage completed_stages failure_model_calls failure_code failure_message response_failure_reason recovery_decision request_recovery
matching_active_spl_assets saved_query_suggestion rag_enabled rag_max_chars factual_summary_eligibility
summary_fallback_used summary_quality_reason topology_settings effective_model_assignments
result_columns spl_generation_source configured_query_writer_model sort_type_proof execution_journal case_persistence_status graph_checkpoint'''.split())
EVIDENCE_FIELDS = frozenset(('query_or_args', 'top_entities', 'platform_coverage', 'time_window', 'rows_returned', 'total_rows'))
_ROLE_NAMES = {'writer': 'SPL Writer', 'planner': 'Planner', 'planner_repair': 'Plan Repair',
               'regex_sme': 'Regex SME',
               'repair': 'Query Repair', 'analyst_reviewer': 'Analyst Reviewer',
               'security_relevance_peer': 'Security Relevance Peer',
               'security_reviewer': 'Security Reviewer', 'evidence_reviewer': 'Evidence Reviewer',
               'final_summary': 'Summary Proposal', 'agentic_continuation_reviewer': 'Continuation Reviewer'}


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _public_executed_query(result: dict, view: dict) -> None:
    """Reproduce the recorded search, never evaluate a browser's fresh now.

    Logical intent stays in query_args. The separate executable representation
    must match both an actual completed query receipt and its absolute window.
    Stored/client display annotations are not authority for this projection.
    """
    view.pop('executed_query_args', None)
    view['execution_reproduction'] = {'status': 'not_executed',
        'reason': 'No completed search is recorded for this step.'}
    if (view.get('selected_tool') != 'splunk_run_query'
            or view.get('execution_status') not in {'complete', 'incomplete'}):
        return
    view['execution_reproduction'] = {'status': 'unavailable',
        'reason': 'The exact executed query and time window could not be verified from saved receipts.'}
    args = _dict(view.get('query_args'))
    if not isinstance(args.get('query'), str) or not args['query'].strip():
        return
    from investigation_clarification import (parent_execution_time_context,
        effective_execution_bounds, ClarificationRequestError)
    from investigation_checkpoint import pin_time_arguments, CheckpointRecoveryError
    bounds = {key: args.get(key) for key in ('earliest_time', 'latest_time')}
    try:
        context = parent_execution_time_context(result, bounds)
        effective = effective_execution_bounds(bounds, context)
        if not effective:
            return
        pinned = pin_time_arguments(args,
            execution_anchor=(context or {}).get('request_anchor_epoch'),
            execution_time={'mode': 'saved_dispatch_bounds', 'requested_bounds': bounds,
                            'execution_bounds': effective})
    except (ClarificationRequestError, CheckpointRecoveryError, ValueError, TypeError, OverflowError):
        return
    query = pinned['query']
    digest = hashlib.sha256(query.encode()).hexdigest()
    ledger = _dict(view.get('actual_mcp_dispatches'))
    for call in ledger.get('calls', []) if isinstance(ledger.get('calls'), list) else []:
        if (not isinstance(call, dict) or call.get('tool') != 'splunk_run_query'
                or call.get('query_sha256') != digest or call.get('response_received') is not True
                or call.get('status') not in {'complete', 'completed'}):
            continue
        # The same SPL can appear during field discovery, regex qualification
        # or a bounded probe. Only an answer operation can attest its result.
        node = call.get("graph_node")
        purpose = str(call.get("purpose") or "")
        verification = _dict(view.get("environment_verification"))
        if view.get("intent") == "index_activity" and (node != "run_tool" or purpose != "index_activity"):
            continue
        if verification or node == "environment_grouped_count" or purpose == "environment_grouped_event_count":
            receipt = _dict(verification.get("answer_receipt"))
            if (node != "environment_grouped_count" or purpose != "environment_grouped_event_count"
                    or verification.get("status") not in {"verified", "incomplete"}
                    or not receipt.get("operation_id")
                    or any(receipt.get(key) != call.get(key) for key in (
                        "operation_id", "purpose", "query_sha256", "earliest_time", "latest_time", "status"))):
                continue
        elif node not in {None, "", "run_tool"} and purpose not in {"candidate_answer_search", "source_answer_search"}:
            continue
        if purpose.endswith("_probe") or purpose.startswith("discovery_"):
            continue
        try:
            actual = effective_execution_bounds(call)
        except (ValueError, TypeError, OverflowError):
            continue
        if actual != effective:
            continue
        view['executed_query_args'] = {'query': query, **effective}
        view['execution_reproduction'] = {'status': 'available',
            'reason': 'Query and absolute time window match a completed search receipt.',
            'query_sha256': digest}
        return

    # A distributed record plan is not itself one dispatched search. Match
    # each child query to its own wire receipt; never manufacture a completed
    # parent query or replace failed branches with a new union search.
    execution = _dict(view.get('source_execution'))
    if execution.get('version') != 'source-execution/1' or execution.get('completed') is not True:
        return
    matched = []
    for branch in execution.get('branches', []):
        branch_args = _dict(branch.get('query_args'))
        if not isinstance(branch_args.get('query'), str):
            continue
        try:
            exact = pin_time_arguments({**branch_args, **bounds},
                execution_anchor=(context or {}).get('request_anchor_epoch'),
                execution_time={'mode': 'saved_dispatch_bounds', 'requested_bounds': bounds,
                                'execution_bounds': effective})
        except (CheckpointRecoveryError, ValueError, TypeError):
            continue
        branch_hash = hashlib.sha256(exact['query'].encode()).hexdigest()
        calls = [call for call in ledger.get('calls', []) if isinstance(call, dict)
            and call.get('tool') == 'splunk_run_query' and call.get('query_sha256') == branch_hash
            and call.get('purpose') == 'source_answer_search' and call.get('response_received') is True
            and {key: call.get(key) for key in ('earliest_time', 'latest_time')} == effective]
        completed = any(call.get('status') in {'complete', 'completed'} for call in calls)
        if not calls or branch.get('status') in {'complete', 'incomplete'} and not completed:
            continue
        branch['query_args'] = {key: exact[key] for key in ('query', 'earliest_time', 'latest_time', 'row_limit') if key in exact}
        matched.append({'dataset': deepcopy(branch.get('dataset')), 'status': branch.get('status'),
            'query_args': deepcopy(branch['query_args']), 'query_sha256': branch_hash})
        for step in view.get('selected_spl_details', []):
            if step.get('query') == branch_args['query']:
                step.update(query=exact['query'], query_args=deepcopy(branch['query_args']),
                            execution_status=branch.get('status'), dataset=deepcopy(branch.get('dataset')))
    if any(row['status'] in {'complete', 'incomplete'} for row in matched):
        view['execution_reproduction'] = {'status': 'source_branches_available',
            'reason': 'Sources ran separately; exact source queries and UTC bounds are retained below.',
            'source_queries': matched}


def live_finding_preview(result: dict, packet: dict) -> dict:
    """Publish two linked observations and verify Splunk pivots as on case reopen."""
    records = packet['records'][:2]
    ids = {row['id'] for row in records}
    view = {key: result[key] for key in ('question', 'selected_tool', 'execution_status',
        'rows_returned', 'total_rows', 'results_complete', 'requested_answer_complete', 'supported') if key in result}
    view['query_args'] = {key: value for key, value in result['query_args'].items()
                          if key in ('query', 'earliest_time', 'latest_time', 'row_limit')}
    _public_coverage(result, view)
    view['actual_mcp_dispatches'] = result.get('actual_mcp_dispatches', {})
    _public_executed_query(result, view)
    view.pop('actual_mcp_dispatches')
    observations = [{**row, 'fields': {k: v for k, v in row['fields'].items() if k != '_raw'
                     and (isinstance(v, (int, float)) or isinstance(v, str) and len(v) <= 1024)}} for row in records]
    evidence = {key: packet[key] for key in ('version', 'packet_id', 'query', 'limitations')}
    evidence.update(records=observations, facts=[{**fact, 'source_refs':
        [ref for ref in fact['source_refs'] if ref in ids or ref == packet['query']['id']]}
        for fact in packet['facts'] if fact['kind'] == 'query_result' or
        (fact['kind'] == 'entity' and ids.intersection(fact['source_refs']))],
        source_definitions=[row for row in packet['source_definitions'] if row['record_id'] in ids])
    view['investigation'] = {'evidence': evidence}
    return view


def _completion_authority(value: Any) -> dict[str, Any]:
    """A completion check's authority receipt, never a second discovery catalog."""
    raw = _dict(value)
    keys = {'version', 'concept_id', 'phase', 'status', 'authorized', 'final_allowed',
            'planning_allowed', 'can_probe', 'metadata_discovery_allowed',
            'completeness_proven', 'reason', 'authority', 'environment_id',
            'profile_revision', 'registry_status', 'question_sha256', 'authority_sha256',
            'certificate_id', 'record_id', 'candidates_truncated',
            'truncated_candidate_count', 'unverified_candidate_count',
            'datasets_omitted', 'limitations_omitted'}
    def scalar(item: Any) -> bool:
        return isinstance(item, (str, int, float, bool, type(None)))
    def bounded(item: Any) -> Any:
        return item[:512] + '… [truncated]' if isinstance(item, str) and len(item) > 512 else item
    receipt = {key: bounded(item) for key, item in raw.items() if key in keys and scalar(item)}
    datasets = raw.get('datasets')
    if isinstance(datasets, list):
        receipt['datasets'] = [{key: bounded(item) for key, item in row.items()
            if key in {'index', 'sourcetype', 'source', 'datamodel'} and isinstance(item, str)}
            for row in datasets[:64] if isinstance(row, dict)]
        if len(datasets) > 64:
            receipt['datasets_omitted'] = len(datasets) - 64
    limitations = raw.get('limitations')
    if isinstance(limitations, list):
        receipt['limitations'] = [bounded(item) for item in limitations[:16] if isinstance(item, str)]
        if len(limitations) > 16:
            receipt['limitations_omitted'] = len(limitations) - 16
    return receipt


def _public_analytical_completion(value: Any) -> dict[str, Any]:
    """Retain validation facts without copying private authority evidence twice.

    Saved-parent execution still consumes the immutable stored result. The
    public top-level coverage/discovery views remain the canonical scope view.
    """
    raw = _dict(value)
    keys = {'version', 'passed', 'failures', 'hard_blocks', 'recoverable_gaps',
            'clarification_reasons', 'captured', 'satisfied', 'unresolved', 'plan',
            'dataset_scope_normalized', 'public_projection_correction',
            'column_order_source', 'query_output_projection', 'public_output_projection'}
    completion = {key: deepcopy(item) for key, item in raw.items() if key in keys}
    if isinstance(raw.get('semantic_disposition'), dict):
        completion['semantic_disposition'] = _public_disposition(raw['semantic_disposition'])
    if isinstance(raw.get('coverage_authority'), dict):
        completion['coverage_authority'] = _completion_authority(raw['coverage_authority'])
    scope = _dict(raw.get('intent_scope'))
    if scope:
        completion['intent_scope'] = {key: deepcopy(item) for key, item in scope.items()
            if key in {'version', 'passed', 'failures', 'selection_proof_complete',
                       'restrictions', 'transformations', 'authority_sha256'}}
        if isinstance(scope.get('coverage_authority'), dict):
            completion['intent_scope']['coverage_authority'] = _completion_authority(scope['coverage_authority'])
    return completion


def _public_coverage(result: dict[str, Any], view: dict[str, Any]) -> None:
    """Publish scoped evidence, never registry contents or raw discovery rows."""
    raw = _dict(result.get('coverage_authority'))
    execution = _dict(result.get('source_execution'))
    if execution:
        view['source_execution'] = {key: deepcopy(value) for key, value in execution.items()
            if key in {'version', 'completed', 'successful_sources', 'partial_sources',
                       'result_limit_reached', 'unit', 'deduplication', 'presentation_order', 'limitations'}}
        view['source_execution']['branches'] = [{key: deepcopy(value) for key, value in row.items()
            if key in {'dataset', 'query_args', 'status', 'rows_returned', 'rows_retained', 'truncated', 'reason', 'duration_ms'}}
            for row in execution.get('branches', [])[:4] if isinstance(row, dict)]
    if raw:
        keys = {'status', 'authorized', 'final_allowed', 'planning_allowed', 'can_probe', 'reason',
                'concept_id', 'completeness_proven', 'datasets', 'unsearched_datasets',
                'candidates_truncated', 'truncated_candidate_count', 'limitations', 'authority',
                'dataset_provenance', 'excluded_datasets', 'ranked_deferred_candidates'}
        view['coverage_authority'] = {key: deepcopy(value) for key, value in raw.items() if key in keys}
    for key in ('dataset_provenance', 'dataset_provenance_status'):
        if key in result:
            view[key] = deepcopy(result[key])
    discovery = _dict(result.get('discovery'))
    if discovery:
        view['discovery'] = {key: deepcopy(discovery[key]) for key in ('concept_id', 'earliest_time',
            'latest_time', 'stop_reason', 'stop_condition', 'completion_reason', 'duration_ms', 'limits', 'unprobed_datasets', 'excluded_candidates',
            'provenance_registry_status', 'ranked_deferred_candidates', 'scope_error',
            'iterations', 'completed', 'implementation', 'retained_candidate_count', 'permitted_candidate_count',
            'total_candidates', 'candidates_truncated', 'truncated_candidate_count', 'execution_mode') if key in discovery}
        view['discovery']['decisions'] = [{key: deepcopy(value) for key, value in row.items()
            if key in {'dataset', 'reason', 'limitations'}} for row in discovery.get('decisions', [])[:64] if isinstance(row, dict)]
        # Structured decisions only: no native witnesses, prompts, credentials
        # or private reasoning cross the public boundary.
        view['discovery']['source_decisions'] = [{key: deepcopy(value) for key, value in row.items()
            if key in {'candidate', 'status', 'reason', 'relevance', 'semantic_status',
                       'execution_readiness', 'coverage_contribution', 'saved_knowledge_reused', 'limitations',
                       'semantic_summary', 'evidence_references'}}
            for row in discovery.get('source_decisions', [])[:256] if isinstance(row, dict)]
        view['discovery']['decision_count'] = max(len(discovery.get('source_decisions', [])), int(discovery.get('decision_count') or 0))
        view['discovery']['decisions_omitted'] = max(0, view['discovery']['decision_count'] - 256)
        inventory = _dict(discovery.get('inventory_receipt') or discovery.get('inventory'))
        view['discovery']['inventory'] = {key: deepcopy(value) for key, value in inventory.items()
            if key in {'status', 'reason', 'interface', 'saved_inventory_reused', 'observed_at',
                       'observed_sources', 'window', 'truncated', 'row_limit', 'pagination', 'limitations',
                       'authorization_refreshed', 'prior_inventory_changed'}}
        requirements = _dict(discovery.get('evidence_requirements'))
        view['discovery']['evidence_requirements'] = {key: deepcopy(value) for key, value in requirements.items()
            if key in {'phenomenon', 'explicit_restrictions', 'entities', 'time', 'output', 'unit', 'ambiguities'}}
        action = _dict(discovery.get('current_action'))
        view['discovery']['current_action'] = {key: deepcopy(action[key]) for key in
            ('purpose', 'question', 'reason', 'dataset', 'execution_status') if key in action}
        view['discovery']['probes'] = [{key: deepcopy(value) for key, value in probe.items()
            if key in {'purpose', 'status', 'reason', 'duration_ms', 'timeout_seconds', 'max_attempts',
                       'dataset', 'rows_returned', 'total_rows', 'truncated', 'results_complete', 'time_bounds'}}
            for probe in discovery.get('probes', [])[:32] if isinstance(probe, dict)]
        for public, probe in zip(view['discovery']['probes'],
                (item for item in discovery.get('probes', [])[:32] if isinstance(item, dict))):
            query = _dict(probe.get('query_args')).get('query') or probe.get('discovery_spl')
            if isinstance(query, str):
                public['discovery_spl'] = query[:32768]
                public['discovery_spl_truncated'] = len(query) > 32768 or probe.get('discovery_spl_truncated') is True


def scoped_coverage_note(result: dict[str, Any]) -> str:
    proof = _dict(result.get('coverage_authority'))
    def label(row):
        return str(row.get('index', '')) + '/' + str(row.get('sourcetype', ''))
    def labels(rows):
        return ', '.join(rows[:6]) + (f' and {len(rows) - 6} more' if len(rows) > 6 else '')
    names = [label(row) for row in proof.get('datasets', []) if isinstance(row, dict)]
    scoped = proof.get('status') == 'REQUEST_SCOPED' and proof.get('authorized') is True
    note = ('Scope: ' + labels(names) + '.') if scoped else ''
    execution = _dict(result.get('source_execution'))
    if scoped and execution.get('branches'):
        successful = [label(_dict(b.get('dataset'))) for b in execution['branches'] if b.get('status') in {'complete', 'incomplete'}]
        failed = [label(_dict(b.get('dataset'))) for b in execution['branches'] if b.get('status') not in {'complete', 'incomplete'}]
        note = ('Retained source results: ' + labels(successful) + '.') if successful else 'No source returned verified results.'
        if failed: note += ' Sources without completed results: ' + labels(failed) + '; their activity is unknown.'
    args = _dict(result.get('query_args'))
    if scoped and args.get('earliest_time') is not None and args.get('latest_time') is not None:
        note += f" Time: {args['earliest_time']} to {args['latest_time']}."
    if scoped:
        note += ' Complete environment coverage is not established.'
    if scoped and proof.get('concept_id') == 'AUTHENTICATION_ACTIVITY':
        note += ' This does not establish a unique login-attempt count.'
    provenance = proof.get('dataset_provenance') or result.get('dataset_provenance') or []
    synthetic = [label(_dict(row.get('dataset'))) for row in provenance if isinstance(row, dict) and row.get('kind') == 'synthetic']
    unknown = [label(_dict(row.get('dataset'))) for row in provenance if isinstance(row, dict) and row.get('kind') == 'unknown']
    if synthetic:
        note += ' Laboratory scope uses synthetic/test records: ' + labels(synthetic) + '; these are not operational incidents.'
    if unknown:
        note += ' Dataset provenance is unknown for ' + labels(unknown) + '; operational origin is unverified.'
    if not scoped:
        return note.strip()
    omitted = [label(_dict(row.get('dataset')) or row) for row in proof.get('unsearched_datasets', []) if isinstance(row, dict)]
    if omitted:
        noun = 'source was' if len(omitted) == 1 else 'sources were'
        note += f' {len(omitted)} other inventory {noun} not included in the answer search; scope details are in request diagnostics.'
    if proof.get('candidates_truncated'):
        note += ' Candidate review was limited; additional inventory sources were not evaluated.'
    return note


def with_scoped_coverage_note(summary: str, result: dict[str, Any]) -> str:
    """Attach the current deterministic scope footer exactly once.

    Collapse duplicated scope only for an exact deterministic scoped-record
    rendering. Arbitrary evidence prose and historical scope stay untouched.
    """
    text=str(summary or '').rstrip()
    note=scoped_coverage_note(result)
    if not note:return text
    while text.endswith(note):
        text=text[:-len(note)].rstrip()
    from spl_summary_authority import verified_scoped_record_summary_eligibility
    from spl_result_render import render_factual_result
    if verified_scoped_record_summary_eligibility(result)[0] and text == render_factual_result(result).rstrip():
        text = '\n'.join(line for line in text.splitlines()
                         if not line.startswith(('- **Searched scope**:', '- **Coverage**:')))
    return text+'\n\n'+note if text else note


def _public_regex_metadata(result: dict[str, Any], view: dict[str, Any]) -> None:
    """Expose role/qualification facts, keeping patterns and samples private."""
    if 'regex_needed' not in result:
        return
    from config_health import public_url
    view['regex_needed'] = result.get('regex_needed') is True
    for key, allowed in (
        ('regex_telemetry', {'regex_needed', 'number_of_slots', 'regex_role_mode',
            'regex_role_resolved_model', 'regex_role_resolved_provider', 'health_result',
            'regex_generation_latency', 'validation_result', 'retries', 'final_assembly_result',
            'blocked_stage', 'failure_origin', 'pattern_source', 'initial_validation_reason', 'repair_source'}),
        ('regex_model_resolution', {'role', 'mode', 'provider', 'connection_id', 'model', 'healthy', 'health_result'}),
        ('regex_validation', {'passed', 'status', 'reason', 'stage', 'origin'}),
    ):
        view[key] = {name: deepcopy(value) for name, value in _dict(result.get(key)).items()
                     if name in allowed and isinstance(value, (str, int, float, bool, type(None)))}
    endpoint = _dict(result.get('regex_model_resolution')).get('endpoint')
    if isinstance(endpoint, str):
        view['regex_model_resolution']['endpoint'] = public_url(endpoint)


def clarification_required(result: dict[str, Any]) -> bool:
    from investigation_clarification import classify_clarification
    return classify_clarification(result)["required"]


def _public_call_ledgers(result: dict[str, Any], view: dict[str, Any]) -> None:
    # Runtime facts only: argument payloads, raw text and error prose are diagnostic.
    budget = _dict(result.get('search_dispatch_budget'))
    if budget:
        view['search_dispatch_budget'] = {key: value for key, value in budget.items()
            if key in {'limit', 'used', 'remaining', 'reserved_answer', 'blocked_attempts'}
            and type(value) is int and value >= 0}
        if budget.get('accounting') == 'actual_dispatch_including_prior_durable_receipts':
            view['search_dispatch_budget']['accounting'] = budget['accounting']
    model_keys = set('id role model node_id investigation_id started_at completed_at duration_ms success status dispatched'.split())
    metric_keys = set('provider connection_id resolved_model retries lifecycle residency role purpose budget_chars system_chars payload_chars total_chars approx_input_tokens within_budget packet_hash thinking_control thinking_control_source request_timeout_seconds keep_alive prompt_eval_count eval_count total_duration_ms load_duration_ms prompt_eval_duration_ms eval_duration_ms done done_reason response_model response_content_character_count response_content_sha256 thinking_character_count context_limit_tokens context_limit_reached input_truncation_status content_character_count final_content_sha256 response_preview_character_count response_preview_limit response_preview_truncated response_preview_kind generation_temperature generation_seed'.split())
    metric_keys.update({'connection_display_name', 'connection_name'})
    metric_keys.update({'http_status_code', 'retries', 'response_recovery_attempt',
                        'response_recovery_reason', 'response_recovery_original_task_id', 'graph_node',
                        'evidence_unit_id', 'evidence_record_id'})
    metric_keys.update({'completion_status', 'completion_failure', 'tool_call_count', 'reasoning_tokens', 'total_tokens', 'cached_prompt_tokens',
                        'queue_wait_ms', 'initial_http_ms', 'recovery_http_ms', 'measured_call_ms',
                        'recovery_remaining_seconds', 'recovery_decision', 'remote_cancellation_confirmed',
                        'capability_identity', 'output_mode'})
    if isinstance(result.get('actual_model_calls'), list):
        calls = []
        for raw in result['actual_model_calls']:
            if not isinstance(raw, dict):
                continue
            call = {k: deepcopy(v) for k, v in raw.items() if k in model_keys}
            metrics = _dict(raw.get('metrics'))
            call['metrics'] = {k: deepcopy(v) for k, v in metrics.items()
                               if k in metric_keys and isinstance(v, (str, int, float, bool, type(None)))}
            from investigation_failure_diagnostics import safe_model_endpoint
            endpoint = safe_model_endpoint(metrics.get('endpoint'))
            if endpoint:
                call['metrics']['endpoint'] = endpoint
            options = _dict(metrics.get('generation_options'))
            call['metrics']['generation_options'] = {k: deepcopy(v) for k, v in options.items()
                if k in {'temperature', 'seed', 'num_ctx', 'num_predict', 'max_tokens', 'top_p'}}
            calls.append(call)
        view['actual_model_calls'] = calls
    raw_ledger = _dict(result.get('actual_mcp_dispatches'))
    keys = set('sequence tool purpose graph_node operation_id query_sha256 query_chars started_at status response_received earliest_time latest_time row_limit http_status duration_ms completed_at error_type'.split())
    view['actual_mcp_dispatches'] = {k: raw_ledger[k] for k in ('total_dispatched', 'retained', 'dropped') if k in raw_ledger}
    if isinstance(raw_ledger.get('calls'), list):
        calls = []
        for raw in raw_ledger['calls']:
            if not isinstance(raw, dict):
                continue
            call = {k: deepcopy(v) for k, v in raw.items() if k in keys}
            failure = _dict(raw.get('backend_failure'))
            if failure:
                call['backend_failure'] = {k: deepcopy(failure[k]) for k in
                    ('status_code', 'reason', 'tool_name', 'attempts', 'execution_may_have_started')
                    if k in failure and isinstance(failure[k], (str, int, bool, type(None)))}
            calls.append(call)
        view['actual_mcp_dispatches']['calls'] = calls


def _public_disposition(value: Any) -> dict[str, Any]:
    raw = _dict(value)
    view = {key: deepcopy(raw[key]) for key in ('version', 'mode', 'disposition', 'status',
        'guardrail_disposition', 'can_probe', 'final_query_allowed', 'candidate_display_allowed',
        'candidate_execution_allowed', 'candidate_repair_needed', 'after_recovery') if key in raw}
    for key in ('safety_blocks', 'authority_blocks', 'semantic_contradictions', 'unproven_warnings',
                'hard_blocks', 'recoverable_gaps', 'clarification_reasons', 'candidate_warning_reasons'):
        if isinstance(raw.get(key), list):
            view[key] = [v for v in raw[key] if isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9_:.-]+', v)]
    return view


def _safe_clarification(result: dict[str, Any]) -> str:
    clarification = _dict(result.get('semantic_clarification'))
    text = str(clarification.get('prompt') or clarification.get('question') or '').strip()
    # A human clarification is not a channel for a draft executable query.
    if not text or re.search(r'\|\s*[a-z]|\bsearch\s+(?:index|sourcetype)\s*=|```', text, re.I):
        return 'Which data source and event definition should I use? Provide the systems, index or sourcetype and any missing conditions.'
    return text


def summary_execution_metadata(result: dict[str, Any], *, clarification: bool = False) -> dict[str, Any]:
    ledger_known = isinstance(result.get('actual_model_calls'), list)
    calls = result.get('actual_model_calls', []) if ledger_known else []
    summary_calls = [c for c in calls if isinstance(c, dict) and c.get('role') in {'final_summary', 'summary'}]
    mode = 'deterministic_clarification' if clarification else 'deterministic_factual'
    label = 'Deterministic clarification' if clarification else 'Factual result summary'
    count = len(summary_calls) if ledger_known else None
    label += (f' · {count} summary model call(s)' if ledger_known else ' · summary call history unavailable')
    return {'mode': mode, 'label': label, 'model_call_count': count,
            'call_ledger_available': ledger_known, 'models_called': sorted({str(c.get('model', '')) for c in summary_calls}),
            'model_proposals_are_public_findings': False}


def _actual_workflow(result: dict[str, Any], summary: dict[str, Any]) -> list[dict[str, Any]]:
    calls = result.get('actual_model_calls')
    rows = []
    if isinstance(calls, list):
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for call in calls:
            if isinstance(call, dict):
                grouped.setdefault((str(call.get('role', 'unknown')), str(call.get('model', ''))), []).append(call)
        for (role, model), group in grouped.items():
            rows.append({'stage': role, 'label': _ROLE_NAMES.get(role, role), 'model': model,
                         'call_count': len(group), 'successful_calls': sum(c.get('success') is True for c in group),
                         'duration_ms': sum(float(c.get('duration_ms') or 0) for c in group),
                         'responsibility': 'Recorded model call; proposals are diagnostic evidence, not established findings.'})
    rows.append({'stage': 'public_summary', 'label': 'Public Summary', 'model': '',
                 'call_count': 0, 'responsibility': summary['label'], 'duration_ms': None})
    return rows



def _public_case_state(value: Any, view: dict[str, Any]) -> dict[str, Any]:
    raw = _dict(value)
    keys = ('case_id', 'current_node_id', 'parent_node_id', 'session_id', 'root_question',
            'current_question', 'intent', 'node_type', 'time_range', 'updated_at',
            'investigation_depth', 'version', 'environment', 'evidence_packet_ids',
            'unresolved_questions', 'pivot_history', 'pivot_signatures')
    state = {k: deepcopy(raw[k]) for k in keys if k in raw}
    state.update({k: deepcopy(view[k]) for k in ('selected_tool', 'supported', 'query_args',
                  'selected_spl_details', 'rows_returned', 'total_rows', 'summary') if k in view})
    if _dict(view.get('investigation')).get('version') == '2.0':
        state['pivot_candidates'] = deepcopy(view['investigation'].get('pivots', []))
        return state
    # Model/freeform next-step text is not a verified finding. Follow-up actions
    # need an exact returned target; empty/unsourced suggestions remain diagnostic.
    rows = view.get('spl_results_preview') or view.get('sample_rows') or []
    observed = {str(v) for row in rows if isinstance(row, dict) for v in row.values()
                if isinstance(v, (str, int, float))}
    pivots = []
    for candidate in raw.get('pivot_candidates', []) if isinstance(raw.get('pivot_candidates'), list) else []:
        if not isinstance(candidate, dict):
            continue
        values = candidate.get('target_values')
        if not isinstance(values, list) or not values or not all(str(v) in observed for v in values):
            continue
        provenance = _dict(candidate.get('provenance'))
        field = str(provenance.get('source_field') or candidate.get('target_field') or '')
        field_values = {str(row[field]) for row in rows if isinstance(row, dict) and field in row}
        if provenance.get('source') != 'returned_evidence' or not field or not all(str(v) in field_values for v in values):
            continue
        item = {k: deepcopy(candidate[k]) for k in ('id','index','signature','target_type','target_values',
                 'pivot_kind','execution_mode','query_args') if k in candidate}
        item['title'] = 'Inspect returned value(s): ' + ', '.join(str(v) for v in values[:3])
        item['target_label'] = 'Returned value'
        item['next_question'] = item['title']
        item['target_field'] = field
        item['provenance'] = {'source': 'returned_evidence', 'source_field': field,
                              'target_field': field, 'selection_rule': 'exact_target_in_returned_rows'}
        item['availability'] = {'status': 'unavailable',
            'reason': 'This historical suggestion predates evidence-linked pivot validation. Start a new follow-up from the saved parent evidence.'}
        pivots.append(item)
    state['pivot_candidates'] = pivots
    return state


def _public_investigation(result: dict, view: dict) -> dict:
    """Expose the typed evidence view, not legacy topic-based attack advice."""
    raw = _dict(result.get('investigation'))
    if raw.get('version') != '2.0':
        return {}
    packet = _dict(raw.get('evidence'))
    query = _dict(packet.get('query'))
    args = _dict(view.get('query_args'))
    if query.get('executed') and (query.get('spl') != args.get('query', '') or
            query.get('time') != {k: args.get(k) for k in ('earliest_time', 'latest_time')}):
        return {}
    from investigation_evidence import build_evidence_packet, finding_evidence_context, SPECIALIST_CONTRACT
    from investigation_behaviors import build_attack_context
    if packet.get('question') != result.get('question') or not isinstance(packet.get('packet_id'), str):
        return {}
    try:
        expected = build_evidence_packet(packet['question'], result,
            parent={'packet_id': packet.get('parent_packet_id', '')}, retained_packet_id=packet['packet_id'])
    except (TypeError, ValueError):
        return {}
    # HTTP transport IDs can differ; the records, counts, scope and execution
    # facts cannot. A stale saved packet is never an independent authority.
    if any(packet.get(key) != expected[key] for key in ('facts', 'records')) or any(
            query.get(key) != expected['query'][key] for key in ('id', 'spl', 'scope', 'time',
                'execution_status', 'executed', 'answer_supported', 'completeness')):
        return {}
    # Additive current format context must not change historical fact IDs or
    # trust annotations from a stored/client packet. Re-derive them from returned
    # records and saved execution metadata.
    packet = {**packet, 'query': {**query, 'effective_time': deepcopy(expected['query'].get('effective_time', {})),
              'result_meaning': deepcopy(expected['query'].get('result_meaning', {}))},
              'source_definitions': expected.get('source_definitions', []),
              'derived_evidence': expected.get('derived_evidence', [])}
    analysis = _dict(raw.get('analysis'))
    scalar_zero = (_dict(packet['query'].get('result_meaning')).get('kind') == 'scalar_event_count'
                   and _dict(packet['query'].get('result_meaning')).get('zero') is True)
    if scalar_zero and analysis.get('status') in {'complete', 'partial'}:
        analysis = {**{key: analysis[key] for key in ('role', 'model', 'kind', 'method') if key in analysis},
            'status': 'unverified', 'reason': 'historical_scalar_zero_interpreted_as_event_record',
            'interpretations': [], 'hypotheses': [], 'attack_candidates': [], 'pivot_requests': [],
            'observations': [], 'follow_up_questions': [], 'gaps': [],
            'limitations': ['The completed scalar count is zero. Earlier optional record-level prose remains in raw history; its actual model calls remain recorded.']}
    elif analysis.get('status') in {'complete', 'partial'} or _dict(analysis.get('evidence_grounding')).get('contract') == SPECIALIST_CONTRACT:
        from investigation_evidence import validate_saved_specialist_analysis
        validated = validate_saved_specialist_analysis(analysis, packet)
        validated.update({key: analysis[key] for key in ('role', 'model', 'kind') if key in analysis})
        analysis = validated
    else:
        analysis = {key: deepcopy(analysis[key]) for key in ('status', 'reason', 'method', 'role',
            'model', 'kind', 'configuration_url', 'gaps', 'limitations') if key in analysis}
        analysis.update(interpretations=[], hypotheses=[], attack_candidates=[], pivot_requests=[],
                        observations=[], follow_up_questions=[])
    facts = {row.get('id') for row in packet.get('facts', []) if isinstance(row, dict)}
    pivots = []
    if query.get('answer_supported') and view.get('supported') and view.get('execution_status') == 'complete':
        for row in (raw.get('pivots') if isinstance(raw.get('pivots'), list) else [])[:4]:
            if (isinstance(row, dict) and row.get('version') == '2.0'
                    and row.get('parent_packet_id') == packet.get('packet_id')
                    and row.get('execution_mode') == 'validated_graph_question'
                    and isinstance(row.get('evidence_refs'), list) and row['evidence_refs']
                    and all(isinstance(ref, str) and ref in facts for ref in row['evidence_refs'])):
                from investigation_clarification import pivot_effective_time_metadata
                candidate = deepcopy(row)
                candidate.update(pivot_effective_time_metadata(result, candidate.get('proposed_time') or {}))
                change = _dict(candidate.get('scope_change'))
                description = str(change.get('description') or '')
                obsolete = 'relative bounds are evaluated again at execution.'
                if obsolete in description:
                    replacement = ('the recorded effective interval is preserved.' if candidate['effective_time'] else
                        'the original effective interval is unavailable; choose an explicit new window before execution.')
                    candidate['scope_change'] = {**change, 'description': description.replace(obsolete, replacement)}
                if not candidate['effective_time'] and _dict(candidate.get('availability')).get('status') == 'available':
                    candidate['availability'] = {'status': 'conditional',
                        'reason': 'The original effective time window is unavailable. Start a new investigation with an explicit window.'}
                pivots.append(candidate)
    return {'version': '2.0', 'evidence': deepcopy(packet), 'analysis': analysis,
            'attack': build_attack_context(packet, analysis), 'finding_context': finding_evidence_context(packet), 'pivots': pivots}


def project_public_case_timeline(timeline: Any, load_result: Any) -> list[dict[str, Any]]:
    """Project historical case summaries from stored result facts, never stale prose."""
    rows = []
    for item in timeline if isinstance(timeline, list) else []:
        if not isinstance(item, dict):
            continue
        raw = load_result(str(item.get('node_id', '')))
        view = project_public_result(raw) if isinstance(raw, dict) else {}
        row = {k: deepcopy(item[k]) for k in ('node_id','parent_node_id','node_type','question',
               'title','intent','created_at','depth','active_question','time_range') if k in item}
        row['title'] = str(row.get('question', 'Saved investigation'))
        row['summary_presentation'] = deepcopy(view.get('summary_presentation', {}))
        row['diagnostic_evidence'] = deepcopy(view.get('diagnostic_evidence', {}))
        row.update(summary=view.get('summary', 'Saved evidence is unavailable.'),
                   saved_summary=view.get('summary', ''), supported=view.get('supported', False),
                   row_count=view.get('rows_returned', 0), selected_tool=view.get('selected_tool', ''),
                   query=_dict(view.get('query_args')).get('query', ''),
                   pivot_candidates=_dict(view.get('graph_case_state')).get('pivot_candidates', []))
        rows.append(row)
    return rows


def _row_count(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r'\d+', value):
        return int(value)
    return None


def _summary_time_scope(result: dict[str, Any]) -> str:
    # Describe recorded execution bounds, never a time window guessed from prose.
    args = _dict(result.get('query_args'))
    recorded_query = str(args.get('query') or '').strip()
    evidence = _dict(result.get('evidence'))
    pairs = [args]
    # Use only execution fields retained by the public projection. Adjudication
    # proposals stay diagnostic and must not change the public time window.
    evidence_query = _dict(evidence.get('query_or_args'))
    if not evidence_query.get('query') or str(evidence_query['query']).strip() == recorded_query:
        pairs.extend((_dict(evidence.get('time_window')), evidence_query))
    pairs = [pair for pair in pairs if pair.get('earliest_time') is not None and pair.get('latest_time') is not None]
    absolute = re.compile(r'^(?:\d+(?:\.\d+)?|\d{4}-\d{2}-\d{2}(?:[Tt ][0-9:.]+(?:[Zz]|[+-]\d{2}:?\d{2})?)?)$')
    args = next((pair for pair in pairs if absolute.fullmatch(str(pair['earliest_time']))
                 and absolute.fullmatch(str(pair['latest_time']))), pairs[0] if pairs else {})
    earliest, latest = args.get('earliest_time'), args.get('latest_time')
    match = re.fullmatch(r'-(\d+)([smhdw])', str(earliest or ''))
    if match and latest == 'now' and int(match[1]) > 0:
        seconds = int(match[1]) * {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[match[2]]
        for size, unit in ((604800, 'week'), (86400, 'day'), (3600, 'hour'), (60, 'minute'), (1, 'second')):
            if seconds % size == 0:
                count = seconds // size
                return f'for the last {unit}' if count == 1 else f'for the last {count} {unit}s'
    if earliest is not None and latest is not None:
        def literal(value: Any) -> str:
            return str(value).replace('`', "'").replace('\n', ' ')[:180]
        return f'from `{literal(earliest)}` to `{literal(latest)}`'
    return ''


def _count_shape(result: dict[str, Any], rows: list[dict[str, Any]]) -> str | None:
    """Recognize simple event-count output, not count(field), dc, or transformed counts."""
    query = str(_dict(result.get('query_args')).get('query') or '')
    segments, current, quote, escaped, depth = [], [], '', False, 0
    for char in query:
        current.append(char)
        if escaped:
            escaped = False
        elif char == '\\':
            escaped = True
        elif quote:
            if char == quote:
                quote = ''
        elif char in {'"', "'", '`'}:
            quote = char
        elif char == '[':
            depth += 1
        elif char == ']':
            depth = max(0, depth - 1)
        elif char == '|' and depth == 0:
            segments.append(''.join(current[:-1]).strip())
            current = []
    segments.append(''.join(current).strip())
    if quote or depth:
        return None
    shape = None
    for i, segment in enumerate(segments):
        match = re.fullmatch(r'(?:stats|tstats)\s+count(?:\s+as\s+([A-Za-z_][\w.:-]*))?'
                            r'(?:\s+by\s+([A-Za-z_][\w.:-]*))?', segment, re.I)
        if match and all(re.match(r'^(?:sort|head|tail|table|fields|search|where|dedup)\b', s, re.I)
                         for s in segments[i + 1:]):
            count_field, group = match[1] or 'count', match[2]
            columns = result.get('result_columns')
            columns = columns if isinstance(columns, list) and all(isinstance(c, str) for c in columns) else []
            schema = set(rows[0]) if rows else set(columns)
            expected = {count_field, group} if group else {count_field}
            if schema == expected and all(set(row) == expected for row in rows):
                shape = 'event counts grouped by index' if group == 'index' else (
                    f'event counts grouped by `{group}`' if group else 'an event count')
    return shape


def _factual_summary(result: dict[str, Any], *, partial: bool = False) -> str:
    """Summarize result meaning; full values remain in tables and immutable records."""
    from spl_candidate_validation import scalar_event_count_meaning
    scalar = scalar_event_count_meaning(result) if not partial else {}
    if scalar:
        scope = _summary_time_scope(result)
        noun = 'record' if scalar['value'] == '1' else 'records'
        return f"The validated search counted **{scalar['value']} matching event {noun}**" + (
            f' {scope}.' if scope else '.')
    from spl_summary_authority import verified_scoped_record_summary_eligibility
    if not partial and verified_scoped_record_summary_eligibility(result)[0]:
        from spl_result_render import render_factual_result
        return render_factual_result(result)
    preview = result.get('spl_results_preview')
    rows = [row for row in preview if isinstance(row, dict)] if isinstance(preview, list) else []
    count, total = _row_count(result.get('rows_returned')), _row_count(result.get('total_rows'))
    if count is not None and count < len(rows):
        count = None  # Conflicting metadata cannot establish a complete row count.
    scope = _summary_time_scope(result)
    suffix = f' {scope}' if scope else ''
    if count == 0 and not rows:
        text = f'The search returned no result rows{suffix}.'
        text += ' This does not establish that no underlying events exist.'
    else:
        shape = _count_shape(result, rows)
        if shape:
            text = (f'Partial results contain {shape}{suffix}.' if partial else
                    f'The search returned {shape}{suffix}.')
        elif count is not None:
            noun = 'row' if count == 1 else 'rows'
            text = f'The search returned {count} result {noun}{suffix}. See the supporting results table.'
        elif rows:
            noun = 'row' if len(rows) == 1 else 'rows'
            text = f'The available preview contains {len(rows)} result {noun}{suffix}. The complete returned row count was not recorded.'
        else:
            text = f'The search finished{suffix}, but its returned row count and preview were not recorded.'
    if partial:
        text += ' Results are incomplete; they do not establish a complete answer.'
        if count is not None and total is not None and total > count:
            text += f' {count} of {total} reported result rows were received.'
    elif result.get('requested_answer_complete') is False:
        text += ' The returned results do not complete the requested analysis.'
    if not scope:
        text += ' The execution time window was not recorded.'
    return text


def _index_activity_projection(result, view):
    """Summarize only the index aggregation, independently of its discovery searches."""
    if view.get("intent") != "index_activity":
        return
    source = _dict(result.get("index_activity"))
    coverage = {key: source[key] for key in ("source_status", "source_truncated", "answer_truncated", "answer_partial")
                if key in source and isinstance(source[key], (str, bool))}
    view["index_activity"] = coverage
    writer = _dict(view.get("model_first_writer"))
    status = view.get("execution_status")
    if status == "not_executed":
        _index_activity_failure(result, view, writer, coverage)
        return

    receipt = _dict(view.get("execution_reproduction"))
    rows = view.get("spl_results_preview")
    columns = view.get("result_columns") or ["index", "count"]
    count = _row_count(view.get("rows_returned"))
    total = _row_count(view.get("total_rows"))
    budget = _dict(view.get("result_collection_budget"))
    cap = _row_count(budget.get("row_limit"))
    dispatch_cap = _row_count(_dict(view.get("query_args")).get("row_limit"))
    if dispatch_cap:
        cap = min(cap, dispatch_cap) if cap else dispatch_cap
    rank = _row_count(budget.get("ranking_limit"))
    eligible = _row_count(writer.get("authorized_index_count"))
    if eligible is not None:
        coverage["authorized_index_count"] = eligible
    incomplete_discovery = coverage.get("source_truncated") or coverage.get("source_status") in {"unavailable", "not_assessed"}
    capped = (cap and count is not None and count >= cap and rank != count
              and (eligible is None or count < eligible))
    if status == "error":
        summary = "The index activity search failed. The active indexes are unknown."
    elif (receipt.get("status") != "available" or writer.get("status") != "accepted"
          or writer.get("final_query_sha256") != receipt.get("query_sha256")):
        summary = "The completed index activity search could not be verified from its execution receipt."
    elif (not isinstance(rows, list) or len(rows) != count or len(columns) != 2 or columns[0] != "index" or any(
            not isinstance(row, dict) or not isinstance(row.get("index"), str) or not row["index"]
            or set(row) != set(columns) or not re.fullmatch(r"[1-9][0-9]*", str(row.get(columns[1])))
            for row in rows) or len({row["index"] for row in rows}) != count):
        summary = "The search returned an incomplete index result table."
    elif (status != "complete" or not view.get("results_complete") or not view.get("requested_answer_complete")
          or count != total or incomplete_discovery or coverage.get("answer_truncated")
          or coverage.get("answer_partial") or capped):
        summary = "The search returned an incomplete result."
        if count and total is not None and total > count:
            summary += f" Received {count} of {total} reported index rows."
        elif count:
            summary += f" Received {count} index {'row' if count == 1 else 'rows'}."
        if cap and count >= cap:
            summary += f" The result limit was {cap} rows."
        if incomplete_discovery:
            summary += " Source discovery could not verify all permitted sources."
        summary += " The full ranking is unknown." if rank else " The full set of active indexes is unknown."
    else:
        if count and rank:
            summary = f"Showing {count} of up to {rank} indexes ranked by event count in this window."
        elif count:
            noun = "index" if count == 1 else "indexes"
            summary = f"{count} authorized {noun} had matching events in this window."
        else:
            summary = "No authorized indexes had matching events in this window."
        view["summary"] = summary + " Coverage includes the permitted, search-visible non-internal sources."
        return
    view.update(summary=summary, requested_answer_complete=False, executed_scope_answer_complete=False,
                results_complete=False, outcome={"code": "incomplete", "label": "Incomplete", "success": False})


def _index_activity_failure(result, view, writer, coverage):
    stage = view.get("failed_stage")
    if not stage:
        return
    attempts = writer.get("attempts") or []
    last = attempts[-1] if attempts else {}
    previous = _dict(result.get("answer_search_failure"))
    reason = next((value for value in (writer.get("reason"), result.get("validation_reason"),
                  previous.get("reason"), result.get("failure_message")) if isinstance(value, str) and value), "")
    ledger = _dict(view.get("actual_mcp_dispatches"))
    calls = [call for call in ledger.get("calls", []) if isinstance(call, dict)]
    discovery = [call for call in calls if call.get("purpose") in {"source_inventory", "interpretation_field_samples"}]
    answers = [call for call in calls if call.get("graph_node") == "run_tool" and call.get("purpose") == "index_activity"]
    missing_sources = (coverage.get("source_truncated") is True or coverage.get("source_status") in {"unavailable", "not_assessed"}
                       or not attempts and "inventory" in reason.lower())
    detail = {"stage": stage, "reason": reason, "discovery_searches": len(discovery),
              "answer_searches": len(answers), "dispatch_log_truncated": bool(ledger.get("dropped"))}
    for key in ("reason_code", "failure_phase"):
        if last.get(key):
            detail[key] = last[key]
    view["answer_search_failure"] = detail
    if missing_sources:
        summary = "Legion could not verify all permitted sources for this time window."
    elif writer.get("status") == "accepted":
        summary = "The proposed index count failed its final checks."
    elif last.get("failure_phase") in {"writer_packet", "model_response"}:
        summary = "Legion could not generate a usable search for event counts by index."
    elif attempts:
        summary = "Legion could not validate the proposed search for event counts by index."
    else:
        summary = "Legion could not prepare a verified search for event counts by index."
    if not answers and not ledger.get("dropped"):
        if discovery and len(discovery) == len(calls):
            summary += " Splunk was queried to identify available sources."
        summary += " The answer search did not run."
    else:
        summary += " A completed answer search could not be verified."
    view.update(summary=summary, requested_answer_complete=False, executed_scope_answer_complete=False,
                results_complete=False, supported=False, rows_returned=None, total_rows=None,
                spl_results_preview=[], sample_rows=[], evidence={})


def _average_projection(result, view):
    """Join a scoped numeric census with a separately completed scalar answer."""
    source = _dict(result.get("scalar_average"))
    if source.get("status") not in {"verified", "verified_empty", "blocked"}:
        return
    def strings(obj, keys):
        return {key: obj[key][:256] for key in keys if isinstance(obj.get(key), str)}

    trace = strings(source, ("status", "reason", "field", "binding_basis", "earliest", "latest", "answer_query_sha256",
                            "aggregation_semantics", "source_basis", "display_unit"))
    trace["request"] = strings(_dict(source.get("request")), ("source", "measure", "alias", "population", "unit", "output_unit", "temporal", "timezone"))
    windows = _dict(source.get("request")).get("windows")
    if isinstance(windows, list) and len(windows) == 2:
        trace["request"]["windows"] = [strings(_dict(w), ("earliest", "latest")) for w in windows]
    trace["dataset"] = strings(_dict(source.get("dataset")), ("index", "sourcetype"))
    if (source["status"] == "blocked" and source.get("recovery") == "review_field_definition"
            and trace["request"].get("measure") and all(trace["dataset"].get(k) for k in ("index", "sourcetype"))):
        trace["recovery"] = "review_field_definition"
    counts = _dict(source.get("counts"))
    trace["counts"] = {key: counts[key] for key in ("events", "readings", "present", "missing", "multivalue", "numeric", "malformed",
                                               "duplicate_events", "conflicting_multivalue", "min_cardinality", "max_cardinality")
                       if type(counts.get(key)) is int and counts[key] >= 0}
    trace["receipts"] = [strings(r, ("operation_id", "purpose", "query_sha256", "row_sha256"))
                         for r in (source.get("receipts") or [])[:2] if isinstance(r, dict)]
    family = _dict(source.get("family"))
    if family:
        # The verifier supplies these rows. Keep native witnesses and model input out of the public view.
        population_scope = strings(family, ("binding_sha256", "unit", "selected_unit", "requested_unit", "inventory_scope"))
        population_scope["membership_incomplete"] = family.get("membership_incomplete") is True
        for key in ("members", "verified", "gaps", "excluded_units"):
            population_scope[key] = []
            for entry in family.get(key) or []:
                if not isinstance(entry, dict):
                    continue
                member = strings(entry, ("index", "sourcetype"))
                if len(member) != 2:
                    continue
                if key == "verified":
                    member.update(strings(entry, ("field", "unit", "unit_field", "class_field", "family_field",
                                                  "family_value", "measure_field", "measure_value",
                                                  "aggregation_semantics", "operation_id", "binding_basis")))
                    member["classes"] = [v for v in entry.get("classes", []) if isinstance(v, str)]
                    member["counts"] = {k: v for k, v in _dict(entry.get("counts")).items()
                                        if type(v) is int and v >= 0}
                if key == "excluded_units":
                    member.update(strings(entry, ("unit",)))
                if key == "gaps":
                    member.update(strings(entry, ("reason",)))
                population_scope[key].append(member)
        trace["family"] = population_scope
    comparison = _dict(source.get("planner_comparison"))
    count = comparison.get("reference_count")
    if (comparison.get("reference_field") == trace.get("field") and type(count) is int and count >= 0
            and comparison.get("disposition") in {"selected_field_matches_reference", "equal_values_only", "partial_or_mismatch"}):
        record = strings(comparison, ("reference_field", "disposition"))
        record["reference_count"] = count
        for leg in ("field", "rival"):
            entry = _dict(comparison.get(leg))
            if (entry.get("field") and isinstance(entry["field"], str) and type(entry.get("agreed")) is int
                    and type(entry.get("comparable")) is int and 0 <= entry["agreed"] <= entry["comparable"] <= count):
                record[leg] = {key: entry[key] for key in ("field", "comparable", "agreed")}
        if "field" in record:
            trace["planner_comparison"] = record
    pop = _dict(source.get("population"))
    choices, selected = pop.get("choices"), pop.get("selected")
    if ((family and trace["family"]["verified"] or
         isinstance(pop.get("field"), str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", pop["field"]))
            and isinstance(choices, list) and 1 <= len(choices) <= 8
            and all(isinstance(v,str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}",v) for v in choices)
            and isinstance(selected,list) and all(v in choices for v in selected)):
        trace["population"] = {**({"field": pop["field"]} if not family else {}), "choices": list(choices), "selected": list(selected),
                               "comparison": pop.get("comparison") is True}
        if (source.get("status") == "blocked" and source.get("recovery") == "choose_population"
                and not selected and len(choices) > 1 and trace["receipts"] and trace.get("earliest") and trace.get("latest")
                and view.get("execution_status") == "not_executed"):
            from scalar_average_population import clarification
            prompt = clarification()
            trace["recovery"] = "choose_population"
            view.update(summary=prompt, outcome={"code":"clarification","label":"Clarification needed","success":False},
                        semantic_clarification={"required":True,"prompt":prompt,"question":prompt})
    view["scalar_average"] = trace
    rows = view.get("spl_results_preview") or []
    args = _dict(view.get("executed_query_args"))
    reproduction = _dict(view.get("execution_reproduction"))
    if source["status"] == "blocked" and trace.get("source_basis") == "configured_mapping" and not trace.get("recovery"):
        if view.get("execution_status") == "not_executed" and trace.get("reason"):
            view["summary"] = trace["reason"]
            if trace.get("earliest") and trace.get("latest"):
                view["summary"] += f" The requested window was {trace['earliest']} to {trace['latest']}."
        return
    answer_receipt_matches = (
        view.get("execution_status") == "complete" and reproduction.get("status") == "available"
        and trace.get("answer_query_sha256") and reproduction.get("query_sha256") == trace["answer_query_sha256"]
        and trace.get("earliest") and args.get("earliest_time") == trace["earliest"]
        and trace.get("latest") and args.get("latest_time") == trace["latest"]
    )
    from scalar_average_request import average_value, confirmed_average_rows
    quiet = source["status"] == "verified_empty"
    if quiet:

        trace["mapped_sources"] = [strings(member, ("index", "sourcetype"))
                                   for member in source.get("mapped_sources") or [] if isinstance(member, dict)]
        named = trace["request"].get("source")
        if (named and trace.get("source_basis") == "configured_mapping" and trace["mapped_sources"]
                and all(pair.get("index") and pair.get("sourcetype") for pair in trace["mapped_sources"])
                and trace["counts"].get("events") == trace["counts"].get("readings") == 0
                and {r.get("purpose") for r in trace["receipts"] if r.get("operation_id")} ==
                    {"mapped_source_visibility", "mapped_source_window_activity"}
                and answer_receipt_matches and view.get("results_complete") and confirmed_average_rows(rows, trace)):
            if not trace["request"].get("temporal"):
                view["summary"] = (f"Splunk counted 0 readings for {named} from {trace['earliest']} to "
                                   f"{trace['latest']}. No average is available for this window.")
                return
        else:
            view.update(requested_answer_complete=False, executed_scope_answer_complete=False,
                        outcome={"code": "incomplete", "label": "Incomplete", "success": False},
                        summary="The final count could not confirm an empty source in the requested window. "
                                "No average is available.")
            return
    if (source["status"] not in {"verified", "verified_empty"} or not answer_receipt_matches
            or not (view.get("results_complete") or family and (family.get("gaps") or family.get("membership_incomplete")) and view.get("transport_results_complete"))):
        return
    if not confirmed_average_rows(rows, trace):
        view["summary"] = "The final search returned no verified numeric average for this source and window."
        view["requested_answer_complete"] = False
        view["executed_scope_answer_complete"] = False
    elif trace["request"].get("temporal"):
        from average_time_results import describe_rows, temporal_rows
        if view.get("requested_answer_complete") and view.get("results_complete"):
            display = temporal_rows(rows, trace)
            view["average_time_rows"] = display
            view["summary"] = describe_rows(display, trace)
    elif family and trace["family"]["verified"]:
        selected = trace.get("population", {}).get("selected", [])
        summaries = []
        for row in rows:
            group = row.get("population") or (selected[0] if len(selected) == 1 else "all readings")
            unit = trace["family"].get("unit", "")
            summaries.append(f"The average for {group.replace('_', ' ')} was {row['average']} {unit} across {row['readings']} readings.")
        scope = trace["family"]
        summary = (f"{trace['request']['measure'].capitalize()} for {trace['request']['source']} "
                   f"{_summary_time_scope(view)}. " + " ".join(summaries))
        summary += f" Verified {len(scope['verified'])} of {len(scope['members'])} sources."
        if scope.get("excluded_units"):
            omitted = ", ".join(row["index"] + "/" + row["sourcetype"] + " (" + row.get("unit","") + ")"
                                for row in scope["excluded_units"][:3])
            summary += f" Excluded sources verified in a different unit: {omitted}."
        if scope["membership_incomplete"]:
            summary += " Further family members could not be verified within the authorized search scope."
        if scope["gaps"]:
            names = ", ".join(gap["index"] + "/" + gap["sourcetype"] for gap in scope["gaps"][:3])
            if len(scope["gaps"]) > 3:
                names += f" and {len(scope['gaps']) - 3} more listed in Investigation evidence"
            summary += f" Partial coverage. Sources outside this average: {names}."
        if scope["gaps"] or scope["membership_incomplete"]:
            view.update(requested_answer_complete=False, results_complete=False,
                        outcome={"code": "incomplete", "label": "Partial coverage", "success": False})
        view["summary"] = summary
    elif trace["request"].get("measure") and trace["dataset"].get("index") and trace["dataset"].get("sourcetype"):
        src = trace["dataset"]
        scope = _summary_time_scope(view)
        if trace["request"].get("population"):
            from scalar_average_population import words
            pop = trace.get("population") or {}
            statements = []
            for row in rows:
                label = row.get("population", "")
                if not label and len(pop.get("selected", [])) == 1:
                    label = pop["selected"][0]
                name = " ".join(words(label)) if label else "all records"
                statements.append(f"The average for {name} was {row['average']} across {row['readings']} readings.")
            view["summary"] = f"{trace['request']['measure'].capitalize()} in {src['index']} / {src['sourcetype']} {scope}. " + " ".join(statements)
            return
        number = average_value(rows)
        view["summary"] = (f"The average {trace['request']['measure']} was {number}"
                           f" for {src['index']} / {src['sourcetype']}" + (f" {scope}." if scope else "."))
        if trace.get("aggregation_semantics") in {"one_reading_per_event", "one_reading_per_event_collapsed_equal_copies"}:
            view["summary"] += " Each populated event in this source contributed one reading, including reported zeros."


def _windows_event_projection(result, view, clarification):
    trace = _dict(result.get("windows_events"))
    request = _dict(trace.get("requirement"))
    if request.get("kind") not in {"rank", "volume", "id_count", "meaning"}:
        return
    from windows_event_binding import NATIVE_FORMATS, public_evidence
    proof = public_evidence(trace)
    view["windows_events"] = {**proof, "requirement": request}
    if clarification or _dict(view.get("execution_reproduction")).get("status") != "available":
        return
    if view.get("execution_status") not in {"complete", "incomplete"}:
        return
    if "WINDOWS_EVENT_RESULT_SHAPE" in _dict(result.get("analytical_completion")).get("failures", []):
        view.update(summary="The returned Windows rows were missing a requested identity or count.",
                    spl_results_preview=[], sample_rows=[], results_complete=False)
        return
    rows = view.get("spl_results_preview") or []
    scope = request.get("scope")
    families = proof.get("available_families", [])
    channels = proof.get("channels") or {}
    selected = [scope] if scope in {"standard", "sysmon"} else families
    observed = sorted({name for family in selected for name in channels.get(family, []) if isinstance(name, str)})
    searched = selected
    narrow_union = _dict(request.get("include_with_sysmon"))
    if narrow_union:
        key, name = next(iter(narrow_union.items()))
        coverage = f"Sysmon and the {name} {key}"
    elif request.get("provider"):
        coverage = "provider " + request["provider"]
    elif request.get("channel"):
        coverage = "the " + request["channel"] + " channel"
    else:
        names = {"standard": "standard Windows logs", "sysmon": "Sysmon"}
        # Search scope precedes selectors such as a numeric ID. A publisher
        # with zero matches for the ID was still included in the search.
        if scope in {"", "both"}:
            searched = sorted({r.get("family") for r in proof.get("coverage", [])
                               if isinstance(r, dict) and r.get("family") in names
                               and r.get("format") in NATIVE_FORMATS}) or selected
        coverage = " and ".join(names[f] for f in searched if f in names) or "verified Windows records"
        if observed and set(searched) == set(selected):
            coverage += " (" + ", ".join(observed) + ")"
    if request.get("provider") and request.get("channel"):
        coverage += " in the " + request["channel"] + " channel"
    if scope in {"", "both"} and not narrow_union and proof.get("unclassified_count"):
        coverage += " and Windows records with an undetermined log family"
    if request.get("host"):
        coverage += " on host " + request["host"]
    for key, value in _dict(request.get("filters")).items():
        if key != "host":
            coverage += f" with {key}={value}"
    summary = []
    if request["kind"] in {"volume", "id_count"}:
        if len(rows) != 1 or _row_count(rows[0].get("events")) is None:
            return
        what = "Windows records" if request["kind"] == "volume" else "records with numeric event ID " + str(request["event_id"])
        summary.append(f"The search counted {int(rows[0]['events']):,} {what} in {coverage}.")
    elif request["kind"] == "rank":
        summary.append(f"Ranked provider and event ID pairs in {coverage}.")
        for row in rows:
            if not row.get("provider") or _row_count(row.get("events")) is None or _row_count(row.get("event_id")) is None:
                return
            summary.append(f"{row['provider']} — ID {row['event_id']} ({int(row['events']):,} events).")
    else:
        summary.append(f"Observed event ID {request['event_id']} in {coverage}.")
        from windows_event_code_catalog import catalog_entries
        catalog = catalog_entries()
        for row in rows:
            provider = str(row.get("provider", ""))
            # A catalog channel can identify a manifest only when it agrees with the
            # observed provider. Standard channels such as System are multi-provider.
            matches = [item["name"] for item in catalog if str(item.get("channel", "")).casefold()
                       == provider.casefold() + "/operational" and str(row.get("event_id")) in
                       [str(code) for code in item.get("event_codes", [])] and item.get("name")]
            if len(matches) == 1:
                summary.append(f"{provider} — {matches[0]}.")
            elif provider and row.get("meaning") and provider.casefold() != "provider unavailable":
                summary.append(f"{provider} — a matching record reported “{str(row['meaning'])[:240]}”.")
            else:
                summary.append(f"{provider or 'Unidentified provider'} — meaning unavailable from these records.")
    if not rows:
        summary = [f"The search returned no matching Windows events in {coverage}."]
    if (not narrow_union and scope in {"", "both"} and not (request.get("provider") or request.get("channel"))
            and observed and set(searched) != set(selected)):
        summary.append("Matching records appeared in " + ", ".join(observed) + ".")
    for note in proof.get("limitations", []):
        if isinstance(note, str) and note:
            summary.append(note)
    view["summary"] = " ".join(summary)


def _frequency_projection(result: dict, view: dict) -> None:
    """Show the grouped answer and its verified population together on open and replay."""
    source = _dict(result.get('event_frequency'))
    request = _dict(source.get('requirement'))
    dimension = request.get('dimension')
    if dimension not in {'event_id', 'provider', 'channel'}:
        return
    trace = {'requirement': {k: request[k] for k in
             ('dimension', 'direction', 'limit', 'count_alias', 'population') if k in request}}
    trace.update({key: source[key] for key in ('planner_model', 'proposed_tool', 'earliest', 'latest')
                  if isinstance(source.get(key), str)})
    extractor = _dict(source.get('raw_xml_extractor'))
    if extractor.get('status') in {'accepted', 'fallback'}:
        trace['raw_xml_extractor'] = {k: extractor[k] for k in
            ('model', 'status', 'source', 'reason', 'command', 'candidate_sha256') if isinstance(extractor.get(k), str)}
    recovery = _dict(source.get('tool_recovery'))
    trace['tool_recovery'] = {k: recovery[k] for k in ('original_tool', 'selected_tool', 'status', 'authorized')
                              if isinstance(recovery.get(k), (bool, str))}
    trace['probe_receipts'] = [{k: row[k] for k in ('operation_id', 'purpose', 'query_sha256',
                                'status', 'earliest_time', 'latest_time') if isinstance(row.get(k), str)}
                               for row in source.get('probe_receipts', []) if isinstance(row, dict)]
    for key in ('verified_sources', 'coverage'):
        records = []
        for row in source.get(key) or []:
            if not isinstance(row, dict):
                continue
            dataset = _dict(row.get('dataset'))
            item = {k: row[k] for k in ('field', 'status', 'format', 'origin', 'reason', 'event_count',
                    'contributing_count', 'missing_dimension_count') if isinstance(row.get(k), (int, str))}
            item['dataset'] = {k: dataset[k] for k in ('index', 'sourcetype') if isinstance(dataset.get(k), str)}
            setting = _dict(row.get('configured_domain'))
            if setting:
                item['configured_domain'] = {k: setting[k] for k in ('capability', 'mapping_sha256')
                                             if isinstance(setting.get(k), str)}
            check = _dict(row.get('planner_field_check'))
            if key == 'verified_sources' and check.get('disposition') in {'confirmed', 'rival_confirmed', 'mismatch', 'ambiguous', 'historical_only'}:
                item['planner_field_check'] = {k: check[k] for k in
                    ('proposed_field', 'rival_field', 'operation_id', 'disposition')
                    if isinstance(check.get(k), str)}
                item['planner_field_check'].update({k: check[k] for k in
                    ('reference_count', 'proposed_agreement', 'rival_agreement', 'distinguishing_count',
                     'proposed_observed', 'rival_observed', 'rival_distinguishing_count')
                    if type(check.get(k)) is int and check[k] >= 0})
            records.append(item)
        trace[key] = records
    trace['complete_within_observed_scope'] = source.get('complete_within_observed_scope') is True
    trace['limitations'] = [v for v in source.get('limitations', []) if isinstance(v, str)]
    view['event_frequency'] = trace
    if view.get('execution_status') not in {'complete', 'incomplete'}:
        return
    if _dict(view.get('execution_reproduction')).get('status') != 'available':
        view['summary'] = 'The recorded evidence contains no matching completed frequency-search receipt.'
        return
    rows = view.get('spl_results_preview') or []
    alias = request.get('count_alias') or 'events'
    summary = view['summary']
    if (view.get('execution_status') == 'complete' and view.get('results_complete') is True
            and _row_count(view.get('rows_returned')) == 0 and _row_count(view.get('total_rows')) == 0 and not rows):
        label = {'event_id': 'Windows event ID', 'channel': 'Windows event channel', 'provider': 'Windows event provider'}[dimension]
        args = view['executed_query_args']
        summary = (f"The search returned no {label} groups in the verified sources "
                   f"from {args['earliest_time']} to {args['latest_time']}.")
    # Never add untrusted markup from arbitrary provider or channel values.
    shown = [(str(row[dimension]), _row_count(row.get(alias))) for row in rows[:5]
             if isinstance(row, dict) and re.fullmatch(r'[\w ./:-]{1,128}', str(row.get(dimension, '')))]
    if shown and len(shown) == min(5, len(rows)) and all(n is not None for _, n in shown):
        label = {'event_id': 'Event IDs', 'channel': 'Channels', 'provider': 'Providers'}[dimension]
        summary += ' ' + label + ' and their counts were ' + ', '.join(f'{v} ({n})' for v, n in shown) + '.'
    def describe(row):
        dataset = row['dataset']
        return '/'.join(dataset.get(key, '?') for key in ('index', 'sourcetype'))
    searched = [describe(row) + (' via ' + row['field'] if row.get('field') else '')
                for row in trace['verified_sources']]
    if searched:
        summary += ' The search covered ' + ', '.join(searched) + '.'
    if trace.get('raw_xml_extractor'):
        x = trace['raw_xml_extractor']
        summary += (' The XML extraction came from ' + x.get('model', 'the SPL writer') + '.' if x['status'] == 'accepted'
                    else ' The controller used the verified raw XML parser after the writer proposal was unavailable or unsupported.')
    gaps = [describe(row) + ' (' + str(row.get('reason') or row['status']).replace('_', ' ') + ')'
            for row in trace['coverage'] if row.get('status') in {'unverified', 'permission_denied', 'partial'}]
    if gaps:
        summary += ' Coverage was incomplete for ' + ', '.join(gaps) + '.'
    if trace['limitations']:
        summary += ' ' + ' '.join(trace['limitations'])
    view['summary'] = summary


def _sequence_projection(result: dict, view: dict) -> None:
    """Join the run's source mapping and decision to completed native receipts."""
    sequence = _dict(result.get("authentication_sequence"))
    if not sequence or not sequence.get("request"):
        return
    # The graph's public receipt already omits witnesses, raw tool output and prompts.
    keys = ("request", "planner", "verified_sources", "unverified_sources", "window", "context_window", "generator", "boundary")
    trace = {k: deepcopy(sequence[k]) for k in keys if k in sequence}
    view["authentication_sequence"] = trace
    calls = _dict(view.get("actual_mcp_dispatches")).get("calls", [])
    query_hash = _dict(view.get("execution_reproduction")).get("query_sha256")
    args = _dict(view.get("executed_query_args"))
    answer = next((c for c in reversed(calls)
                   if c.get("tool") == "splunk_run_query" and args
                   and all(c.get(k) == args.get(k) for k in ("earliest_time", "latest_time"))
                   and query_hash and c.get("query_sha256") == query_hash and c.get("response_received")
                   and c.get("status") in {"complete", "completed"}
                   and (c.get("graph_node") == "run_tool" or c.get("purpose") in
                        {"candidate_answer_search", "answer_search", "source_answer_search"})), None)
    if not answer:
        return
    trace["answer_operation_id"] = answer.get("operation_id") or ""
    preview = view.get("spl_results_preview") or []
    total = _row_count(view.get("rows_returned"))
    findings = [row for row in preview if isinstance(row,dict) and not row.get("verification_gap")]
    if total == 0:
        if "observation_cutoff" in trace["request"]:
            view.update(requested_answer_complete=False, outcome={"code":"incomplete","label":"Partial observation","success":False})
            summary = ("No qualifying pair was observed by the request time. Recent failures may still "
                       "be followed by a success within the requested interval.")
        else:
            summary = "The verified sources returned no qualifying sign-ins."
    elif total is not None and len(preview)==total:
        summary = f"Splunk verified {len(findings)} qualifying successful sign-in{'s' if len(findings)!=1 else ''}."
        if findings:
            entities = sorted({(str(row.get("account")), str(row.get("destination_host"))) for row in findings})
            summary += " Accounts and destinations: " + ", ".join(f"{a} on {h}" for a,h in entities[:8]) + "."
    else:
        summary = "The search returned a bounded preview of the sign-in investigation."
    if trace["request"].get("example_limit") == 1:
        if findings:
            row = findings[0]
            from datetime import datetime, timezone
            def display_time(value):
                return datetime.fromtimestamp(float(value), timezone.utc).isoformat(sep=" ").replace("+00:00", " UTC")
            try:
                failure, success = float(row["failure_epoch"]), float(row["success_epoch"])
                target = failure if trace["request"].get("anchor_event") == "failure" else success
                start, end = map(float, trace["window"])
                if not (0 < success - failure <= trace["request"]["lookback_seconds"]
                        and start <= target < end
                        and float(args["earliest_time"]) <= failure < success < float(args["latest_time"])
                        and all(isinstance(row.get(k), str) and row[k].strip() not in {"", "-"}
                                for k in ("account", "destination_host"))):
                    raise ValueError("sequence interval")
                summary = (f"Yes. For {row['account']} on {row['destination_host']}, authentication failed at "
                           f"{display_time(failure)} and succeeded at {display_time(success)}.")
            except (KeyError, TypeError, ValueError, OverflowError, OSError):
                view.update(requested_answer_complete=False, outcome={"code":"incomplete","label":"Incomplete","success":False})
                summary = "The returned row did not establish a verified pair inside the requested time bounds."
        elif total:
            summary = "The available records did not establish a complete event pair."
    gaps = trace.get("unverified_sources") or []
    if gaps or any(row.get("verification_gap") for row in preview if isinstance(row,dict)):
        summary += " Coverage is partial. See the source checks below."
    if trace.get("boundary"):
        summary += " " + trace["boundary"]
    view["summary"] = summary


def _public_security_relevance(result: dict[str, Any]) -> dict[str, Any]:
    from security_relevance import saved_review

    # Chat records the analyst's clicked or typed reply for display and the
    # resolved objective actually passed to the graph as effective_question.
    decision = saved_review({'question': result.get('effective_question') or result.get('question'),
                             'security_relevance': result.get('security_relevance')})
    if not decision:
        return {}
    # Display routing facts from the request. The model's raw text and private
    # provider configuration are outside the public diagnostic boundary.
    public = {'question_sha256': decision['question_sha256'], 'profile': decision['profile']}
    reason = decision.get('reason')
    if isinstance(reason, str) and re.fullmatch(r'[a-z0-9_]{1,80}', reason):
        public['reason'] = reason
    peer = _dict(decision.get('peer'))
    if peer.get('role') == 'security_relevance_peer':
        public_peer = {k: peer[k] for k in ('role', 'status', 'verdict', 'reason')
                       if isinstance(peer.get(k), str) and re.fullmatch(r'[a-z0-9_]{1,80}', peer[k])}
        model = peer.get('model')
        if isinstance(model, str) and re.fullmatch(r'[\w./:-]{1,180}', model) and '://' not in model:
            public_peer['model'] = model
        public['peer'] = public_peer

    # Use the effective post-execution route when present. A second projection
    # (including saved Chat replay) carries its already bounded copy.
    decisions = _dict(_dict(result.get('runtime_routing')).get('decisions'))
    evidence = _dict(decisions.get('evidence_review')) or _dict(decision.get('evidence'))
    if evidence.get('role') in ('security', 'analyst', 'deterministic'):
        public['evidence'] = {k: evidence[k] for k in ('role', 'reason_code')
                              if isinstance(evidence.get(k), str) and re.fullmatch(r'[a-zA-Z0-9_]{1,80}', evidence[k])}
    return public


def _environment_count_projection(view):
    verification = _dict(view.get('environment_verification'))
    if not verification:
        return
    decision = _dict(view.get('environment_interpretation'))
    labels = {(c['index'], c['sourcetype']): c['label'] for c in decision.get('candidates', [])
              if c.get('index') and c.get('sourcetype')}
    coverage = _dict(verification.get('coverage'))

    def describe(source):
        dataset = _dict(source.get('dataset'))
        pair = (dataset.get('index', ''), dataset.get('sourcetype', ''))
        return labels.get(pair) or ' / '.join(pair)

    sources = [describe(s) for s in coverage.get('verified_sources', [])]
    gaps = [describe(s) for s in coverage.get('unverified_sources', [])]
    selected = [c['label'] for c in decision.get('candidates', []) if c['id'] in decision.get('source_ids', [])]
    limitations = coverage.get('limitations') or []
    gap_summary = ', '.join(gaps[:3])
    if len(gaps) > 3:
        gap_summary += f' and {len(gaps) - 3} other sources listed in Investigation evidence'
    if verification.get('status') == 'blocked':
        view['summary'] = str(verification.get('reason') or 'The selected population could not be verified.')
        if selected:
            view['summary'] += ' Selected population: ' + ', '.join(selected) + '.'
        for source in coverage.get('unverified_sources', [])[:3]:
            if source.get('reason'):
                view['summary'] += ' ' + describe(source) + ': ' + str(source['reason']).rstrip('.') + '.'
        if len(gaps) > 3:
            view['summary'] += f' Investigation evidence lists all {len(gaps)} unresolved sources.'
        if limitations:
            view['summary'] += ' ' + ' '.join(limitations)
        view.update(results_complete=False, requested_answer_complete=False)
        return
    if not verification.get('answer_receipt') or _dict(view.get('execution_reproduction')).get('status') != 'available':
        view['summary'] = 'No matching completed native answer receipt was available for this population and time window.'
        view.update(results_complete=False, requested_answer_complete=False)
        return
    args = view['executed_query_args']
    measure = _dict(decision.get('measure'))
    if not sources or not isinstance(measure.get('minimum'), int):
        return
    group = decision.get('group_role', 'entity')
    criterion = f"at least {measure['minimum']} {measure.get('counted_phrase') or 'matching events'}"
    population = ', '.join(selected or sources[:3])
    if len(sources) > 1 or gaps:
        population += f' ({len(sources)} verified, search-visible sources)'
    count = _row_count(view.get('rows_returned'))
    if view.get('execution_status') == 'complete' and verification.get('status') == 'verified' and count is not None:
        if count == 0:
            summary = f'No {group} groups met the threshold of {criterion} in {population}.'
        else:
            summary = f'Splunk returned {count} {group} ' + ('group' if count == 1 else 'groups') + f' with {criterion} in {population}.'
    else:
        summary = verification.get('reason') or 'Splunk returned an incomplete set of qualifying groups.'
    summary += f" The executed window was {args['earliest_time']} to {args['latest_time']} (Unix seconds)."
    if gaps:
        summary += ' Sources outside the verified answer: ' + gap_summary + '.'
    if limitations:
        summary += ' ' + ' '.join(limitations)
    if gaps or limitations:
        view.update(results_complete=False, requested_answer_complete=False)
    if coverage.get('overlap_note'):
        summary += ' ' + coverage['overlap_note']
    view['summary'] = summary


def _public_observations(result, view):
    record = _dict(result.get("observation_investigation"))
    if not record:
        return
    # Present a source check only when the run's MCP ledger has the same SPL and bounds.
    evidence = _dict(record.get("verification"))
    calls = _dict(view.get("actual_mcp_dispatches")).get("calls") or []
    source = _dict(record.get("source"))
    if not source.get("index") or not source.get("sourcetype"):
        return
    bounds = record.get("bounds") or []
    probes = {}
    for probe in evidence.get("probes", []):
        purpose = probe.get("purpose")
        if purpose not in {"observation_schema_sample", "observation_binding_census"} or not isinstance(probe.get("query"), str):
            continue
        digest = hashlib.sha256(probe["query"].encode()).hexdigest()
        for call in calls:
            if (call.get("query_sha256") == digest and call.get("purpose") == purpose
                    and call.get("status") in {"completed", "complete"} and call.get("response_received") is True
                    and list(map(str,bounds)) == [str(call.get("earliest_time")),str(call.get("latest_time"))]
                    and call.get("operation_id")):
                probes[purpose] = call["operation_id"]
                break
    public = {"source":source,"bounds":bounds,"probes":probes,"status":record.get("status")}
    proved = record.get("status") == "verified" and "observation_binding_census" in probes
    if proved:
        public.update(bindings=record.get("bindings", {}), population=evidence.get("record_population"),
                      census=evidence.get("census", []), planner=evidence.get("planner_model"),
                      group_by=record.get("group_by", []), measures=record.get("aggregates", []),
                      calculations=record.get("calculations", []))
    if probes:
        view["observation_investigation"] = public
    gap = record.get("result_gap")
    if view.get("execution_status") in {"complete","incomplete"} and (
            not proved or view.get("execution_reproduction", {}).get("status") != "available"):
        gap = gap or "The field verification and the final search could not both be matched to completed receipts."
    if gap:
        view.update(supported=False, results_complete=False, requested_answer_complete=False,
                    summary=gap, sample_rows=[], spl_results_preview=[],
                    outcome={"code":"not_answered","label":"No verified answer","success":False})
        view["evidence"]["top_entities"] = []
        return
    if (view.get("execution_reproduction", {}).get("status") == "available"
            and view.get("requested_answer_complete") is True and public.get("census")):
        rows = view.get("spl_results_preview") or []
        if len(rows) == 1:
            row = rows[0]
            measures = record.get("aggregates", [])
            periods = {m["period"]:row.get(m["alias"]) for m in measures if m.get("function") == "count_period"}
            if (not record.get("group_by") and len(measures) == 2 and set(periods) == {"first_half","second_half"}
                    and all(str(n).isdigit() for n in periods.values())):
                first, second = int(periods["first_half"]), int(periods["second_half"])
                comparison = ("Both halves had the same count." if first == second else
                    f"The {'first' if first > second else 'second'} half had {abs(first-second):,} more.")
                view["summary"] = f"Splunk counted {first:,} matching events in the first half and {second:,} in the second. {comparison}"
                return
            calculations = record.get("calculations") or []
            if not record.get("group_by") and len(calculations) == 1 and calculations[0]["function"] == "percent":
                calc = calculations[0]
                numerator = next((m for m in measures if m["alias"] == calc["numerator"]), {})
                if numerator.get("function") == "count_if" and all(
                        row.get(calc[k]) is not None for k in ("numerator","denominator","alias")):
                    view["summary"] = (f"{row[calc['numerator']]} of {row[calc['denominator']]} eligible observations "
                        f"had {numerator['field']} equal to {numerator['value']} ({row[calc['alias']]}%).")
                    return
            names = [*record.get("group_by", []),
                     *(m["alias"] for m in record.get("aggregates", []) if m.get("function") != "values"),
                     *(m["alias"] for m in record.get("calculations", []))]
            if names and all(name in row and isinstance(row[name], (str,int,float)) for name in names):
                items = [name.replace("_"," ") + " = " + str(row[name]) for name in names]
                view["summary"] = " · ".join(items) + ". " + public.get("population", "") + " in the requested window."


def _public_spl_authorship(result, view):
    """Describe the producer of the selected search using the run's call ledger."""
    record = _dict(result.get("model_first_writer"))
    source = result.get("spl_generation_source")
    calls = [c for c in view.get("actual_model_calls", []) if c.get("model")]
    attempt_keys = {"role", "model", "status", "reason", "reason_code", "failure_phase", "transport_usable", "controller_changes", "query_sha256"}
    if record:
        view["model_first_writer"] = {k: deepcopy(record[k]) for k in
            ("status", "author", "model", "reason", "transport", "parser", "final_query_sha256", "authorized_index_count") if k in record}
        view["model_first_writer"]["attempts"] = [
            {k: a[k] for k in attempt_keys if k in a} for a in record.get("attempts", []) if isinstance(a, dict)]
        accepted = next((a for a in reversed(record.get("attempts", [])) if a.get("status") == "accepted"), {})
        if accepted:
            roles = {"query_repair", "repair"} if accepted.get("role") == "repair" else {"writer","query_writer","spl_writer"}
            actor = next((c["model"] for c in calls if c.get("role") in roles and c.get("success") is True
                          and c["model"] == accepted.get("model")), None)
            if actor:
                if "compiled_windows_input_pipeline" in (accepted.get("controller_changes") or []):
                    action = "repaired" if accepted.get("role") == "repair" else "written"
                    return f"Aggregation {action} by {actor} · Windows input pipeline compiled by Legion"
                return ("Full SPL repaired by " if accepted.get("role") == "repair" else "Full SPL written by ") + actor
        if record.get("status") == "blocked":
            contributions = []
            for attempt in record.get("attempts", []):
                role, model = attempt.get("role"), attempt.get("model")
                if role in ("writer", "repair") and any(
                        call.get("role") == role and call.get("model") == model and call.get("success") is True
                        for call in calls):
                    label = "Draft by " if role == "writer" else "repair by "
                    contributions.append(label + model)
            if contributions:
                return " · ".join([*contributions, "blocked before execution"])
        return ""
    extraction = _dict(_dict(result.get("event_frequency")).get("raw_xml_extractor"))
    if source == "verified_event_frequency_compiler" and extraction.get("status") == "accepted":
        actor = next((c["model"] for c in calls if c.get("role") in {"writer","spl_writer","query_writer"}
                      and c.get("success") is True and c["model"] == extraction.get("model")), None)
        if actor:
            return "Extraction written by " + actor + " · ranked search compiled by Legion"
    path = _dict(view.get("playbook_writer")).get("writer_path")
    if path == "deterministic":
        return "SPL compiled by Legion"
    if path == "reused":
        return "Saved search selected by Legion"
    if path == "model":
        roles = {"query_repair","repair"} if source == "query_repair" else {"writer","spl_writer","query_writer"}
        actor = next((c["model"] for c in reversed(calls) if c.get("role") in roles and c.get("success") is True), None)
        if actor:
            return ("SPL repaired by " if source == "query_repair" else "SPL written by ") + actor
    return ""


def project_public_result(result: dict[str, Any]) -> dict[str, Any]:
    """Return a fresh public view; raw plans, reviewer advice and drafts stay internal."""
    if not isinstance(result, dict):
        return {}
    # Reapply the shared request authority to legacy saved terminal responses.
    # Their raw proposals and historical labels remain untouched in diagnostics.
    from request_interpretation import interpret_request
    from question_intelligence import extract_explicit_dataset_locks
    question = str(result.get('question') or '')
    interpretation = interpret_request(question, dataset_locks=extract_explicit_dataset_locks(question))
    failed_request = bool(result.get('failure_code')) and _dict(result.get('outcome')).get('code') in {'failed', 'cancelled', 'validation_failed'}
    if (not failed_request and not _dict(result.get('environment_interpretation')).get('version')
            and not _dict(result.get('semantic_clarification')).get('required')
            and interpretation.get('disposition') == 'clarify' and result.get('execution_status') == 'not_executed'):
        result = {**result, 'semantic_clarification': {'required': True, 'prompt': interpretation['prompt']},
                  'semantic_disposition': {**_dict(result.get('semantic_disposition')),
                      'disposition': 'clarification_required', 'guardrail_disposition': 'clarification_required',
                      'final_query_allowed': False, 'candidate_execution_allowed': False,
                      'candidate_display_allowed': False}}
    elif interpretation.get('disposition') == 'refuse' and result.get('execution_status') == 'not_executed':
        result = {**result, 'semantic_disposition': {**_dict(result.get('semantic_disposition')),
                  'guardrail_disposition': 'safety_block', 'disposition': 'hard_block', 'clarification_needed': False,
                  'final_query_allowed': False, 'candidate_execution_allowed': False,
                  'candidate_display_allowed': False}, 'supported': False,
                  'summary': interpretation['prompt'], 'summary_quality_reason': 'unsupported_request_fallback',
                  'semantic_clarification': {}, 'outcome': {'code': 'refusal', 'label': 'Request refused', 'success': False}}
    view = {key: deepcopy(value) for key, value in result.items() if key in PUBLIC_FIELDS}
    if isinstance(result.get('analytical_completion'), dict):
        view['analytical_completion'] = _public_analytical_completion(result['analytical_completion'])
    if not view.get('time_interpretation'):
        view['time_interpretation'] = deepcopy(_dict(_dict(result.get('analyst_requirement_contract')).get('time')))
    security_relevance = _public_security_relevance(result)
    if security_relevance:
        view['security_relevance'] = security_relevance
    _public_call_ledgers(result, view)
    _public_regex_metadata(result, view)
    if isinstance(result.get('query_validation_failure'), dict):
        view['query_validation_failure'] = {key: deepcopy(value)
            for key, value in result['query_validation_failure'].items()
            if key in {'stage', 'reason_code', 'category', 'repair_status', 'repair_attempted',
                       'repair_failure_kind', 'recovery_exhausted'}
            and isinstance(value, (str, bool))}
    _public_coverage(result, view)
    if isinstance(result.get('execution_journal'), dict):
        from playbook_observation import public_receipt
        journal = result['execution_journal']
        events = journal.get('events') if isinstance(journal.get('events'), list) else []
        view['execution_journal'] = {'version': '1.0',
            'events': [receipt for event in events[:512] if (receipt := public_receipt(event))],
            'truncated': bool(journal.get('truncated') or len(events) > 512)}
    evidence = _dict(result.get('evidence'))
    view['evidence'] = {key: deepcopy(value) for key, value in evidence.items() if key in EVIDENCE_FIELDS}
    preview = result.get('spl_results_preview')
    preview = preview if isinstance(preview, list) else []
    view['evidence']['top_entities'] = [deepcopy(row) for row in evidence.get('top_entities', [])
        if isinstance(row, dict) and row in preview] if isinstance(evidence.get('top_entities'), list) else []
    view['selected_spl_details'] = [{k: deepcopy(v) for k, v in step.items() if k in
        {'step', 'query', 'selected_tool', 'writer_model', 'execution_ms', 'rows_returned', 'total_rows',
         'execution_status', 'dataset', 'query_args'}}
        for step in result.get('selected_spl_details', []) if isinstance(step, dict)]
    view['semantic_disposition'] = _public_disposition(result.get('semantic_disposition'))
    view['candidate_warning_reasons'] = [v for v in result.get('candidate_warning_reasons', [])
        if isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9_:.-]+', v)]
    clarification = clarification_required(result) and not failed_request
    disposition = _dict(result.get('semantic_disposition'))
    refusal = disposition.get('guardrail_disposition') == 'safety_block' or _dict(result.get('outcome')).get('code') == 'refusal'
    if refusal and not clarification:
        view['semantic_clarification'] = {}
        view['outcome'] = {'code': 'refusal', 'label': 'Request refused', 'success': False}
        view.update(selected_tool='', query_args={}, generated_spl='', selected_spl_details=[],
                    spl_results_preview=[], sample_rows=[], candidate_display_allowed=False,
                    candidate_execution_allowed=False, pivot_context={}, graph_case_state={},
                    pivot_source={}, evidence={})
    if clarification:
        prompt = _safe_clarification(result)
        view.update(supported=False, execution_status='not_executed', results_complete=False,
                    selected_tool='', query_args={}, generated_spl='', selected_spl_details=[],
                    spl_results_preview=[], sample_rows=[], rows_returned=0, total_rows=0,
                    candidate_display_allowed=False, candidate_execution_allowed=False,
                    candidate_repair_needed=False, candidate_warning_reasons=[],
                    pivot_context={}, graph_case_state={}, pivot_source={}, matching_active_spl_assets=[],
                    saved_query_suggestion={}, evidence={}, summary=prompt, guardrail_reason='')
        view['semantic_clarification'] = {'required': True, 'prompt': prompt, 'question': prompt,
            'reasons': [value for value in [
                *(_dict(result.get('semantic_clarification')).get('reasons', []) if isinstance(_dict(result.get('semantic_clarification')).get('reasons'), list) else []),
                _dict(result.get('semantic_clarification')).get('reason')]
                if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_:.-]+', value)]}
        from clarification_composer import public_choice_fields
        view['semantic_clarification'].update(public_choice_fields(_dict(result.get('semantic_clarification'))))
        view['semantic_disposition'] = _public_disposition(result.get('semantic_disposition'))
        view['outcome'] = {'code': 'clarification', 'label': 'Clarification needed', 'success': False}
    elif _dict(result.get('query_validation_failure')).get('reason_code') == 'FINAL_QUERY_VALIDATION_FAILED':
        view['summary'] = str(result.get('failure_message') or result.get('guardrail_reason') or 'Final query validation blocked.')
    elif (result.get('summary_quality_reason') == 'metadata_profile_deterministic_summary'
          and result.get('summary')
          and not (result.get('selected_tool') == 'splunk_run_query' and
              (_dict(result.get('analyst_requirement_contract')).get('coverage_request')
               or _dict(result.get('coverage_authority')).get('status') == 'REQUEST_SCOPED'))):
        # Keep the established natural-language metadata answer, not a model proposal.
        view['summary'] = str(result['summary'])
    elif result.get('supported') is True and result.get('execution_status') == 'complete' and result.get('results_complete') is True:
        view['summary'] = _factual_summary(result)
    elif (not refusal and result.get('selected_tool') == 'splunk_run_query'
          and result.get('execution_status') in {'complete', 'incomplete'}
          and result.get('results_complete') is False
          and not disposition.get('hard_blocks')
          and disposition.get('guardrail_disposition') not in {'safety_block', 'authority_block'}):
        view['summary'] = _factual_summary(result, partial=True)
    else:
        # Preserve native deterministic refusal/error messages, never a model proposal.
        reason = str(result.get('summary_quality_reason', ''))
        if reason in {'unsupported_request_fallback', 'metadata_profile_deterministic_summary', 'request_failure_deterministic_summary'}:
            view['summary'] = str(result.get('summary', ''))
        else:
            view['summary'] = 'No complete verified answer is available. Review the execution status and clarify or retry as appropriate.'
    if result.get('execution_status') in {'complete', 'incomplete'}:
        view['summary'] = with_scoped_coverage_note(view['summary'], result)
    # The exposed summary is freshly rendered. Raw text stays in the stored result.
    view['summary_presentation'] = summary_execution_metadata(result, clarification=clarification)
    view['model_workflow'] = _actual_workflow(result, view['summary_presentation'])
    from playbook_observation import graph_assignments, model_identifier, writer_provenance
    frozen = _dict(result.get('effective_model_assignments') or result.get('configured_model_assignments'))
    view['configured_model_assignments'] = deepcopy(frozen)
    assignments = graph_assignments(frozen)
    if 'writer' not in assignments and (writer := model_identifier(result.get('configured_query_writer_model'))):
        assignments['writer'] = writer
    view['playbook_assigned_models'] = assignments
    # Older cases may have a terminal source without a writer-path receipt.
    # Keep them separate because downstream validation can replace a candidate.
    terminal_source = writer_provenance(result.get('spl_generation_source'))
    if terminal_source:
        view['playbook_writer'] = terminal_source
    if authorship := _public_spl_authorship(result, view):
        view['spl_authorship'] = authorship
    intent = _dict(result.get("model_first_intent"))
    if intent:
        view["model_first_intent"] = {k: deepcopy(intent[k]) for k in
            ("model","bounds","proposal","context_counts","observed_labels","packet_sha256","question_sha256","reason") if k in intent}
    view['public_projection'] = {'version': '1.0', 'raw_proposals_in_public_answer': False,
                                 'clarification_is_queryless': clarification}
    # Old saved case decorations can contain unsupported freeform advice. Public
    # case state is rebuilt by the HTTP producer from this projection.
    for key in ('tdir_case', 'mitre_attack', 'reviewer_notes', 'reviewer_caveats'):
        view.pop(key, None)
    view['matching_active_spl_assets'] = []
    view['saved_query_suggestion'] = {}
    if not clarification and not refusal:
        investigation = _public_investigation(result, view)
        if investigation:
            view['investigation'] = investigation
        view['graph_case_state'] = _public_case_state(result.get('graph_case_state'), view)
        pivot_raw = _dict(result.get('pivot_context'))
        pivot_state = _public_case_state(pivot_raw, view)
        view['pivot_context'] = {k: deepcopy(pivot_raw[k]) for k in
            ('case_id', 'current_node_id', 'parent_node_id', 'root_question', 'base_intent', 'time_range') if k in pivot_raw}
        view['pivot_context']['pivot_candidates'] = pivot_state['pivot_candidates']
        view['pivot_context']['graph_case_state'] = view['graph_case_state']
        view['pivot_source'] = {}
    context = _dict(view.get('case_context'))
    if failed_request:
        # Missing final-result metrics are unknown, never observed zeroes.
        # Preserve explicit complete-zero receipts exactly as recorded.
        for key in ('rows_returned', 'total_rows'):
            if key not in result:
                view.pop(key, None)
    # Case timelines are independently projected at their read boundary.
    view['case_context'] = {k: deepcopy(context[k]) for k in
        ('case_id', 'node_id', 'parent_node_id', 'node_type', 'backend') if k in context}
    if context.get('case_id') and context.get('node_id'):
        view['diagnostic_evidence'] = {'available': True, 'url': '/api/case-node/diagnostics?' + urlencode({
            'case_id': context['case_id'], 'node_id': context['node_id']}),
            'label': 'Open raw diagnostic evidence'}
    _public_executed_query(result, view)
    _sequence_projection(result, view)
    from planner_domain_fields import public_grounding
    if not refusal and (grounding := public_grounding(result.get("domain_field_grounding"))):
        view["domain_field_grounding"] = grounding
    if not refusal:
        _average_projection(result, view)
    _frequency_projection(result, view)
    if not refusal:
        _windows_event_projection(result, view, clarification)
    if not refusal and not clarification:
        _index_activity_projection(result, view)
        _environment_count_projection(view)
        _public_observations(result, view)
    from clarification_wording import apply_wording
    apply_wording(view, result.get('clarification_wording'))
    return view
