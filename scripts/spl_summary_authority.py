"""Choose factual presentation from original requirements and executed evidence."""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any


_REFERENTIAL_INTERPRETATION = (
    r'(?:explain|interpret|assess)\s+(?:its|their|the)\s+'
    r'(?P<kind>security|operational)\s+(?:significance|implications|meaning)'
)


def strip_referential_interpretation_clause(question: str) -> str:
    """Separate bounded interpretation intent without dropping population text.

    A signed entity pivot may append an exact metadata filter after the parent
    interpretation request. That filter remains in the complete query proof.
    Arbitrary explanations, alternative populations and unknown suffixes do not
    match this grammar and must still be accounted for by the caller.
    """
    return re.sub(r'\s+and\s+'+_REFERENTIAL_INTERPRETATION+
        r'(?=\s*[.?!]?\s*$|\s+(?:where|in)\s+[A-Za-z_][\w.:-]*\s*=)',
        '', str(question), flags=re.I)


def requests_security_interpretation(question: str) -> bool:
    """Keep explicit interpretation requests on their existing review path."""
    if any(match.group('kind').casefold()=='security'
           for match in re.finditer(_REFERENTIAL_INTERPRETATION,str(question),re.I)):
        return True
    return bool(re.search(
        r"\b(?:mitre|att&ck|attack techniques?|threats?|malicious|suspicious|brute[ -]force|"
        r"credential guessing|intrusion|compromise|command and control|exfiltration|privilege escalation)\b",
        str(question), re.I,
    ))


def _requires_interpretive_summary(question: str) -> bool:
    return requests_security_interpretation(question) or bool(re.search(
        r"\b(?:why|explain|interpret|infer|assess|diagnos\w*|investigat\w*|recommend\w*|"
        r"causes?|causal|reasons?|anomal\w*|unusual|correlat\w*|predict\w*|forecast\w*)\b",
        question, re.I,
    ))


def contracts_wire_identical(original: Any, captured: Any) -> bool:
    """Compare the entire JSON contract without Python tuple/list drift.

    Both native contract producers represent ordered arrays differently in
    memory. JSON is their public boundary. Preserve every field and scalar
    type; do not coerce keys, numbers, strings, booleans or unsupported values.
    """
    def check(value: Any) -> None:
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                raise TypeError("contract_keys_must_be_strings")
            for item in value.values():
                check(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                check(item)
        elif value is not None and type(value) not in (str, bool, int, float):
            raise TypeError("contract_value_not_json_representable")

    if not isinstance(original, dict) or not isinstance(captured, dict):
        return False
    try:
        check(original)
        check(captured)
        return json.dumps(original, sort_keys=True, allow_nan=False, separators=(",", ":")) == json.dumps(
            captured, sort_keys=True, allow_nan=False, separators=(",", ":")
        )
    except (TypeError, ValueError, RecursionError):
        return False


def verified_scoped_record_summary_eligibility(output: dict[str, Any]) -> tuple[bool, str]:
    """Select factual record presentation from a completed scoped final search.

    Discovery samples, an approved plan and an inventory alone never qualify.
    This consumes existing validation; it grants no execution authority.
    """
    if _requires_interpretive_summary(str(output.get('question', ''))):
        return False, 'interpretation_path_preserved'
    if (output.get('supported') is not True or output.get('selected_tool') != 'splunk_run_query'
            or output.get('execution_status') != 'complete'
            or any(output.get(key) is not True for key in (
                'results_complete', 'transport_results_complete'))
            or output.get('executed_scope_answer_complete', output.get('requested_answer_complete')) is not True):
        return False, 'complete_supported_record_search_required'
    proof = output.get('coverage_authority')
    if (not isinstance(proof, dict) or proof.get('status') != 'REQUEST_SCOPED'
            or proof.get('authority') != 'REQUEST_LOCAL_VERIFIED'
            or proof.get('authorized') is not True or proof.get('final_allowed') is not True):
        return False, 'verified_request_scoped_authority_required'
    contract = output.get('analyst_requirement_contract')
    if not isinstance(contract, dict):
        return False, 'original_record_contract_required'
    request = contract.get('coverage_request') or {}
    if (not isinstance(request, dict) or request.get('operation') not in {'show', 'find'}
            or any(contract.get(key) for key in (
                'measures', 'dimensions', 'derivations', 'ranking', 'thresholds'))
            or (contract.get('time') or {}).get('time_bin')):
        return False, 'plain_record_activity_required'
    authority = contract.get('population_authority') or {}
    if (not isinstance(authority, dict) or authority.get('question_sha256') !=
            hashlib.sha256(str(output.get('question', '')).encode()).hexdigest()):
        return False, 'original_question_contract_identity_required'
    completion = output.get('analytical_completion')
    disposition = output.get('semantic_disposition')
    if (not isinstance(completion, dict) or completion.get('passed') is not True
            or any(completion.get(key) for key in ('failures', 'hard_blocks', 'recoverable_gaps', 'unresolved'))
            or not isinstance(disposition, dict) or disposition.get('candidate_execution_allowed') is not True
            or disposition.get('disposition') != 'execute'
            or any(disposition.get(key) for key in (
                'safety_blocks', 'authority_blocks', 'semantic_contradictions', 'hard_blocks', 'clarification_reasons'))):
        return False, 'validated_record_execution_required'
    count, total, rows = output.get('rows_returned'), output.get('total_rows'), output.get('spl_results_preview')
    if (type(count) is not int or count < 0 or not isinstance(rows, list)
            or any(not isinstance(row, dict) for row in rows) or len(rows) > count
            or count > 0 and not rows
            or total is not None and (type(total) is not int or total != count)):
        return False, 'consistent_final_record_rows_required'
    args = output.get('query_args')
    if not isinstance(args, dict) or not isinstance(args.get('query'), str) or not args['query'].strip():
        return False, 'executed_record_query_required'
    adjudication = output.get('final_adjudication')
    if adjudication is not None and (not isinstance(adjudication, dict)
            or adjudication.get('validation_ok') is not True
            or adjudication.get('selected_tool') != 'splunk_run_query'
            or adjudication.get('selected_args') != args):
        return False, 'validated_record_selection_identity_required'
    journal = output.get('selected_spl_details')
    if (not isinstance(journal, list) or len(journal) != 1 or not isinstance(journal[0], dict)
            or journal[0].get('selected_tool') != 'splunk_run_query'
            or journal[0].get('query') != args['query']
            or type(journal[0].get('rows_returned')) is not int or journal[0]['rows_returned'] != count):
        return False, 'executed_record_query_identity_required'
    from question_intelligence import spl_time_values_equivalent
    time_scope = contract.get('time') or {}
    if any(not args.get(arg) or not spl_time_values_equivalent(args[arg], time_scope.get(key, ''))
           for arg, key in (('earliest_time', 'earliest'), ('latest_time', 'latest'))):
        return False, 'executed_record_time_scope_required'
    # Reuse the exact source-union/presentation proof: aggregation, append,
    # derived classifications and population changes cannot become record facts.
    from coverage_runtime import prove_dataset_union
    from environment_coverage_authority import CoverageDataset
    try:
        datasets = tuple(CoverageDataset(**row) for row in proof.get('datasets', []))
        if not datasets or len(set(datasets)) != len(datasets) or prove_dataset_union(
                args['query'], {'proof': proof, 'datasets': datasets}):
            return False, 'exact_scoped_record_query_required'
    except (TypeError, ValueError, KeyError):
        return False, 'exact_scoped_record_query_required'
    return True, 'verified_scoped_record_facts'


def verified_aggregate_summary_eligibility(output: dict[str, Any]) -> tuple[bool, str]:
    """This selects presentation only; it never authorizes or validates a query."""
    question = str(output.get('question', ''))
    # The aggregate contract captures computations, not explanatory intent.
    # Keep interpretation requests on the existing path even when they also
    # ask for a count; unknown extra population clauses are excluded below.
    if _requires_interpretive_summary(question):
        return False, 'interpretation_path_preserved'
    if (output.get('supported') is not True or output.get('execution_status') != 'complete'
            or output.get('results_complete') is not True or output.get('selected_tool') != 'splunk_run_query'):
        return False, 'complete_supported_search_required'
    contract = output.get('analyst_requirement_contract') or {}
    if not isinstance(contract, dict):
        return False, 'original_aggregate_contract_required'
    authority = contract.get('population_authority') or {}
    if (not isinstance(authority, dict) or authority.get('question_sha256') !=
            hashlib.sha256(str(output.get('question', '')).encode('utf-8')).hexdigest()):
        return False, 'original_question_contract_identity_required'
    if authority.get('unresolved_population_terms'):
        return False, 'unresolved_original_request_requirements'
    measures = contract.get('measures') or []
    allowed = {'count', 'distinct_count', 'dc', 'sum', 'avg', 'average', 'min', 'max'}
    if not measures or any(not isinstance(item, dict) or item.get('source') != 'analyst_text'
                           or item.get('required') is not True or item.get('function') not in allowed for item in measures):
        return False, 'original_aggregate_contract_required'
    report = output.get('analyst_requirement_validation') or {}
    if (not isinstance(report, dict) or report.get('passed') is not True
            or not contracts_wire_identical(contract, report.get('captured'))
            or any(report.get(key) for key in ('failures', 'hard_blocks', 'recoverable_gaps', 'clarification_reasons', 'unresolved'))):
        return False, 'original_contract_validation_required'
    disposition = output.get('semantic_disposition') or {}
    if (not isinstance(disposition, dict) or disposition.get('candidate_execution_allowed') is not True
            or disposition.get('disposition') != 'execute'
            or any(disposition.get(key) for key in ('safety_blocks', 'authority_blocks', 'semantic_contradictions', 'unproven_warnings', 'hard_blocks', 'recoverable_gaps', 'clarification_reasons'))):
        return False, 'explicit_semantic_execution_authority_required'
    coverage = output.get('semantic_coverage') or {}
    live = coverage.get('live_evidence') if isinstance(coverage, dict) else None
    if (not isinstance(live, dict) or live.get('passed') is not True
            or live.get('accepted') is not True or live.get('rejected') is not False):
        return False, 'accepted_result_validation_required'
    rows = output.get('spl_results_preview')
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        return False, 'result_rows_required'
    required = contract.get('required_outputs') or []
    if required and any(set(row) != set(required) for row in rows):
        return False, 'exact_result_projection_required'
    return True, 'verified_aggregate_factual_summary'
