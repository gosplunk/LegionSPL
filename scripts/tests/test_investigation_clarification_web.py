"""Actual ask parser/finalizer with saved fixture nodes; no live model or search."""
from contextlib import ExitStack
from copy import deepcopy
from unittest.mock import patch

from scripts.tests.test_web_ui_pivots import wus
from public_result_projection import project_public_result

ORIGINAL = 'How many failed logons have I had in the last 24 hours?'
REPLY = 'Count records in index=linux sourcetype=linux_audit where type=USER_AUTH and res=failed in the last 24 hours, broken down by host.'


def pending():
    return {'question': ORIGINAL, 'request_id': 'pending-request', 'investigation_id': 'pending-investigation',
        'graph_checkpoint': {'version': '1.0', 'persistent': True, 'request_anchor_epoch': 1792756800},
        'supported': False, 'execution_status': 'not_executed', 'semantic_clarification': {'required': True, 'prompt': 'Which authentication sources should I search?', 'reasons': ['authentication_record_scope']},
        'case_context': {'case_id': 'case', 'node_id': 'step'},
        'request_context': {'mode': 'live', 'pipeline': 'multi_model', 'session_id': 'original-session', 'max_steps': 3, 'write_artifact': False, 'request_time_bounds': {'earliest_time': '-24h', 'latest_time': 'now'}},
        'actual_model_calls': [], 'actual_mcp_dispatches': {'total_dispatched': 0, 'calls': []}}


def reply():
    return {'question': REPLY, 'clarification_response': REPLY, 'clarification_request_id': 'pending-request', 'clarification_investigation_id': 'pending-investigation', 'case_id': 'case', 'parent_node_id': 'step', 'mode': 'demo', 'pipeline': 'agentic'}


def parsed_reply():
    with patch.object(wus, 'load_case_node', return_value=pending()), patch.object(wus, 'load_case', return_value={'timeline': []}):
        parsed, error = wus._parse_ask_request_data(reply())
    assert error is None, error
    return parsed


def test_parser_binds_saved_identity_restores_context_and_uses_normal_planner():
    parsed = parsed_reply()
    assert parsed['question'] == ORIGINAL
    assert parsed['effective_question'] == REPLY
    assert parsed['mode'] == 'live'
    assert parsed['pipeline'] == 'multi_model'
    assert parsed['session_id'] == 'original-session'
    assert parsed['request_time_bounds'] == {'earliest_time': '-24h', 'latest_time': 'now'}
    assert parsed['clarification_context']['response'] == REPLY
    with patch.object(wus, 'load_case_node', return_value=pending()), patch.object(wus, '_require_grounded_environment_if_configured'), patch.object(wus, 'run_multi_model_soc', return_value={'result': {}}) as graph, patch.object(wus, '_run_structured_pivot_investigation') as pivot, patch.object(wus, 'run_agentic_investigation') as agentic:
        wus._run_parsed_ask_investigation(parsed)
    graph.assert_called_once()
    assert graph.call_args.args[0] == REPLY
    assert graph.call_args.kwargs['request_time_bounds']['earliest_time'] == '-24h'
    assert graph.call_args.kwargs['parent_investigation'] == {}
    pivot.assert_not_called()
    agentic.assert_not_called()


def test_bad_pending_identity_is_rejected_before_any_execution():
    data = reply(); data['clarification_request_id'] = 'other-request'
    with patch.object(wus, 'load_case_node', return_value=pending()), patch.object(wus, 'load_case', return_value={'timeline': []}), patch.object(wus, 'run_multi_model_soc') as graph:
        parsed, error = wus._parse_ask_request_data(data)
    assert not parsed and 'different request' in error and 'Reopen' in error
    graph.assert_not_called()


def test_case_persistence_keeps_request_binding_and_clarification_without_exposing_private_settings():
    parsed = parsed_reply()
    parsed['private_connection_setting'] = 'never-public'
    raw = {'question': REPLY, 'supported': False, 'execution_status': 'not_executed', 'semantic_clarification': {'required': True, 'prompt': 'Which host subset?'}, 'actual_model_calls': []}
    stored = {}
    def persist(**kwargs):
        stored.update(deepcopy(kwargs))
        return {'case_id': 'case', 'node_id': 'resumed', 'parent_node_id': 'step'}
    with ExitStack() as stack:
        for name, value in [('_mitre_attack_bundle', {}), ('_mitre_attack_validate', {}), ('_active_spl_asset_matches_for_intent', []), ('_build_structured_pivot_context', {}), ('_build_graph_case_state_payload', {})]:
            stack.enter_context(patch.object(wus, name, return_value=value))
        stack.enter_context(patch.object(wus, '_append_query_audit'))
        stack.enter_context(patch.object(wus, 'persist_case_result', side_effect=persist))
        response = wus._finalize_ask_response({'result': raw}, parsed, {})
    assert stored['node_type'] == 'clarification'
    assert stored['parent_node_id'] == 'step'
    assert stored['result_body']['request_id'] == parsed['request_id']
    assert stored['result_body']['request_context']['mode'] == 'live'
    assert response['result']['clarification_context']['original_question'] == ORIGINAL
    assert response['result']['clarification_context']['response'] == REPLY
    assert response['result']['request_id'] == parsed['request_id']
    # Saved follow-ups expose the deliberately bounded request settings, never
    # arbitrary connection/private parser state (the former absence oracle is
    # obsolete since request_context became part of the public follow-up API).
    assert response['result']['request_context'] == {
        'mode': 'live', 'pipeline': 'multi_model', 'session_id': 'original-session',
        'max_steps': 3, 'write_artifact': False, 'result_row_limit': None,
        'request_action': {'kind': 'continue'},
        'request_time_bounds': {'earliest_time': '-24h', 'latest_time': 'now'}}
    assert 'private_connection_setting' not in response['result']
    assert 'never-public' not in str(response['result'])


def test_public_clarification_preserves_structured_reasons_without_claiming_no_search():
    raw = pending(); raw['semantic_clarification'].pop('prompt')
    raw['actual_mcp_dispatches'] = {'total_dispatched': 1, 'calls': [{'tool': 'splunk_run_query', 'purpose': 'field_discovery_inventory', 'status': 'completed', 'response_received': True}]}
    public = project_public_result(raw)
    assert public['semantic_clarification']['reasons'] == ['authentication_record_scope']
    assert public['request_id'] == 'pending-request'
    assert 'No query was executed' not in public['summary']
    assert 'No search has run' not in public['summary']
    assert public['actual_mcp_dispatches']['total_dispatched'] == 1
    assert not public['selected_spl_details']


def test_real_safety_rejection_is_not_reclassified_by_stale_clarification():
    raw = pending(); raw['semantic_disposition'] = {'guardrail_disposition': 'safety_block', 'disposition': 'hard_block'}
    assert wus._investigation_result_outcome(raw)['code'] == 'refusal'
    public = project_public_result(raw)
    assert public['outcome']['code'] != 'clarification'


def test_legacy_explicit_clarification_question_is_pending_but_required_false_is_not():
    raw = {'supported': False, 'semantic_clarification': {'question': 'Which data?'}}
    assert wus._investigation_result_outcome(raw)['code'] == 'clarification'
    raw['semantic_clarification']['required'] = False
    assert wus._investigation_result_outcome(raw)['code'] != 'clarification'


def test_unrepresented_request_condition_is_incomplete_not_a_technical_clarification():
    raw = {'supported': False, 'execution_status': 'not_executed',
        'validation_reason': 'request_incomplete:http_record_population_qualifier',
        'semantic_clarification': {'required': False},
        'actual_model_calls': [], 'actual_mcp_dispatches': {'total_dispatched': 0, 'calls': []}}
    assert wus._investigation_result_outcome(raw) == {
        'code': 'incomplete', 'label': 'Request interpretation incomplete', 'success': False}


def test_stale_request_incomplete_reason_never_hides_a_recorded_search():
    for status, code in [('complete', 'complete'), ('incomplete', 'incomplete'), ('not_executed', 'not_answered')]:
        raw = {'supported': status != 'not_executed', 'execution_status': status,
            'validation_reason': 'request_incomplete:http_record_population_qualifier',
            'actual_mcp_dispatches': {'total_dispatched': 1, 'calls': [
                {'tool': 'splunk_run_query', 'status': 'completed'}]}}
        outcome = wus._investigation_result_outcome(raw)
        assert outcome['code'] == code
        assert outcome['label'] != 'Request interpretation incomplete'


def test_actual_ordinary_controller_payload_and_nullable_ids_are_not_clarification():
    # These fields are from the deployed28778ed controller, not a handcrafted
    # simplified ask. Keep compatibility while new clients omit inert fields.
    for placeholder in (None, ''):
        data = {'question': 'Show failed authentication activity in the last 24 hours',
            'clarification_response': None, 'clarification_request_id': '',
            'clarification_investigation_id': '', 'case_id': placeholder,
            'parent_node_id': placeholder, 'session_id': placeholder,
            'mode': 'live', 'pipeline': 'multi_model', 'max_steps': 3,
            'write_artifact': False, 'continuation_state': None,
            'pivot_context': None, 'pivot_candidate': None,
            'approved_deeper_investigation': False, 'force_saved_query_id': ''}
        with patch.object(wus, 'load_case_node') as load, patch.object(wus, 'load_case') as case:
            parsed, error = wus._parse_ask_request_data(data)
        assert error is None, error
        assert parsed['question'] == data['question']
        assert parsed['case_id'] == parsed['parent_node_id'] == parsed['session_id'] == ''
        assert not parsed['clarification_context']
        load.assert_not_called(); case.assert_not_called()


def test_stream_empty_actual_continuation_is_rejected_and_id_logged_without_execution():
    import io
    import json
    from scripts.ollama_log_stream import format_sse
    data = reply(); data['clarification_response'] = ''
    handler = object.__new__(wus.Handler)
    handler.wfile = io.BytesIO()
    handler.send_response = lambda status: None
    handler.send_header = lambda *args: None
    handler.end_headers = lambda: None
    with patch.object(handler, '_authenticated_user', return_value={'username': 'fixture-analyst'}), patch.object(wus, 'format_sse', side_effect=format_sse), patch.object(wus, '_new_request_id', return_value='req_fixture_rejected'), patch.object(wus, '_log_request_event') as log, patch.object(wus, 'run_multi_model_soc') as graph, patch.object(wus, 'load_case_node') as load:
        handler._stream_ask_investigation(data)
    raw = handler.wfile.getvalue().decode()
    payload = json.loads(next(line[5:].strip() for line in raw.splitlines() if line.startswith('data:')))
    assert payload['code'] == 'REQUEST_AMBIGUOUS'
    assert 'Enter your answer' in payload['message']
    assert payload['request_id'] == 'req_fixture_rejected'
    log.assert_called_once_with('req_fixture_rejected', 'request_rejected', error_category='REQUEST_AMBIGUOUS')
    graph.assert_not_called(); load.assert_not_called()


def test_completed_source_search_does_not_label_unassessed_question_complete():
    raw = {'question':'Show DNS queries in the last hour', 'supported':True,
        'execution_status':'complete','results_complete':True, 'rows_returned':9,
        'requested_answer_complete':False,'executed_scope_answer_complete':True,
        'partial_findings_supported':True}
    assert wus._investigation_result_outcome(raw) == {
        'code':'incomplete','label':'Source coverage incomplete','success':False}
