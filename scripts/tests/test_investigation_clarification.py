"""Stored clarification continuation fixtures, without auth bypass or inference."""
from copy import deepcopy
from unittest.mock import Mock

import pytest

from scripts.investigation_clarification import (ClarificationRequestError,
    classify_clarification, prepare_clarification_request)


QUESTION = 'How many failed Linux authentication records were logged in the last 24 hours, broken down by host?'
REPLY = 'Count records in index=linux sourcetype=linux_audit where type=USER_AUTH and res=failed, broken down by host.'


@pytest.fixture
def pending():
    parent = {'question': QUESTION, 'request_id': 'req-original', 'investigation_id': 'invest-original',
              'graph_checkpoint': {'version': '1.0', 'persistent': True, 'request_anchor_epoch': 1792756800},
              'case_context': {'case_id': 'case-one', 'node_id': 'node-pending'},
              'semantic_clarification': {'required': True, 'prompt': 'Which source and filters?'},
              'semantic_disposition': {'disposition': 'clarification_required',
                                       'guardrail_disposition': 'clarification_required',
                                       'hard_blocks': [], 'clarification_reasons': ['authentication_record_scope']},
              'supported': False, 'execution_status': 'not_executed',
              'request_context': {'mode': 'live', 'pipeline': 'multi_model', 'session_id': 'original-session',
                                  'max_steps': 3, 'write_artifact': False,
                                  'request_time_bounds': {'earliest_time': '-24h', 'latest_time': 'now'}},
              'actual_model_calls': [], 'actual_mcp_dispatches': {'total_dispatched': 0, 'calls': []}}
    request = {'question': REPLY, 'clarification_response': REPLY,
               'clarification_request_id': 'req-original', 'clarification_investigation_id': 'invest-original',
               'case_id': 'case-one', 'parent_node_id': 'node-pending', 'mode': 'demo',
               'pipeline': 'agentic', 'session_id': 'changed-client-session',
               'pivot_context': None, 'pivot_candidate': None, 'continuation_state': None,
               'approved_deeper_investigation': False, 'force_saved_query_id': ''}
    store = {('case-one', 'node-pending'): parent}
    loader = Mock(side_effect=lambda case, node: deepcopy(store.get((case, node))))
    return parent, request, store, loader


def test_unrelated_requests_are_unchanged_and_do_not_load_a_case():
    source = {'question': 'Which indexes have data?', 'mode': 'live'}
    loader = Mock()
    output = prepare_clarification_request(source, load_node=loader)
    assert output == source and output is not source
    loader.assert_not_called()


@pytest.mark.parametrize('placeholders', [
    {'clarification_response': None, 'clarification_request_id': None, 'clarification_investigation_id': None},
    {'clarification_response': None, 'clarification_request_id': '', 'clarification_investigation_id': ''},
    {'clarification_response': '', 'clarification_request_id': '', 'clarification_investigation_id': ''},
    {'clarification_response': '  ', 'clarification_request_id': None, 'clarification_investigation_id': '\t'},
])
def test_ordinary_new_investigation_with_neutral_clarification_placeholders_does_not_resume(placeholders):
    source = {'question': QUESTION, 'mode': 'live', 'pipeline': 'multi_model',
              'case_id': None, 'parent_node_id': None, 'pivot_context': None,
              'pivot_candidate': None, 'continuation_state': None,
              'approved_deeper_investigation': False, 'force_saved_query_id': '', **placeholders}
    loader = Mock()
    output = prepare_clarification_request(source, load_node=loader)
    assert output == {key: value for key, value in source.items() if key not in placeholders}
    assert output is not source
    loader.assert_not_called()


def test_neutral_placeholders_do_not_reclassify_an_ordinary_structured_pivot():
    source = {'question': 'Inspect this returned host.', 'case_id': 'case-one', 'parent_node_id': 'node-one',
              'pivot_context': {'case_id': 'case-one', 'current_node_id': 'node-one'},
              'pivot_candidate': {'signature': 'existing-validated-pivot'},
              'clarification_response': None, 'clarification_request_id': '', 'clarification_investigation_id': ''}
    loader = Mock()
    output = prepare_clarification_request(source, load_node=loader)
    assert output['pivot_context'] == source['pivot_context']
    assert output['pivot_candidate'] == source['pivot_candidate']
    assert 'clarification_response' not in output
    loader.assert_not_called()


@pytest.mark.parametrize('response', [None, '', '  '])
def test_real_continuation_identity_with_empty_response_remains_an_error(pending, response):
    _, request, _, loader = pending
    request['clarification_response'] = response
    with pytest.raises(ClarificationRequestError, match='Enter your answer'):
        prepare_clarification_request(request, load_node=loader)
    loader.assert_not_called()


@pytest.mark.parametrize('key,value', [
    ('clarification_response', False), ('clarification_response', 0),
    ('clarification_response', []), ('clarification_response', {}),
    ('clarification_request_id', False), ('clarification_request_id', 0),
    ('clarification_investigation_id', []), ('clarification_investigation_id', {}),
])
def test_malformed_non_string_placeholders_do_not_bypass_continuation_validation(key, value):
    loader = Mock()
    data = {'question': 'Ordinary request.', 'clarification_response': None,
            'clarification_request_id': '', 'clarification_investigation_id': '', key: value}
    with pytest.raises(ClarificationRequestError):
        prepare_clarification_request(data, load_node=loader)
    loader.assert_not_called()


def test_original_context_and_explicit_answer_reenter_ordinary_planning(pending):
    parent, request, _, loader = pending
    original = deepcopy(request)
    output = prepare_clarification_request(request, load_node=loader)
    assert request == original
    assert output['question'] == QUESTION
    assert output['_clarification_effective_question'] == REPLY
    for key in ('mode', 'pipeline', 'session_id', 'max_steps', 'write_artifact'):
        assert output[key] == parent['request_context'][key]
    assert output['earliest_time'] == '-24h' and output['latest_time'] == 'now'
    assert output['request_time_bounds'] == parent['request_context']['request_time_bounds']
    assert output['clarification_context'] == {
        'original_question': QUESTION, 'response': REPLY, 'pending_request_id': 'req-original',
        'pending_investigation_id': 'invest-original', 'case_id': 'case-one',
        'parent_node_id': 'node-pending', 'identity_verification': 'request_and_investigation',
        'interpretation': 'explicit_record_restatement',
        'execution_time': {'mode': 'saved_parent_anchor', 'request_anchor_epoch': 1792756800,
            'requested_bounds': {'earliest_time': '-24h', 'latest_time': 'now'}}}
    assert output['pivot_context'] is None and output['pivot_candidate'] is None
    assert 'query_args' not in output


@pytest.mark.parametrize('changes', [
    {'case_id': 'wrong-case'}, {'parent_node_id': 'wrong-node'},
    {'clarification_request_id': 'req-wrong'}, {'clarification_investigation_id': 'invest-wrong'},
    {'clarification_request_id': ''}, {'clarification_investigation_id': ''},
    {'case_id': ''}, {'parent_node_id': ''},
])
def test_wrong_case_step_or_request_identity_never_resumes(pending, changes):
    _, request, _, loader = pending
    request.update(changes)
    with pytest.raises(ClarificationRequestError):
        prepare_clarification_request(request, load_node=loader)


def test_loaded_case_node_identity_is_checked_even_if_loader_returns_wrong_record(pending):
    parent, request, _, _ = pending
    parent['case_context']['case_id'] = 'different-case'
    with pytest.raises(ClarificationRequestError, match='does not match'):
        prepare_clarification_request(request, load_node=lambda *_: parent)


def test_legacy_missing_request_id_requires_exact_known_investigation_and_reports_gap(pending):
    parent, request, store, loader = pending
    parent.pop('request_id')
    request['clarification_request_id'] = ''
    output = prepare_clarification_request(request, load_node=loader)
    assert output['clarification_context']['pending_request_id'] is None
    assert output['clarification_context']['identity_verification'] == 'legacy_investigation_only'
    parent.pop('investigation_id')
    with pytest.raises(ClarificationRequestError, match='older step'):
        prepare_clarification_request(request, load_node=loader)


@pytest.mark.parametrize('raw,status', [
    ({'semantic_clarification': {'required': True}}, 'pending'),
    ({'semantic_disposition': {'disposition': 'clarification_required'}}, 'pending'),
    ({'semantic_disposition': {'clarification_needed': True}}, 'pending'),
    ({'outcome': {'code': 'clarification'}}, 'pending'),
    ({'semantic_clarification': {'required': False, 'question': 'Old text'}}, 'none'),
    ({'semantic_clarification': {'required': True}, 'outcome': {'code': 'refusal'}}, 'refusal'),
    ({'semantic_clarification': {'required': True}, 'semantic_disposition': {'guardrail_disposition': 'safety_block'}}, 'refusal'),
    ({'semantic_clarification': {'required': True}, 'semantic_disposition': {'disposition': 'hard_block'}}, 'blocked'),
    ({'semantic_clarification': {'required': True, 'resolved': True}}, 'resolved'),
    ({'supported': False, 'execution_status': 'not_executed'}, 'none'),
])
def test_pending_clarification_is_distinct_from_refusal_block_or_absent_state(raw, status):
    result = classify_clarification(raw)
    assert result['status'] == status
    assert result['required'] is (status == 'pending')


@pytest.mark.parametrize('changes', [
    {'semantic_clarification': {}, 'semantic_disposition': {}, 'execution_status': 'complete'},
    {'clarification_resolved': True},
    {'semantic_disposition': {'guardrail_disposition': 'safety_block'}},
    {'semantic_disposition': {'guardrail_disposition': 'authority_block'}},
])
def test_completed_resolved_or_guardrail_rejected_parent_is_not_a_pending_reply(pending, changes):
    parent, request, _, loader = pending
    parent.update(changes)
    with pytest.raises(ClarificationRequestError, match='no pending clarification'):
        prepare_clarification_request(request, load_node=loader)


def test_real_pending_clarification_after_prior_search_preserves_receipts_without_replaying(pending):
    parent, request, _, loader = pending
    parent.update(execution_status='complete', selected_tool='splunk_run_query',
                  query_args={'query': 'search index=linux | stats count'},
                  actual_mcp_dispatches={'total_dispatched': 1, 'calls': [{'tool': 'splunk_run_query', 'status': 'completed'}]})
    before = deepcopy(parent)
    output = prepare_clarification_request(request, load_node=loader)
    assert parent == before
    assert 'query_args' not in output and 'selected_tool' not in output
    assert output['_clarification_effective_question'] == REPLY


@pytest.mark.parametrize('mixed', [
    {'pivot_context': {}}, {'pivot_candidate': {}}, {'continuation_state': {}},
    {'approved_deeper_investigation': True}, {'force_saved_query_id': 'saved-query'},
])
def test_reply_cannot_mix_pivot_saved_query_or_approval_contexts(pending, mixed):
    _, request, _, loader = pending
    request.update(mixed)
    with pytest.raises(ClarificationRequestError):
        prepare_clarification_request(request, load_node=loader)
    loader.assert_not_called()


def test_stored_time_window_overrides_untrusted_client_fields(pending):
    _, request, _, loader = pending
    request.update(earliest_time='0', latest_time='now', time_range={'earliest': '-1h'},
                   request_time_bounds={'earliest_time': '-7d'})
    output = prepare_clarification_request(request, load_node=loader)
    assert output['earliest_time'] == '-24h'
    assert output['latest_time'] == 'now'
    assert 'time_range' not in output


def test_legacy_time_and_mode_fallback_use_only_saved_facts(pending):
    parent, request, _, loader = pending
    parent.pop('request_context')
    parent.update(mode={'requested_mode': 'live', 'effective_mode': 'live'},
                  time_interpretation={'supported': True, 'earliest': '-24h', 'latest': 'now'})
    output = prepare_clarification_request(request, load_node=loader)
    assert output['mode'] == 'live'
    assert output['earliest_time'] == '-24h'
    assert output['session_id'] == request['session_id']  # Unknown original value is not invented.


def test_already_resumed_pending_node_is_rejected_from_existing_timeline(pending):
    parent, request, store, loader = pending
    child = {'question': 'Earlier response', 'clarification_context': {
        'parent_node_id': 'node-pending', 'pending_request_id': 'req-original'}}
    store[('case-one', 'node-child')] = child
    timeline = {'timeline': [{'node_id': 'node-child', 'parent_node_id': 'node-pending'}]}
    with pytest.raises(ClarificationRequestError, match='already has a response'):
        prepare_clarification_request(request, load_node=loader, load_case=lambda _: timeline)


def test_existing_clarification_child_type_marks_parent_superseded_without_loading_child(pending):
    _, request, _, loader = pending
    timeline = [{'node_id': 'node-child', 'parent_node_id': 'node-pending', 'node_type': 'clarification'}]
    with pytest.raises(ClarificationRequestError, match='already has a response'):
        prepare_clarification_request(request, load_node=loader, load_case=lambda _: timeline)
    assert loader.call_count == 1


def test_other_timeline_children_do_not_claim_this_pending_request_was_answered(pending):
    _, request, store, loader = pending
    store[('case-one', 'node-child')] = {'clarification_context': {'parent_node_id': 'another-pending'}}
    timeline = [{'node_id': 'node-child', 'parent_node_id': 'node-pending'},
                {'node_id': 'unrelated', 'parent_node_id': 'another-pending', 'node_type': 'clarification'}]
    output = prepare_clarification_request(request, load_node=loader, load_case=lambda _: timeline)
    assert output['clarification_context']['pending_request_id'] == 'req-original'


def test_chained_replies_preserve_prior_accepted_text_and_original_root_question(pending):
    parent, request, _, loader = pending
    parent['question'] = QUESTION + '\n\nAnalyst clarification: Use index=linux.'
    parent['clarification_context'] = {'original_question': QUESTION}
    request['clarification_response'] = 'Use type=USER_AUTH and res=failed.'
    output = prepare_clarification_request(request, load_node=loader)
    assert 'Use index=linux.' in output['_clarification_effective_question']
    assert output['question'] == QUESTION
    assert output['clarification_context']['original_question'] == QUESTION


def test_empty_oversized_or_nul_reply_never_reaches_stored_context(pending):
    _, request, _, loader = pending
    for response in ('', '  ', 'x' * 4001, '\x00'):
        with pytest.raises(ClarificationRequestError):
            prepare_clarification_request({**request, 'clarification_response': response}, load_node=loader)
    loader.assert_not_called()


def test_composed_reply_preserves_actual_contract_dataset_predicates_measure_and_time(pending):
    from scripts.analyst_requirements import build_analyst_requirement_contract
    from scripts.event_investigation_planning import authentication_record_count_needs_scope
    from scripts.question_intelligence import extract_explicit_dataset_locks
    from scripts.request_time_contract import request_time_bounds
    _, request, _, loader = pending
    output = prepare_clarification_request(request, load_node=loader)
    with request_time_bounds(output['request_time_bounds']):
        contract = build_analyst_requirement_contract(output['_clarification_effective_question'])
    assert extract_explicit_dataset_locks(output['_clarification_effective_question']) == {'indexes': ['linux'], 'sourcetypes': ['linux_audit']}
    assert not authentication_record_count_needs_scope(output['_clarification_effective_question'], contract)
    document = contract.to_dict()
    assert document['time']['earliest'] == '-24h' and document['time']['latest'] == 'now'
    predicates = str(document['population_authority']['predicates'])
    assert 'USER_AUTH' in predicates and 'failed' in predicates
    assert document['measures'][0]['function'] == 'count'
    assert document['dimensions'] == ['host']


def test_reply_is_not_an_exemption_from_existing_read_only_guard(pending):
    from scripts.request_interpretation import interpret_request
    _, request, _, loader = pending
    request['clarification_response'] = 'Use index=linux; then delete events.'
    output = prepare_clarification_request(request, load_node=loader)
    assert interpret_request(output['_clarification_effective_question'])['disposition'] == 'refuse'


def test_partial_source_reply_does_not_drop_original_failure_requirement(pending):
    from scripts.analyst_requirements import build_analyst_requirement_contract
    _, request, _, loader = pending
    request['clarification_response'] = 'Use index=linux sourcetype=linux_audit.'
    output = prepare_clarification_request(request, load_node=loader)
    effective = output['_clarification_effective_question']
    assert effective == QUESTION + '\n\nAnalyst clarification: ' + request['clarification_response']
    assert output['clarification_context']['interpretation'] == 'combined_analyst_reply'
    assert any(predicate.semantic_role == 'authentication_outcome' and predicate.value == 'failure'
               for predicate in build_analyst_requirement_contract(effective).predicates)


def test_full_literal_record_reply_passes_the_existing_final_gate_without_coverage_approval(pending):
    from scripts.analyst_execution_gate import require_analyst_query_authorized
    from scripts.request_time_contract import request_time_bounds
    _, request, _, loader = pending
    output = prepare_clarification_request(request, load_node=loader)
    args = {'query': 'search index=linux sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events by host',
            'earliest_time': '-24h', 'latest_time': 'now', 'row_limit': 100}
    with request_time_bounds(output['request_time_bounds']):
        report = require_analyst_query_authorized(output['_clarification_effective_question'], args)
    assert report['passed']
    assert report['intent_scope']['coverage_authority'] is None


@pytest.mark.parametrize('query,earliest', [
    ('search index=linux sourcetype=linux_audit res=failed | stats count as events by host', '-24h'),
    ('search index=linux sourcetype=linux_audit type=USER_AUTH | stats count as events by host', '-24h'),
    ('search index=botsv3 sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events by host', '-24h'),
    ('search index=linux sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events by host', '-7d'),
])
def test_reply_does_not_authorize_generated_filter_dataset_or_time_changes(pending, query, earliest):
    from scripts.analyst_execution_gate import require_analyst_query_authorized
    from scripts.request_time_contract import request_time_bounds
    _, request, _, loader = pending
    output = prepare_clarification_request(request, load_node=loader)
    args = {'query': query, 'earliest_time': earliest, 'latest_time': 'now', 'row_limit': 100}
    with request_time_bounds(output['request_time_bounds']), pytest.raises(PermissionError):
        require_analyst_query_authorized(output['_clarification_effective_question'], args)


def test_original_seven_day_bounds_survive_a_full_restatement_without_its_own_range(pending):
    from scripts.analyst_execution_gate import require_analyst_query_authorized
    from scripts.request_time_contract import request_time_bounds
    parent, request, _, loader = pending
    parent['question'] = QUESTION.replace('24 hours', '7 days')
    parent['request_context']['request_time_bounds']['earliest_time'] = '-7d'
    output = prepare_clarification_request(request, load_node=loader)
    args = {'query': 'search index=linux sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events by host',
            'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}
    with request_time_bounds(output['request_time_bounds']):
        report = require_analyst_query_authorized(output['_clarification_effective_question'], args)
    assert report['passed']
    assert report['captured']['time']['earliest'] == '-7d'


def test_full_restatement_cannot_discard_an_accepted_literal_scope_or_grouping(pending):
    parent, request, _, loader = pending
    parent['question'] = QUESTION + ' In index=linux where user=alice.'
    output = prepare_clarification_request(request, load_node=loader)
    assert output['clarification_context']['interpretation'] == 'combined_analyst_reply'
    assert 'user=alice' in output['_clarification_effective_question']
    parent['question'] = QUESTION
    request['clarification_response'] = REPLY.replace(', broken down by host.', '.')
    output = prepare_clarification_request(request, load_node=loader)
    assert output['clarification_context']['interpretation'] == 'combined_analyst_reply'
    assert 'broken down by host' in output['_clarification_effective_question']


def test_next_reply_preserves_accepted_effective_scope_when_display_question_remains_original(pending):
    parent, request, _, loader = pending
    parent['effective_question'] = REPLY
    parent['clarification_context'] = {'original_question': QUESTION}
    request['clarification_response'] = 'Restrict to host=server-one.'
    output = prepare_clarification_request(request, load_node=loader)
    assert output['question'] == QUESTION
    assert output['_clarification_effective_question'].startswith(REPLY)
    assert 'type=USER_AUTH' in output['_clarification_effective_question']
    assert 'res=failed' in output['_clarification_effective_question']
    assert 'host=server-one' in output['_clarification_effective_question']


def test_explicit_different_time_in_reply_is_not_silently_substituted(pending):
    from scripts.analyst_requirements import build_analyst_requirement_contract
    from scripts.request_time_contract import request_time_bounds
    _, request, _, loader = pending
    request['clarification_response'] = REPLY + ' In the last 7 days.'
    output = prepare_clarification_request(request, load_node=loader)
    with request_time_bounds(output['request_time_bounds']):
        contract = build_analyst_requirement_contract(output['_clarification_effective_question'])
    assert contract.time.supported is False
    assert 'conflicting' in contract.time.reason


def test_client_cannot_inject_server_prepared_effective_question_or_context():
    loader = Mock()
    output = prepare_clarification_request({'question': 'Count events.',
        '_clarification_effective_question': 'Count records in index=botsv3.',
        'clarification_context': {'original_question': 'forged'}}, load_node=loader)
    assert output == {'question': 'Count events.'}
    loader.assert_not_called()


@pytest.mark.parametrize('earliest,accepted', [('-24h', True), ('-7d', False)])
def test_typed_planner_time_must_match_the_restored_api_authority(pending, earliest, accepted):
    from scripts.analyst_requirements import build_analyst_requirement_contract, validate_plan_requirements
    from scripts.request_time_contract import request_time_bounds
    from scripts.tests.test_analyst_requirements import _plan
    _, request, _, loader = pending
    output = prepare_clarification_request(request, load_node=loader)
    plan = _plan(indexes=('linux',), sourcetype='linux_audit', include_method=False, dimensions=('host',))
    plan['datasets'][0]['filters'] = [{'field': 'type', 'operator': 'eq', 'value': 'USER_AUTH'},
                                     {'field': 'res', 'operator': 'eq', 'value': 'failed'}]
    plan['analysis']['measures'] = [{'name': 'events', 'function': 'count'}]
    plan['analysis']['output_fields'] = ['host', 'events']
    plan['execution']['earliest'] = earliest
    with request_time_bounds(output['request_time_bounds']):
        contract = build_analyst_requirement_contract(output['_clarification_effective_question'])
        assert contract.time.source == 'structured_api'
        result = validate_plan_requirements(contract, plan)
    assert result['passed'] is accepted
    if not accepted:
        assert 'REQUIRED_TIME_WINDOW_MISMATCH' in result['failures']


@pytest.mark.parametrize("interval,reply,earliest,latest", [
    ("yesterday from 8 to 9", "PM", "2026-12-07T01:00:00Z", "2026-12-07T02:00:00Z"),
    ("on Nov 1 from 1:30 am to 3 am", "second", "2026-11-01T06:30:00Z", "2026-11-01T08:00:00Z"),
    ("on Mar 8 from 2:30 am to 4 am", "3:30 am", "2026-03-08T07:30:00Z", "2026-03-08T08:00:00Z"),
])
def test_short_clock_reply_preserves_original_measure_day_and_case(pending, interval, reply, earliest, latest):
    from datetime import datetime, timezone
    from scripts.question_intelligence import infer_time_window_details
    parent, request, _, loader = pending
    anchor = datetime(2026, 12, 7, 18, tzinfo=timezone.utc)
    parent["graph_checkpoint"]["request_anchor_epoch"] = int(anchor.timestamp())
    parent["question"] = "What was our average Enphase voltage " + interval + " Eastern?"
    parent["request_context"]["request_time_bounds"] = {}
    original = infer_time_window_details(parent["question"], now=anchor)
    assert not original.supported
    parent["time_interpretation"] = original.to_dict()
    request.update(question=reply, clarification_response=reply)
    child = prepare_clarification_request(request, load_node=loader)
    assert child["case_id"] == "case-one" and child["parent_node_id"] == "node-pending"
    assert child["question"] == parent["question"]
    assert "average Enphase voltage" in child["_clarification_effective_question"]
    assert child["request_time_bounds"] == {"earliest_time": earliest, "latest_time": latest}
    later = datetime(2027, 2, 8, tzinfo=timezone.utc)
    resolved = infer_time_window_details(child["_clarification_effective_question"], now=later)
    assert (resolved.earliest, resolved.latest) == (earliest, latest)
