"""Completed thinking-only budget exhaustion is recoverable, partial SPL is not."""
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx
import pytest

import ollama_client as client
from scripts.tests.inference_capability_fixtures import declared_ollama_capabilities
from scripts.inference_tasks import (InferenceTaskTracker, claim_query_repair,
    query_repair_budget_available, tracked_investigation)
from model_response_recovery import safe_inference_endpoint
from public_result_projection import project_public_result


def exhausted(**changes):
    body = {'model': 'fixture-writer', 'done': True, 'done_reason': 'length',
            'eval_count': 2048, 'prompt_eval_count': 3780,
            'message': {'content': '', 'thinking': 'private fixture reasoning'}}
    body.update(changes)
    return body


def complete(content='{"selected_tool":"splunk_run_query","tool_args":{"query":"search index=linux action=failure","earliest_time":"-24h","latest_time":"now","row_limit":100}}'):
    return {'model': 'fixture-writer', 'done': True, 'done_reason': 'stop',
            'eval_count': 346, 'prompt_eval_count': 3780, 'message': {'content': content}}


@pytest.fixture
def boundary():
    tracker = InferenceTaskTracker()
    node = SimpleNamespace(id='fixture-node', ollama_url='http://inference.test:11434')
    registry = Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
    requests, replies, clients = [], [], []
    capabilities = declared_ollama_capabilities(shared_budget=False)

    def handler(request):
        requests.append(request)
        reply = replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        if isinstance(reply, int):
            return httpx.Response(reply, json={'error': 'fixture provider error'})
        return httpx.Response(200, json=reply)

    def factory(**kwargs):
        instance = httpx.Client(transport=httpx.MockTransport(handler),
            headers={'Authorization': 'Bearer FIXTURE-SECRET'})
        clients.append((instance, kwargs))
        return instance

    with patch.object(client, 'TASK_TRACKER', tracker), patch.object(
        client, 'NodeRegistry', return_value=registry
    ), patch.object(client, 'bounded_http_client', side_effect=factory), patch.object(
        client, 'get_ollama_keep_alive', return_value=0
    ), patch.object(client, 'bounded_generation_options', return_value={
        'num_ctx': 16384, 'num_predict': 2048, 'temperature': 0, 'seed': 17
    }), patch('scripts.inference_capabilities.resolve_capabilities', return_value=capabilities), tracked_investigation('fixture-investigation'):
        def call(**kwargs):
            return client.call_ollama_json(model='fixture-writer', host=node.ollama_url,
                system_prompt='fixture schema', user_payload={'question': 'fixture'},
                call_role=kwargs.pop('call_role', 'writer'), timeout=60, **kwargs)
        yield SimpleNamespace(call=call, requests=requests, replies=replies,
                              clients=clients, tracker=tracker, capabilities=capabilities)


def test_thinking_only_exhaustion_gets_one_same_model_endpoint_and_deadline_retry(boundary):
    boundary.replies.extend([exhausted(), complete()])
    parsed = boundary.call()
    assert parsed['tool_args']['earliest_time'] == '-24h'
    assert len(boundary.requests) == 2 and len(boundary.clients) == 1
    import json
    original, retry = [json.loads(r.content) for r in boundary.requests]
    assert 'think' not in original and retry.pop('think') is False
    assert original == retry  # same prompt/schema/model/ctx/output/time settings
    assert boundary.requests[0].url == boundary.requests[1].url
    assert boundary.requests[0].headers['Authorization'] == boundary.requests[1].headers['Authorization']
    records = boundary.tracker.snapshot()['recent']
    assert len(records) == 2 and [r['success'] for r in records] == [True, False]
    assert records[1]['metrics']['done_reason'] == 'length'
    assert records[0]['metrics']['retries'] == 1
    assert records[0]['metrics']['response_recovery']['original_task_id'] == records[1]['id']
    assert parsed['_ollama_thinking_control'] == 'disabled'
    assert parsed['_ollama_thinking_control_source'] == 'bounded_writer_response_recovery'
    assert not query_repair_budget_available()
    with pytest.raises(RuntimeError, match='native_query_repair_limit_exhausted'):
        claim_query_repair()  # no stacked SPL-repair generation
    public = project_public_result({'actual_model_calls': records})['actual_model_calls']
    assert public[0]['metrics']['response_recovery_attempt'] == 1
    assert public[0]['metrics']['endpoint'] == 'http://inference.test:11434/api/chat'
    assert 'FIXTURE-SECRET' not in str(public) and 'private fixture' not in str(public)


@pytest.mark.parametrize('body', [
    exhausted(message={'content': '{"query":"partial', 'thinking': 'fixture'}),
    exhausted(done=False),
    exhausted(error='fixture provider error'),
    exhausted(prompt_eval_count=16384),
    exhausted(eval_count=100),
    complete('not JSON'),
    complete('[{"query":"first"},{"query":"second"}]'),
    complete(''),
    complete('<think>unfinished reasoning'),
    complete('{"query":"partial'),
    complete('{"tool_args":{"query":"search index=linux"},"reason":'),
])
def test_other_incomplete_or_malformed_responses_are_terminal_without_retry(boundary, body):
    boundary.replies.append(body)
    with pytest.raises(ValueError):
        boundary.call()
    assert len(boundary.requests) == 1
    assert boundary.tracker.snapshot()['recent'][0]['success'] is False


@pytest.mark.parametrize('control', ['enabled', 'disabled', 'default'])
def test_explicit_reasoning_controls_are_never_overridden(boundary, control):
    boundary.replies.append(exhausted())
    with pytest.raises(client.OllamaResponseError, match='output_budget_exhausted'):
        boundary.call(thinking_control=control)
    assert len(boundary.requests) == 1


@pytest.mark.parametrize('role', ['planner', 'repair', 'regex_sme'])
def test_recovery_does_not_cross_other_role_or_extraction_boundaries(boundary, role):
    boundary.replies.append(exhausted())
    with pytest.raises(client.OllamaResponseError):
        boundary.call(call_role=role)
    assert len(boundary.requests) == 1


def test_failed_response_repair_stops_at_two_calls_and_never_returns_partial_spl(boundary):
    boundary.replies.extend([exhausted(), exhausted()])
    with pytest.raises(client.OllamaResponseError, match='output_budget_exhausted'):
        boundary.call()
    assert len(boundary.requests) == 2
    assert all(not r['success'] for r in boundary.tracker.snapshot()['recent'])


@pytest.mark.parametrize('failure', [httpx.ReadTimeout('fixture timeout'),
    httpx.RemoteProtocolError('fixture interrupted response'), 429, 500])
def test_transport_failures_do_not_retry_an_ambiguous_dispatch(boundary, failure):
    boundary.replies.append(failure)
    with pytest.raises((httpx.RequestError, httpx.HTTPStatusError)):
        boundary.call()
    assert len(boundary.requests) == 1
    if isinstance(failure, int):
        assert boundary.tracker.snapshot()['recent'][0]['metrics']['http_status_code'] == failure


def test_response_repair_provider_error_retains_both_failures_and_actual_http_status(boundary):
    boundary.replies.extend([exhausted(), 500])
    with pytest.raises(httpx.HTTPStatusError):
        boundary.call()
    records = boundary.tracker.snapshot()['recent']
    assert len(boundary.requests) == len(records) == 2
    assert all(not record['success'] for record in records)
    assert records[0]['metrics']['http_status_code'] == 500
    assert records[1]['metrics']['http_status_code'] == 200
    assert records[1]['metrics']['done_reason'] == 'length'


def test_repair_budget_already_spent_prevents_response_retry(boundary, monkeypatch):
    monkeypatch.setenv('AGTSMITH_QUERY_REPAIR_LIMIT', '1')
    claim_query_repair()
    boundary.replies.append(exhausted())
    with pytest.raises(client.OllamaResponseError):
        boundary.call()
    assert len(boundary.requests) == 1


def test_valid_output_still_parses_without_recovery(boundary):
    boundary.replies.append(complete())
    result = boundary.call()
    assert result['selected_tool'] == 'splunk_run_query'
    assert len(boundary.requests) == 1
    assert query_repair_budget_available()


def test_supported_shared_budget_writer_control_is_applied_before_first_call(boundary):
    import json
    boundary.capabilities['features']['shared_output_budget']['supported'] = True
    boundary.replies.append(complete())
    result = boundary.call()
    assert len(boundary.requests) == 1
    assert json.loads(boundary.requests[0].content)['think'] is False
    assert result['_ollama_thinking_control'] == 'disabled'
    assert result['_ollama_thinking_control_source'] == 'capability_writer_final_answer_budget'
    assert query_repair_budget_available()  # prevention did not consume recovery


def test_writer_policy_does_not_disable_other_roles(boundary):
    import json
    boundary.capabilities['features']['shared_output_budget']['supported'] = True
    boundary.replies.append(complete('{"intent":"event_investigation"}'))
    result = boundary.call(call_role='planner')
    assert 'think' not in json.loads(boundary.requests[0].content)
    assert result['_ollama_thinking_control'] == 'default'
    assert query_repair_budget_available()


def test_explicit_default_prevents_automatic_first_call_reasoning_change(boundary):
    import json
    boundary.capabilities['features']['shared_output_budget']['supported'] = True
    boundary.replies.append(complete())
    result = boundary.call(thinking_control='default')
    assert 'think' not in json.loads(boundary.requests[0].content)
    assert result['_ollama_thinking_control_source'] == 'explicit'


def test_unknown_reasoning_capabilities_never_send_a_speculative_flag(boundary):
    import json
    boundary.capabilities['reasoning_control'].update(parameter=None, values=[])
    boundary.replies.append(exhausted())
    with pytest.raises(client.OllamaResponseError, match='output_budget_exhausted'):
        boundary.call()
    assert len(boundary.requests) == 1
    assert 'think' not in json.loads(boundary.requests[0].content)
    record = boundary.tracker.snapshot()['recent'][0]
    assert record['metrics']['recovery_decision'] == 'reasoning_control_unavailable'
    assert query_repair_budget_available()


def test_explicit_unsupported_control_fails_before_chat_dispatch(boundary):
    from scripts.inference_capabilities import CapabilityError
    boundary.capabilities['reasoning_control'].update(parameter=None, values=[])
    with pytest.raises(CapabilityError, match='reasoning_control_unsupported'):
        boundary.call(thinking_control='disabled')
    assert boundary.requests == []
    assert query_repair_budget_available()


def test_insufficient_remaining_deadline_does_not_start_recovery(boundary):
    boundary.capabilities['minimum_recovery_seconds'] = 120.0
    boundary.replies.append(exhausted())
    with pytest.raises(client.OllamaResponseError, match='output_budget_exhausted'):
        boundary.call()
    assert len(boundary.requests) == 1
    record = boundary.tracker.snapshot()['recent'][0]
    assert record['metrics']['recovery_decision'] == 'insufficient_recovery_deadline'
    assert record['metrics']['recovery_remaining_seconds'] <= 60
    assert query_repair_budget_available()


def test_missing_usage_is_unknown_not_zero_and_never_invented(boundary):
    body = complete()
    body.pop('eval_count')
    body.pop('prompt_eval_count')
    boundary.replies.append(body)
    result = boundary.call()
    usage = result['_ollama_usage']
    assert usage['eval_count'] is None
    assert usage['prompt_eval_count'] is None
    assert usage['load_duration_ms'] is None
    record = boundary.tracker.snapshot()['recent'][0]
    assert record['metrics']['eval_count'] is None
    assert record['metrics']['prompt_eval_count'] is None


def test_writer_never_salvages_json_from_a_broken_outer_contract(boundary):
    boundary.replies.append(complete('prefix {"query":"search index=linux"}'))
    with pytest.raises(ValueError):
        boundary.call()
    assert len(boundary.requests) == 1
    record = boundary.tracker.snapshot()['recent'][0]
    assert not record['success']
    assert record['metrics']['completion_failure'] == 'output_contract_failure'


def test_cancellation_before_dispatch_is_observed_without_claiming_remote_stop(boundary):
    import threading
    from scripts.investigation_context import CANCEL, InvestigationCancelled
    cancelled = threading.Event()
    cancelled.set()
    token = CANCEL.set(cancelled)
    try:
        with pytest.raises(InvestigationCancelled):
            boundary.call()
    finally:
        CANCEL.reset(token)
    assert boundary.requests == []
    assert boundary.tracker.snapshot()['recent'] == []
    assert query_repair_budget_available()


def test_cancellation_after_dispatch_does_not_claim_remote_generation_stopped(boundary):
    from scripts.investigation_context import InvestigationCancelled
    boundary.replies.append(InvestigationCancelled('fixture owner cancelled'))
    with pytest.raises(InvestigationCancelled):
        boundary.call()
    assert len(boundary.requests) == 1
    record = boundary.tracker.snapshot()['recent'][0]
    assert record['metrics']['completion_failure'] == 'cancelled'
    assert record['metrics']['remote_cancellation_confirmed'] is False


def test_transport_timeout_records_phase_without_starting_recovery(boundary):
    boundary.replies.append(httpx.ReadTimeout('fixture read timeout'))
    with pytest.raises(httpx.ReadTimeout) as caught:
        boundary.call()
    assert len(boundary.requests) == 1
    assert caught.value.inference_failure_kind == 'timeout'
    record = boundary.tracker.snapshot()['recent'][0]
    assert record['metrics']['completion_failure'] == 'timeout'
    assert record['metrics']['remote_cancellation_confirmed'] is False
    assert record['metrics']['initial_http_ms'] >= 0


def test_endpoint_metadata_never_exposes_url_credentials():
    assert safe_inference_endpoint('https://user:SECRET@inference.test:11434/private?key=SECRET') == 'https://inference.test:11434/api/chat'


def test_response_recovery_allowance_is_atomic_with_shared_investigation_context():
    from contextvars import copy_context
    from concurrent.futures import ThreadPoolExecutor
    from scripts.inference_tasks import claim_writer_response_recovery
    with tracked_investigation('fixture-concurrent-budget'):
        contexts = [copy_context(), copy_context()]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda context: context.run(claim_writer_response_recovery), contexts))
        assert sorted(results) == [False, True]

def test_full_spl_capture_preserves_both_native_stop_records(boundary):
    exact='  {"selected_tool":"splunk_run_query","tool_args":{"query":"search index=L"}}  '
    boundary.replies.extend([exhausted(),complete(exact)])
    response=boundary.call(context_manifest={'model_first_full_spl':True})
    first, second=response['_model_first_wire_attempts']
    assert response['_model_first_wire_content']==first['content']==''
    assert (first['done_reason'],first['eval_count'],first['thinking_control'])==('length',2048,'default')
    assert (second['content'],second['done_reason'],second['thinking_control'])==(exact,'stop','disabled')
    assert 'private fixture reasoning' not in str(first) and 'FIXTURE-SECRET' not in str(first)

def test_invalid_full_spl_wire_is_retained_after_decode_failure(boundary):
    exact='  {"tool_args":  '
    boundary.replies.append(complete(exact))
    with pytest.raises(client.OllamaResponseError) as error:
        boundary.call(context_manifest={'model_first_full_spl':True})
    provenance=error.value.writer_candidate_provenance
    assert provenance['_model_first_wire_content']==exact
    assert provenance['_model_first_wire_attempts'][0]['done_reason']=='stop'
