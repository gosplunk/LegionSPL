"""Representative adapter envelopes; synthetic, never evidence of SPL accuracy."""
import pytest
import httpx
from scripts.inference_contract import (normalize_completion,
    OutputContractError, transport_failure)
from scripts.investigation_context import InvestigationCancelled


def envelope(provider, final='{"query":"fixture"}', reasoning=None, stop='stop'):
    if provider == 'ollama':
        return {'done': True, 'done_reason': stop,
                'message': {'content': final, 'thinking': reasoning}}
    # vLLM and llama.cpp expose the same Chat Completions envelope, with
    # runner-specific capabilities deliberately handled outside this parser.
    return {'choices': [{'finish_reason': stop, 'message': {
        'content': final, 'reasoning_content': reasoning}}]}


@pytest.mark.parametrize('provider', ['ollama', 'openai_compatible'])
@pytest.mark.parametrize('reasoning', [None, 'fixture reasoning'])
def test_complete_final_is_separate_from_reasoning(provider, reasoning):
    result = normalize_completion(provider, envelope(provider, reasoning=reasoning))
    assert result.require_final() == '{"query":"fixture"}'
    assert result.reasoning == reasoning and result.complete is True
    assert result.usage['prompt_eval_count'] is None
    assert result.usage['eval_count'] is None
    assert result.timings['load_duration_ms'] is None


@pytest.mark.parametrize('provider', ['ollama', 'openai_compatible'])
def test_reasoning_only_length_cannot_supply_final(provider):
    result = normalize_completion(provider, envelope(provider, '', 'draft SPL', 'length'))
    assert result.failure_kind() == 'reasoning_only_exhaustion'
    with pytest.raises(OutputContractError): result.require_final()


@pytest.mark.parametrize('provider', ['ollama', 'openai_compatible'])
def test_interrupted_even_with_apparently_valid_content_is_not_executable(provider):
    result = normalize_completion(provider, envelope(provider), interrupted=True)
    with pytest.raises(OutputContractError, match='interrupted_response'): result.require_final()


@pytest.mark.parametrize('provider', ['ollama', 'openai_compatible'])
def test_missing_terminal_metadata_is_unknown_and_cannot_execute(provider):
    body = envelope(provider)
    if provider == 'ollama': body.pop('done')
    else: body['choices'][0].pop('finish_reason')
    result = normalize_completion(provider, body)
    assert result.complete is None
    with pytest.raises(OutputContractError, match='completion_unknown'): result.require_final()


@pytest.mark.parametrize('provider', ['ollama', 'openai_compatible'])
def test_tool_calls_are_retained_but_not_treated_as_spl(provider):
    body = envelope(provider)
    message = body['message'] if provider == 'ollama' else body['choices'][0]['message']
    message['tool_calls'] = [{'function': {'name': 'fixture'}}]
    result = normalize_completion(provider, body)
    assert len(result.tool_calls) == 1
    with pytest.raises(OutputContractError, match='unexpected_tool_calls'): result.require_final()


@pytest.mark.parametrize('exc,kind', [
    (httpx.ReadTimeout('private'), 'timeout'),
    (InvestigationCancelled('private'), 'cancelled'),
    (httpx.RemoteProtocolError('private'), 'interrupted_response'),
    (ValueError('private'), 'output_contract_failure'),
])
def test_transport_classification_never_exposes_private_prose(exc, kind):
    assert transport_failure(exc) == kind


def test_retained_task_log_is_non_content_and_missing_metrics_are_unknown(capsys):
    from scripts.inference_tasks import InferenceTaskTracker
    import json
    tracker = InferenceTaskTracker()
    task = tracker.begin(role='writer', model='fixture', node_id='fixture', investigation_id='fixture-request')
    tracker.finish(task, success=False, error='PRIVATE ERROR', metrics={
        'raw_reply': 'PRIVATE REPLY', 'thinking': 'PRIVATE THINKING', 'prompt_eval_count': None,
        'completion_failure': 'timeout', 'initial_http_ms': 180000})
    encoded = capsys.readouterr().out
    assert 'PRIVATE' not in encoded
    fact = json.loads(encoded)
    assert fact['investigation_id'] == 'fixture-request'
    assert fact['metrics']['prompt_eval_count'] is None
    assert fact['metrics']['initial_http_ms'] == 180000


def test_endpoint_queue_honors_cancellation_without_dispatch():
    import time, threading
    import ollama_client
    from scripts.investigation_context import CANCEL
    host = 'http://fixture-queue:11434'
    lock = threading.Lock(); lock.acquire()
    ollama_client._HOST_LOCKS[host] = lock
    event = threading.Event(); token = CANCEL.set(event)
    timer = threading.Timer(.02, event.set)
    started = time.monotonic()
    try:
        timer.start()
        with pytest.raises(InvestigationCancelled):
            with ollama_client.serialized_ollama_request(host, 10):
                pytest.fail('Cancelled queue must not dispatch')
        assert time.monotonic() - started < 1
    finally:
        timer.cancel(); CANCEL.reset(token); lock.release()
        ollama_client._HOST_LOCKS.pop(host, None)


def test_llama_cpp_reported_timings_are_normalized_without_inventing_loading_or_queue_times():
    body = envelope('openai_compatible')
    body.update(id='fixture-id', model='fixture-exact-model', timings={
        'prompt_ms': 30.958, 'predicted_ms': 661.064, 'cache_n': 236})
    body['usage'] = {'prompt_tokens': 44, 'completion_tokens': 48, 'total_tokens': 92,
                     'prompt_tokens_details': {'cached_tokens': 0}}
    result = normalize_completion('openai_compatible', body, runner='llama_cpp')
    assert result.timings['prompt_eval_duration_ms'] == 30.958
    assert result.timings['eval_duration_ms'] == 661.064
    assert result.timings['load_duration_ms'] is None
    assert result.usage['total_tokens'] == 92 and result.usage['cached_prompt_tokens'] == 0
    assert result.provider_details['id'] == 'fixture-id'
    other = normalize_completion('openai_compatible', body, runner='vllm')
    assert other.timings['prompt_eval_duration_ms'] is None
    assert other.provider_details['timings']['prompt_ms'] == 30.958
