"""Runner fixtures exercise the shared client; no runner is contacted or installed."""
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx
import pytest

import ollama_client
from scripts import inference_capabilities, inference_tasks, model_provider_transport
from scripts.inference_tasks import InferenceTaskTracker, tracked_investigation
from scripts.investigation_context import InvestigationCancelled


SCHEMA = {"type": "object", "properties": {"query": {"type": "string"}},
          "required": ["query"], "additionalProperties": False}
FINAL = '{"query":"search index=linux | stats count"}'


def reply(provider, final=FINAL, reasoning="separate private reasoning", reason="stop", usage=True):
    if provider == "ollama":
        body = dict(done=True, done_reason=reason, message=dict(content=final, thinking=reasoning))
        if usage:
            body.update(prompt_eval_count=100, eval_count=128 if reason == "length" else 12,
                        load_duration=1_000_000, prompt_eval_duration=2_000_000,
                        eval_duration=3_000_000, total_duration=6_000_000)
    else:
        body = dict(choices=[dict(finish_reason=reason,
                    message=dict(content=final, reasoning_content=reasoning))])
        if usage:
            body["usage"] = dict(prompt_tokens=100, completion_tokens=128 if reason == "length" else 12)
    return body


@pytest.fixture(params=["ollama", "vllm", "llama_cpp"])
def adapter(request):
    runner = request.param
    provider = "ollama" if runner == "ollama" else "openai_compatible"
    connection = dict(connection_id="contract-" + runner, runner=runner, provider=provider,
        endpoint="http://fixture-" + runner.replace("_", "-") + (":11434" if provider == "ollama" else "/v1"),
        model="fixture/Exact-Assigned.Model", assignment_explicit=True, verify_tls=True,
        api_key="fixture-private-token", capability_overrides={"json_schema": True})
    tracker = InferenceTaskTracker()
    requests, replies, clients = [], [], []
    node = SimpleNamespace(id=connection["connection_id"], ollama_url=connection["endpoint"])
    registry = Mock(); registry.primary.return_value = node; registry.list.return_value = [node]
    real_resolver = inference_capabilities.resolve_capabilities

    def metadata(connection, path, **kwargs):
        return {"version": "fixture-1"} if path == "/api/version" else {"capabilities": ["completion"]}

    def capabilities(connection, model, **kwargs):
        return real_resolver(connection, model, fetch=metadata, **kwargs)

    def handler(wire):
        requests.append(wire)
        value = replies.pop(0)
        if isinstance(value, BaseException):
            raise value
        if isinstance(value, int):
            return httpx.Response(value, json={"error": "fixture-private-token upstream prose"})
        return httpx.Response(200, json=value)

    def client(**kwargs):
        clients.append(kwargs)
        return httpx.Client(transport=httpx.MockTransport(handler))

    inference_capabilities.invalidate_capabilities()
    with patch.object(inference_capabilities, "resolve_capabilities", side_effect=capabilities), \
         patch("scripts.model_provider_config.resolve_role_assignment", return_value=connection), \
         patch.object(ollama_client, "NodeRegistry", return_value=registry), \
         patch.object(ollama_client, "TASK_TRACKER", tracker), \
         patch.object(inference_tasks, "TASK_TRACKER", tracker), \
         patch.object(ollama_client, "bounded_http_client", side_effect=client), \
         patch.object(model_provider_transport, "bounded_http_client", side_effect=client), \
         patch.object(ollama_client, "get_ollama_keep_alive", return_value=0), \
         patch.object(ollama_client, "get_runtime_setting", side_effect=lambda key, default="": default), \
         tracked_investigation("adapter-contract-fixture-" + runner):
        def call(**kwargs):
            return ollama_client.call_ollama_json(model="ignored-old-model", system_prompt="Return the required object.",
                user_payload={"synthetic": True}, call_role=kwargs.pop("call_role", "writer"),
                timeout=5, response_schema=SCHEMA,
                generation_options={"num_ctx": 4096, "num_predict": 128, "temperature": 0, "seed": 17}, **kwargs)
        yield SimpleNamespace(call=call, connection=connection, runner=runner, provider=provider,
                              replies=replies, requests=requests, clients=clients, tracker=tracker)
    inference_capabilities.invalidate_capabilities()


def test_complete_final_separated_from_reasoning_and_schema_constrained(adapter):
    adapter.replies.append(reply(adapter.provider))
    result = adapter.call()
    assert result["query"] == json.loads(FINAL)["query"]
    assert "private reasoning" not in json.dumps(result)
    assert len(adapter.requests) == 1
    wire = json.loads(adapter.requests[0].content)
    assert wire["model"] == adapter.connection["model"]
    schema = wire["format"] if adapter.provider == "ollama" else wire["response_format"]["json_schema"]["schema"]
    assert schema == SCHEMA


def test_unknown_compatible_sampling_parameters_are_not_guessed(adapter):
    adapter.replies.append(reply(adapter.provider))
    assert adapter.call()["query"]
    wire = json.loads(adapter.requests[0].content)
    if adapter.provider == "ollama":
        assert wire["options"]["seed"] == 17
        assert wire["options"]["temperature"] == 0
    else:
        assert wire["max_tokens"] == 128
        assert "seed" not in wire and "temperature" not in wire


def test_compatible_generation_controls_follow_exact_pair_declaration(adapter):
    if adapter.provider == "ollama":
        pytest.skip("native options use the Ollama contract")
    adapter.connection["capability_overrides"].update(
        output_token_parameter="max_completion_tokens", sampling_parameters=["temperature"])
    adapter.replies.append(reply(adapter.provider))
    assert adapter.call()["query"]
    wire = json.loads(adapter.requests[0].content)
    assert wire["max_completion_tokens"] == 128
    assert wire["temperature"] == 0
    assert "seed" not in wire and "max_tokens" not in wire


def test_missing_usage_and_runner_timings_remain_unknown(adapter):
    adapter.replies.append(reply(adapter.provider, usage=False))
    result = adapter.call()
    usage = result["_ollama_usage"]
    assert usage["prompt_eval_count"] is None
    assert usage["eval_count"] is None
    assert usage["load_duration_ms"] is None


@pytest.mark.parametrize("final", ['{"query":', '{"query":"partial", "nested":{"query":"never salvage"}'])
def test_truncated_json_is_never_salvaged_or_returned(adapter, final):
    adapter.replies.append(reply(adapter.provider, final=final))
    with pytest.raises(ValueError):
        adapter.call()
    assert len(adapter.requests) == 1
    assert not adapter.tracker.snapshot()["recent"][0]["success"]


def test_unknown_capabilities_omit_unsupported_schema_and_thinking(adapter):
    adapter.connection["capability_overrides"] = {"json_schema": False, "json_mode": False}
    adapter.replies.append(reply(adapter.provider))
    assert adapter.call()["query"]
    wire = json.loads(adapter.requests[0].content)
    for parameter in ("format", "response_format", "think", "reasoning_effort", "chat_template_kwargs"):
        assert parameter not in wire


def test_writer_final_budget_policy_is_supported_and_role_specific(adapter):
    parameter = "think" if adapter.provider == "ollama" else "chat_template_kwargs.enable_thinking"
    adapter.connection["capability_overrides"].update(shared_output_budget=True,
        reasoning_control={"parameter": parameter, "values": [True, False]})
    adapter.replies.extend([reply(adapter.provider, reasoning=None), reply(adapter.provider)])
    assert adapter.call()["query"]
    assert adapter.call(call_role="planner")["query"]
    writer, planner = [json.loads(wire.content) for wire in adapter.requests]
    if parameter == "think":
        assert writer["think"] is False
    else:
        assert writer["chat_template_kwargs"] == {"enable_thinking": False}
    assert "think" not in planner and "chat_template_kwargs" not in planner
    assert adapter.connection["model"] == "fixture/Exact-Assigned.Model"


def test_explicit_provider_default_is_not_silently_replaced_or_retried(adapter):
    parameter = "think" if adapter.provider == "ollama" else "chat_template_kwargs.enable_thinking"
    adapter.connection["capability_overrides"].update(shared_output_budget=True,
        reasoning_control={"parameter": parameter, "values": [True, False]}, minimum_recovery_seconds=.01)
    adapter.replies.append(reply(adapter.provider, final="", reason="length"))
    with pytest.raises(ValueError):
        adapter.call(thinking_control="default")
    assert len(adapter.requests) == 1
    wire = json.loads(adapter.requests[0].content)
    assert "think" not in wire and "chat_template_kwargs" not in wire


def test_missing_completion_metadata_cannot_return_an_executable_final(adapter):
    body = reply(adapter.provider, reason=None)
    if adapter.provider == "ollama":
        body.pop("done")  # done:true alone is a documented completion signal.
    adapter.replies.append(body)
    with pytest.raises(ValueError):
        adapter.call()
    assert len(adapter.requests) == 1


def test_unsupported_wire_parameter_rejection_does_not_retry_or_change_assignment(adapter):
    adapter.replies.append(400)
    with pytest.raises(Exception) as caught:
        adapter.call()
    assert len(adapter.requests) == 1
    assert "fixture-private-token" not in str(caught.value)
    assert json.loads(adapter.requests[0].content)["model"] == adapter.connection["model"]


def test_reasoning_only_exhaustion_has_one_supported_same_assignment_recovery(adapter):
    parameter = "think" if adapter.provider == "ollama" else (
        "chat_template_kwargs.enable_thinking" if adapter.runner == "vllm" else "reasoning_effort")
    disabled = "none" if parameter == "reasoning_effort" else False
    values = ["low", "none"] if isinstance(disabled, str) else [True, False]
    adapter.connection["capability_overrides"].update(shared_output_budget=False,
        reasoning_control={"parameter": parameter, "values": values, "disable_value": disabled},
        minimum_recovery_seconds=.01)
    adapter.replies.extend([reply(adapter.provider, final="", reason="length"), reply(adapter.provider, reasoning=None)])
    assert adapter.call()["query"]
    assert len(adapter.requests) == 2
    first, second = [json.loads(wire.content) for wire in adapter.requests]
    key = parameter.split(".")[0]
    expected = {"enable_thinking": False} if "." in parameter else disabled
    assert second.pop(key) == expected
    assert first == second
    assert adapter.requests[0].url == adapter.requests[1].url
    assert adapter.requests[0].headers.get("authorization") == adapter.requests[1].headers.get("authorization")
    records = adapter.tracker.snapshot()["recent"]
    assert len(records) == 2 and [row["success"] for row in records] == [True, False]
    assert records[0]["metrics"]["response_recovery_attempt"] == 1
    assert not inference_tasks.query_repair_budget_available()
    with pytest.raises(RuntimeError, match="repair_limit_exhausted"):
        inference_tasks.claim_query_repair()


def test_insufficient_deadline_does_not_start_recovery(adapter):
    parameter = "think" if adapter.provider == "ollama" else "chat_template_kwargs.enable_thinking"
    adapter.connection["capability_overrides"].update(shared_output_budget=False,
        reasoning_control={"parameter": parameter, "values": [True, False]}, minimum_recovery_seconds=10)
    adapter.replies.append(reply(adapter.provider, final="", reason="length"))
    with pytest.raises(ValueError):
        adapter.call()
    assert len(adapter.requests) == 1
    assert adapter.tracker.snapshot()["recent"][0]["metrics"]["recovery_decision"] == "insufficient_recovery_deadline"


@pytest.mark.parametrize("error,kind", [(httpx.ReadTimeout("private-token"), "timeout"),
    (httpx.RemoteProtocolError("private-token"), "interrupted_response"),
    (InvestigationCancelled("private-token"), "cancelled")])
def test_transport_failure_or_cancellation_never_retries_or_returns_output(adapter, error, kind):
    adapter.replies.append(error)
    with pytest.raises(Exception) as caught:
        adapter.call()
    assert len(adapter.requests) == 1
    assert getattr(caught.value, "inference_failure_kind", None) == kind
    metrics = adapter.tracker.snapshot()["recent"][0]["metrics"]
    assert metrics["completion_failure"] == kind
    assert metrics["remote_cancellation_confirmed"] is False


def test_repeated_exhaustion_never_stacks_another_retry(adapter):
    parameter = "think" if adapter.provider == "ollama" else "chat_template_kwargs.enable_thinking"
    adapter.connection["capability_overrides"].update(shared_output_budget=False,
        reasoning_control={"parameter": parameter, "values": [True, False]}, minimum_recovery_seconds=.01)
    adapter.replies.extend([reply(adapter.provider, final="", reason="length"),
                            reply(adapter.provider, final="", reason="length")])
    with pytest.raises(ValueError):
        adapter.call()
    assert len(adapter.requests) == 2
    assert not inference_tasks.query_repair_budget_available()


def test_recovery_timeout_does_not_inherit_original_response_status_or_completion(adapter):
    parameter = 'think' if adapter.provider == 'ollama' else 'chat_template_kwargs.enable_thinking'
    adapter.connection['capability_overrides'].update(shared_output_budget=False,
        reasoning_control={'parameter': parameter, 'values': [True, False]}, minimum_recovery_seconds=.01)
    adapter.replies.extend([reply(adapter.provider, final='', reason='length'), httpx.ReadTimeout('private')])
    with pytest.raises(Exception):
        adapter.call()
    second, first = adapter.tracker.snapshot()['recent']
    assert first['metrics']['http_status_code'] == 200
    assert first['metrics']['done_reason'] == 'length'
    assert second['metrics']['http_status_code'] is None
    assert second['metrics'].get('done_reason') is None
    assert second['metrics']['completion_failure'] == 'timeout'
    assert len(adapter.requests) == 2


def test_reasoning_exhaustion_without_token_usage_keeps_usage_unknown_during_recovery(adapter):
    parameter = 'think' if adapter.provider == 'ollama' else 'chat_template_kwargs.enable_thinking'
    adapter.connection['capability_overrides'].update(shared_output_budget=False,
        reasoning_control={'parameter': parameter, 'values': [True, False]}, minimum_recovery_seconds=.01)
    adapter.replies.extend([reply(adapter.provider, final='', reason='length', usage=False),
                            reply(adapter.provider, reasoning=None, usage=False)])
    assert adapter.call()['query']
    for record in adapter.tracker.snapshot()['recent']:
        assert record['metrics']['eval_count'] is None
        assert record['metrics']['prompt_eval_count'] is None


def test_reasoning_delimiters_inside_json_string_are_data_not_a_reasoning_channel(adapter):
    query = 'search index=linux message="<think>literal</think>"'
    adapter.replies.append(reply(adapter.provider, final=json.dumps({'query': query})))
    assert adapter.call()['query'] == query


def test_complete_envelope_with_prose_and_json_fragments_is_not_a_structured_answer(adapter):
    adapter.replies.append(reply(adapter.provider, final='A draft follows: ' + FINAL))
    with pytest.raises(ValueError):
        adapter.call()
    assert len(adapter.requests) == 1


def test_plain_final_text_uses_common_completion_and_never_forces_json_or_thinking(adapter):
    body = (dict(done=True, done_reason='stop', response='Fixture summary', thinking='private reasoning')
            if adapter.provider == 'ollama' else reply(adapter.provider, final='Fixture summary', usage=False))
    adapter.replies.append(body)
    result = model_provider_transport.call_model_text(model=adapter.connection['model'], prompt='fixture',
        call_role='final_summary', timeout=2)
    assert result == 'Fixture summary'
    wire = json.loads(adapter.requests[0].content)
    for parameter in ('format', 'response_format', 'think', 'reasoning_effort', 'chat_template_kwargs'):
        assert parameter not in wire
    metrics = adapter.tracker.snapshot()['recent'][0]['metrics']
    assert metrics['eval_count'] is None and metrics['prompt_eval_count'] is None


def test_incomplete_plain_text_cannot_become_an_evidence_summary(adapter):
    body = (dict(done=False, response='Fixture partial') if adapter.provider == 'ollama' else
            reply(adapter.provider, final='Fixture partial', reason=None))
    adapter.replies.append(body)
    with pytest.raises(ValueError):
        model_provider_transport.call_model_text(model=adapter.connection['model'], prompt='fixture',
            call_role='final_summary', timeout=2)
    assert len(adapter.requests) == 1


def test_writer_cannot_bypass_its_json_contract_through_plain_text_entrypoint(adapter):
    with pytest.raises(model_provider_transport.ProviderError, match='writer_requires_structured_generation'):
        model_provider_transport.call_model_text(model=adapter.connection['model'], prompt='fixture',
            call_role='writer', timeout=2)
    assert not adapter.requests


def test_invalid_envelope_preserves_actual_http_success_without_claiming_completion(adapter):
    adapter.replies.append(['not a completion envelope'])
    with pytest.raises(ValueError):
        adapter.call()
    metrics = adapter.tracker.snapshot()['recent'][0]['metrics']
    assert metrics['http_status_code'] == 200
    assert metrics.get('done_reason') is None
    assert metrics['completion_failure'] == 'output_contract_failure'
    assert len(adapter.requests) == 1
