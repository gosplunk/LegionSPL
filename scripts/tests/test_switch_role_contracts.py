"""Deterministic completion fixtures for verified switches. No live service calls."""
import json
from unittest.mock import patch

import httpx
import pytest

from scripts import model_provider_transport as transport
from scripts.inference_capabilities import invalidate_capabilities
from scripts.model_provider_config import parse_role_assignments
from scripts.model_provider_settings import ROLE_LABELS
from scripts.model_provider_switch import verify_switch_roles

MODEL = "org/Exact,v1"
CONNECTION = {"connection_id": "test-switch", "provider": "openai_compatible", "runner": "vllm",
              "endpoint": "http://fixture/proxy", "verify_tls": True, "api_key": "new-fixture-key",
              "capability_overrides": {"json_schema": True}}
WRITER = "OLLAMA_MODEL_QUERY_WRITER"
FALLBACK = "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK"
QUERY_ARGS = {"query": "search index=legion_validation_fixture | stats count",
              "earliest_time": "-24h", "latest_time": "now", "row_limit": 1}


def checked(keys, reply):
    invalidate_capabilities()
    def respond(req):
        assert req.url.host == "fixture"
        assert req.headers["Authorization"] == "Bearer new-fixture-key"
        if req.method == "GET":
            return httpx.Response(200, json={"data": [{"id": MODEL}]})
        assert req.url.path == "/proxy/v1/chat/completions"
        payload = json.loads(req.content)
        assert payload["model"] == MODEL
        content, served_model = reply(payload)
        return httpx.Response(200, json={"model": served_model, "choices": [
            {"message": {"content": content}, "finish_reason": "stop"}]})
    rows = [{"role": key, "label": ROLE_LABELS[key], "model_id": MODEL} for key in keys]
    with patch.object(transport, "bounded_http_client", side_effect=lambda **kw:
                      httpx.Client(transport=httpx.MockTransport(respond))):
        return verify_switch_roles(CONNECTION, rows, {"OLLAMA_WRITER_NUM_PREDICT": "256"})


def test_every_assignment_exercises_its_role_response_using_exact_id():
    calls = []
    def reply(payload):
        prompt = payload["messages"][-1]["content"]
        calls.append(prompt)
        if "selected_tool=" in prompt:
            assert payload["max_tokens"] == 256
            # The runtime writer receives this open grammar; no canned SPL is forced onto the wire.
            assert payload["response_format"]["json_schema"]["schema"] == {"type": "object"}
            answer = {"selected_tool": "splunk_run_query", "tool_args": QUERY_ARGS}
        elif "repair_reason" in prompt:
            answer = {**QUERY_ARGS, "repair_reason": "Use the requested time bounds."}
        elif "Synthetic contract test only" in prompt:
            assert payload["max_tokens"] == 256  # Inherited Regex uses the writer's generation settings.
            answer = {"version": "1.0", "slot_id": "rx0", "pattern": r"value=(?<value>[0-9]+)",
                      "captures": [{"field": "value", "type": "integer"}], "confidence": .9, "caveats": []}
        elif "summary" in prompt and "Return exactly" in prompt:
            answer = {"summary": "Synthetic output contract check."}
        else:
            answer = json.loads(prompt.splitlines()[-1])
        return json.dumps(answer), MODEL

    result = checked(ROLE_LABELS, reply)
    assert result["failures"] == []
    assert result["checks"]["generation"]["status"] == result["checks"]["role_checks"]["status"] == "pass"
    assert result["roles_passed"] == len(ROLE_LABELS)
    assert len(calls) == len(ROLE_LABELS) + 4


@pytest.mark.parametrize("text,served,reason", [
    ('{"summary":"wrong role"}', MODEL, "provider_response_contract_invalid"),
    ("oops", MODEL, "provider_malformed_structured_output"),
    (json.dumps({"selected_tool": "splunk_run_query", "tool_args": QUERY_ARGS}), "wrong-id",
     "provider_response_model_mismatch"),
])
def test_normal_generation_can_fail_writer_contract_without_exposing_body(text, served, reason):
    result = checked([WRITER], lambda _payload: (text, served))
    assert result["checks"]["generation"]["status"] == "pass"
    assert result["checks"]["role_checks"]["status"] == "error"
    assert result["failures"][0]["role"] == WRITER
    assert result["failures"][0]["model_id"] == MODEL
    assert result["failures"][0]["reason"] == reason
    assert "new-fixture-key" not in json.dumps(result)


def test_canonical_fallback_chain_keeps_opaque_ids_and_order():
    pair = {"connection_id": "vllm", "model_id": MODEL, "fallback_model_ids": [MODEL, "second,exact"]}
    assert parse_role_assignments({FALLBACK: pair}) == {FALLBACK: pair}
    for key, row in [(WRITER, pair), (FALLBACK, {**pair, "model_id": "wrong"})]:
        with pytest.raises(ValueError):
            parse_role_assignments({key: row})


def test_credential_failure_means_reachable_but_undiscovered():
    with patch.object(transport, "_request", side_effect=transport.ProviderError(
            "provider_authentication_failed", http_status=401)):
        result = transport.discover_connection(CONNECTION)
    assert result["connectivity"]["status"] == "pass"
    assert result["discovery"] == {"status": "fail", "detail": "provider_authentication_failed"}


def test_switched_fallback_uses_second_exact_id_in_graph_and_compatible_request():
    import langgraph_multi_model_soc as graph
    import ollama_client

    fallback = {**CONNECTION, "model": MODEL, "assignment_explicit": True,
                "fallback_model_ids": [MODEL, "second,exact"]}
    def assignment(role, **kwargs):
        return {**fallback, "connection_id": "planner"} if role == "planner" else fallback

    def response(request):
        assert request.url.path == "/proxy/v1/chat/completions"
        assert json.loads(request.content)["model"] == "second,exact"
        return httpx.Response(200, json={"model": "second,exact", "choices": [
            {"finish_reason": "stop", "message": {"content": "{}"}}]})

    with patch("scripts.model_provider_config.resolve_role_assignment", side_effect=assignment), \
         patch.object(graph, "_runtime_model", side_effect=["primary", MODEL]), \
         patch.object(transport, "bounded_http_client", side_effect=lambda **kw:
                      httpx.Client(transport=httpx.MockTransport(response))):
        assert graph._planner_role_candidates() == [
            ("primary", "planner"), (MODEL, "planner_fallback"), ("second,exact", "planner_fallback")]
        actual = ollama_client.call_ollama_json(model="second,exact", system_prompt="fixture",
                  user_payload={}, thinking_control="default", call_role="planner_fallback_repair")
    assert actual["_model_id"] == "second,exact"
