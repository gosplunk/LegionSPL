"""Explicit stack validation is bounded, identity-specific, and never searches."""
from copy import deepcopy
import json
from unittest.mock import patch

import httpx
import pytest

from scripts import model_provider_health, model_provider_transport, model_stack_validation
from scripts.inference_capabilities import invalidate_capabilities
from scripts.investigation_context import InvestigationCancelled


WRITER = "OLLAMA_MODEL_QUERY_WRITER"
PLANNER = "OLLAMA_MODEL_QUERY_PLANNER"
CONNECTION = dict(connection_id="stack-fixture", provider="openai_compatible", runner="vllm",
                  endpoint="http://stack-fixture/v1", enabled=True, api_key="private-stack-key",
                  capability_overrides={"json_schema": True})
ROLES = {PLANNER: dict(connection_id="stack-fixture", model="planner-exact"),
         WRITER: dict(connection_id="stack-fixture", model="writer-exact")}


def proof(role=WRITER):
    return dict(connectivity={"status": "pass"}, discovery={"status": "pass"},
        generation={"status": "pass"}, structured_output={"status": "pass"},
        role_output_contract={"status": "pass" if role == WRITER else "unknown"},
        capability_identity="fixture-capability-identity")


@pytest.fixture(autouse=True)
def isolated_proofs():
    with patch.object(model_provider_health, "_QUALIFICATIONS", {}), patch.object(
        model_stack_validation, "current_capability_identity", return_value="fixture-capability-identity"):
        yield


def test_writer_prioritized_saved_settings_preserved_and_accuracy_unknown():
    connections, roles = {"stack-fixture": deepcopy(CONNECTION)}, deepcopy(ROLES)
    originals = deepcopy((connections, roles))
    with patch.object(model_stack_validation, "qualify_connection", side_effect=lambda connection, model, **kwargs:
                      proof(kwargs["role"])) as qualify:
        result = model_stack_validation.validate_stack_roles(connections, roles,
            {"OLLAMA_WRITER_NUM_PREDICT": "512", "OLLAMA_WRITER_THINKING_CONTROL": "disabled"})
    assert [item["role"] for item in result] == [WRITER, PLANNER]
    assert qualify.call_args_list[0].kwargs["generation_options"]["num_predict"] == 512
    assert qualify.call_args_list[0].kwargs["thinking_control"] == "disabled"
    assert result[0]["model"] == "writer-exact"
    assert result[0]["settings"]["num_predict"] == "512"
    assert result[0]["role_output_contract"]["status"] == "pass"
    assert result[1]["role_output_contract"]["status"] == "unknown"
    assert result[1]["structured_output"]["status"] == "pass"
    assert result[0]["memory_fit"]["status"] == result[0]["task_accuracy"]["status"] == "unknown"
    assert result[0]["tested_at"]
    assert "private-stack-key" not in json.dumps(result)
    assert (connections, roles) == originals


def test_one_total_deadline_prevents_starting_another_role_after_budget_used():
    now = [100.0]
    def qualify(connection, model, **kwargs):
        assert 0 < kwargs["timeout"] <= 20
        now[0] += 20
        return proof(kwargs["role"])
    with patch.object(model_stack_validation.time, "monotonic", side_effect=lambda: now[0]), \
         patch.object(model_stack_validation, "qualify_connection", side_effect=qualify) as calls:
        result = model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, ROLES, {}, timeout=20)
    assert calls.call_count == 1
    assert result[1]["generation"] == {"status": "skipped", "detail": "stack_validation_deadline_exhausted"}
    assert result[1]["role_output_contract"]["status"] == "unknown"
    assert result[1]["tested_at"] is None


def test_current_proof_reused_but_settings_changes_trigger_explicit_recheck():
    with patch.object(model_stack_validation, "qualify_connection", return_value=proof()) as qualify:
        for _ in range(2):
            result = model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, {WRITER: ROLES[WRITER]}, {})
        assert qualify.call_count == 1 and result[0]["cache_hit"]
        result = model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, {WRITER: ROLES[WRITER]},
            {"OLLAMA_WRITER_NUM_PREDICT": "1024"})
        assert qualify.call_count == 2 and not result[0]["cache_hit"]


def test_endpoint_model_runner_or_capabilities_change_cannot_reuse_prior_proof():
    with patch.object(model_stack_validation, "qualify_connection", return_value=proof()) as qualify:
        model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, {WRITER: ROLES[WRITER]}, {})
        for change in ({"endpoint": "http://other/v1"}, {"runner": "llama_cpp"}, {"runner_version": "updated"},
                       {"model_digest": "new-artifact"}):
            result = model_stack_validation.validate_stack_roles({"stack-fixture": {**CONNECTION, **change}},
                {WRITER: ROLES[WRITER]}, {})
            assert not result[0]["cache_hit"]
        changed = {WRITER: {**ROLES[WRITER], "model": "new-exact-model"}}
        assert not model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, changed, {})[0]["cache_hit"]
    assert qualify.call_count == 6


def test_transport_failure_does_not_prove_role_incompatibility_or_expose_prose():
    with patch.object(model_stack_validation, "qualify_connection", side_effect=httpx.ReadTimeout("private-stack-key")):
        result = model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, {WRITER: ROLES[WRITER]}, {})
    assert result[0]["generation"]["detail"] == "model_validation_timeout"
    assert result[0]["role_output_contract"]["status"] == "unknown"
    assert "private-stack-key" not in json.dumps(result)


def test_adapter_error_keeps_its_normalized_timeout_classification():
    error = model_provider_transport.ProviderError("provider_timeout", kind="timeout")
    with patch.object(model_stack_validation, "qualify_connection", side_effect=error):
        result = model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, {WRITER: ROLES[WRITER]}, {})
    assert result[0]["generation"]["detail"] == "model_validation_timeout"


def test_cancellation_stops_stack_validation():
    with patch.object(model_stack_validation, "qualify_connection", side_effect=InvestigationCancelled("private")) as qualify:
        with pytest.raises(InvestigationCancelled):
            model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, ROLES, {})
    assert qualify.call_count == 1


def test_invalid_assignments_and_legacy_lists_never_generate_or_choose_a_candidate():
    roles = {WRITER: {**ROLES[WRITER], "connection_id": "missing"},
             PLANNER: {**ROLES[PLANNER], "model": "first,second", "legacy_fallback_list": True}}
    with patch.object(model_stack_validation, "qualify_connection") as qualify:
        result = model_stack_validation.validate_stack_roles({"stack-fixture": CONNECTION}, roles, {})
    qualify.assert_not_called()
    assert all(item["generation"]["status"] == "skipped" for item in result)


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_deadline_must_be_finite_and_positive(timeout):
    with pytest.raises(ValueError, match="finite_positive"):
        model_stack_validation.validate_stack_roles({}, {}, {}, timeout=timeout)


def test_actual_writer_qualification_checks_transport_schema_without_search():
    invalidate_capabilities()
    requests = []
    writer_object = {"selected_tool": "splunk_run_query", "tool_args": {
        "query": "search index=legion_validation_fixture | stats count",
        "earliest_time": "-24h", "latest_time": "now", "row_limit": 1}}
    def handler(request):
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"data": [{"id": "writer-exact"}]})
        payload = json.loads(request.content)
        content = json.dumps(writer_object if "response_format" in payload else {"qualified": True})
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": content}}]})
    with patch.object(model_provider_transport, "bounded_http_client", side_effect=lambda **kwargs:
                      httpx.Client(transport=httpx.MockTransport(handler))):
        result = model_provider_transport.qualify_connection(CONNECTION, "writer-exact", role=WRITER,
            generation_options={"num_predict": 128, "num_ctx": 4096, "temperature": 0, "seed": 17})
    assert result["role_output_contract"]["status"] == "pass"
    assert result["tested_settings"]["num_predict"] == 128
    assert len(requests) == 2
    assert all(request.url.host == "stack-fixture" for request in requests)
    assert [request.url.path for request in requests] == ["/v1/models", "/v1/chat/completions"]
    assert "not execute" in json.loads(requests[-1].content)["messages"][1]["content"] or (
        "Do not call tools or execute anything" in json.loads(requests[-1].content)["messages"][1]["content"])
    assert result["completion"]["prompt_eval_count"] is None
    invalidate_capabilities()
