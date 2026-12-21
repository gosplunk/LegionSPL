"""Role probes reuse native pure validators and never authorize execution."""
import json
from unittest.mock import patch

import pytest

from scripts.role_output_contracts import (
    FINAL_SUMMARY_SCHEMA, RoleContractError, get_role_test_contract,
)


def test_writer_probe_preserves_synthetic_identity_and_time_bounds():
    contract = get_role_test_contract("writer")
    value = {"selected_tool": "splunk_run_query", "tool_args": {
        "query": "search index=legion_validation_fixture | stats count", "earliest_time": "-24h",
        "latest_time": "now", "row_limit": 1}}
    assert contract["validate"](value) == value
    value["tool_args"]["earliest_time"] = "-7d"
    with pytest.raises(RoleContractError):
        contract["validate"](value)


@pytest.mark.parametrize("role", ["planner", "planner_fallback", "planner_repair", "planner_fallback_repair"])
def test_planner_probe_calls_native_parser_and_validator_without_graph_normalization(role):
    from scripts import spl_query_schema
    contract = get_role_test_contract(role)
    fixture = json.loads(contract["prompt"].split("\n", 1)[1])
    with patch.object(spl_query_schema, "parse_analytical_plan", wraps=spl_query_schema.parse_analytical_plan) as parse:
        # Retrieve after patch because the native callables are captured by the probe.
        contract = get_role_test_contract(role)
        assert contract["validate"](fixture) == fixture
        parse.assert_called_once_with(fixture)
    fixture["analytical_plan"]["analysis"]["measures"][0]["function"] = "transaction"
    with pytest.raises(RoleContractError, match="analytical_plan_invalid"):
        contract["validate"](fixture)
    with pytest.raises(RoleContractError):
        contract["validate"]({})


def test_regex_probe_uses_existing_schema_and_pure_payload_validator():
    from scripts.regex_sme import REGEX_RESPONSE_SCHEMA, RegexContractError
    contract = get_role_test_contract("regex_sme")
    assert contract["schema"] == REGEX_RESPONSE_SCHEMA
    response = dict(version="1.0", slot_id="rx0", pattern=r"value=(?<value>[0-9]+)",
                    captures=[{"field": "value", "type": "integer"}], confidence=.9, caveats=[])
    assert contract["validate"](response) == response
    response["pattern"] = "search index=unapproved"
    with pytest.raises(RegexContractError):
        contract["validate"](response)
    assert "not_pcre_qualification" in contract["evidence_scope"]


def test_summary_probe_uses_shared_shape_and_requires_nonempty_final_string():
    contract = get_role_test_contract("final_summary")
    assert contract["schema"] == FINAL_SUMMARY_SCHEMA
    assert contract["validate"]({"summary": "Synthetic output."}) == {"summary": "Synthetic output."}
    for value in ({"summary": "  "}, {"summary": 0}, {}, {"summary": "a", "thinking": "draft"}):
        with pytest.raises(RoleContractError):
            contract["validate"](value)


@pytest.mark.parametrize("role", ["analyst_reviewer", "security_reviewer", "peer_reviewer", "peer_reviewer_2",
    "evidence_reviewer", "agentic_continuation_reviewer", "EDGE_LLM_MODEL", "unknown"])
def test_roles_without_reusable_native_strict_validators_remain_unverified(role):
    assert get_role_test_contract(role) is None


def test_callers_cannot_mutate_shared_native_schemas():
    contract = get_role_test_contract("regex_sme")
    contract["schema"]["required"].append("invented")
    assert "invented" not in get_role_test_contract("regex_sme")["schema"]["required"]
    contract = get_role_test_contract("final_summary")
    contract["schema"]["required"].append("invented")
    assert "invented" not in FINAL_SUMMARY_SCHEMA["required"]


@pytest.mark.parametrize('role', ['repair', 'query_repair', 'OLLAMA_MODEL_QUERY_REPAIR'])
def test_repair_probe_is_flat_strict_and_independent_of_writer_contract(role):
    from scripts.role_output_contracts import REPAIR_RESPONSE_SCHEMA
    contract = get_role_test_contract(role)
    value = {'query': 'search index=legion_validation_fixture | stats count', 'earliest_time': '-24h',
             'latest_time': 'now', 'row_limit': 1, 'repair_reason': 'Synthetic correction.'}
    assert contract['validate'](value) == value
    for invalid in ({k:v for k,v in value.items() if k != 'latest_time'}, {**value, 'row_limit': 0},
                    {**value, 'earliest_time': '-7d'}, {'selected_tool': 'splunk_run_query', 'tool_args': value}):
        with pytest.raises(RoleContractError): contract['validate'](invalid)
    contract['schema']['required'].append('invented')
    assert 'invented' not in REPAIR_RESPONSE_SCHEMA['required']
