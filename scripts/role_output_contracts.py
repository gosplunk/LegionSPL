"""Synthetic output probes reuse native contracts without executing any tool.

These checks establish format compatibility, never SPL accuracy, environment
authority, regex engine qualification, or evidence-grounded summary accuracy.
Advisory roles without a formal native validator remain explicitly unverified.
"""
from __future__ import annotations

import copy
import json

from jsonschema import Draft202012Validator, ValidationError

from scripts.model_provider_config import canonical_role_key


FINAL_SUMMARY_SCHEMA = {
    "type": "object", "properties": {"summary": {"type": "string"}},
    "required": ["summary"], "additionalProperties": False,
}

REPAIR_RESPONSE_SCHEMA = {
    'type': 'object', 'properties': {
        'query': {'type': 'string', 'minLength': 1, 'pattern': r'\S'},
        'earliest_time': {'type': 'string', 'minLength': 1, 'pattern': r'\S'},
        'latest_time': {'type': 'string', 'minLength': 1, 'pattern': r'\S'},
        'row_limit': {'type': 'integer', 'minimum': 1, 'maximum': 200},
        'repair_reason': {'type': 'string', 'minLength': 1, 'pattern': r'\S'}},
    'required': ['query', 'earliest_time', 'latest_time', 'row_limit', 'repair_reason'],
    'additionalProperties': False,
}


class RoleContractError(ValueError):
    """Fixed safe codes only; never include generated model content."""


def _schema_validator(schema: dict):
    def validate(response):
        try:
            Draft202012Validator(schema).validate(response)
        except ValidationError:
            raise RoleContractError("role_output_schema_invalid") from None
        return response
    return validate


def _writer_contract() -> dict:
    schema = {"type": "object", "properties": {
        "selected_tool": {"const": "splunk_run_query"},
        "tool_args": {"type": "object", "properties": {
            "query": {"const": "search index=legion_validation_fixture | stats count"},
            "earliest_time": {"const": "-24h"}, "latest_time": {"const": "now"},
            "row_limit": {"const": 1}},
            "required": ["query", "earliest_time", "latest_time", "row_limit"], "additionalProperties": False}},
        "required": ["selected_tool", "tool_args"], "additionalProperties": False}
    return dict(schema=schema, prompt=(
        'Return a JSON object with selected_tool="splunk_run_query" and tool_args '
        '{"query":"search index=legion_validation_fixture | stats count",'
        '"earliest_time":"-24h","latest_time":"now","row_limit":1}. '
        'This is an output-contract test. Do not call tools or execute anything.'),
        validate=_schema_validator(schema), evidence_scope="synthetic_writer_transport_envelope_only")


def _planner_contract() -> dict:
    from scripts.spl_query_schema import (
        AnalyticalExecution, AnalyticalPlan, DatasetBranch,
        parse_analytical_plan, validate_analytical_plan,
    )
    fixture = {"analytical_plan": AnalyticalPlan(
        datasets=[DatasetBranch(index="legion_validation_fixture")],
        measures=[{"name": "events", "function": "count"}], output_fields=["events"],
        execution=AnalyticalExecution(earliest="-24h", latest="now", row_limit=1),
    ).to_dict()}

    def validate(response):
        # Native typed validation only: no graph normalizers, compiler, metadata
        # discovery, or template fallback may turn an invalid proposal into one.
        try:
            plan = parse_analytical_plan(response)
            valid = plan is not None and validate_analytical_plan(plan)[0]
        except (TypeError, ValueError, AttributeError):
            valid = False
        if not valid:
            raise RoleContractError("role_analytical_plan_invalid")
        return response

    return dict(schema={"type": "object"}, prompt=(
        "Return this synthetic typed analytical plan as JSON. Do not write SPL, call tools, or execute anything.\n" +
        json.dumps(fixture, sort_keys=True)), validate=validate,
        evidence_scope="native_typed_analytical_plan_validator_only", required_for_role=False)


def _repair_contract() -> dict:
    schema = copy.deepcopy(REPAIR_RESPONSE_SCHEMA)
    values = {'query': 'search index=legion_validation_fixture | stats count',
              'earliest_time': '-24h', 'latest_time': 'now', 'row_limit': 1}
    for key, value in values.items():
        schema['properties'][key]['const'] = value
    return dict(schema=schema,
        prompt=('Return a JSON object with query="search index=legion_validation_fixture | stats count", '
                'earliest_time="-24h", latest_time="now", row_limit=1, and a nonempty repair_reason. '
                'This is a repair output-contract test. Do not call tools or execute anything.'),
        validate=_schema_validator(schema), evidence_scope='synthetic_repair_transport_envelope_only')


def _regex_contract() -> dict:
    from scripts.regex_sme import REGEX_RESPONSE_SCHEMA, REGEX_SYSTEM_PROMPT, validate_response
    request = dict(version="1.0", slot_id="rx0", command="rex", input_field="_raw",
        requested_captures=[{"field": "value", "type": "integer"}], representative_events=["value=7"],
        intent="Extract the numeric value from the supplied synthetic event.", missing_policy="NULL",
        malformed_policy="NULL", row_retention_policy="KEEP_EVENT_WITH_NULL")
    def validate(response):
        validate_response(request, response)
        return response
    return dict(schema=copy.deepcopy(REGEX_RESPONSE_SCHEMA),
        prompt=REGEX_SYSTEM_PROMPT + "\nSynthetic contract test only; do not execute anything.\n" +
               json.dumps(request, sort_keys=True), validate=validate,
        evidence_scope="native_regex_payload_contract_only_not_pcre_qualification")


def _summary_contract() -> dict:
    schema = copy.deepcopy(FINAL_SUMMARY_SCHEMA)
    validate_schema = _schema_validator(schema)
    def validate(response):
        validate_schema(response)
        if not response["summary"].strip():
            raise RoleContractError("summary_missing_final_text")
        return response
    return dict(schema=schema,
        prompt='Return exactly {"summary":"Synthetic output contract check."}. Do not call tools or execute anything.',
        validate=validate, evidence_scope="summary_shape_and_nonempty_text_only")


def get_role_test_contract(role: str) -> dict | None:
    """Return a pure local probe, or None where the native role lacks one."""
    key = canonical_role_key(role)
    factory = {
        "OLLAMA_MODEL_QUERY_WRITER": _writer_contract,
        "OLLAMA_MODEL_QUERY_REPAIR": _repair_contract,
        "OLLAMA_MODEL_QUERY_PLANNER": _planner_contract,
        "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": _planner_contract,
        "REGEX_SME_MODEL": _regex_contract,
        "OLLAMA_MODEL_FINAL_SUMMARY": _summary_contract,
    }.get(key)
    return factory() if factory else None


def _review_contract(key: str) -> dict:
    """Exercise the JSON fields consumed by each LangGraph review node."""
    query_args = {"query": "search index=legion_validation_fixture | stats count",
                  "earliest_time": "-24h", "latest_time": "now", "row_limit": 1}
    analyst = {"approved": True, "confidence": 0.9, "issues": [], "revised_tool_args": query_args,
               "rationale": "The synthetic count is bounded.", "caveats": []}
    peer = {"winner": "writer", "confidence": 0.9, "rationale": "The count is bounded.", "concerns": []}
    examples = {
        "OLLAMA_MODEL_ANALYST_REVIEWER": analyst,
        "OLLAMA_MODEL_SECURITY_REVIEWER": {**analyst, "improvements": [], "revised_selected_tool": "splunk_run_query"},
        "OLLAMA_MODEL_PEER_REVIEWER": peer,
        "OLLAMA_MODEL_PEER_REVIEWER_2": {**peer, "agrees_with_peer1": True},
        "OLLAMA_MODEL_EVIDENCE_REVIEWER": {"confidence": 0.9, "evidence_quality": "limited", "key_findings": [],
                                           "anomalies": [], "gaps": [], "recommendation": "Review the count."},
        "OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER": {"should_continue": False, "why": "The count answers the question.",
                "next_best_question": "", "next_best_spl_or_tool": "", "confidence": 0.9,
                "expected_value_of_next_step": "low"},
    }
    example = examples[key]
    types = {bool: "boolean", str: "string", float: "number", list: "array", dict: "object"}
    properties = {name: {"type": types[type(value)]} for name, value in example.items()}
    for name, value in example.items():
        if isinstance(value, list):
            properties[name]["items"] = {"type": "string"}
    if "winner" in properties:
        properties["winner"]["enum"] = ["writer", "reviewer"]
    properties["confidence"].update(minimum=0, maximum=1)
    schema = {"type": "object", "properties": properties, "required": list(example)}
    return dict(schema=schema, wire_schema={"type": "object"}, validate=_schema_validator(schema),
                prompt="Return this JSON object for a synthetic output-contract check.\n" + json.dumps(example),
                evidence_scope="synthetic_review_output_fields")


def switch_role_contracts(role: str) -> list[dict]:
    """Check the ordinary role and any specialist schemas that share its assignment.

    Use the same response_format as the investigation. The local validator checks
    the expected answer independently of the grammar sent to the model.
    """
    key = canonical_role_key(role)
    contract = get_role_test_contract(key) or _review_contract(key)
    if key == "OLLAMA_MODEL_QUERY_REPAIR":
        contract["wire_schema"] = REPAIR_RESPONSE_SCHEMA
    elif key not in {"REGEX_SME_MODEL", "OLLAMA_MODEL_FINAL_SUMMARY"}:
        contract["wire_schema"] = {"type": "object"}
    result = [contract]
    if key in {"OLLAMA_MODEL_ANALYST_REVIEWER", "OLLAMA_MODEL_SECURITY_REVIEWER", "OLLAMA_MODEL_EVIDENCE_REVIEWER"}:
        from scripts.investigation_evidence import specialist_response_schema
        catalog = dict(version="1.3", review_kind="security" if key == "OLLAMA_MODEL_SECURITY_REVIEWER" else "operational",
                       applicability="generic", significance=[{"id": "s1"}], hypotheses=[],
                       alternatives=[], attack_candidates=[])
        schema = specialist_response_schema({"choice_catalog": catalog})
        example = {field: [] for field in schema["required"]}
        example["significance_ids"] = ["s1"]
        result.append(dict(schema=schema, validate=_schema_validator(schema),
                           prompt="Return this JSON object for a synthetic evidence review.\n" + json.dumps(example),
                           evidence_scope="native_specialist_evidence_schema"))
    if key == "OLLAMA_MODEL_ANALYST_REVIEWER":
        from scripts.security_relevance_peer import SCHEMA
        result.append(dict(schema=SCHEMA, validate=_schema_validator(SCHEMA),
                           prompt='Return this JSON object for a synthetic relevance review.\n{"verdict":"uncertain"}',
                           call_role="security_relevance_peer", generation_options={"num_predict": 128, "num_ctx": 2048,
                                "temperature": 0.0}, evidence_scope="native_security_relevance_schema"))
    return result
