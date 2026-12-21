"""Independent HTTP record population through the production investigation graph.

Only model and transport/profile boundaries are fictional. Source definitions,
semantic probes, request parsing, validation and final execution remain real.
"""
from copy import deepcopy
from datetime import datetime
from dataclasses import replace
from unittest.mock import patch
import json
import re

import pytest

import langgraph_multi_model_soc as graph
from request_time_contract import request_time_bounds
from analyst_requirements import build_analyst_requirement_contract
from semantic_coverage_concepts import requested_concept
from semantic_coverage_concepts import http_request_intent
from public_result_projection import project_public_result
from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle


EARLIEST = "2026-10-23T12:00:00Z"
LATEST = "2026-10-23T13:00:00Z"
WINDOW = f"from {EARLIEST} inclusive to {LATEST} exclusive"


class HttpRecordOracle(AbsoluteOracle):
    compiled_source_plan = True
    def __init__(self, *, index="renamed_archive", source="opaque_records_v9", zero=False,
                 documented=True, distractors=101):
        super().__init__("operational_application_performance", operational=True, hours=1)
        self.index, self.target = index, source
        self.final_dispatches = []
        self.sources = [f"application_error_{n:03}" for n in range(distractors)] + [source]
        self.sources[:min(4, distractors)] = [f"http_errors_{n:03}" for n in range(min(4, distractors))]
        self.bounds = {"earliest_time": EARLIEST, "latest_time": LATEST}
        self.records = [
            {"record_id": name, "_time": stamp, "http_method": "GET", "path": "/fixture",
             "status": code, "elapsed_ms": 15, "host": "fixture-web", "index": index,
             "sourcetype": source, "_raw": json.dumps({"http_method": "GET", "path": "/fixture", "status": code})}
            for name, code, stamp in [
                ("server-error-earliest", 500, EARLIEST),
                ("server-error-middle", 503, "2026-10-23T12:30:00Z"),
                ("client-error", 404, "2026-10-23T12:30:00Z"),
                ("success", 200, "2026-10-23T12:30:00Z"),
                ("redirect", 302, "2026-10-23T12:30:00Z"),
                ("server-error-excluded-latest", 500, LATEST),
            ] if not zero or code < 500]
        self.args = {"query": f'search index="{index}" sourcetype="{source}" status>=500 status<600 | head 20',
                     **self.bounds, "row_limit": 20}
        profile = deepcopy(self.inputs.profile)
        profile.update(indexes=[{"index": index, "sourcetypes": self.sources}],
                       sourcetype_to_indexes={st: [index] for st in self.sources},
                       sourcetype_semantics={}, sourcetype_field_inventory={},
                       index_sourcetype_field_inventory={index: {}})
        for st in self.sources:
            target = st == source
            card = {"description": "Application error messages", "use_cases": ["application_errors"],
                    "field_aliases": {}, "confidence": "high", "sources": ["fixture:application-log-producer-v1"]}
            if target and documented:
                card.update(description="HTTP response records from the independent producer schema.",
                            use_cases=["http_response", "web_access"],
                            field_aliases={"status": ["status"], "method": ["http_method"]},
                            sources=["fixture:HTTP-response-schema-v1; status follows RFC9110 section15"])
            fields = {"status", "http_method", "path", "elapsed_ms", "host", "_raw", "_time"} if target else {"message", "_raw", "_time"}
            inventory = {"indexes": [index], "fields": [{"field": key} for key in sorted(fields)]}
            profile["sourcetype_semantics"][st] = card
            profile["sourcetype_field_inventory"][st] = inventory
            profile["index_sourcetype_field_inventory"][index][st] = deepcopy(inventory)
        self.inputs = replace(self.inputs, profile=profile)

    @staticmethod
    def epoch(value):
        if value == "now":
            return datetime.fromisoformat(LATEST.replace("Z", "+00:00")).timestamp()
        if value == "-1h":
            return datetime.fromisoformat(EARLIEST.replace("Z", "+00:00")).timestamp()
        try:
            return float(value)
        except ValueError:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()

    def in_window(self, row, args):
        return self.epoch(args["earliest_time"]) <= self.epoch(row["_time"]) < self.epoch(args["latest_time"])

    def sample_for(self, source):
        if not hasattr(self, "target"):
            return super().sample_for(source)
        if source == self.target:
            # Success/client-error values suffice for schema applicability;
            # server failures occur outside this representative sample.
            return deepcopy([row for row in self.records if row["status"] < 500])
        return [{"_time": "2026-10-23T12:30:00Z", "message": "uninterpreted application error",
                 "_raw": "uninterpreted application error"}]

    def evaluate(self, args):
        self.final_dispatches.append(deepcopy(args))
        assert all(self.epoch(args[key]) == self.epoch(value) for key, value in self.bounds.items())
        stages = args["query"].strip().removeprefix("search ").split("|")
        rows = [deepcopy(row) for row in self.records if self.in_window(row, args)
                and self.selected(row, stages[0].strip())]
        for stage in stages[1:]:
            head = re.fullmatch(r"\s*head\s+(\d+)\s*", stage)
            assert head, "Unsupported independent HTTP oracle SPL: " + stage
            rows = rows[:int(head[1])]
        self.searches.append(deepcopy(args))
        self.returned_ids = [row["record_id"] for row in rows]
        return {"structured": {"results": rows[:args["row_limit"]], "total_rows": len(rows),
                               "truncated": len(rows) > args["row_limit"]}}


class HttpCountOracle(HttpRecordOracle):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.args["query"] = self.args["query"].replace("| head 20", "| stats count as events")
        self.args["row_limit"] = 100

    def evaluate(self, args):
        self.final_dispatches.append(deepcopy(args))
        assert all(self.epoch(args[key]) == self.epoch(value) for key, value in self.bounds.items())
        stages = args["query"].strip().removeprefix("search ").split("|")
        rows = [deepcopy(row) for row in self.records if self.in_window(row, args)
                and self.selected(row, stages[0].strip())]
        self.returned_ids = [row["record_id"] for row in rows]
        for stage in stages[1:]:
            count = re.fullmatch(r"\s*stats\s+count(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*", stage)
            fields = re.fullmatch(r"\s*fields\s+([A-Za-z_][A-Za-z0-9_]*)\s*", stage)
            head = re.fullmatch(r"\s*head\s+(\d+)\s*", stage)
            assert count or fields or head, "Unsupported independent HTTP count oracle: " + stage
            if count:rows = [{count[1] or "count": len(rows)}]
            elif fields:rows = [{fields[1]: row[fields[1]]} for row in rows]
            else:rows = rows[:int(head[1])]
        self.searches.append(deepcopy(args))
        return {"structured": {"results": rows, "total_rows": len(rows), "truncated": False}}


@pytest.fixture(autouse=True)
def isolate_authentication_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH", str(tmp_path / "auth.json"))


@pytest.mark.parametrize("wording", [
    'In the historical {index} dataset, show up to 20 HTTP server error records {window}.',
    'In the "{index}" dataset, show up to 20 HTTP server errors {window}.',
    "From the '{index}' index, list up to 20 HTTP 5xx responses {window}.",
    'Show up to 20 HTTP server error records in index="{index}" {window}.',
    'Find up to 20 HTTP 5xx response records {window} in index="{index}".',
    'Show up to 20 HTTP server error records in index="{index}" in the last hour.',
])
def test_prefaced_absolute_http_records_use_source_semantics_and_actual_final_search(wording):
    scenario = HttpRecordOracle()
    question = wording.format(index=scenario.index, window=WINDOW)
    if "last hour" in question:
        scenario.bounds = {"earliest_time": "-1h", "latest_time": "now"}
        scenario.args.update(scenario.bounds)
    state = scenario.run(question)
    assert scenario.searches, state.get("validation_reason")
    assert scenario.returned_ids == ["server-error-earliest", "server-error-middle"]
    public = project_public_result(state["output"])
    assert public["execution_status"] == "complete"
    assert public["rows_returned"] == 2
    assert public["query_args"]["row_limit"] >= 20
    assert public["query_args"]["query"].endswith("| head 20")
    assert public["query_args"]["earliest_time"] == scenario.bounds["earliest_time"]
    assert public["query_args"]["latest_time"] == scenario.bounds["latest_time"]
    assert f'sourcetype="{scenario.target}"' in scenario.probes[0]["query"]
    assert len(scenario.probes) + len(scenario.searches) <= 5
    assert len(scenario.probes) + len(scenario.searches) <= 5
    assert state["field_strategy_output"]["http_source_bindings"]
    assert public["investigation"]["attack"]["supported"] == []


def test_http_success_only_sample_and_zero_population_executes_a_valid_empty_answer():
    scenario = HttpRecordOracle(zero=True)
    state = scenario.run(f"In the historical {scenario.index} dataset, show up to 20 HTTP server error records {WINDOW}.")
    assert scenario.searches, state.get("validation_reason")
    assert scenario.returned_ids == []
    assert state["output"]["execution_status"] == "complete"
    assert state["output"]["rows_returned"] == 0
    assert state["output"]["investigation"]["attack"]["supported"] == []


def test_natural_preface_uses_existing_inventory_identity_for_case_spelling():
    scenario = HttpRecordOracle(index="botsv3")
    question = f"In the historical BOTSv3 dataset, show up to 20 HTTP server error records {WINDOW}."
    state = scenario.run(question)
    assert scenario.searches, state.get("validation_reason")
    assert state["analyst_requirement_contract"]["dataset_locks"]["indexes"] == ["botsv3"]
    assert scenario.returned_ids == ["server-error-earliest", "server-error-middle"]


def test_quoted_preface_preserves_literal_identity_instead_of_case_substitution():
    scenario = HttpRecordOracle(index="renamed_archive", distractors=0)
    question = f'In the "RENAMED_ARCHIVE" dataset, show up to 20 HTTP server error records {WINDOW}.'
    state = scenario.run(question)
    assert state["analyst_requirement_contract"]["dataset_locks"]["indexes"] == ["RENAMED_ARCHIVE"]
    assert not scenario.searches


def test_literal_entity_words_are_preserved_as_data_and_execute_normally():
    scenario = HttpRecordOracle(distractors=0)
    for row in scenario.records:
        row["host"] = "blocked operations"
    scenario.args["query"] = scenario.args["query"].replace(" | head", ' host="blocked operations" | head')
    question = (f"Show up to 20 HTTP server error records {WINDOW} in index={scenario.index} "
                f'sourcetype="{scenario.target}" where host="blocked operations".')
    state = scenario.run(question)
    assert scenario.searches, state.get("validation_reason")
    assert scenario.returned_ids == ["server-error-earliest", "server-error-middle"]
    assert not state["analyst_requirement_contract"]["population_authority"]["unresolved_population_terms"]


def test_quoted_raw_http_words_do_not_mint_http_event_semantics():
    question = 'Show first 20 records containing "HTTP server error records" in index="renamed_archive" sourcetype="opaque_records_v9"'
    assert http_request_intent(question) is False
    assert requested_concept(question) is None
    contract = build_analyst_requirement_contract(question)
    assert not contract.coverage_request
    assert not contract.population_authority.unresolved_population_terms


def test_status_values_without_an_applicable_definition_do_not_authorize_http_errors():
    scenario = HttpRecordOracle(documented=False)
    for row in scenario.records:
        row['_raw'] = json.dumps({'temperature': row['status'], 'message': 'Not an HTTP response'})
    state = scenario.run(f"Show up to 20 HTTP server error records {WINDOW} in index={scenario.index}.")
    assert not scenario.searches
    assert state["output"]["execution_status"] != "complete"
    assert "http_status_context_unverified" in str(state["field_strategy_output"])


@pytest.mark.parametrize("operation", [
    "Count HTTP server error records", "How many HTTP server error records occurred",
    "Count HTTP 5xx events", "How many HTTP 5xx response records were there",
])
def test_explicit_http_record_count_preserves_500_class_and_executes_normal_graph(operation):
    scenario = HttpCountOracle(distractors=0)
    question = f'{operation} {WINDOW} in index="{scenario.index}" sourcetype="{scenario.target}"?'
    state = scenario.run(question)
    assert scenario.searches, state.get("validation_reason")
    assert scenario.returned_ids == ["server-error-earliest", "server-error-middle"]
    assert state["output"]["spl_results_preview"] == [{"events": 2}]
    assert state["output"]["execution_status"] == "complete"
    assert not any(item["kind"] == "result_shape" and item["value"] == "records"
                   for item in state["analyst_requirement_contract"]["required_literals"])


@pytest.mark.parametrize("operation", [
    "How many HTTP server errors occurred", "How many HTTP server error records occurred",
    "Which HTTP server errors occurred", "Are there any HTTP server error records",
])
def test_http_qualifier_never_falls_back_to_other_error_classes(operation):
    scenario = HttpCountOracle(distractors=0)
    scenario.args["query"] = scenario.args["query"].replace("status>=500 status<600", "status>=400")
    state = scenario.run(f'{operation} {WINDOW} in index="{scenario.index}" sourcetype="{scenario.target}"?')
    if operation == "How many HTTP server error records occurred":
        # The exact known count compiles independently of an invalid writer.
        # Test the bad query through the normal requirement evaluator as well.
        from intent_scope import evaluate_candidate_intent
        assert state["output"]["execution_status"] == "complete"
        assert scenario.returned_ids == ["server-error-earliest", "server-error-middle"]
        assert not any(call["call_role"] == "writer" for call in scenario.calls)
        with scenario.patched_services():
            report = evaluate_candidate_intent(state["analyst_requirement_contract"], scenario.args,
                analytical_plan=state["writer_output"]["analytical_plan"],
                field_strategy=state["field_strategy_output"])
        assert report["passed"] is False
    else:
        assert not scenario.searches, scenario.returned_ids
        assert not scenario.final_dispatches
        assert state["output"]["execution_status"] != "complete"


@pytest.mark.parametrize("operation", ["Count", "How many", "Which", "Are there any"])
@pytest.mark.parametrize("suffix", ["for zeta-quorum clients", "excluding service accounts", "with blocked operations"])
def test_every_http_operation_retains_unconsumed_scope_before_any_call(operation, suffix):
    scenario = HttpCountOracle(distractors=0)
    scenario.args["query"] = scenario.args["query"].replace("status>=500 status<600", "status>=400")
    question = (f'{operation} HTTP server error records {WINDOW} in index="{scenario.index}" '
                f'sourcetype="{scenario.target}" {suffix}.')
    state = scenario.run(question)
    assert not scenario.calls and not scenario.probes and not scenario.searches
    assert state["output"]["outcome"]["code"] == "incomplete"
    assert state["semantic_clarification"]["required"] is False
    assert not state["analyst_requirement_contract"]["predicates"]
    assert "http_request_unconsumed" in state["analyst_requirement_contract"]["population_authority"]["unresolved_population_terms"]


@pytest.mark.parametrize("question", [
    'Count records labeled "HTTP server errors" in index="renamed_archive" sourcetype="opaque_records_v9".',
    'Count records where label="HTTP server errors" in index="renamed_archive" sourcetype="opaque_records_v9".',
    'Show first 20 records containing "HTTP server errors" in index="renamed_archive" sourcetype="opaque_records_v9".',
])
def test_quoted_http_language_never_creates_a_status_predicate(question):
    contract = build_analyst_requirement_contract(question)
    assert http_request_intent(question) is False
    assert not contract.coverage_request
    assert not any(p.semantic_role == "http_status" for p in contract.predicates)


@pytest.mark.parametrize("question", [
    "Count non-HTTP server error records", "Count records that are not HTTP server errors",
    "Count HTTP server error records that are not server errors", "Which HTTP server errors",
    "Are there any HTTP server error records", "Count not HTTP 5xx events",
])
def test_unsupported_or_negated_http_language_never_creates_positive_fallback(question):
    scenario = HttpCountOracle(distractors=0)
    state = scenario.run(question + f' {WINDOW} in index="{scenario.index}" sourcetype="{scenario.target}".')
    assert not scenario.calls and not scenario.probes and not scenario.searches
    assert state["output"]["outcome"]["code"] == "incomplete"
    assert not any(p["semantic_role"] == "http_status" for p in state["analyst_requirement_contract"]["predicates"])


def pending_http_count(scenario):
    question = f'How many HTTP server errors occurred {WINDOW} in index="{scenario.index}" sourcetype="{scenario.target}"?'
    pending = scenario.run(question)
    assert pending["semantic_clarification"]["required"] is True
    assert "HTTP" in pending["semantic_clarification"]["question"]
    assert not scenario.calls and not scenario.probes and not scenario.searches
    parent = project_public_result(pending["output"])
    parent.update(question=question, request_id="http-parent-request", investigation_id="http-parent-investigation",
                  semantic_clarification=deepcopy(pending["semantic_clarification"]),
                  analyst_requirement_contract=deepcopy(pending["analyst_requirement_contract"]),
                  case_context={"case_id": "http-case", "node_id": "http-pending"},
                  request_context={"mode": "live", "pipeline": "multi_model", "write_artifact": False,
                                   "request_time_bounds": deepcopy(scenario.bounds)})
    return parent


def parse_http_reply(parent, reply, **extra):
    import web_ui_server as web
    with patch.object(web, "load_case_node", return_value=deepcopy(parent)), patch.object(
            web, "load_case", return_value={"timeline": [{"node_id": "http-pending"}]}):
        return web._parse_ask_request_data({"question": reply, "clarification_response": reply,
            "clarification_request_id": "http-parent-request",
            "clarification_investigation_id": "http-parent-investigation",
            "case_id": "http-case", "parent_node_id": "http-pending", "write_artifact": False,
            **extra})


def invoke_parsed_http(scenario, parsed):
    with scenario.patched_services(), request_time_bounds(parsed["request_time_bounds"]):
        return graph.build_graph().invoke({"question": parsed["effective_question"],
            "request_time_bounds": parsed["request_time_bounds"],
            "clarification_context": parsed.get("clarification_context")}, {"recursion_limit": 75})


def test_identity_verified_measure_choice_resumes_parser_and_graph_without_changing_population():
    scenario = HttpCountOracle(distractors=0)
    parent = pending_http_count(scenario)
    unchanged = deepcopy(scenario.records)
    parsed, error = parse_http_reply(parent, "Count matching log records.")
    assert error is None
    assert parsed["request_time_bounds"] == scenario.bounds
    state = invoke_parsed_http(scenario, parsed)
    assert scenario.records == unchanged
    assert scenario.searches, state.get("validation_reason")
    assert scenario.returned_ids == ["server-error-earliest", "server-error-middle"]
    assert state["output"]["spl_results_preview"] == [{"events": 2}]
    assert state["analyst_requirement_contract"]["coverage_request"]["operation"] == "count"
    assert all(args[key] == value for args in scenario.searches for key, value in scenario.bounds.items())


@pytest.mark.parametrize("reply", ["Count matching records excluding service accounts.",
                                   "Count matching records in the last 48 hours.",
                                   "Count matching records or count all events."])
def test_measure_choice_cannot_discard_added_scope(reply):
    scenario = HttpCountOracle(distractors=0)
    parent = pending_http_count(scenario)
    parsed, error = parse_http_reply(parent, reply)
    assert error is None
    state = invoke_parsed_http(scenario, parsed)
    assert not scenario.calls and not scenario.probes and not scenario.searches
    assert state["output"]["execution_status"] != "complete"


def test_forged_measure_parent_identity_is_rejected_before_graph():
    scenario = HttpCountOracle(distractors=0)
    parent = pending_http_count(scenario)
    parsed, error = parse_http_reply(parent, "Count matching records.", clarification_request_id="wrong-request")
    assert error and not parsed
    assert not scenario.calls and not scenario.probes and not scenario.searches


def test_count_zero_is_a_completed_scalar_search_and_skips_security_inference():
    scenario = HttpCountOracle(zero=True, distractors=0)
    state = scenario.run(f'Count HTTP server error events {WINDOW} in index="{scenario.index}" sourcetype="{scenario.target}".')
    assert scenario.final_dispatches and scenario.returned_ids == []
    assert state["output"]["execution_status"] == "complete"
    assert state["output"]["spl_results_preview"] == [{"events": 0}]
    assert not any((call.get("context_manifest") or {}).get("purpose") == "security_evidence_analysis"
                   for call in scenario.calls)


@pytest.mark.parametrize("suffix", ["| stats dc(host) as events", "| stats count as events by host",
                                   "| head 1 | stats count as events", "| stats count as events | search events>0"])
def test_scoped_count_does_not_authorize_another_measure_or_changed_population(suffix):
    scenario = HttpCountOracle(distractors=0)
    scenario.args["query"] = scenario.args["query"].split("|", 1)[0] + suffix
    state = scenario.run(f'Count HTTP server error records {WINDOW} in index="{scenario.index}" sourcetype="{scenario.target}".')
    assert state["output"]["execution_status"] == "complete"
    assert state["output"]["spl_results_preview"] == [{"events": 2}]
    assert scenario.returned_ids == ["server-error-earliest", "server-error-middle"]
    assert not any(call["call_role"] == "writer" for call in scenario.calls)
    from intent_scope import evaluate_candidate_intent
    with scenario.patched_services():
        report = evaluate_candidate_intent(state["analyst_requirement_contract"], scenario.args,
            analytical_plan=state["writer_output"]["analytical_plan"],
            field_strategy=state["field_strategy_output"])
    assert report["passed"] is False, report


def test_unexamined_http_sources_remain_explicit_unknown_coverage_after_scoped_count():
    scenario = HttpCountOracle(distractors=0)
    other = "zz_http_other"
    profile = scenario.inputs.profile
    profile["indexes"][0]["sourcetypes"].append(other)
    profile["sourcetype_to_indexes"][other] = [scenario.index]
    profile["sourcetype_semantics"][other] = deepcopy(profile["sourcetype_semantics"][scenario.target])
    profile["sourcetype_field_inventory"][other] = deepcopy(profile["sourcetype_field_inventory"][scenario.target])
    profile["index_sourcetype_field_inventory"][scenario.index][other] = deepcopy(
        profile["index_sourcetype_field_inventory"][scenario.index][scenario.target])
    additional = deepcopy(scenario.records[0])
    additional.update(sourcetype=other, record_id="unexamined-source-error")
    scenario.records.append(additional)
    state = scenario.run(f"Count HTTP server error records {WINDOW}.")
    assert scenario.final_dispatches, state.get("validation_reason")
    assert state["output"]["spl_results_preview"] == [{"events": 2}]
    assert "unexamined-source-error" not in scenario.returned_ids
    proof = state["output"]["coverage_authority"]
    assert proof["status"] == "REQUEST_SCOPED" and proof["completeness_proven"] is False
    assert any(row.get("sourcetype") == other or row.get("dataset", {}).get("sourcetype") == other
               for row in proof["unsearched_datasets"])
    assert any("Complete HTTP response coverage" in item for item in proof["limitations"])


def test_explicit_all_http_count_does_not_silently_become_partial_coverage():
    scenario = HttpCountOracle(distractors=0)
    state = scenario.run(f"Count all HTTP server error records {WINDOW}.")
    assert not scenario.final_dispatches
    assert state["analyst_requirement_contract"]["coverage_request"]["coverage_requirement"] == "complete"
    assert state["output"]["execution_status"] != "complete"


def test_plain_http_record_shape_has_one_authoritative_literal():
    contract = build_analyst_requirement_contract("Show HTTP server errors in the last hour.")
    assert [(item.kind, item.value) for item in contract.required_literals if item.kind == "result_shape"] == [("result_shape", "records")]


def test_untrusted_clarification_marker_cannot_choose_http_count_measure():
    import web_ui_server as web
    scenario = HttpCountOracle(distractors=0)
    original = f'How many HTTP server errors occurred {WINDOW} in index="{scenario.index}" sourcetype="{scenario.target}"?'
    reply = "Count matching records."
    parsed, error = web._parse_ask_request_data({"question": original + "\n\nAnalyst clarification: " + reply,
        "write_artifact": False, "clarification_context": {"original_question": original, "response": reply,
            "interpretation": "combined_analyst_reply", "identity_verification": "request_and_investigation"}})
    assert error is None and not parsed.get("clarification_context")
    state = invoke_parsed_http(scenario, {**parsed, "request_time_bounds": scenario.bounds})
    assert not scenario.calls and not scenario.probes and not scenario.final_dispatches
    assert state["output"]["outcome"]["code"] == "incomplete"


@pytest.mark.parametrize("suffix", [
    "from unsigned clients", "excluding service accounts", "for user alice", "with blocked operations",
    "and return only distinct hosts", "and explain its security significance excluding administrators",
    "for zeta-quorum clients",
    'where host="a" OR host="b"',
])
def test_unknown_http_population_or_projection_clauses_never_disappear(suffix):
    scenario = HttpRecordOracle(distractors=0)
    # Offer the broader legacy >=400 query with no cap so an unrelated cap
    # rejection cannot conceal erased intent in the unrecognized suffix.
    scenario.args.update(query=f'search index="{scenario.index}" sourcetype="{scenario.target}" status>=400',
                         row_limit=100)
    question = (f"Show up to 20 HTTP server error records {WINDOW} in index={scenario.index} "
                f'sourcetype="{scenario.target}" {suffix}.')
    assert requested_concept(question) is None
    state = scenario.run(question)
    assert not scenario.searches, state.get("output", {}).get("query_args")
    assert state["output"]["execution_status"] != "complete"
    assert "http_request_unconsumed" in state["analyst_requirement_contract"]["population_authority"]["unresolved_population_terms"]
    assert not scenario.calls and not scenario.probes
    assert state["semantic_clarification"] == {"required": False, "question": "", "prompt": "", "reasons": []}
    public = project_public_result(state["output"])
    assert public["outcome"]["code"] == "incomplete"
    assert "unresolved request text" in public["summary"]
    assert "No model call, discovery search, or final answer search ran" in public["summary"]


@pytest.mark.parametrize("prefix", [
    "In the historical no_such_dataset dataset,",
    "In the renamed_archive and other dataset,",
    "In the renamed_archive dataset, in the other dataset,",
])
def test_absent_or_ambiguous_dataset_preface_never_substitutes_available_data(prefix):
    scenario = HttpRecordOracle(distractors=0)
    state = scenario.run(f"{prefix} show up to 20 HTTP server error records {WINDOW}.")
    assert not scenario.searches
    assert state["output"]["execution_status"] != "complete"


@pytest.mark.parametrize("bad_query", [
    'status>=500 status<600 | head 10',
    'status>=500 status<600 | head 21',
    'status>=500 status<600 | head 20 | search host="fixture-web"',
    'status>=500 status<600 | stats count | head 20',
    'status>=400 status<600 | head 20',
])
def test_record_limit_never_proves_changed_population_or_aggregate(bad_query):
    scenario = HttpRecordOracle(distractors=0)
    scenario.args["query"] = f'search index="{scenario.index}" sourcetype="{scenario.target}" ' + bad_query
    # Exercise the writer mutation boundary separately from the deterministic
    # compiler, which correctly ignores this untrusted malformed proposal.
    with patch('source_selection.compile_verified_record_plan', return_value=None):
        state = scenario.run(f"Show up to 20 HTTP server error records {WINDOW} in index={scenario.index}.")
    assert not scenario.searches
    assert not scenario.final_dispatches
    assert state["output"]["execution_status"] != "complete"
