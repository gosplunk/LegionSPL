"""Real graph decisions with independent corpus and service-boundary fixtures.

No semantic validator, domain binder, analysis gate, pivot resolver, core search
node or summary decision is mocked. Model responses and the cached environment
are fictional; the small search transport evaluates rows independently from the
application's SPL parser and acceptance flags. These are not live results.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import re
import shlex
from unittest.mock import patch

import pytest

import langgraph_multi_model_soc as graph
import spl_field_strategy
from environment_coverage_authority import TrustedCoverageRegistry
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
from public_result_projection import project_public_result
from investigation_pivots import resolve_investigation_pivot
from scripts.investigation_context import MODELS
from request_time_contract import request_time_bounds
from scripts.tests.test_investigation_discovery_gate import environment


CORPUS = json.loads((Path(__file__).parent / "fixtures/investigation_system/corpus_v1.json").read_text())
CASES = {case["id"]: case for case in CORPUS["cases"]}
NOW = datetime.fromisoformat(CORPUS["window"]["frozen_now_UTC"].replace("Z", "+00:00"))
QUESTION = "Show failed authentication activity in the last hour."


class CorpusGraph:
    # Retained model-writer, review and repair integration path. The newer
    # deterministic native compiler has separate real-graph population oracles
    # in test_source_selection_generalization and the frozen evaluation suite.
    compiled_source_plan = False
    def __init__(self, case_id="auth_distribution_with_alternatives", *, multiple=False, operational=False, metadata_planner=False):
        self.case_id, self.operational = case_id, operational
        self.metadata_planner = metadata_planner
        self.inputs, _, _, _ = environment()
        self.index = "service_fixture" if operational else "identity"
        self.sources = ["application_records"] if operational else ["native_auth"] + (["alternate_auth"] if multiple else [])
        self.records = deepcopy(CASES[case_id]["records"])
        if multiple:
            self.records = [deepcopy(CASES["benign_single_auth_failure"]["records"][0]),
                            deepcopy(CASES["renamed_auth_fields"]["records"][0])]
        for row in self.records:
            row.update(index=self.index, sourcetype=self.sources[1] if "ActivityClass" in row and multiple else self.sources[0])
        self.sample = deepcopy(CASES["rare_failure_after_initial_sample"]["records"][:50])
        self.calls, self.searches, self.probes, self.returned_ids = [], [], [], []
        if operational:
            selection = 'index="service_fixture" sourcetype="application_records" status>=500'
        else:
            selection = 'index="identity" sourcetype="native_auth" type=USER_AUTH res=failed'
            if multiple:
                selection = '(' + selection + ') OR (index="identity" sourcetype="alternate_auth" ActivityClass=authentication Verdict=denied)'
        self.args = {"query": "search " + selection, "earliest_time": "-1h", "latest_time": "now", "row_limit": 100}
        profile = deepcopy(self.inputs.profile)
        profile["indexes"] = [{"index": self.index, "sourcetypes": self.sources}]
        profile["sourcetype_to_indexes"] = {source: [self.index] for source in self.sources}
        profile["sourcetype_semantics"] = {}
        profile["sourcetype_field_inventory"] = {}
        profile["index_sourcetype_field_inventory"] = {self.index: {}}
        for source in self.sources:
            sample = self.sample_for(source)
            names = sorted({name for row in sample for name in row})
            card = {"description": "Application response records" if operational else "Authentication producer records",
                    "use_cases": ["application_errors"] if operational else ["authentication"],
                    "sources": ["fixture:independent-producer-schema"], "confidence": "high", "field_aliases": {}}
            inventory = {"indexes": [self.index], "fields": [{"field": name} for name in names]}
            profile["sourcetype_semantics"][source] = card
            profile["sourcetype_field_inventory"][source] = inventory
            profile["index_sourcetype_field_inventory"][self.index][source] = deepcopy(inventory)
        self.inputs = replace(self.inputs, profile=profile, registry=TrustedCoverageRegistry(), review_records=())

    def sample_for(self, source):
        if self.operational:
            return deepcopy(CASES["operational_application_performance"]["records"])
        if source == "alternate_auth":
            return deepcopy(CASES["renamed_auth_fields"]["records"])
        return deepcopy(self.sample)

    def model(self, **kwargs):
        self.calls.append(deepcopy(kwargs))
        role = kwargs["call_role"]
        if role == "security_relevance_peer":
            return {"verdict": "operational" if self.operational else "uncertain"}
        if role.startswith("planner"):
            tool = "splunk_get_metadata" if self.metadata_planner else "splunk_run_query"
            intent = getattr(self, "planner_intent", "application_errors" if self.operational else "failed_login_activity")
            return {"selected_tool": tool, "intent": intent,
                    "likely_indexes": [self.index], "likely_sourcetypes": self.sources,
                    "tool_args": {k: v for k, v in self.args.items() if k != "query"}, "confidence": 0.8}
        if role in {"writer", "query_repair"}:
            return {"selected_tool": "splunk_run_query", "tool_args": deepcopy(self.args)}
        if role in {"evidence_reviewer", "security_reviewer"} and (kwargs.get("context_manifest") or {}).get("purpose") in {
                "security_evidence_analysis", "operational_evidence_analysis"}:
            from scripts.tests.specialist_provider_fixture import unit_interpretation
            interpretation = ("This returned application record includes observed response-time measurements."
                              if self.operational else
                              "This returned authentication record warrants review without establishing malicious intent.")
            return unit_interpretation(kwargs['user_payload'], interpretation)
        if role in {"analyst_reviewer", "security_reviewer", "peer_reviewer", "peer_reviewer_2"}:
            return {"approved": True, "confidence": 0.8, "revised_tool_args": deepcopy(self.args),
                    "revised_selected_tool": "splunk_run_query", "issues": [],
                    "evidence_quality": "bounded", "key_findings": ["Returned application errors have observed response times."],
                    "anomalies": [], "gaps": [], "recommendation": "Review the returned error records."}
        if role == "evidence_reviewer":
            return {"confidence": 0.8, "evidence_quality": "bounded", "key_findings": ["Returned records only."],
                    "anomalies": [], "gaps": [], "recommendation": "Review the actual evidence."}
        if role == "final_summary":
            return {"summary": "The completed query returned the scoped fixture records. No complete-environment or maliciousness conclusion is established."}
        raise AssertionError("Unexpected fixture model role: " + role)

    @staticmethod
    def finite_selection(row, selection):
        # Independent finite Boolean grammar. Parenthesized exact-source
        # intersections are used by the new per-source executor.
        from scripts.tests.test_source_selection_generalization import _outer, _split_boolean
        selection = _outer(selection)
        for op, combine in [('AND', all), ('OR', any)]:
            parts = _split_boolean(selection, op)
            if len(parts) > 1:
                return combine(CorpusGraph.finite_selection(row, part) for part in parts)
        for token in shlex.split(selection):
            item = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)(>=|<=|!=|=|>|<)(.*)', token)
            assert item, 'Unsupported independent fixture predicate: ' + token
            field, operator, expected = item.groups(); actual = row.get(field)
            if operator == '=' and str(actual) != expected:return False
            if operator == '!=' and str(actual) == expected:return False
            if operator not in {'=', '!='}:
                try:left, right = float(actual), float(expected)
                except (TypeError, ValueError):return False
                if not {'>=':left>=right,'<=':left<=right,'>':left>right,'<':left<right}[operator]:return False
        return True

    @staticmethod
    def record_pipeline(query):
        stages = query.strip().removeprefix('search ').split('|')
        limit = None
        for stage in stages[1:]:
            match = re.fullmatch(r'\s*head\s+([1-9]\d*)\s*', stage)
            where = re.fullmatch(r'\s*where\s+(.+)', stage)
            assert match or where or stage.strip() == 'fields - legion_ev_*', 'Unsupported independent record pipeline: ' + stage
            if match:limit = int(match[1])
            if where:stages[0] = '(' + stages[0] + ') AND (' + where[1] + ')'
        return stages[0].strip(), limit

    def evaluate(self, args):
        query, limit = self.record_pipeline(args['query'])
        rows = [deepcopy(row) for row in self.records
                if NOW - timedelta(hours=1) <= datetime.fromisoformat(row['_time'].replace('Z', '+00:00')) <= NOW
                and self.finite_selection(row, query)]
        if limit is not None:rows = rows[:limit]
        self.searches.append(deepcopy(args))
        ids = [row['record_id'] for row in rows]
        self.returned_ids = self.returned_ids + ids if getattr(self, '_answer_branch', False) else ids
        cap = args.get('row_limit', 100)
        return {'structured': {'results': rows[:cap], 'total_rows': len(rows), 'truncated': len(rows) > cap}}

    def answer_transport(self, args, **kwargs):
        self._answer_branch = kwargs.get('intent') == 'source_answer_search'
        try:return self.evaluate(args)
        finally:self._answer_branch = False

    def discovery(self, args, **kwargs):
        if kwargs.get("intent") in {"semantic_candidate_probe", "candidate_answer_search", "selected_candidate_execution"} or "|" not in args["query"]:
            return self.evaluate(args)
        self.probes.append(deepcopy(args))
        assert args["earliest_time"] in {"-1h", "-60m"} and args["latest_time"] == "now"
        source = next((source for source in self.sources if source in args["query"]), self.sources[0])
        rows = self.sample_for(source)
        if "fieldsummary" in args["query"]:
            rows = [{"field": field, "count": sum(field in row for row in rows),
                     "distinct_count": len({str(row[field]) for row in rows if field in row}),
                     "sample_values": [str(row[field]) for row in rows[:3] if field in row]}
                    for field in sorted({key for row in rows for key in row})]
        return {"structured": {"results": rows, "total_rows": len(rows), "truncated": False}}

    @contextmanager
    def patched_services(self):
        # Cache/input/profile configuration and service responses are fixtures;
        # every semantic, authorization, selection and execution node is real.
        token = MODELS.set({"OLLAMA_MODEL_QUERY_PLANNER": "fixture-planner",
            "OLLAMA_MODEL_QUERY_WRITER": "fixture-writer", "OLLAMA_MODEL_QUERY_REPAIR": "fixture-writer",
            "OLLAMA_MODEL_EVIDENCE_REVIEWER": "fixture-operational-evidence-reviewer",
            "OLLAMA_MODEL_SECURITY_REVIEWER": "fixture-configured-security-specialist", "OLLAMA_MODEL_ANALYST_REVIEWER": "fixture-analyst",
            "OLLAMA_MODEL_FINAL_SUMMARY": "fixture-summary"})
        try:
            with ExitStack() as stack:
                if not self.compiled_source_plan:
                    stack.enter_context(patch('source_selection.compile_verified_record_plan', return_value=None))
                stack.enter_context(patch.dict(spl_field_strategy._LIVE_FIELD_CACHE, {}, clear=True))
                stack.enter_context(patch.dict(spl_field_strategy._SEMANTIC_VALUE_CACHE, {}, clear=True))
                stack.enter_context(patch("coverage_runtime._runtime_inputs", return_value=self.inputs))
                for module in ("environment_profile", "spl_field_binding", "spl_field_discovery", "spl_field_strategy", "spl_structure_validate"):
                    stack.enter_context(patch(module + ".load_environment_profile", return_value=self.inputs.profile))
                stack.enter_context(patch("environment_profile.load_environment_index_names", return_value=tuple(row["index"] for row in self.inputs.profile["indexes"])))
                stack.enter_context(patch.object(graph, "load_environment_profile", return_value=self.inputs.profile))
                stack.enter_context(patch.dict(KNOWN_SOURCETYPE_SEMANTICS, self.inputs.profile["sourcetype_semantics"]))
                stack.enter_context(patch.object(graph, "RAG_ENABLED", False))
                stack.enter_context(patch.dict("os.environ", {"AGTSMITH_TEMPLATE_OVERRIDE": "never"}))
                stack.enter_context(patch.object(graph, "call_ollama_json", side_effect=self.model))
                stack.enter_context(patch("spl_query_repair.call_ollama_json", side_effect=self.model))
                stack.enter_context(patch("security_relevance_peer.call_ollama_json", side_effect=self.model))
                stack.enter_context(patch("minimal_question_to_answer.run_splunk_query_args", side_effect=self.discovery))
                stack.enter_context(patch.object(graph, "run_splunk_query_args", side_effect=self.answer_transport))
                sync = stack.enter_context(patch("httpx.Client.send", side_effect=AssertionError("Offline graph attempted real HTTP")))
                async_ = stack.enter_context(patch("httpx.AsyncClient.send", side_effect=AssertionError("Offline graph attempted real HTTP")))
                yield
                sync.assert_not_called()
                async_.assert_not_called()
        finally:
            MODELS.reset(token)

    def run(self, question=QUESTION, *, parent=None, time_bounds=None):
        with self.patched_services(), request_time_bounds(time_bounds):
            initial = {"question": question}
            if parent is not None:
                initial["parent_investigation"] = deepcopy(parent)
            if time_bounds is not None:
                initial["request_time_bounds"] = deepcopy(time_bounds)
            return graph.build_graph().invoke(initial, {"recursion_limit": 75})


def assert_executed(scenario, state, expected_ids):
    assert scenario.searches, state.get("validation_reason")
    assert scenario.returned_ids == expected_ids
    assert state["output"]["execution_status"] == "complete"
    assert state["output"]["rows_returned"] == len(expected_ids)
    assert len(scenario.probes) + len(scenario.searches) <= 5
    assert state["query_budget_output"]["used"] <= 5
    assert state["output"]["investigation"]["version"] == "2.0"
    actual_scope = state["output"]["investigation"]["evidence"]["query"]["scope"]
    assert {(row["index"], row["sourcetype"], row.get("source", ""), row.get("datamodel", ""))
            for row in actual_scope} == {(scenario.index, source, "", "") for source in scenario.sources}


@pytest.mark.parametrize("question", [QUESTION, "Have there been any failed logons in the last hour?", "Show authentication failures in the last 60 minutes."])
def test_a_b_normal_graph_executes_independently_expected_auth_record_population(question):
    scenario = CorpusGraph()
    state = scenario.run(question)
    assert_executed(scenario, state, CASES[scenario.case_id]["expected"]["failure_record_ids"])


def test_c_success_only_initial_sample_does_not_hide_later_failure():
    scenario = CorpusGraph("rare_failure_after_initial_sample")
    state = scenario.run()
    assert_executed(scenario, state, ["rare-failure-outside-initial-50"])
    binding = state["field_strategy_output"]["source_bindings"][0]["binding"]
    assert binding["semantic_support"]["positive_failure_example_required"] is False
    assert binding["occurrence_evidence"]["failure_observed"] is False


def test_d_supported_zero_still_executes_actual_answer_predicate():
    scenario = CorpusGraph("supported_zero")
    state = scenario.run()
    assert_executed(scenario, state, [])
    assert state["output"]["investigation"]["analysis"]["status"] == "not_needed"


def test_wrong_metadata_planner_choice_recovers_through_normal_verified_event_path():
    scenario = CorpusGraph(metadata_planner=True)
    state = scenario.run()
    assert_executed(scenario, state, CASES[scenario.case_id]["expected"]["failure_record_ids"])
    assert state["output"]["selected_tool"] == "splunk_run_query"
    assert sum(call["call_role"] == "writer" for call in scenario.calls) == 1


def test_public_double_projection_preserves_native_fact_and_pivot_references():
    scenario = CorpusGraph()
    state = scenario.run()
    native = state["output"]["investigation"]
    once = project_public_result(state["output"])
    twice = project_public_result(once)
    assert once["investigation"]["evidence"]["packet_id"] == native["evidence"]["packet_id"]
    assert {row["id"] for row in once["investigation"]["evidence"]["facts"]} == {
        row["id"] for row in native["evidence"]["facts"]}
    assert once["investigation"]["pivots"] == native["pivots"]
    assert twice["investigation"] == once["investigation"]


@pytest.mark.parametrize("change", ["not_executed", "preview", "count", "scope"])
def test_public_projection_rejects_stale_observed_evidence(change):
    scenario = CorpusGraph()
    result = deepcopy(scenario.run()["output"])
    assert project_public_result(result).get("investigation")
    if change == "not_executed":
        result.update(execution_status="not_executed", supported=False, results_complete=False)
    elif change == "preview":
        result["spl_results_preview"][0]["host"] = "different-unreturned-host"
    elif change == "count":
        result.update(rows_returned=999, total_rows=999)
    else:
        result["coverage_authority"]["datasets"] = [{"index": "unsearched", "sourcetype": "unobserved"}]
    public = project_public_result(result)
    assert not public.get("investigation"), "Stale fact/pivot references must not survive changed execution evidence"


def test_e_unlike_native_auth_schemas_keep_exact_source_predicates():
    scenario = CorpusGraph(multiple=True)
    state = scenario.run()
    assert_executed(scenario, state, ["auth-isolated-failure", "alternate-auth-failure"])
    assert len(state["field_strategy_output"]["source_bindings"]) == 2


def test_h_configured_specialist_analyzes_real_returned_fact_refs_and_projection_is_idempotent():
    scenario = CorpusGraph()
    state = scenario.run("Show failed authentication activity in the last hour and explain its security significance.")
    assert_executed(scenario, state, CASES[scenario.case_id]["expected"]["failure_record_ids"])
    envelope = state["output"]["investigation"]
    assert envelope["analysis"]["status"] == "complete"
    call = next(call for call in scenario.calls
                if (call.get("context_manifest") or {}).get("purpose") == "security_evidence_analysis")
    assert call["model"] == "fixture-configured-security-specialist"
    assert call["call_role"] == "security_reviewer"
    fact_ids = {fact["id"] for fact in envelope["evidence"]["facts"]}
    assert all(set(row["evidence_refs"]) <= fact_ids for row in envelope["analysis"]["interpretations"])
    assert not envelope["attack"]["supported"]
    once = project_public_result(state["output"])
    twice = project_public_result(once)
    assert twice["investigation"] == once["investigation"]
    assert twice["investigation"]["pivots"] == envelope["pivots"]


def test_g_operational_error_route_preserves_useful_analysis_without_forced_attack():
    scenario = CorpusGraph("operational_application_performance", operational=True)
    question = ("Show application events with status>=500 in index=service_fixture "
                "sourcetype=application_records in the last hour and explain response times.")
    state = scenario.run(question)
    assert_executed(scenario, state, ["app-slow-error", "app-fast-error"])
    assert not any((call.get("context_manifest") or {}).get("purpose") == "security_evidence_analysis" for call in scenario.calls)
    assert state["output"]["investigation"]["attack"]["supported"] == []
    assert state["output"]["investigation"]["attack"]["candidates"] == []
    analysis = state["output"]["investigation"]["analysis"]
    assert analysis.get("interpretations") or analysis.get("summary") or analysis.get("findings")
    assert analysis["kind"] == "operational"


def test_j_isolated_auth_failure_has_analysis_without_topic_based_attack_claim():
    scenario = CorpusGraph("benign_single_auth_failure")
    state = scenario.run("Show failed authentication activity in the last hour and explain its security significance.")
    assert_executed(scenario, state, ["auth-isolated-failure"])
    envelope = state["output"]["investigation"]
    assert envelope["analysis"]["status"] == "complete"
    assert envelope["analysis"]["interpretation_is_fact"] is False
    assert envelope["attack"]["supported"] == []
    assert envelope["attack"]["candidates"] == []


def parent_with_other_host():
    scenario = CorpusGraph()
    other = deepcopy(scenario.records[0])
    other.update(record_id="other-host-failure", host="fixture-other-host")
    scenario.records.append(other)
    state = scenario.run()
    assert_executed(scenario, state, CASES[scenario.case_id]["expected"]["failure_record_ids"] + ["other-host-failure"])
    # This lower-level fixture runs the bare graph. Supply the saved wrapper
    # clock from the finite transport's independent frozen corpus window.
    state['output']['graph_checkpoint'] = {'version': '1.0', 'persistent': True,
        'request_anchor_epoch': int(NOW.timestamp())}
    return scenario, state


def test_k_selected_entity_runs_a_new_validated_graph_step_with_parent_lineage():
    parent_scenario, parent = parent_with_other_host()
    selected = next(row for row in parent["output"]["investigation"]["pivots"]
                    if row["pivot_kind"] == "inspect_entity" and row.get("target_field") == "host"
                    and row["target_values"] == ["fixture-auth-host"])
    before = deepcopy(parent["output"])
    with parent_scenario.patched_services():
        canonical = resolve_investigation_pivot(parent["output"], selected["signature"])
    assert canonical['execution_time_context']['request_anchor_epoch'] == int(NOW.timestamp())
    assert canonical['pivot']['effective_time'] == {'earliest_time': str(int(NOW.timestamp())-3600),
        'latest_time': str(int(NOW.timestamp()))}
    child_scenario = CorpusGraph()
    child_scenario.records = deepcopy(parent_scenario.records)
    child_scenario.args["query"] += ' host="fixture-auth-host"'
    child = child_scenario.run(canonical["question"], parent=canonical["parent_investigation"],
                               time_bounds=canonical["request_time_bounds"])
    assert_executed(child_scenario, child, CASES[child_scenario.case_id]["expected"]["failure_record_ids"])
    evidence = child["output"]["investigation"]["evidence"]
    assert evidence["parent_packet_id"] == parent["output"]["investigation"]["evidence"]["packet_id"]
    assert evidence["packet_id"] != evidence["parent_packet_id"]
    assert parent["output"] == before


def test_k_explicit_related_scope_can_include_success_records_without_silent_broadening():
    parent_scenario, parent = parent_with_other_host()
    selected = next(row for row in parent["output"]["investigation"]["pivots"]
                    if row["pivot_kind"] == "related_events" and row["target_values"] == ["fixture-auth-host"])
    assert selected["scope_change"]["broadens"] is True
    assert selected["scope_change"]["kind"] == "filter_extension"
    with parent_scenario.patched_services():
        canonical = resolve_investigation_pivot(parent["output"], selected["signature"])
    child_scenario = CorpusGraph()
    child_scenario.records = deepcopy(parent_scenario.records)
    child_scenario.planner_intent = "event_record_search"
    child_scenario.args["query"] = 'search index="identity" sourcetype="native_auth" host="fixture-auth-host"'
    child = child_scenario.run(canonical["question"], parent=canonical["parent_investigation"],
                               time_bounds=canonical["request_time_bounds"])
    expected = [row["record_id"] for row in CASES["auth_distribution_with_alternatives"]["records"]]
    assert_executed(child_scenario, child, expected)
    assert "auth-later-success" in child_scenario.returned_ids
    assert "other-host-failure" not in child_scenario.returned_ids
    assert child["output"]["investigation"]["evidence"]["parent_packet_id"] == parent["output"]["investigation"]["evidence"]["packet_id"]
