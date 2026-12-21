"""Independent fixed-window acceptance through production graph decisions.

Model/transport/profile boundaries use fictional fixtures. The legacy writer
lane disables native record compilation, which is qualified separately. No semantic
approval, query validator, pivot executor, summary helper, or final answer is
patched. A deliberately unavailable summary provider exercises the product's
own evidence-derived fallback. Expected record identities never reach models.
"""
from copy import deepcopy
from datetime import datetime, timedelta
import json
import re
import shlex

import pytest

from public_result_projection import project_public_result
from investigation_pivots import resolve_investigation_pivot
from scripts.tests.test_investigation_system_graph_integration import CorpusGraph, CASES, NOW


class AbsoluteOracle(CorpusGraph):
    def __init__(self, case_id="rare_failure_after_initial_sample", *, hours=48,
                 multiple=False, operational=False):
        self.empty_sample = False
        self.discovery_failure = None
        self.writer_failure = None
        super().__init__(case_id, multiple=multiple, operational=operational)
        self.bounds = {"earliest_time": str(int((NOW - timedelta(hours=hours)).timestamp())),
                       "latest_time": str(int(NOW.timestamp()))}
        self.args.update(self.bounds)
        self.records_seen_by_final_search = []

    def model(self, **kwargs):
        if kwargs["call_role"] == "final_summary":
            self.calls.append(deepcopy(kwargs))
            raise TimeoutError("Independent fixture summary provider unavailable")
        if kwargs["call_role"] in {"writer", "query_repair"} and self.writer_failure:
            self.calls.append(deepcopy(kwargs))
            raise self.writer_failure("Independent fixture writer transport failure")
        return super().model(**kwargs)

    def in_window(self, row, args):
        instant = datetime.fromisoformat(row["_time"].replace("Z", "+00:00")).timestamp()
        return float(args["earliest_time"]) <= instant < float(args["latest_time"])

    @staticmethod
    def selected(row, selection):
        return CorpusGraph.finite_selection(row, selection)

    def evaluate(self, args):
        assert {k: args[k] for k in self.bounds} == self.bounds
        query, limit = self.record_pipeline(args['query'])
        rows = [deepcopy(row) for row in self.records
                if self.in_window(row, args) and self.selected(row, query)]
        if limit is not None:rows = rows[:limit]
        self.searches.append(deepcopy(args))
        ids = [row['record_id'] for row in rows]
        self.records_seen_by_final_search = self.records_seen_by_final_search + rows if getattr(self, '_answer_branch', False) else rows
        self.returned_ids = self.returned_ids + ids if getattr(self, '_answer_branch', False) else ids
        cap = args.get("row_limit", 100)
        return {"structured": {"results": rows[:cap], "total_rows": len(rows), "truncated": len(rows) > cap}}

    def discovery(self, args, **kwargs):
        if 'inventory_cards' in args['query']:
            # A fresh request discovers authorized observed pairs independently
            # of the legacy profile fixture; metadata has a separate window.
            assert float(args['earliest_time']) <= float(self.bounds['earliest_time'])
            assert float(args['latest_time']) == float(self.bounds['latest_time'])
            pairs = sorted({(row['index'], row['sourcetype']) for row in self.records})
            cards = [json.dumps({'index': index, 'sourcetype': st, 'sources': []}) for index, st in pairs]
            return {'structured': {'results': [{'inventory_cards': cards, 'source_pair_count': len(cards)}],
                'total_rows': 1, 'truncated': False}}
        if kwargs.get("intent") in {"semantic_candidate_probe", "candidate_answer_search", "selected_candidate_execution"} or "|" not in args["query"]:
            return self.evaluate(args)
        self.probes.append(deepcopy(args))
        assert {k: args[k] for k in self.bounds} == self.bounds
        if self.discovery_failure:
            raise self.discovery_failure("Independent fixture source transport failure")
        source = next((source for source in self.sources if source in args["query"]), self.sources[0])
        rows = [] if self.empty_sample else self.sample_for(source)
        for row in rows:
            row.update(index=self.index, sourcetype=source)
        selection = args["query"].split("|", 1)[0].strip().removeprefix("search ")
        rows = [row for row in rows if self.in_window(row, args) and self.selected(row, selection)]
        if "__agtsmith_http_status" in args["query"] and "sampled_events" in args["query"]:
            # Transport arithmetic from independently declared source records;
            # the real semantic evaluator decides whether these are adequate.
            values = [row["status"] for row in rows if "status" in row]
            recognized = [value for value in values if type(value) is int and 100 <= value <= 599]
            rows = [{"sampled_events": len(rows), "populated_events": len(values),
                     "recognized_events": len(recognized), "recognized_distinct": len(set(recognized)),
                     "observed_values": [str(value) for value in sorted(set(recognized))],
                     "required_literal_hits": 0}]
        elif "fieldsummary" in args["query"]:
            rows = [{"field": field, "count": sum(field in row for row in rows),
                     "distinct_count": len({str(row[field]) for row in rows if field in row}),
                     "sample_values": [str(row[field]) for row in rows[:3] if field in row]}
                    for field in sorted({key for row in rows for key in row})]
        return {"structured": {"results": rows, "total_rows": len(rows), "truncated": False}}

    def run(self, question="Show failed authentication activity.", *, parent=None, time_bounds=None):
        return super().run(question, parent=parent, time_bounds=time_bounds or self.bounds)


@pytest.fixture(autouse=True)
def private_semantic_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH", str(tmp_path / "observations.json"))


def assert_answer(scenario, state, expected):
    assert scenario.searches, state.get("validation_reason")
    assert scenario.returned_ids == expected
    public = project_public_result(state["output"])
    assert public["execution_status"] == "complete"
    assert public["rows_returned"] == len(expected)
    assert public["query_args"]["earliest_time"] == scenario.bounds["earliest_time"]
    assert public["query_args"]["latest_time"] == scenario.bounds["latest_time"]
    assert len(scenario.probes) + len(scenario.searches) <= state["query_budget_output"]["limit"]
    assert "Synthetic scoped authentication search completed" not in public["summary"]
    return public


def test_fixed_48h_rare_failure_and_half_open_boundaries_reach_real_final_search():
    scenario = AbsoluteOracle()
    base = deepcopy(scenario.records[-1])
    first, last = deepcopy(base), deepcopy(base)
    first.update(record_id="included-exact-earliest", _time=(NOW - timedelta(hours=48)).isoformat())
    last.update(record_id="excluded-exact-latest", _time=NOW.isoformat())
    scenario.records += [first, last]
    assert all(row["res"] == "success" for row in scenario.sample)
    public = assert_answer(scenario, scenario.run(),
                           ["rare-failure-outside-initial-50", "included-exact-earliest"])
    assert "excluded-exact-latest" not in str(public["investigation"]["evidence"])
    assert public["investigation"]["attack"]["supported"] == []


def test_fixed_window_zero_is_executed_and_skips_behavioral_inference():
    scenario = AbsoluteOracle("supported_zero", hours=1)
    public = assert_answer(scenario, scenario.run(), [])
    assert public["investigation"]["analysis"]["status"] == "not_needed"
    assert not any((call.get("context_manifest") or {}).get("purpose") == "security_evidence_analysis"
                   for call in scenario.calls)


def test_fixed_window_unlike_schemas_retain_independent_predicates():
    scenario = AbsoluteOracle(multiple=True)
    public = assert_answer(scenario, scenario.run(), ["auth-isolated-failure", "alternate-auth-failure"])
    assert len(public["investigation"]["evidence"]["query"]["scope"]) == 2


def test_empty_current_sample_reuses_producer_verified_mapping_and_executes_zero():
    scenario = AbsoluteOracle("supported_zero", hours=1)
    first = scenario.run()
    assert_answer(scenario, first, [])
    assert first["field_strategy_output"]["source_bindings"][0]["binding"]["evidence_level"] == "live_verified"
    scenario.empty_sample = True
    scenario.probes.clear()
    scenario.searches.clear()
    current = scenario.run()
    assert_answer(scenario, current, [])
    assert scenario.probes, "Fresh empty-window transport evidence remains necessary"
    binding = current["field_strategy_output"]["source_bindings"][0]["binding"]
    assert binding["evidence_level"] == "recent_verified"


def test_two_nonempty_uninformative_sources_do_not_spend_all_discovery_authority():
    scenario = AbsoluteOracle()
    native_source = scenario.sources[0]
    scenario.sources = ["a_unexplained", "b_unexplained", native_source]
    profile = scenario.inputs.profile
    profile["indexes"][0]["sourcetypes"] = list(scenario.sources)
    for source in scenario.sources[:2]:
        profile["sourcetype_to_indexes"][source] = [scenario.index]
        profile["sourcetype_semantics"][source] = deepcopy(profile["sourcetype_semantics"][native_source])
        profile["sourcetype_field_inventory"][source] = deepcopy(profile["sourcetype_field_inventory"][native_source])
        profile["index_sourcetype_field_inventory"][scenario.index][source] = deepcopy(
            profile["index_sourcetype_field_inventory"][scenario.index][native_source])
    original_sample_for = scenario.sample_for

    def sample_for(source):
        if source == native_source:
            return original_sample_for(source)
        return [{"_time": "2026-10-23T12:30:00Z", "activity_kind": "uninterpreted_operation",
                 "opaque_outcome": "Z9", "_raw": "activity_kind=uninterpreted_operation opaque_outcome=Z9"}]

    scenario.sample_for = sample_for
    state = scenario.run()
    assert_answer(scenario, state, ["rare-failure-outside-initial-50"])
    assert len(scenario.probes) == 3
    assert all(any(source in probe["query"] for probe in scenario.probes) for source in scenario.sources)
    assert state["field_strategy_output"]["coverage_discovery"]["iterations"] == 3


@pytest.mark.parametrize("failure,reason", [(PermissionError, "discovery_access_denied"),
                                           (TimeoutError, "discovery_timeout")])
def test_discovery_transport_failure_has_no_final_search_or_zero_answer(failure, reason):
    scenario = AbsoluteOracle()
    scenario.discovery_failure = failure
    state = scenario.run()
    assert not scenario.searches
    assert state["output"]["execution_status"] != "complete"
    assert reason in str(state["field_strategy_output"])
    assert not state["output"]["investigation"]["evidence"]["query"]["executed"]
    assert state["semantic_clarification"]["required"] is False
    assert state["semantic_clarification"].get("question", "") == ""
    disposition = state["semantic_disposition_output"]["disposition"]
    assert disposition == ("incomplete" if failure is TimeoutError else "hard_block")
    if failure is TimeoutError:
        assert state["validation_reason"] == "discovery_incomplete:discovery_timeout"


def test_writer_timeout_after_successful_discovery_is_a_provider_failure_not_clarification():
    scenario = AbsoluteOracle()
    scenario.writer_failure = TimeoutError
    with pytest.raises(TimeoutError, match="writer transport failure"):
        scenario.run()
    assert scenario.probes, "The failure must occur after actual source discovery"
    assert not scenario.searches


def test_selected_pivot_executes_fixed_parent_window_and_owned_entities():
    scenario = AbsoluteOracle("auth_distribution_with_alternatives")
    parent = scenario.run()
    public = assert_answer(scenario, parent, CASES[scenario.case_id]["expected"]["failure_record_ids"])
    selected = next(pivot for pivot in public["investigation"]["pivots"]
                    if pivot["pivot_kind"] == "inspect_entity" and pivot["target_field"] == "host")
    with scenario.patched_services():
        canonical = resolve_investigation_pivot(public, selected["signature"])
    child = AbsoluteOracle("auth_distribution_with_alternatives")
    child.args["query"] += ' host="fixture-auth-host"'
    result = child.run(canonical["question"], parent=canonical["parent_investigation"],
                       time_bounds=canonical["request_time_bounds"])
    child_public = assert_answer(child, result, CASES[child.case_id]["expected"]["failure_record_ids"])
    assert child_public["investigation"]["evidence"]["parent_packet_id"] == public["investigation"]["evidence"]["packet_id"]


def test_numeric_status_on_undocumented_application_source_is_not_http_semantic_proof():
    scenario = AbsoluteOracle("operational_application_performance", operational=True, hours=1)
    state = scenario.run("Show application errors and explain their response times.")
    assert not scenario.searches
    assert state["output"]["execution_status"] != "complete"
    assert "UNAUTHORIZED" in state.get("validation_reason", "") or state.get("semantic_clarification")


def http_application_scenario():
    scenario = AbsoluteOracle("operational_application_performance", operational=True, hours=1)
    for row in scenario.records:
        row.update(http_method="GET", path="/fixture-response")
        row["_raw"] = json.dumps({key: row[key] for key in ("http_method", "path", "status", "elapsed_ms")})
    source = scenario.sources[0]
    card = scenario.inputs.profile["sourcetype_semantics"][source]
    card.update(description="Fixture HTTP application response records following the declared producer schema.",
                use_cases=["web_access", "http_response", "application_errors"],
                field_aliases={"status": ["status"], "method": ["http_method"]},
                sources=["fixture:HTTP-response-schema-v1; status is RFC9110 section15 response status"])
    inventory = {"indexes": [scenario.index], "fields": [
        {"field": key} for key in sorted({key for row in scenario.records for key in row})]}
    scenario.inputs.profile["sourcetype_field_inventory"][source] = deepcopy(inventory)
    scenario.inputs.profile["index_sourcetype_field_inventory"][scenario.index][source] = deepcopy(inventory)
    scenario.sample_for = lambda source: deepcopy(scenario.records)
    scenario.args["query"] += " status<600"
    return scenario


def test_natural_http_application_question_uses_declared_source_semantics_without_analyst_fields():
    scenario = http_application_scenario()
    state = scenario.run("Show HTTP server errors and explain their response times.")
    public = assert_answer(scenario, state, ["app-slow-error", "app-fast-error"])
    assert public["investigation"]["attack"]["supported"] == []
    assert public["investigation"]["analysis"]["kind"] == "operational"
