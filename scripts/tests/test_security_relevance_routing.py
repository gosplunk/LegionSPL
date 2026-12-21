"""Exercise the production review routes with local model and Splunk observations as fixtures."""
from copy import deepcopy
from unittest.mock import Mock

import pytest

from analyst_requirements import build_analyst_requirement_contract
import langgraph_multi_model_soc as graph
import scalar_average_binding
from scripts.tests.test_scalar_average_binding import observation
from scripts.tests.test_investigation_native_analysis_context import encoded_command, process_record
from spl_runtime_routing import post_execution_routing


@pytest.fixture(autouse=True)
def no_unexpected_peer(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("A clear objective unexpectedly dispatched a relevance peer")
    monkeypatch.setattr("security_relevance_peer.assess_security_relevance", unexpected)


def candidate(intent="inspect_events", source="writer_model"):
    return {"selected_tool": "splunk_run_query", "source": source, "intent": intent,
            "tool_args": {"query": 'search index="plant" | head 5',
                          "earliest_time": "1000", "latest_time": "4600", "row_limit": 5}}


def start(question, plan):
    return {"question": question, "investigation_id": "routing-fixture", "supported": True,
            "analyst_requirement_contract": build_analyst_requirement_contract(question).to_dict(),
            "planner_output": {"intent": plan["intent"]}, "writer_output": plan}


def observed_evidence(state, plan, rows, *, truncated=False, validated=True):
    state.update(final_plan=plan, validation_ok=validated, splunk_data={
        "structured": {"results": rows, "total_rows": len(rows), "truncated": truncated}})
    state["runtime_routing_output"] = post_execution_routing(state, review_profile=state["review_profile"])
    state.update(graph.investigation_evidence_node(state))
    return graph.route_after_run_tool(state)


@pytest.mark.parametrize("source,index,st,field", [
    ("Enphase meters", "enphase", "enphase:envoy:meter", "voltage"),
    ("security gateways", "security", "perimeter:gateway", "latency"),
])
def test_verified_means_skip_both_security_stages_and_keep_their_scope(observation, monkeypatch, source, index, st, field):
    question = f"What was the average {field} reported by my {source} in the last hour?"
    state, _, _ = observation(question=question, source=source, index=index, st=st,
                              metric=field, fields=(field, "loadIndex"))
    plan, reason = scalar_average_binding.materialize_plan(state)
    assert plan.get("source") == "verified_scalar_average_compiler", reason
    args = deepcopy(plan["tool_args"])
    calls = Mock(side_effect=AssertionError("Unnecessary model call"))
    monkeypatch.setattr(graph, "_call_ollama_json", calls)
    state.update(planner_output={"intent": "scalar_average"}, supported=True, writer_output=plan)
    state.update(graph._writer_post_routing(state, plan))
    assert graph.route_after_regex_detection(state) == "validate_final_plan"
    assert state["review_profile"] == "operational"
    receipt = state["security_relevance"]
    assert receipt["reason"] and not receipt.get("peer")
    assert state["runtime_routing_output"]["security_relevance"] == receipt
    assert observed_evidence(state, plan, [{"average": "14.7"}]) == "deterministic_evidence_pack"
    assert state["investigation_analysis"]["status"] == "not_needed"
    assert state["final_plan"]["tool_args"] == args and args["earliest_time"] == "1000"
    assert scalar_average_binding.authorization(state["analyst_requirement_contract"], args,
                                                state["field_strategy_output"])["passed"]
    assert not scalar_average_binding.authorization(state["analyst_requirement_contract"],
                    {**args, "latest_time": "9999"}, state["field_strategy_output"])["passed"]
    calls.assert_not_called()


@pytest.mark.parametrize("question,intent", [
    ("Investigate a successful sign-in preceded by repeated failed logins.", "authentication_sequence"),
    ("Did an intruder tamper with the voltage readings before the outage?", "scalar_average"),
    ("What was the mean CPU usage on compromised servers?", "scalar_average"),
])
def test_security_and_mixed_questions_invoke_specialist_for_observed_findings(monkeypatch, question, intent):
    plan = candidate(intent)
    state = start(question, plan)
    calls = []

    def specialist(**kw):
        calls.append(kw["call_role"])
        if "writer_output" in kw["user_payload"]:
            return {"approved": True, "issues": [], "confidence": 1, "rationale": "Reviewed candidate."}
        options = kw["user_payload"]["choices"]
        return {"significance_ids": [options["significance"][0]["id"]], "hypothesis_ids": [],
                "alternative_ids": [], "attack_candidate_ids": [], "evidence_topics": []}

    monkeypatch.setattr(graph, "_call_ollama_json", specialist)
    state.update(graph._writer_post_routing(state, plan))
    assert state["review_profile"] == "security" and not state["security_relevance"].get("peer")
    assert graph.route_after_regex_detection(state) == "security_review"
    state.update(graph.security_review_node(state))
    assert state["final_plan"]["tool_args"]["earliest_time"] == plan["tool_args"]["earliest_time"]
    assert observed_evidence(state, plan, [{"asset": "meter-gateway", "time": 1062}]) == "security_evidence_review"
    state.update(graph.security_evidence_review_node(state))
    assert calls == ["security_reviewer", "security_reviewer"]
    assert state["investigation_analysis"]["status"] == "complete"


@pytest.mark.parametrize("verdict,status,expected", [
    ("operational", "decided", "operational"),
    ("security", "decided", "security"),
    ("uncertain", "uncertain", "security"),
    ("uncertain", "invalid", "security"),
    ("uncertain", "unavailable", "security"),
])
def test_ambiguous_question_uses_one_peer_and_persists_its_outcome(monkeypatch, verdict, status, expected):
    import security_relevance_peer

    fake_peer = Mock(return_value={"role": "security_relevance_peer", "model": "local-analyst",
        "status": status, "verdict": verdict, "reason": "fixture_" + status})
    monkeypatch.setattr(security_relevance_peer, "assess_security_relevance", fake_peer)
    plan = candidate()
    state = start("What happened on this host after midnight?", plan)
    state.update(graph._writer_post_routing(state, plan))
    assert state["review_profile"] == expected
    receipt = state["security_relevance"]
    assert receipt["peer"]["role"] == "security_relevance_peer"
    assert receipt["peer"]["status"] == status and receipt["peer"]["verdict"] == verdict
    assert (graph.route_after_regex_detection(state) == "security_review") == (expected == "security")
    after = observed_evidence(state, plan, [{"host": "lab-machine", "message": "service start"}])
    assert (after == "security_evidence_review") == (expected == "security")
    state.update(graph._writer_post_routing(state, plan))
    assert state["security_relevance"]["profile"] == expected
    fake_peer.assert_called_once()


@pytest.mark.parametrize("record,truncated,validated,escalates", [
    (process_record(encoded_command("Write-Output 1")), False, True, True),
    ({"message": "encoded command or security incident", "severity": "critical"}, False, True, False),
    (process_record(encoded_command("Write-Output 1")), True, True, False),
    (process_record(encoded_command("Write-Output 1")), False, False, False),
    (None, False, True, False),
])
def test_only_observed_supported_security_evidence_escalates_an_operational_search(record, truncated, validated, escalates):
    plan = candidate("operational_latency")
    state = start("Show me the underlying records from the host with the highest application latency.", plan)
    state.update(graph._writer_post_routing(state, plan))
    assert state["review_profile"] == "operational"
    route = observed_evidence(state, plan, [record] if record else [], truncated=truncated, validated=validated)
    assert (route == "security_evidence_review") == escalates
    assert (state["investigation_analysis"]["status"] == "pending") == escalates


@pytest.mark.parametrize("question,intent,profile", [
    ("What were the five most common Windows event IDs in the last hour, and how many times did each occur?",
     "event_frequency", "operational"),
    ("Which event IDs were most common in the last hour?", "event_frequency", "operational"),
    ("Which indexes are available?", "index_catalog", "metadata"),
])
def test_clear_rankings_and_catalogs_keep_their_review_profile(monkeypatch, question, intent, profile):
    plan = candidate(intent, "verified_event_frequency_compiler" if profile == "operational" else "domain_knowledge")
    if profile == "metadata":
        plan.update(selected_tool="splunk_get_metadata", tool_args={"type": "indexes"})
    for mode in ("observe", "prefer", "enforce"):
        monkeypatch.setenv("AGTSMITH_RUNTIME_ROUTING_MODE", mode)
        state = start(question, plan)
        state.update(graph._writer_post_routing(state, plan))
        assert state["review_profile"] == profile
        assert not state["security_relevance"].get("peer")
        assert graph.route_after_regex_detection(state) != "security_review"
