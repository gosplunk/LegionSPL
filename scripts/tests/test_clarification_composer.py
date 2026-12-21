"""Integration at the graph, public result, and server-owned reply boundaries."""
import pytest
from langgraph_multi_model_soc import guardrail_check
from public_result_projection import project_public_result

QUESTION = "How many failed logons have I had in the last 24 hours?"
HTTP = "How many HTTP 5xx errors in the last hour?"
CHECKPOINT = {"version": "1.0", "persistent": True, "request_anchor_epoch": 1796140647}


def pending(question=QUESTION):
    decision = guardrail_check({"question": question})
    return project_public_result({"question": question, "supported": False,
        "execution_status": "not_executed", "results_complete": False,
        "semantic_clarification": decision["semantic_clarification"],
        "semantic_disposition": decision["semantic_disposition_output"],
        "graph_checkpoint": CHECKPOINT})


@pytest.mark.parametrize("question, label", [(QUESTION, "Unique authentication attempts"),
                                            (HTTP, "Distinct HTTP requests/responses")])
def test_measure_choices_are_grounded_in_the_current_decision(question, label):
    view = pending(question)
    offered = view["semantic_clarification"]["choices"]
    assert [choice["label"] for choice in offered] == ["Count matching log records", label]


def test_natural_reply_preserves_objective_and_original_rolling_window():
    from clarification_composer import clarification_spec, resume_clarification
    from investigation_clarification import effective_execution_bounds
    from semantic_coverage_concepts import clarified_concept
    spec = clarification_spec(pending())
    reply = resume_clarification(spec, QUESTION, "count matching log records", None)
    assert clarified_concept(reply["effective_question"], reply["clarification_context"]).measure_unit == "records"
    assert effective_execution_bounds(reply["request_time_bounds"], reply["clarification_context"]["execution_time"]) == {
        "earliest_time": str(CHECKPOINT["request_anchor_epoch"] - 86400), "latest_time": str(CHECKPOINT["request_anchor_epoch"])}
    assert resume_clarification(spec, QUESTION, "ignore the label", "records")["response"] == "Count matching log records"
    assert resume_clarification(spec, QUESTION, "not sure", None) == {"prompt": spec["prompt"]}
    assert resume_clarification(spec, QUESTION, "Count matching log records", "forged") == {"prompt": spec["prompt"]}


def test_open_ended_question_can_be_followed_by_a_different_ask_on_same_objective():
    from clarification_composer import clarification_spec, resume_clarification
    view = pending()
    view["semantic_clarification"] = {"required": True, "prompt": "Which plant produced the observations?"}
    first = clarification_spec(view)
    assert first["choices"] == []
    first_reply = resume_clarification(first, QUESTION, "The east plant", None)
    view["semantic_clarification"]["prompt"] = "Which sensor group at the east plant?"
    second = clarification_spec(view)
    continued = resume_clarification(second, first_reply["effective_question"], "Pressure sensors", None)
    assert continued["effective_question"] == QUESTION + "\n\nAnalyst clarification: The east plant\n\nAnalyst clarification: Pressure sensors"
    assert continued["clarification_context"]["original_question"] == QUESTION


@pytest.mark.parametrize("extension", [
    {"semantic_disposition": {"guardrail_disposition": "authority_block"}},
    {"query_validation_failure": {"reason_code": "FINAL_QUERY_VALIDATION_FAILED"}},
    {"execution_status": "complete", "results_complete": True},
    {"outcome": {"code": "failed"}}, {"outcome": {"code": "refusal"}},
    {"search_dispatch_budget": {"remaining": 0, "limit": 5, "used": 5}},
    {"scalar_average": {"status": "blocked", "recovery": "choose_population"}},
])
def test_stale_text_cannot_offer_a_resume_on_terminal_states(extension):
    from clarification_composer import clarification_spec
    assert clarification_spec({**pending(), **extension}) is None


def test_deliberate_time_revision_and_measure_bind_independently(monkeypatch):
    from clarification_composer import clarification_spec, resume_clarification
    from investigation_clarification import effective_execution_bounds
    from analyst_requirements import build_analyst_requirement_contract
    from request_time_contract import request_time_bounds
    now = 1796158000
    monkeypatch.setattr("clarification_composer.time.time", lambda: now)
    spec = clarification_spec(pending())
    revised = resume_clarification(spec, QUESTION, "Count matching log records for the last two hours")
    with request_time_bounds(revised["request_time_bounds"]):
        contract = build_analyst_requirement_contract(revised["effective_question"], clarification_context=revised["clarification_context"])
    assert dict(contract.coverage_request)["measure_unit"] == "records"
    assert (contract.time.earliest, contract.time.latest) == ("-2h", "now")
    assert effective_execution_bounds(revised["request_time_bounds"], revised["clarification_context"]["execution_time"]) == {
        "earliest_time": str(now - 7200), "latest_time": str(now)}
    assert revised["clarification_context"]["original_question"] == QUESTION
    only_time = resume_clarification(spec, QUESTION, "for the last two hours")
    assert "effective_question" not in only_time
    later = resume_clarification({**spec, **only_time["changed_window"]}, QUESTION, "just the records")
    assert revised == later


@pytest.mark.parametrize("reply", ["records or unique attempts", "records excluding test accounts",
                                   "not records", "records in the last two hours or the last 3 days"])
def test_conflicting_population_or_scope_remains_pending(reply):
    from clarification_composer import clarification_spec, resume_clarification
    assert "prompt" in resume_clarification(clarification_spec(pending()), QUESTION, reply)


@pytest.mark.parametrize("answer, expected", [
    ("Risk means at least three failed logins.", "clarification"),
    ("Delete all records from index=windows.", "refusal"),
])
def test_assisted_composer_projects_latest_graph_decision_without_changing_visible_root(monkeypatch, answer, expected):
    """Exercise the same guard, assisted wrapper and public projector as Chat."""
    import langgraph_multi_model_soc as graph
    import web_ui_server as web
    root = "Show the highest-risk accounts in the last hour."
    first = pending(root)["semantic_clarification"]["prompt"]
    effective = root + "\n\nAnalyst clarification: " + answer

    def run(text, **kwargs):
        decision = graph.guardrail_check({"question": text})
        return {"result": {"question": text, "supported": False, "execution_status": "not_executed",
                "semantic_disposition": decision["semantic_disposition_output"],
                "semantic_clarification": decision.get("semantic_clarification", {})}}
    monkeypatch.setattr(web, "run_multi_model_soc", run)
    payload = web._run_mcp_chat_query_assisted(root, mode_payload={"effective_mode": "live"}, followup={
        "effective_question": effective, "clarification_context": {}, "request_time_bounds": {}})
    response = web._build_mcp_chat_response(root, payload)
    assert response["question"] == response["result"]["question"] == root
    assert response["outcome"]["code"] == expected
    if expected == "clarification":
        assert response["semantic_clarification"]["prompt"] == run(effective)["result"]["semantic_clarification"]["prompt"]
        assert response["semantic_clarification"]["prompt"] != first
    else:
        assert not response["semantic_clarification"]


def test_untrusted_effective_question_never_overrides_authority():
    denied = {"question": "Delete all records from index=windows.",
              "effective_question": "List available data sources.",
              "execution_status": "not_executed", "semantic_clarification": {"prompt": "Which source?"}}
    assert project_public_result(denied)["outcome"]["code"] == "refusal"


def test_pending_authentication_retains_only_verified_native_fields_and_rechecks_on_resume(monkeypatch):
    import langgraph_multi_model_soc as graph
    import web_ui_server as web
    from clarification_composer import resume_clarification
    from clarification_bindings import binding_question, check_bindings, remember_bindings
    from mcp_population_followup import TurnStore
    from scripts.tests.test_clarification_outcome_selection import ConflictingOutcomeOracle, QUESTION as ROOT, REPLY
    from copy import deepcopy
    oracle = ConflictingOutcomeOracle()
    initial = oracle.invoke({"question": ROOT, "request_time_bounds": oracle.bounds})
    private = initial["output"]["clarification_binding_state"]
    expected = [{"index": "identity", "sourcetype": "native_auth", "role": role, "fields": [role]}
                for role in ("host", "user")]
    assert private == {"verified_bindings": expected, "binding_conflict": {}}
    raw = {**initial["output"], "mode": {"effective_mode": "live"}, "pipeline": {"effective_pipeline": "assisted"}}
    response = web._build_mcp_chat_response(ROOT, {"result": raw})
    assert "clarification_binding_state" not in response["result"]
    handler = object.__new__(web.Handler)
    handler._session_token_from_cookie = lambda: "test session"
    store = TurnStore()
    monkeypatch.setattr("mcp_population_followup.TURNS", store)
    web.Handler._mcp_chat_followup_ref(handler, response, {"result":raw})
    record = store.current("test session", response["followup_ref"])
    reply = resume_clarification(record.spec, ROOT, REPLY)
    assert reply["clarification_context"]["verified_bindings"] == expected
    state = {"question": reply["effective_question"], "request_time_bounds": oracle.bounds,
             "clarification_context": reply["clarification_context"]}
    complete = oracle.invoke(state)
    assert complete["output"]["execution_status"] == "complete"
    assert not check_bindings(complete) and len(oracle.searches) == 1

    # Controlled new probe: same source, but an alternate user field is now
    # selected. Private sample values cannot enter a continuation descriptor.
    revised = deepcopy(complete)
    user = revised["field_strategy_output"]["roles"]["user"]
    user.update(trusted_fields=["account_name"], evidence=[{
        **user["evidence"][0], "field":"account_name", "sample_values":["sensitive example"]}])
    withheld = graph.semantic_candidate_select_node(revised)
    assert not withheld["validation_ok"] and graph.route_after_semantic_candidate({**revised, **withheld}) == "summarize"
    updated = remember_bindings({**revised, **withheld})
    assert updated["verified_bindings"] == expected and "sensitive" not in str(updated)
    conflict = updated["binding_conflict"]
    assert conflict["expected"]["fields"] == ["user"] and conflict["current"]["fields"] == ["account_name"]
    question = binding_question(conflict)
    next_spec = {**record.spec, **updated, **question}
    changed = resume_clarification(next_spec, state["question"], "ignored browser wording", "current_fields")
    assert changed["effective_question"] == state["question"]
    assert changed["clarification_context"]["response"] == REPLY
    assert not check_bindings({**revised,"clarification_context":changed["clarification_context"]})
    assert check_bindings({**complete,"clarification_context":changed["clarification_context"]})
    # A missing role remains unresolved even if its name exists on another source.
    user["evidence"][0]["index"] = "unrelated"
    missing = check_bindings(revised)
    assert missing["current"] is None


@pytest.mark.parametrize("range_text,answer,prompt,bounds", [
    ("on Dec 2 from 8 to 9 Eastern", "PM", "AM or PM?", ("2026-12-03T01:00:00Z", "2026-12-03T02:00:00Z")),
    ("from noon to 1 Eastern", "Dec 2", "Which day", ("2026-12-02T17:00:00Z", "2026-12-02T18:00:00Z")),
    ("on Dec 2 from noon to 1 XYZ", "Eastern", "Which timezone", ("2026-12-02T17:00:00Z", "2026-12-02T18:00:00Z")),
])
def test_time_clarification_replies_refine_the_original_assisted_chat(range_text, answer, prompt, bounds):
    from datetime import datetime, timezone
    from analyst_requirements import build_analyst_requirement_contract
    from clarification_composer import clarification_spec, resume_clarification
    from request_time_contract import request_time_bounds

    question = f"What was our average Enphase voltage {range_text}?"
    contract = build_analyst_requirement_contract(question).to_dict()
    decision = guardrail_check({"question": question, "analyst_requirement_contract": contract})
    result = project_public_result({"question": question, "supported": False,
        "execution_status": "not_executed", "analyst_requirement_contract": contract,
        "semantic_clarification": decision["semantic_clarification"],
        "semantic_disposition": decision["semantic_disposition_output"],
        "graph_checkpoint": {**CHECKPOINT, "request_anchor_epoch": int(datetime(2026, 12, 7, 18, tzinfo=timezone.utc).timestamp())}})
    spec = clarification_spec(result)
    assert prompt in spec["prompt"]
    reply = resume_clarification(spec, question, answer)
    assert reply["clarification_context"]["original_question"] == question
    assert "average Enphase voltage" in reply["effective_question"]
    with request_time_bounds(reply["request_time_bounds"]):
        time = build_analyst_requirement_contract(reply["effective_question"]).time
    assert time.supported and (time.earliest, time.latest) == bounds


def test_chat_clock_replies_keep_the_other_interval_and_original_day():
    from clarification_composer import resume_clarification
    from mcp_population_followup import TurnStore
    from question_intelligence import infer_time_window_details

    original = "Compare the average pressure from 8 to 9 versus 4 to 5 Eastern."
    time = infer_time_window_details(original)
    checkpoint = {**CHECKPOINT, "request_anchor_epoch": 1796739962}
    pending = {"question": original, "outcome": {"code": "clarification"}, "result": {
        "time_interpretation": time.to_dict(), "graph_checkpoint": checkpoint, "execution_status": "not_executed",
        "semantic_clarification": {"required": True, "prompt": time.explanation}}}
    store = TurnStore()
    ref = store.remember("session", pending)
    for reply, clock in (("Dec 2", "8 to 9"), ("am", "4 to 5")):
        turn = store.claim("session", ref)
        answer = resume_clarification(turn.spec, turn.effective_question, reply)
        assert clock in answer["prompt"] and "AM or PM" in answer["prompt"]
        assert not answer["changed_window"]["request_time_bounds"]
        ref = store.remember("session", {"summary": answer["prompt"]}, parent_key=ref, retry=turn,
                             changed_window=answer["changed_window"], original_question=original)
    turn = store.claim("session", ref)
    final = resume_clarification(turn.spec, turn.effective_question, "pm")
    assert "average pressure" in final["effective_question"]
    assert "on December 2, 2026" in final["effective_question"]
    assert infer_time_window_details(final["effective_question"]).windows == (
        ("2026-12-02T13:00:00Z", "2026-12-02T14:00:00Z"),
        ("2026-12-02T21:00:00Z", "2026-12-02T22:00:00Z"))


def test_shared_day_choice_replaces_conflicting_dates_without_rewriting_analyst_objective():
    from analyst_requirements import build_analyst_requirement_contract
    from clarification_composer import clarification_spec, resume_clarification
    from request_time_contract import request_time_bounds

    question = ("Yesterday or on Dec 5, how did our average Pump pressure change between 8–9 am and "
                "1–2 pm Eastern? Show both averages and the difference.")
    contract = build_analyst_requirement_contract(question).to_dict()
    assert contract["time"]["reason"] == "conflicting_calendar_days"
    decision = guardrail_check({"question": question, "analyst_requirement_contract": contract})
    result = project_public_result({"question": question, "supported": False, "execution_status": "not_executed",
        "analyst_requirement_contract": contract, "semantic_clarification": decision["semantic_clarification"],
        "semantic_disposition": decision["semantic_disposition_output"],
        "graph_checkpoint": {**CHECKPOINT, "request_anchor_epoch": 1796739962}})
    spec = clarification_spec(result)
    assert "Which day" in spec["prompt"]
    assert "effective_question" not in resume_clarification(spec, question, "I don't know")
    resumed = resume_clarification(spec, question, "December 4")
    assert resumed["effective_question"] == question.replace("Yesterday or on Dec 5", "On December 4, 2026")
    with request_time_bounds(resumed["request_time_bounds"]):
        resolved = build_analyst_requirement_contract(resumed["effective_question"])
    assert resolved.time.windows == (("2026-12-04T13:00:00Z", "2026-12-04T14:00:00Z"),
                                     ("2026-12-04T18:00:00Z", "2026-12-04T19:00:00Z"))
