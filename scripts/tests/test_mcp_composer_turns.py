"""Controller-boundary tests with a controlled graph and actual chat packaging."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock

import pytest

import mcp_population_followup as turns
import web_ui_server as web
from test_mcp_population_followup import WINDOW, response


QUESTION = "What was our average Enphase voltage in the last hour?"


@pytest.fixture
def chat(monkeypatch):
    handler = object.__new__(web.Handler)
    handler._session_token_from_cookie = lambda: "analyst A"
    monkeypatch.setattr(turns, "TURNS", turns.TurnStore())
    return handler


def ask(handler, *, choice="choice_0", text="Whole-meter readings", parent):
    return handler._run_mcp_chat_turn(text, {
        "previous_turn": parent, "clarification_choice": choice,
    }, "live", "assisted")


def pending(handler):
    start = response()
    start.update(question=QUESTION, request_id="req_initial")
    return handler._mcp_chat_followup_ref(start, {})["followup_ref"]


def test_pending_answer_can_only_dispatch_once_across_concurrent_requests(chat, monkeypatch):
    parent = pending(chat)
    called, release = Event(), Event()

    def run(*args, **kwargs):
        called.set()
        assert release.wait(2)
        return {"result": {}}

    execute = Mock(side_effect=run)
    monkeypatch.setattr(web, "_run_mcp_chat_query", execute)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(ask, chat, parent=parent)
        assert called.wait(2)
        try:
            duplicate = ask(chat, parent=parent, choice="choice_1")
            assert duplicate["result"]["execution_status"] == "not_executed"
        finally:
            release.set()
        first.result()
    assert execute.call_count == 1


def test_typed_reply_for_expired_foreign_or_abandoned_turn_never_becomes_new_search(chat, monkeypatch):
    parent = pending(chat)
    execute = Mock(return_value={"result": {}})
    monkeypatch.setattr(web, "_run_mcp_chat_query", execute)
    for session in ("analyst B", "analyst A"):
        chat._session_token_from_cookie = lambda: session
        if session == "analyst A":
            turns.TURNS.forget(session, parent)
        denied = chat._run_mcp_chat_turn("just the whole meter", {"previous_turn": parent}, "live", "assisted")
        assert denied["result"]["execution_status"] == "not_executed"
        assert not denied["result"]["semantic_clarification"]["required"]
    execute.assert_not_called()


def test_ambiguous_answer_stays_pending_and_keeps_history(chat, monkeypatch):
    execute = Mock(return_value={"result": {}})
    monkeypatch.setattr(web, "_run_mcp_chat_query", execute)
    parent = pending(chat)
    reply = "I don't know which one"
    raw = chat._run_mcp_chat_turn(reply, {"previous_turn": parent}, "live", "assisted")
    execute.assert_not_called()
    card = web._build_mcp_chat_response(QUESTION, raw)
    card["request_id"] = "req_retry"
    chat._mcp_chat_followup_ref(card, raw)
    assert card["followup_ref"] != parent
    assert card["clarification_prompt"].endswith("?")
    item, = card["clarification_history"]
    assert item["reply"] == reply and item["request_id"] == "req_initial"
    assert item["answer_request_id"] == "req_retry"
    ask(chat, parent=card["followup_ref"])
    assert execute.call_args.kwargs["followup"]["request_time_bounds"] == WINDOW


def test_clear_while_reply_runs_cannot_publish_a_new_capability(chat, monkeypatch):
    parent = pending(chat)
    monkeypatch.setattr(web, "_run_mcp_chat_query", lambda *a, **kw: {"result": {}})
    raw = ask(chat, parent=parent)
    turns.TURNS.forget("analyst A", parent)
    new_question = response()
    card = chat._mcp_chat_followup_ref(new_question, raw)
    assert "followup_ref" not in card


def test_scalar_reply_can_change_the_hour_without_losing_the_verified_population(chat, monkeypatch):
    parent = pending(chat)
    monkeypatch.setattr(turns.time, "time", lambda: 1796099999)
    execute = Mock(return_value={"result": {}})
    monkeypatch.setattr(web, "_run_mcp_chat_query", execute)
    chat._run_mcp_chat_turn("just the whole meter for the last two hours",
                            {"previous_turn": parent, "earliest_time": "1"}, "live", "assisted")
    answer = execute.call_args.kwargs["followup"]
    assert answer["request_time_bounds"] == {"earliest_time": "1796092799", "latest_time": "1796099999"}
    verified = answer["clarification_context"]["scalar_population"]
    assert verified["field"] == "voltage" and verified["selected"] == ["meter_reading"]


def test_open_question_then_choice_go_through_the_json_chat_entry(chat, monkeypatch):
    """Fixture graph asks two distinct questions; actual HTTP handler packages both."""
    from investigation_clarification import effective_execution_bounds

    original = "Review the incidents in the last hour."
    messages = [
        (original, "Which incident source should I investigate?", "graph_root"),
        ("The pump room monitor.", "Which dimension should I group by?", "graph_second"),
        ("Subsystem", "", "graph_answer"),
    ]
    sent = []
    chat._json = lambda status, result: sent.append(result)
    chat.headers = {}
    calls = []

    def graph(question, **kwargs):
        i = len(calls)
        calls.append((question, kwargs))
        _, prompt, graph_id = messages[i]
        result = {"question": question, "effective_question": (kwargs.get("followup") or {}).get("effective_question", question),
                  "mode": {"effective_mode": "live"}, "pipeline": {"effective_pipeline": "assisted"},
                  "investigation_id": graph_id, "execution_status": "not_executed", "supported": False,
                  "graph_checkpoint": {"persistent": True, "version": "1.0", "request_anchor_epoch": 1796099199},
                  "time_interpretation": {"supported": True, "earliest": "-1h", "latest": "now"}}
        if prompt:
            result["semantic_clarification"] = {"required": True, "prompt": prompt}
            if i == 1:
                result["semantic_clarification"]["choices"] = [{"id": "subsystem", "label": "Subsystem"},
                                                                {"id": "device", "label": "Device"}]
        return {"result": result}

    monkeypatch.setattr(web, "_run_mcp_chat_query", graph)
    for i, (message, prompt, _) in enumerate(messages):
        data = {"message": message, "mode": "live", "pipeline": "assisted"}
        if i:
            data["previous_turn"] = sent[-1]["followup_ref"]
        if i == 2:
            data["clarification_choice"] = "subsystem"
        chat._read_json_body = lambda **kw: data
        chat._api_mcp_chat()
        assert sent[-1].get("clarification_prompt", "") == prompt
    assert sent[0]["clarification_choices"] == []
    assert sent[1]["clarification_choices"][0]["label"] == "Subsystem"
    last = sent[-1]
    assert last["original_question"] == original and last["original_request_id"] == sent[0]["request_id"]
    assert last["original_investigation_id"] == "graph_root"
    first, second = last["clarification_history"]
    assert (first["request_id"], first["answer_request_id"]) == (sent[0]["request_id"], sent[1]["request_id"])
    assert (second["investigation_id"], second["answer_investigation_id"]) == ("graph_second", "graph_answer")
    assert first["resolved"] and second["resolved"] and "followup_ref" not in last
    forwarded = calls[2][1]["followup"]
    assert messages[1][0] in forwarded["effective_question"] and messages[2][0] in forwarded["effective_question"]
    assert effective_execution_bounds(forwarded["request_time_bounds"], forwarded["clarification_context"]["execution_time"]) == WINDOW


def test_changed_window_survives_a_second_clarification(chat, monkeypatch):
    primary = pending(chat)
    monkeypatch.setattr(turns.time, "time", lambda: 1796099999)
    execute = Mock(return_value={"result": {}})
    monkeypatch.setattr(web, "_run_mcp_chat_query", execute)
    raw = chat._run_mcp_chat_turn("for the last two hours", {"previous_turn": primary}, "live", "assisted")
    execute.assert_not_called()
    result = web._build_mcp_chat_response(QUESTION, raw)
    chat._mcp_chat_followup_ref(result, raw)
    assert "two hours" in result["clarification_prompt"]
    monkeypatch.setattr(turns.time, "time", lambda: 1796101111)
    ask(chat, parent=result["followup_ref"])
    assert execute.call_args.kwargs["followup"]["request_time_bounds"] == {
        "earliest_time": "1796092799", "latest_time": "1796099999"}


def test_long_reply_is_measured_together_with_its_objective(chat, monkeypatch):
    start = response()
    start.update(question="a" * (web.MAX_ANALYST_QUESTION_CHARS - 20), request_id="req_long_objective")
    start["result"].pop("scalar_average")
    start["result"].update(question=start["question"], request_time_bounds=WINDOW,
                           semantic_clarification={"required": True, "prompt": "Which field?"})
    parent = chat._mcp_chat_followup_ref(start, {})["followup_ref"]
    execute = Mock()
    monkeypatch.setattr(web, "_run_mcp_chat_query", execute)
    result = chat._run_mcp_chat_turn("Use the verified measurement field, please.", {"previous_turn": parent},
                                     "live", "assisted")
    assert "shorten" in result["result"]["summary"]
    execute.assert_not_called()


def test_changed_generic_window_survives_the_next_choice(chat, monkeypatch):
    original = "Review the incidents in the last hour."
    start = response()
    start.update(question=original, request_id="req_incidents")
    start["result"].pop("scalar_average")
    start["result"].update(question=original, investigation_id="investigation_incidents",
        graph_checkpoint={"persistent": True, "version": "1.0", "request_anchor_epoch": 1796099199},
        time_interpretation={"supported": True, "earliest": "-1h", "latest": "now"},
        semantic_clarification={"required": True, "prompt": "Which dimension?",
                                "choices": [{"id": "facility", "label": "Facility"}]})
    parent = chat._mcp_chat_followup_ref(start, {})["followup_ref"]
    monkeypatch.setattr(turns.time, "time", lambda: 1796099999)
    execute = Mock(return_value={"result": {}})
    monkeypatch.setattr(web, "_run_mcp_chat_query", execute)
    raw = chat._run_mcp_chat_turn("for the last two hours", {"previous_turn": parent}, "live", "assisted")
    execute.assert_not_called()
    card = web._build_mcp_chat_response(original, raw)
    chat._mcp_chat_followup_ref(card, raw)
    monkeypatch.setattr(turns.time, "time", lambda: 1796101111)
    ask(chat, parent=card["followup_ref"], choice="facility", text="Facility")
    answer = execute.call_args.kwargs["followup"]
    assert "for the last two hours" in answer["effective_question"]
    assert answer["clarification_context"]["original_question"] == original
    assert answer["clarification_context"]["execution_time"]["request_anchor_epoch"] == 1796099999


def test_assisted_chat_uses_authenticated_principal_for_fresh_graphs(chat, monkeypatch):
    from investigation_checkpoint import _REQUEST
    principal = {"username": "first"}
    monkeypatch.setattr(chat, "_authenticated_user", lambda: principal)
    def observed(*args, **kwargs):
        scope = _REQUEST.get()
        return scope["authorization_context"], scope["key"]
    monkeypatch.setattr(web, "_run_mcp_chat_query", observed)
    a = chat._run_mcp_chat_turn(QUESTION, {"username": "other"}, "live", "assisted")
    b = chat._run_mcp_chat_turn(QUESTION, {}, "live", "assisted")
    principal["username"] = "other"
    c = chat._run_mcp_chat_turn(QUESTION, {}, "live", "assisted")
    assert a[0] == b[0] != c[0]
    assert len({a[1], b[1], c[1]}) == 3

def test_structured_initial_bounds_reach_the_assisted_graph(chat, monkeypatch):
    monkeypatch.setattr(chat, "_authenticated_user", lambda: {"username": "analyst"})
    monkeypatch.setattr(web, "_require_grounded_environment_if_configured", lambda: None)
    graph = Mock(return_value={"result": {}})
    monkeypatch.setattr(web, "run_multi_model_soc", graph)
    chat._run_mcp_chat_turn("What was our average meter voltage?",
                            {"time_range": {"earliest": "1796083200", "latest": "1796169600"}},
                            "live", "assisted")
    assert graph.call_args.kwargs["request_time_bounds"] == {
        "earliest_time": "1796083200", "latest_time": "1796169600"}
