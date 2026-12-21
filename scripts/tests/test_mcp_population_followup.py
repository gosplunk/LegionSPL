"""Browser clients pass a reference; field, class and time authority stay on the server."""
import json
from unittest.mock import patch

import pytest
import mcp_population_followup as turns
from mcp_population_followup import TurnStore, resolve

Q3 = "Just the whole-meter readings for that same hour. What was the average, and how many readings went into it?"
Q4 = "How does that compare with the individual channels over the same hour?"
WINDOW = {"earliest_time": "1796095599", "latest_time": "1796099199"}


def response(*, selected=(), choices=("meter_reading", "channel_reading")):
    done = bool(selected)
    return {
        "outcome": {"success": done, "code": "complete" if done else "clarification"},
        "result": {
            "semantic_clarification": {"required": not done},
            "results_complete": done, "execution_status": "complete" if done else "not_executed",
            "requested_answer_complete": done, "executed_query_args": dict(WINDOW) if done else {},
            "spl_results_preview": [{"average": 61.8, "readings": 960}] if done else [],
            "execution_reproduction": {"status": "available" if done else "unavailable", "query_sha256": "a"*64},
            "scalar_average": {
                "status": "verified" if done else "blocked", "recovery": "" if done else "choose_population",
                "request": {"measure": "voltage", "source": "enphase", "population": "selected" if done else "unspecified"},
                "answer_query_sha256": "a"*64 if done else "",
                "dataset": {"index": "enphase", "sourcetype": "enphase:envoy:meter"},
                "field": "voltage", "earliest": WINDOW["earliest_time"], "latest": WINDOW["latest_time"],
                "population": {"field": "event_type", "choices": list(choices), "selected": list(selected)}
            }
        },
        "mode": {"effective_mode": "live"}, "pipeline": {"effective_pipeline": "assisted"},
    }


def test_store_does_not_leak_or_confuse_tabs_and_expires(monkeypatch):
    clock = [50]
    monkeypatch.setattr(turns.time, "monotonic", lambda: clock[0])
    store = TurnStore(capacity=2, ttl=10)
    ref = store.remember("alice-session", response())
    other_tab = store.remember("alice-session", response(selected=("channel_reading",)))
    assert ref != other_tab
    assert store.lookup("alice-session", ref).selected == ()
    assert store.lookup("alice-session", other_tab).selected == ("channel_reading",)
    assert store.lookup("bob-session", ref) is None
    assert store.lookup("", ref) is None
    assert store.lookup("alice-session", {"field": "pwn"}) is None
    store.remember("alice-session", response())
    assert store.lookup("alice-session", ref) is None
    clock[0] += 11
    assert store.lookup("alice-session", other_tab) is None


def test_only_current_native_choices_and_complete_answers_can_supply_context():
    store = TurnStore()
    for key, bad in [("earliest", "-1h"), ("latest", "now"), ("latest", "1")]:
        r = response()
        r["result"]["scalar_average"][key] = bad
        assert not store.remember("alice", r)
    r = response(selected=("meter_reading",))
    r["result"]["execution_reproduction"] = {"status": "unavailable"}
    assert not store.remember("alice", r)
    r = response(selected=("meter_reading", "channel_reading"))
    r["result"]["scalar_average"]["population"]["comparison"] = True
    r["result"]["spl_results_preview"] = [{"population": "meter_reading", "average": 61.8, "readings": 960}]
    assert not store.remember("alice", r)
    r = response(selected=("meter_reading",))
    r["result"]["requested_answer_complete"] = False
    assert not store.remember("alice", r)
    r = response(choices=("normal", "bad|pipe"))
    assert not store.remember("alice", r)


@pytest.mark.parametrize("label", ["meter_reading", "BLOCK.17", "Meter coarse", "A-B", "7"])
def test_exact_label_is_quoted_and_roundtrips_to_request(label):
    from scalar_average_request import average_shape
    turn = turns._population_turn(response(choices=(label, "other")))
    selected = resolve(label, turn)
    assert selected["request_time_bounds"] == WINDOW
    assert selected["clarification_context"]["scalar_population"]["selected"] == [label]
    assert json.dumps(label) in selected["effective_question"]
    shape = average_shape(selected["effective_question"])
    assert shape.get("source") == "enphase" and shape.get("population")


def test_detached_child_needs_new_source_and_time_but_unrelated_request_is_independent():
    for q in (Q3, Q4):
        assert resolve(q, None) == {"prompt": turns._MISSING}
    assert resolve("Show me Windows events.", None) is None
    turn = turns._population_turn(response())
    assert resolve("Show me Windows events.", turn) is None
    assert resolve("What was our average Enphase voltage in the last hour?", turn) is None
    assert resolve("Just the whole-meter readings excluding zeros for that same hour", turn).get("prompt")
    assert resolve("Compare that with the channels over the same hour", turn).get("prompt")


def test_normal_mcp_turn_handler_reuses_bounded_verified_parent_only(monkeypatch):
    import web_ui_server as web
    session = ["alice"]
    h = object.__new__(web.Handler)
    h._session_token_from_cookie = lambda: session[0]
    monkeypatch.setattr(turns, "TURNS", TurnStore())
    r = h._mcp_chat_followup_ref(response(), {})
    assert r["followup_ref"]
    with patch.object(web, "_run_mcp_chat_query", return_value={"result": {}}) as execute:
        def reply(message, ref, **extra):
            return h._run_mcp_chat_turn(message, {"previous_turn": ref, **extra}, "live", "assisted")
        reply(Q3, r["followup_ref"], field="wattage", earliest_time="1", selected=["bogus"])
        continuation = execute.call_args.kwargs["followup"]
        assert continuation["request_time_bounds"] == WINDOW
        scope = continuation["clarification_context"]["scalar_population"]
        assert scope["field"] == "voltage" and scope["selected"] == ["meter_reading"]
        answered = h._mcp_chat_followup_ref(response(selected=("meter_reading",)), {})
        reply(Q4, answered["followup_ref"])
        continuation = execute.call_args.kwargs["followup"]
        assert continuation["request_time_bounds"] == WINDOW
        assert continuation["clarification_context"]["scalar_population"]["selected"] == ["meter_reading", "channel_reading"]
        assert continuation["clarification_context"]["scalar_population"]["comparison"] is True
        count = execute.call_count
        parent = h._mcp_chat_followup_ref(response(), {})["followup_ref"]
        repeat = reply("Just the purple readings over the same hour", parent)
        assert repeat["_parent_ref"] == parent and execute.call_count == count
        session[0] = "bob"
        denied = reply(Q4, answered["followup_ref"])
        assert denied["result"]["execution_status"] == "not_executed"
        assert not denied["result"]["semantic_clarification"]["required"] and execute.call_count == count


def test_pending_choices_use_verified_classes_and_retain_the_exact_original_hour(monkeypatch):
    import web_ui_server as web

    handler = object.__new__(web.Handler)
    handler._session_token_from_cookie = lambda: "alice"
    monkeypatch.setattr(turns, "TURNS", TurnStore())
    sent = handler._mcp_chat_followup_ref(response(choices=("channel_reading", "meter_reading")), {})
    assert sent["clarification_prompt"] == "Which readings should I average?"
    assert sent["clarification_choices"] == [
        {"id": "choice_0", "label": "Individual channel readings"},
        {"id": "choice_1", "label": "Whole-meter readings"},
        {"id": "all", "label": "All readings together"},
    ]
    with patch.object(web, "_run_mcp_chat_query", return_value={}) as execute:
        for choice, wanted in zip(sent["clarification_choices"], [
            ["channel_reading"], ["meter_reading"], ["channel_reading", "meter_reading"],
        ]):
            parent = handler._mcp_chat_followup_ref(response(choices=("channel_reading", "meter_reading")), {})["followup_ref"]
            proof_turn = turns.TURNS.lookup("alice", parent)
            handler._run_mcp_chat_turn(choice["label"], {
                "previous_turn": parent, "clarification_choice": choice["id"],
                "earliest_time": "1", "selected": ["forged"],
            }, "live", "assisted")
            forwarded = execute.call_args.kwargs["followup"]
            assert forwarded["request_time_bounds"] == WINDOW
            proof = forwarded["clarification_context"]["scalar_population"]
            assert proof["selected"] == wanted and proof["comparison"] is False
            assert proof["dataset"] == {"index": "enphase", "sourcetype": "enphase:envoy:meter"}
            assert proof["field"] == "voltage" and proof["dimension"] == "event_type"
            assert resolve(choice["label"], proof_turn) == forwarded


def test_options_are_scoped_by_session_status_and_exact_discovered_value(monkeypatch):
    import web_ui_server as web

    clock = [50]
    monkeypatch.setattr(turns.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(turns, "TURNS", TurnStore(ttl=10))
    session = ["alice"]
    handler = object.__new__(web.Handler)
    handler._session_token_from_cookie = lambda: session[0]
    # These values would collide if typed, title-cased or treated as 'all'.
    values = ("zone_A", "Zone A", "all")
    sent = handler._mcp_chat_followup_ref(response(choices=values), {})
    buttons = sent["clarification_choices"]
    assert len({b["label"] for b in buttons}) == 4
    ref = sent["followup_ref"]

    def reply(ident, mode="live", pipeline="assisted"):
        return handler._run_mcp_chat_turn("All readings together", {
            "clarification_choice": ident, "previous_turn": ref,
        }, mode, pipeline)

    with patch.object(web, "_run_mcp_chat_query", return_value={}) as execute:
        for ident, raw in zip(("choice_0", "choice_1", "choice_2"), values):
            ref = handler._mcp_chat_followup_ref(response(choices=values), {})["followup_ref"]
            reply(ident)
            forwarded = execute.call_args.kwargs["followup"]
            assert forwarded["clarification_context"]["scalar_population"]["selected"] == [raw]
            assert json.dumps(raw) in forwarded["effective_question"]
        count = execute.call_count
        ref = sent["followup_ref"]
        bad = reply("choice_99")
        assert bad["_parent_ref"] == ref
        retry = web._build_mcp_chat_response("No such choice", bad)
        retry = handler._mcp_chat_followup_ref(retry, bad)
        assert retry["clarification_choices"] == buttons and retry["followup_ref"] != ref
        ref = retry["followup_ref"]
        assert retry["clarification_prompt"] == bad["result"]["semantic_clarification"]["prompt"]
        for mode, pipeline in [("demo", "assisted"), ("live", "deterministic")]:
            assert reply("choice_0", mode, pipeline)["result"]["execution_status"] == "not_executed"
        session[0] = "bob"
        assert not reply("choice_0")["result"]["semantic_clarification"]["required"]
        session[0] = "alice"
        clock[0] += 11
        expired = reply("all")
        assert "again" in expired["result"]["summary"] and not expired["result"]["semantic_clarification"]["required"]
        assert execute.call_count == count
    settled = handler._mcp_chat_followup_ref(response(selected=("meter_reading",)), {})
    assert "followup_ref" in settled and "clarification_choices" not in settled
    blocked = response()
    blocked["result"]["scalar_average"]["recovery"] = "review_field_definition"
    assert "clarification_choices" not in handler._mcp_chat_followup_ref(blocked, {})

    for code in ("blocked", "error", "unauthorized"):
        hard = response()
        hard["outcome"]["code"] = code
        assert "followup_ref" not in handler._mcp_chat_followup_ref(hard, {})
    hard = response()
    hard["result"]["semantic_clarification"]["required"] = False
    assert "clarification_choices" not in handler._mcp_chat_followup_ref(hard, {})


def test_family_reply_carries_server_owned_membership_and_window():
    r = response(choices=("aggregate sample", "single sample"))
    proof = r["result"]["scalar_average"]
    for key in ("dataset", "field"):
        proof.pop(key)
    proof["population"].pop("field")
    proof["family"] = {"binding_sha256": "b"*64, "unit": "percent",
                       "members": [{"index": "opaque", "sourcetype": s} for s in ["a","b"]]}
    turn = turns._population_turn(r)
    assert turn and turn.pending
    for followup in [turns.resolve_choice("choice_0", turn), resolve("just the aggregate sample", turn)]:
        assert followup["request_time_bounds"] == WINDOW
        ctx = followup["clarification_context"]["scalar_population"]
        assert ctx == {"source": "enphase", "measure": "voltage", "family_binding_sha256": "b"*64,
                       "selected": ["aggregate sample"], "comparison": False}
    proof["family"]["selected_unit"] = "percent"
    assert turns.resolve_choice("all", turns._population_turn(r))["clarification_context"]["scalar_family_unit"] == "percent"
    proof["family"]["binding_sha256"] = ""
    assert turns._population_turn(r) is None


def test_unit_choice_refines_the_family_without_reparsing_it_as_a_measure():
    from clarification_composer import resume_clarification
    q = 'What was the average pressure reported by our gauges in the last hour?'
    spec = {"original_question": q, "identity_verification": "request", "request_time_bounds": WINDOW,
            "prompt": "Which unit should I use for the average?", "scalar_family_unit_choice": True,
            "choices": [{"id":"u1", "label":"bar"}, {"id":"u2", "label":"psi"}]}
    for msg, choice in [('just the psi', None), ('', 'u2')]:
        turn = resume_clarification(spec, q, msg, choice)
        assert turn['effective_question'] == q
        assert turn['request_time_bounds'] == WINDOW
        assert turn['clarification_context']['scalar_family_unit'] == 'psi'
    assert resume_clarification(spec, q, 'both') == {"prompt": spec["prompt"]}


def test_pending_unit_question_stops_before_field_verification():
    import time
    from langgraph_multi_model_soc import _request_clarification, route_environment_interpretation
    from scalar_average_binding import public_receipt

    pending = _request_clarification({}, "clarification_required:scalar_family_unit",
                                     "Which unit should I use for the average?", time.monotonic())
    assert public_receipt(pending) == {}
    assert route_environment_interpretation(pending) == "summarize"
    assert route_environment_interpretation({}) == "field_bind"


def test_one_reading_choice_preserves_both_dated_windows_and_output_request():
    from question_intelligence import infer_time_window_details
    import web_ui_server as web

    question = ("How did our average Pump pressure on Dec 2 compare from 10 to 11 am versus 1 to 2 pm Eastern? "
                "Show me the average for each hour and how much it changed.")
    view = response()
    view.update(question=question)
    proof = view["result"]["scalar_average"]
    proof.update(request_question=question, earliest="1796223600", latest="1796238000")
    proof["request"].update(source="pump", measure="pressure", temporal="comparison", timezone="America/New_York")
    handler = object.__new__(web.Handler)
    handler._session_token_from_cookie = lambda: "user"
    with patch.object(turns, "TURNS", TurnStore()), patch.object(web, "_run_mcp_chat_query", return_value={"result": {}}) as run:
        ref = handler._mcp_chat_followup_ref(view, {})["followup_ref"]
        handler._run_mcp_chat_turn("Individual channel readings", {"previous_turn": ref, "clarification_choice": "choice_1"},
                                   "live", "assisted")
    resumed = run.call_args.kwargs["followup"]
    assert resumed["clarification_context"]["scalar_population"]["selected"] == ["channel_reading"]
    assert resumed["request_time_bounds"] == {"earliest_time": "1796223600", "latest_time": "1796238000"}
    text = resumed["effective_question"]
    assert "average Pump pressure" in text and "how much it changed" in text
    assert 'Use "channel_reading" readings.' in text
    assert infer_time_window_details(text).windows == (
        ("2026-12-02T15:00:00Z", "2026-12-02T16:00:00Z"),
        ("2026-12-02T18:00:00Z", "2026-12-02T19:00:00Z"))
