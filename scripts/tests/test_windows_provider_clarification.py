from copy import deepcopy
from unittest.mock import patch

import pytest
import mcp_population_followup as turns
import web_ui_server as web
from investigation_clarification import effective_execution_bounds, execution_time_from_clarification

QUESTION = "In the past 45 minutes, which three Windows event IDs occurred most often, and how many times did each occur?"
PROMPT = "I found both Sysmon and standard Windows event logs. Which should I include?"
CHOICES = [{"id":"standard","label":"Standard Windows logs"},{"id":"sysmon","label":"Sysmon only"},{"id":"both","label":"Both"}]
ANCHOR = 1796740200
BOUNDS = {"earliest_time":"-45m","latest_time":"now"}


def pending():
    detail = {"required":True, "label":"Windows event logs", "prompt":PROMPT, "choices":deepcopy(CHOICES),
              "reasons":["clarification_required:windows_provider_scope"]}
    return {"mode":{"effective_mode":"live"}, "pipeline":{"effective_pipeline":"assisted"},
            "question":QUESTION, "request_id":"parent-request", "outcome":{"code":"clarification"},
            "result":{"question":QUESTION, "investigation_id":"parent-investigation", "execution_status":"not_executed",
                      "semantic_clarification":detail,
                      "time_interpretation":{"earliest":"-45m","latest":"now","supported":True},
                      "graph_checkpoint":{"version":"1.0","persistent":True,"request_anchor_epoch":ANCHOR}}}


@pytest.fixture()
def chat(monkeypatch):
    monkeypatch.setattr(turns,"TURNS",turns.TurnStore())
    h = object.__new__(web.Handler)
    h._session_token_from_cookie = lambda: "my-session"
    h._authenticated_user = lambda: {"username":"analyst"}
    return h


@pytest.mark.parametrize("typed", [True,False])
@pytest.mark.parametrize("key,label", [(item["id"],item["label"]) for item in CHOICES])
def test_provider_reply_uses_verified_request_and_pins_parent_clock(chat,key,label,typed):
    issued = chat._mcp_chat_followup_ref(pending(),{})
    assert issued["clarification_choices"] == CHOICES and issued["clarification_prompt"] == PROMPT
    ref = issued["followup_ref"]
    data = {"previous_turn":ref, "windows_provider_scope":"forged", "earliest_time":"0"}
    if not typed:
        data["clarification_choice"] = key
    with patch.object(web,"_run_mcp_chat_query",return_value={"result":{}}) as execute:
        response = chat._run_mcp_chat_turn(label, data, "live", "assisted")
        execute.assert_called_once()
    continuation = execute.call_args.kwargs["followup"]
    assert continuation["effective_question"] == QUESTION
    assert continuation["clarification_context"]["windows_provider_scope"] == key
    assert continuation["clarification_context"]["original_question"] == QUESTION
    assert continuation["request_time_bounds"] == BOUNDS
    saved = execution_time_from_clarification(continuation["clarification_context"],BOUNDS)
    assert effective_execution_bounds(BOUNDS,saved) == {"earliest_time":str(ANCHOR-2700),"latest_time":str(ANCHOR)}
    assert response["_history"][-1]["resolved"] is True and not turns.TURNS.current("my-session",ref)


@pytest.mark.parametrize("reply,key", [("Both except Security",None),("Sysmon only for the last two hours",None),
                                        ("Sysmon only","both"),("anything","unknown")])
def test_invalid_provider_reply_cannot_change_scope_or_time(chat,reply,key):
    ref = chat._mcp_chat_followup_ref(pending(),{})["followup_ref"]
    with patch.object(web,"_run_mcp_chat_query") as run:
        blocked = chat._run_mcp_chat_turn(reply, {"previous_turn":ref,"clarification_choice":key}, "live","assisted")
    run.assert_not_called()
    assert blocked["result"]["summary"] == PROMPT


def test_new_question_fresh_session_and_claimed_refs_do_not_inherit_choice(chat):
    ref = chat._mcp_chat_followup_ref(pending(),{})["followup_ref"]
    new = "In the past hour, which two Windows event IDs occurred most often?"
    with patch.object(web,"_run_mcp_chat_query",return_value={"result":{}}) as run:
        chat._run_mcp_chat_turn(new,{"previous_turn":ref},"live","assisted")
        assert run.call_args.args == (new,) and "followup" not in run.call_args.kwargs
        chat._run_mcp_chat_turn(QUESTION,{"windows_provider_scope":"both"},"live","assisted")
        assert run.call_args.args == (QUESTION,) and "followup" not in run.call_args.kwargs
        chat._session_token_from_cookie = lambda: "other-session"
        blocked = chat._run_mcp_chat_turn("Both",{"previous_turn":ref,"clarification_choice":"both"},"live","assisted")
        assert run.call_count == 2 and blocked["result"]["execution_status"] == "not_executed"


def test_changed_server_choices_do_not_mint_provider_scope(chat):
    view = pending()
    view["result"]["semantic_clarification"]["choices"][0]["id"] = "all-indexes"
    assert "followup_ref" not in chat._mcp_chat_followup_ref(view,{})


def test_explanation_uses_native_channels_and_keeps_pending_choice(chat):
    from windows_provider_choice import provider_scope_clarification
    view = pending()
    view["result"]["semantic_clarification"] = provider_scope_clarification({
        "channels": {"standard": ["Application","ForwardedEvents"], "sysmon": ["Sysmon/Operational"]}})
    ref = chat._mcp_chat_followup_ref(view,{})["followup_ref"]
    with patch.object(web,"_run_mcp_chat_query",return_value={"result":{}}) as run:
        reply = chat._run_mcp_chat_turn("What do standard logs cover?",{"previous_turn":ref},"live","assisted")
        run.assert_not_called()
        assert reply["result"]["summary"] == ("Standard Windows channels observed for your original time range "
                                              "include Application, ForwardedEvents. " + PROMPT)
        envelope = {**reply["result"], "result": reply["result"], "request_id":"explanation",
                    "outcome":{"code":"clarification"}}
        issued = chat._mcp_chat_followup_ref(envelope,reply)
        assert issued["clarification_choices"] == CHOICES
        chat._run_mcp_chat_turn("Standard Windows logs",{"previous_turn":issued["followup_ref"]},"live","assisted")
        answer = run.call_args.kwargs["followup"]
        assert answer["effective_question"] == QUESTION
        assert answer["clarification_context"]["windows_provider_scope"] == "standard"
        assert answer["clarification_context"]["pending_request_id"] == "parent-request"
        assert answer["request_time_bounds"] == BOUNDS
        assert answer["clarification_context"]["execution_time"]["request_anchor_epoch"] == ANCHOR


def test_native_provider_text_uses_only_the_parent_observed_name(chat):
    from clarification_composer import public_choice_fields
    from windows_provider_choice import provider_scope_clarification
    proof = {"providers":{"standard":["Microsoft-Windows-Security-Auditing","Microsoft-Windows-Kernel-General"],
                         "sysmon":["Microsoft-Windows-Sysmon"]},
             "channels":{"standard":["Security","System"],"sysmon":["Microsoft-Windows-Sysmon/Operational"]}}
    for typed, selector in (("Windows Security Auditing", {"provider":"Microsoft-Windows-Security-Auditing"}),
                            ("Security channel", {"channel":"Security"})):
        view = pending()
        raw = provider_scope_clarification(proof)
        view["result"]["semantic_clarification"] = {**raw, **public_choice_fields(raw)}
        ref = chat._mcp_chat_followup_ref(view,{})["followup_ref"]
        with patch.object(web,"_run_mcp_chat_query",return_value={"result":{}}) as run:
            chat._run_mcp_chat_turn(typed,{"previous_turn":ref,"windows_provider_filter":{"provider":"forged"}},"live","assisted")
        followup = run.call_args.kwargs["followup"]
        assert followup["clarification_context"]["windows_provider_scope"] == "standard"
        assert followup["clarification_context"]["windows_provider_filter"] == selector
    ref = chat._mcp_chat_followup_ref(pending(),{})["followup_ref"]
    with patch.object(web,"_run_mcp_chat_query") as run:
        response = chat._run_mcp_chat_turn("Windows Security Auditing",{"previous_turn":ref},"live","assisted")
        assert response["result"]["summary"] == PROMPT
        run.assert_not_called()


def test_host_reply_preserves_original_request_and_conditions(chat):
    ask = "What did Windows event ID 1 mean on this host in the past 45 minutes?"
    view = pending()
    view["question"] = view["result"]["question"] = ask
    view["result"]["semantic_clarification"] = {"required":True, "prompt":"Which host should I check for this Windows event ID?",
                                               "reasons":["clarification_required:windows_host"]}
    ref = chat._mcp_chat_followup_ref(view,{})["followup_ref"]
    with patch.object(web,"_run_mcp_chat_query",return_value={"result":{}}) as run:
        chat._run_mcp_chat_turn("host=JUPITER",{"previous_turn":ref},"live","assisted")
    followup = run.call_args.kwargs["followup"]
    assert followup["effective_question"] == ask.replace("this host","host=JUPITER")
    assert followup["clarification_context"]["original_question"] == ask
    assert followup["request_time_bounds"] == BOUNDS


def test_frozen_dispatch_can_be_validated_twice_but_never_shifted(chat):
    from investigation_checkpoint import pin_time_arguments, CheckpointRecoveryError
    ref = chat._mcp_chat_followup_ref(pending(),{})["followup_ref"]
    with patch.object(web,"_run_mcp_chat_query",return_value={"result":{}}) as run:
        chat._run_mcp_chat_turn("Both",{"previous_turn":ref},"live","assisted")
    followup = run.call_args.kwargs["followup"]
    saved = followup["clarification_context"]["execution_time"]
    def normalize(args):
        return pin_time_arguments(args,execution_anchor=saved["request_anchor_epoch"],execution_time=saved)
    frozen = normalize(followup["request_time_bounds"])
    assert normalize(frozen) == frozen == {"earliest_time":str(ANCHOR-2700),"latest_time":str(ANCHOR)}
    with pytest.raises(CheckpointRecoveryError):
        normalize({**frozen,"query":"search index=windows earliest=-48h"})
    assert normalize({**frozen,"query":"search index=windows earliest=-45m"})["query"] == (
        "search index=windows earliest=" + frozen["earliest_time"])
    with pytest.raises(CheckpointRecoveryError):
        normalize({**frozen,"earliest_time":str(ANCHOR-2701)})
    with pytest.raises(CheckpointRecoveryError):
        normalize({**frozen,"latest_time":str(ANCHOR+1)})


def test_absolute_scope_keeps_original_calendar_anchor(chat):
    from datetime import datetime, timezone
    from question_intelligence import infer_time_window_details, TimeSemanticsProfile
    ask = QUESTION.replace("In the past 45 minutes", "Yesterday")
    profile = TimeSemanticsProfile(timezone_name="America/New_York")
    bounds = infer_time_window_details(ask,profile=profile,now=datetime.fromtimestamp(ANCHOR,timezone.utc))
    view = pending()
    view["question"] = view["result"]["question"] = ask
    view["result"]["time_interpretation"] = bounds.to_dict()
    ref = chat._mcp_chat_followup_ref(view,{})["followup_ref"]
    with patch.object(web,"_run_mcp_chat_query",return_value={"result":{}}) as run:
        chat._run_mcp_chat_turn("Both",{"previous_turn":ref},"live","assisted")
    followup = run.call_args.kwargs["followup"]
    assert followup["request_time_bounds"] == {"earliest_time":bounds.earliest,"latest_time":bounds.latest}
    assert followup["clarification_context"]["execution_time"]["request_anchor_epoch"] == ANCHOR
    assert followup["effective_question"] == ask
