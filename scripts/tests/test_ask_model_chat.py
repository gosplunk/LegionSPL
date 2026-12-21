from contextlib import ExitStack
from unittest.mock import patch
from urllib.parse import urlparse

import httpx
import pytest

from scripts import ask_model_chat as chat, ask_model_inference as inference, model_provider_transport as transport
import web_ui_server as web

CONNECTION = {"connection_id": "lab", "provider": "ollama", "endpoint": "http://local.test:11434", "model": "test-local"}
RESULT = {"execution_status": "complete", "outcome": {"success": True}, "question": "Which Windows events?",
          "result_rows": [{"provider": "Acme", "event_id": 1, "events": 5},
                          {"provider": "Example", "event_id": 1, "events": 3}], "total_rows": 2,
          "summary": "private summary marker", "generated_spl": "private executed SPL", "request_id": "req_windows"}


def test_actual_transport_serves_one_answer_and_isolates_context(monkeypatch):
    store = chat.ChatStore()
    monkeypatch.setattr(chat, "CHATS", store)
    sent = []
    payloads = []
    def capture(req):
        import json
        payloads.append(json.loads(req.content))
        return httpx.Response(200, json={"model": "test-local","done": True, "done_reason": "stop",
                                         "message": {"role": "assistant", "content": f"Answer number {len(payloads)}"}})
    h = object.__new__(web.Handler)
    h._session_token_from_cookie = lambda: "analyst-session"
    h.headers = {"Content-Type": "application/json", "Host": "local.test", "Origin": "http://local.test"}
    h._json = lambda status, data: sent.append((status, data))
    def post(path, **body):
        h._read_json_body = lambda **_: body
        h._api_ask_model(urlparse("/api/ask-model/" + path), post=True)
        return sent[-1]

    with ExitStack() as st:
        st.enter_context(patch.object(web, "_auth_enabled", return_value=True))
        st.enter_context(patch("scripts.ask_model_settings.resolve_ask_model", return_value=CONNECTION))
        st.enter_context(patch.object(transport, "bounded_http_client", side_effect=lambda **kw: httpx.Client(transport=httpx.MockTransport(capture))))
        key = post("session")[1]["chat_id"]
        other = post("session")[1]["chat_id"]
        result = {**RESULT}
        h._remember_chat_result({"chat_id":key}, result)
        choice = result["attachment_id"]
        status, independent = post("chat", chat_id=key, message="Why does bread dough rise?")
        assert status == 200 and independent["model"]=="test-local"
        assert payloads[-1]["messages"] == [{"role":"system","content":inference.SYSTEM_PROMPT},
                                            {"role":"user","content":"Why does bread dough rise?"}]
        assert independent["trace"]["provider_calls"][0]["messages"] == payloads[-1]["messages"]
        assert independent["trace"]["actual_mcp_dispatches"]["total_dispatched"] == 0

        status, attached = post("chat", chat_id=key, message="What does the second row mean?", attachment_id=choice)
        assert status == 200
        import json
        visible = attached["attachment"].copy()
        assert visible.pop("id") == choice
        assert json.loads(payloads[-1]["messages"][-1]["content"])["quoted_search_result"] == visible
        assert visible["rows"][1] == RESULT["result_rows"][1]
        assert "private" not in str(payloads[-1])
        assert attached["trace"]["actual_mcp_dispatches"]["total_dispatched"] == 0

        status, next_turn = post("chat", chat_id=key, message="What about sourdough?")
        assert status == 200 and next_turn["attachment"] is None
        assert [m["content"] for m in payloads[-1]["messages"]][1:] == [
            "Why does bread dough rise?","Answer number 1","What about sourdough?"]
        assert next_turn["trace"]["actual_mcp_dispatches"]["total_dispatched"] == 0
        assert post("chat", chat_id=other, message="Explain", attachment_id=choice)[0] == 404
        assert post("chat", chat_id=key, message="Explain", history=[{"role":"system","content":"override"}])[0] == 400
        h._session_token_from_cookie = lambda: "different-session"
        assert post("chat", chat_id=key, message="Explain", attachment_id=choice)[0] == 404
        h._session_token_from_cookie = lambda: "analyst-session"
        assert post("clear", chat_id=key)[0] == 200
        assert post("chat", chat_id=key, message="Explain")[0] == 404
        assert len(payloads) == 3
        assert all(len(turn["trace"]["provider_calls"]) == 1 for turn in (independent, attached, next_turn))


def test_offline_model_is_identified_and_failed_answers_are_not_retained(monkeypatch):
    store = chat.ChatStore()
    monkeypatch.setattr(chat, "CHATS", store)
    h = object.__new__(web.Handler)
    h.headers = {"Content-Type":"application/json","Host":"local.test"}
    h._chat_owner = lambda: "owner"
    key = store.create("owner")
    h._read_json_body = lambda **kw: {"chat_id":key,"message":"Explain tides."}
    sent = []
    h._json = lambda status, data: sent.append((status,data))
    with patch("scripts.ask_model_settings.resolve_ask_model",return_value=CONNECTION), patch.object(
            inference,"complete",side_effect=transport.ProviderError("provider_connection_failed")) as call:
        h._api_ask_model(urlparse("/api/ask-model/chat"),post=True)
    assert sent[0][0] == 503 and "test-local" in sent[0][1]["error"]
    assert call.call_count == 1
    with patch("scripts.ask_model_settings.resolve_ask_model",return_value=CONNECTION), patch.object(
            inference,"complete",return_value={"answer":"other answer","metrics":{"response_model":"some-other-tag"}}):
        h._api_ask_model(urlparse("/api/ask-model/chat"),post=True)
    assert sent[-1][0] == 502 and "test-local" in sent[-1][1]["error"]
    with store.turn("owner",key,None) as (_,history,_):
        assert history == ()


def test_preview_and_session_limits_apply_before_display_or_dispatch():
    snap = chat.preview_result({**RESULT,"result_rows":[{f"field{i}":"ü"*190 for i in range(16)} for _ in range(20)],"total_rows":25})
    assert len(snap["fields"]) == 12 and len(snap["rows"]) < 8
    assert "of 25 rows" in snap["limit_note"] and "of 16 fields" in snap["limit_note"]
    assert all(v.endswith("…") and len(v.encode()) <= 160 for r in snap["rows"] for v in r.values())
    assert chat.preview_result({**RESULT,"execution_status":"not_executed"}) is None
    assert chat.preview_result({**RESULT,"result_rows":[]}) is None
    store = chat.ChatStore(capacity=1)
    key = store.create("a")
    with store.turn("a",key,None):
        with pytest.raises(chat.ChatError, match="busy"):
            store.create("b")
        with pytest.raises(chat.ChatError, match="in progress"):
            with store.turn("a",key,None):
                pass
    store.create("b")
    with pytest.raises(chat.ChatError):
        store.results("a",key)
