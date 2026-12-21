"""Cooperative cancellation at real HTTP and model/search submission boundaries."""
from __future__ import annotations

import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

import httpx
import web_ui_server as ui
import minimal_question_to_answer as minimal
import ollama_client
from scripts.investigation_context import CANCEL, InvestigationCancelled
from scripts.runtime_config import bound_investigation_timeout


class CancellationTests(unittest.TestCase):
    def test_cancelled_run_never_opens_inference_or_search_client(self):
        event = threading.Event()
        event.set()
        token = CANCEL.set(event)
        try:
            with mock.patch.object(ollama_client.httpx, "Client") as client:
                with self.assertRaises(InvestigationCancelled):
                    ollama_client.call_ollama_json(model="test", system_prompt="system", user_payload={})
                client.assert_not_called()
            with mock.patch.object(minimal, "_mcp_headers", return_value={}), mock.patch.object(minimal.httpx, "Client") as client:
                with self.assertRaises(InvestigationCancelled):
                    minimal._run_mcp_tool("splunk_run_query", {})
                client.assert_not_called()
        finally:
            CANCEL.reset(token)

    def test_cancel_after_initialize_does_not_dispatch_search(self):
        event = threading.Event()
        token = CANCEL.set(event)
        def initialize(*args):
            event.set()
            return 200, {"result": {}}
        try:
            with mock.patch.object(minimal, "_mcp_headers", return_value={}), mock.patch.object(minimal, "mcp_call", side_effect=initialize) as call:
                with self.assertRaises(InvestigationCancelled):
                    minimal._run_mcp_tool("splunk_run_query", {})
                self.assertEqual(call.call_count, 1)
                self.assertEqual(call.call_args.args[2]["method"], "initialize")
        finally:
            CANCEL.reset(token)

    def test_disconnection_before_headers_cleans_up_active_session(self):
        handler = object.__new__(ui.Handler)
        handler._session_token_from_cookie = lambda: "headers-disconnect-control"
        handler.send_response = mock.Mock(side_effect=BrokenPipeError())
        with self.assertRaises(BrokenPipeError):
            handler._stream_ask_investigation({"question": "controlled header disconnect"})
        self.assertEqual(ui.ACTIVE_INVESTIGATION_CANCELS, {})
        self.assertEqual(ui.ACTIVE_INVESTIGATION_SESSIONS, set())
        self.assertIsNone(CANCEL.get())

    def test_http_cancel_is_owned_by_session_and_acknowledged_terminally(self):
        entered = threading.Event()
        finish_current_call = threading.Event()
        handler_finished = threading.Event()
        terminal = []
        request_ids = []
        attempted_new_calls = []

        class ControlledAuthHandler(ui.Handler):
            # Authentication fixture substitutes identity lookup only. The native
            # dispatcher, cancellation registry, ownership check and SSE are real.
            def _session_token_from_cookie(self):
                return self.headers.get("X-Test-Session", "")
            def _require_auth(self, **kwargs):
                if self._session_token_from_cookie() in {"owner", "other"}:
                    return True
                self._json(401, {"error": "authentication_required"})
                return False
            def log_message(self, *args):
                pass
            def finish(self):
                try:
                    super().finish()
                finally:
                    if getattr(self, "path", "") == "/api/ask/stream":
                        handler_finished.set()

        def controlled_run(*args, **kwargs):
            entered.set()
            if not finish_current_call.wait(10):
                raise RuntimeError("test_call_release_timeout")
            bound_investigation_timeout(10)
            attempted_new_calls.append("would submit next search")
            return {"supported": True}

        server = ThreadingHTTPServer(("127.0.0.1", 0), ControlledAuthHandler)
        url = f"http://127.0.0.1:{server.server_address[1]}"
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        request_id = "cancel-control"
        def reader():
            with httpx.Client(base_url=url, timeout=15, trust_env=False) as client:
                with client.stream("POST", "/api/ask/stream", headers={"X-Test-Session": "owner"}, json={"question": "controlled slow call", "request_id": request_id}) as response:
                    response.raise_for_status()
                    for line in response.iter_lines():
                        if line.startswith("data: "):
                            payload = json.loads(line[6:])
                            if payload.get("request_id"):
                                request_ids.append(payload["request_id"])
                            if payload.get("type") in {"complete", "error"}:
                                terminal.append(payload)
                                return

        with mock.patch.object(ui, "_first_run_setup_required", return_value=False), mock.patch.object(ui, "_run_parsed_ask_investigation", side_effect=controlled_run):
            server_thread.start()
            worker = threading.Thread(target=reader, daemon=True)
            worker.start()
            try:
                self.assertTrue(entered.wait(10))
                with httpx.Client(base_url=url, timeout=3, trust_env=False) as client:
                    body = {"request_id": request_ids[0]}
                    self.assertEqual(client.post("/api/investigation/cancel", json=body).status_code, 401)
                    self.assertEqual(client.post("/api/investigation/cancel", headers={"X-Test-Session": "other"}, json=body).status_code, 404)
                    self.assertEqual(client.post("/api/investigation/cancel", headers={"X-Test-Session": "owner"}, json={"request_id": "stale"}).status_code, 404)
                    cancelled = client.post("/api/investigation/cancel", headers={"X-Test-Session": "owner"}, json=body)
                    self.assertEqual(cancelled.status_code, 202)
                    self.assertEqual(cancelled.json()["code"], "CANCELLATION_REQUESTED")
                    self.assertEqual(terminal, [], "in-flight fixture has not finished, so cancellation is not terminal yet")
                finish_current_call.set()
                worker.join(5)
                self.assertFalse(worker.is_alive())
                self.assertEqual(len(terminal), 1)
                self.assertEqual(terminal[0]["code"], "CANCELLED")
                self.assertEqual(attempted_new_calls, [])
                # Receiving flushed SSE bytes joins only the client reader,
                # not the server's finally/cleanup. Wait for the actual HTTP
                # handler lifecycle before asserting its final registry state.
                self.assertTrue(handler_finished.wait(5), "native request handler did not finish")
                self.assertEqual(ui.ACTIVE_INVESTIGATION_CANCELS, {})
                self.assertEqual(ui.ACTIVE_INVESTIGATION_SESSIONS, set())
            finally:
                finish_current_call.set()
                server.shutdown()
                server.server_close()
                worker.join(5)
                server_thread.join(5)


if __name__ == "__main__":
    unittest.main()
