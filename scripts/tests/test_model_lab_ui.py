"""Controller bridge and established Admin routing, with isolated fixtures."""
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import urlparse

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import model_lab_ui as ui
with mock.patch.dict(sys.modules):
    from scripts.tests.test_config_health_api import wus


class ControllerFixture(BaseHTTPRequestHandler):
    result = {"health": {"status": "healthy"}, "campaigns": [], "checkpoints": [], "runs": []}
    calls = []
    reply_code = 200
    response_by_path = {}

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).calls.append((self.path, self.headers.get("Authorization")))
        raw = json.dumps(type(self).response_by_path.get(self.path, type(self).result)).encode()
        self.send_response(type(self).reply_code)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)


@contextmanager
def controller():
    ControllerFixture.calls = []
    ControllerFixture.response_by_path = {}
    ControllerFixture.reply_code = 200
    ControllerFixture.result = {"health": {"status": "healthy"}, "campaigns": [], "checkpoints": [], "runs": []}
    server = ThreadingHTTPServer(("127.0.0.1", 0), ControllerFixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with mock.patch.dict(os.environ, {"MODEL_LAB_URL": f"http://127.0.0.1:{server.server_port}", "MODEL_LAB_TOKEN": "fixture-service-secret"}):
            yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class ModelLabBridgeTests(unittest.TestCase):
    def test_real_loopback_bridge_sends_server_credential_only(self):
        with controller():
            status, response = ui.proxy_request("workspace")
        self.assertEqual(status, 200)
        self.assertEqual(response["health"]["status"], "healthy")
        self.assertEqual(ControllerFixture.calls, [("/workspace", "Bearer fixture-service-secret")])
        self.assertNotIn("fixture-service-secret", json.dumps(response))
        self.assertNotIn("MODEL_LAB_TOKEN", ui.page_body())

    def test_nonlocal_target_and_missing_token_fail_before_transport(self):
        for settings in ({"MODEL_LAB_URL": "http://192.0.2.122:8089", "MODEL_LAB_TOKEN": "secret"}, {"MODEL_LAB_URL": "http://127.0.0.1:8798", "MODEL_LAB_TOKEN": ""}, {"MODEL_LAB_URL": "http://user:secret@localhost:8798", "MODEL_LAB_TOKEN": "secret"}):
            with self.subTest(settings=settings), mock.patch.dict(os.environ, settings), mock.patch.object(ui.urllib.request, "build_opener") as opener:
                with self.assertRaises(ui.ModelLabProxyError) as raised:
                    ui.proxy_request("workspace")
                self.assertEqual(raised.exception.status, 503)
                opener.assert_not_called()

    def test_route_allowlist_blocks_arbitrary_proxy_and_queries(self):
        for route in ("http://evil/", "../health", "workspace?answer=1", "runs/id/receipts", "runs/id/../../config", "runs/id%2Fother"):
            with self.subTest(route=route), self.assertRaises(ui.ModelLabProxyError) as raised:
                ui.proxy_request(route)
            self.assertEqual(raised.exception.status, 404)

    def test_network_failure_has_honest_sanitized_state(self):
        with mock.patch.dict(os.environ, {"MODEL_LAB_TOKEN": "secret"}), mock.patch.object(ui.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect = OSError("secret internal endpoint password")
            with self.assertRaises(ui.ModelLabProxyError) as raised:
                ui.proxy_request("workspace")
        self.assertEqual(raised.exception.payload()["status"], "UNAVAILABLE")
        self.assertNotIn("password", json.dumps(raised.exception.payload()))
        self.assertIn("No evaluation status was inferred", raised.exception.detail)

    def test_protected_receipts_and_patterns_are_removed(self):
        for protection in ("use_class", "report_gate", "page_metadata"):
            with self.subTest(protection=protection), controller():
                ControllerFixture.result = {"run": {"id": "sealed", "secret_prompt": "private"}, "report": {"slices": {"private_op": 1}}, "receipts": [{"answer": "private"}]}
                if protection == "use_class":
                    ControllerFixture.result["run"]["use_class"] = "promotion"
                elif protection == "report_gate":
                    ControllerFixture.result["report"]["gates"] = {"protected": True}
                else:
                    ControllerFixture.result["receipt_page"] = {"sealed": True}
                _, response = ui.proxy_request("runs/sealed")
            self.assertEqual(response["receipts"], [])
            self.assertEqual(response["report"]["status"], "SEALED")
            self.assertNotIn("private", json.dumps(response))

    def test_receipt_page_route_is_bounded_and_uses_server_credential(self):
        with controller():
            ControllerFixture.result = {"receipts": [], "page": 1, "page_size": 20, "total": 20, "has_more": False, "sealed": False}
            code, result = ui.proxy_request("runs/owned-run/receipts/1")
        self.assertEqual(code, 200)
        self.assertEqual(result["page"], 1)
        self.assertEqual(ControllerFixture.calls, [("/runs/owned-run/receipts/1", "Bearer fixture-service-secret")])
        for route in ("runs/id/receipts/-1", "runs/id/receipts/01", "runs/id/receipts/999999999999", "runs/id/receipts/1?all=true"):
            with self.subTest(route=route), self.assertRaises(ui.ModelLabProxyError):
                ui.proxy_request(route)

    def test_sealed_receipt_page_never_returns_case_data_or_continuation(self):
        with controller():
            ControllerFixture.result = {"sealed": True, "receipts": [{"case_id": "private-case", "answer": "private-answer"}], "total": 100, "page": 1, "page_size": 20, "has_more": True}
            _, result = ui.proxy_request("runs/owned-run/receipts/1")
        self.assertEqual(result["receipts"], [])
        self.assertTrue(result["sealed"])
        self.assertFalse(result["has_more"])
        self.assertNotIn("private", json.dumps(result))

    def test_cross_origin_and_form_mutations_rejected(self):
        self.assertTrue(ui.same_origin_mutation({"Host": "localhost:8787", "Origin": "http://localhost:8787", "Content-Type": "application/json"}))
        self.assertFalse(ui.same_origin_mutation({"Host": "localhost:8787", "Origin": "https://evil.test", "Content-Type": "application/json"}))
        self.assertFalse(ui.same_origin_mutation({"Content-Type": "application/x-www-form-urlencoded"}))
        self.assertFalse(ui.same_origin_mutation({"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}))


class ModelLabAdminTests(unittest.TestCase):
    def handler(self, path="/api/model-lab/workspace"):
        handler = object.__new__(wus.Handler)
        handler.path = path
        handler.headers = {"Host": "localhost:8787", "Content-Type": "application/json"}
        handler._require_auth = mock.Mock(return_value=True)
        handler._require_admin_role = mock.Mock(return_value=True)
        handler._require_admin_page = mock.Mock(return_value=True)
        handler._read_json_body = mock.Mock(return_value={})
        handler._json = mock.Mock()
        handler._html = mock.Mock()
        return handler

    def test_admin_role_required_before_any_controller_access(self):
        handler = self.handler()
        handler._require_admin_role.return_value = False
        with mock.patch.object(ui, "proxy_request") as proxy:
            handler._api_model_lab(urlparse(handler.path))
        proxy.assert_not_called()

    def test_get_routing_requires_session_before_role_or_proxy(self):
        handler = self.handler()
        handler._require_auth.return_value = False
        with mock.patch.object(wus, "_first_run_setup_required", return_value=False), mock.patch.object(ui, "proxy_request") as proxy:
            handler.do_GET()
        handler._require_auth.assert_called_once_with(api_mode=True)
        handler._require_admin_role.assert_not_called()
        proxy.assert_not_called()

    def test_post_routing_requires_session(self):
        handler = self.handler("/api/model-lab/campaigns")
        handler._require_auth.return_value = False
        with mock.patch.object(wus, "_first_run_setup_required", return_value=False), mock.patch.object(ui, "proxy_request") as proxy:
            handler.do_POST()
        handler._require_auth.assert_called_once_with(api_mode=True)
        proxy.assert_not_called()

    def test_admin_bridge_returns_real_controller_payload(self):
        handler = self.handler()
        with controller(), mock.patch.object(wus, "_first_run_setup_required", return_value=False):
            handler.do_GET()
        handler._require_admin_role.assert_called_once_with({})
        self.assertEqual(handler._json.call_args.args[0], 200)
        self.assertEqual(handler._json.call_args.args[1]["campaigns"], [])

    def test_direct_page_requires_admin(self):
        handler = self.handler("/model-lab")
        handler._require_admin_page.return_value = False
        with mock.patch.object(wus, "_first_run_setup_required", return_value=False):
            handler.do_GET()
        handler._html.assert_not_called()
        handler._require_admin_page.assert_called_once()

    def test_post_cross_origin_rejected_before_reading_payload(self):
        handler = self.handler("/api/model-lab/runs")
        handler.headers["Origin"] = "https://evil.test"
        with mock.patch.object(ui, "proxy_request") as proxy:
            handler._api_model_lab(urlparse(handler.path), method="POST")
        proxy.assert_not_called()
        handler._read_json_body.assert_not_called()
        self.assertEqual(handler._json.call_args.args[0], 403)

    def test_service_unavailable_never_fabricates_empty_success(self):
        handler = self.handler()
        with mock.patch.object(ui, "proxy_request", side_effect=ui.ModelLabProxyError(503, "model_lab_unavailable", "Unavailable")):
            handler._api_model_lab(urlparse(handler.path))
        code, result = handler._json.call_args.args
        self.assertEqual(code, 503)
        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertNotIn("runs", result)

    def test_native_evidence_wording_and_no_client_secret(self):
        page = ui.page_body()
        self.assertIn("at least 100 comparable native pairs", page)
        self.assertIn("SCREENED_ONLY", page)
        self.assertIn("UNTESTED", page)
        self.assertIn("INSUFFICIENT_EVIDENCE", page)
        self.assertIn("textContent", page)
        self.assertNotIn("innerHTML", page)
        self.assertNotIn("MODEL_LAB_TOKEN", page)


if __name__ == "__main__":
    unittest.main()
