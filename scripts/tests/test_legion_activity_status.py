"""Read-only session activity projection; no investigation/model/Splunk calls."""
import hashlib
import threading
import types
import unittest
from unittest import mock
from scripts.tests.test_web_ui_layout import wus


class LegionActivityStatusTests(unittest.TestCase):
    def handler(self, token="test-session", user=None):
        return types.SimpleNamespace(
            _authenticated_user=lambda: user,
            _session_token_from_cookie=lambda: token,
            _json=mock.Mock(),
        )

    def test_status_is_scoped_to_authenticated_session_and_read_only(self):
        token = "test-session"
        own_key = hashlib.sha256(token.encode()).hexdigest()
        other_key = hashlib.sha256(b"another-session").hexdigest()
        own_cancel, other_cancel = threading.Event(), threading.Event()
        other_cancel.set()
        registry = {own_key: ("own-request", own_cancel), other_key: ("other-request", other_cancel)}
        handler = self.handler(token, {"username": "test", "role": "analyst"})
        with mock.patch.object(wus, "ACTIVE_INVESTIGATION_CANCELS", registry), \
             mock.patch.object(wus, "_execute_ask_request", side_effect=AssertionError("No work permitted")), \
             mock.patch.object(wus, "_run_mcp_chat_query", side_effect=AssertionError("No work permitted")):
            wus.Handler._api_session_status_get(handler)
        status, payload = handler._json.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(payload["activity"], {"state": "working", "request_id": "own-request", "cancel_requested": False})
        self.assertNotIn("other-request", str(payload))
        self.assertEqual(len(registry), 2)
        self.assertFalse(own_cancel.is_set())

    def test_idle_and_acknowledged_cancellation_metadata(self):
        handler = self.handler(user={"username": "test", "role": "analyst"})
        with mock.patch.object(wus, "ACTIVE_INVESTIGATION_CANCELS", {}):
            wus.Handler._api_session_status_get(handler)
        self.assertEqual(handler._json.call_args.args[1]["activity"], {"state": "idle", "request_id": "", "cancel_requested": False})
        key = hashlib.sha256(b"test-session").hexdigest()
        cancel = threading.Event()
        cancel.set()
        with mock.patch.object(wus, "ACTIVE_INVESTIGATION_CANCELS", {key: ("stopping", cancel)}):
            wus.Handler._api_session_status_get(handler)
        self.assertEqual(handler._json.call_args.args[1]["activity"], {"state": "working", "request_id": "stopping", "cancel_requested": True})

    def test_unauthenticated_status_does_not_expose_activity(self):
        handler = self.handler()
        wus.Handler._api_session_status_get(handler)
        status, payload = handler._json.call_args.args
        self.assertEqual(status, 401)
        self.assertNotIn("activity", payload)


if __name__ == "__main__":
    unittest.main()
