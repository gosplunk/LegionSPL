"""Read-only identity API, authorization, safe assets and bounded catalog tests."""
import io
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest import mock
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.test_web_ui_layout import wus


class InferenceIdentityAPITests(unittest.TestCase):
    def handler(self, path="/api/config/model-identities", authenticated=True):
        h = object.__new__(wus.Handler)
        h.path = path; h.wfile = io.BytesIO()
        for method in ["send_response", "send_header", "end_headers", "send_error", "_json"]:
            setattr(h, method, mock.Mock())
        h._require_auth = mock.Mock(return_value=authenticated)
        h._require_ops_role = mock.Mock(return_value=True)
        return h

    def test_identity_api_reuses_cached_telemetry_without_inference_or_secrets(self):
        snapshot = {"controller_timestamp": "2026-10-21T00:00:00Z", "nodes": [
            {"node": {"id": "local", "provider_type": "ollama", "runner": "ollama", "model_ids": ["Exact/ID:Q4_K_M"], "base_url": "http://user:password@localhost:11434", "api_key": "private-token"},
             "ollama": {"reachable": True, "models_loaded_known": True, "models_loaded_checked_at": datetime.now(timezone.utc).isoformat(), "models_loaded": [{"name": "Exact/ID:Q4_K_M"}]},
             "snapshot": None, "last_error": "private-error", "tasks": {"raw": "private-event"}},
            {"node": {"id": "compatible", "provider_type": "openai_compatible", "runner": "vllm"},
             "ollama": {"reachable": True, "models_loaded": ["must-not-claim-loaded"]}}]}
        h = self.handler(); manager = mock.Mock(); manager.snapshot.return_value = snapshot
        with mock.patch.object(wus, "get_inference_node_manager", return_value=manager), \
             mock.patch("scripts.model_provider_settings.connection_snapshot", return_value={"local": {"api_key": "private-token"}}), \
             mock.patch("scripts.model_provider_settings.role_descriptors", return_value={}), \
             mock.patch("scripts.model_provider_health.qualification_for", return_value={"generation": {"status": "pass", "detail": "private-proof"}, "structured_output": {"status": "fail", "raw": "private-proof"}}):
            h._api_model_visuals_get()
        manager.snapshot.assert_called_once_with(refresh=False)
        status, data = h._json.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(data["hardware"]["endpoint_count"], 2)
        self.assertEqual(data["hardware"]["hosts"][0]["residency"]["model_ids"], ["Exact/ID:Q4_K_M"])
        self.assertEqual(data["hardware"]["hosts"][1]["residency"]["state"], "unknown")
        self.assertEqual(data["hardware"]["hosts"][0]["qualifications"]["Exact/ID:Q4_K_M"], {"generation": "pass", "structured_output": "fail"})
        self.assertEqual(set(data["providers"]), {"ollama", "vllm", "llama_cpp", "lm_studio", "localai", "openai_compatible"})
        public = json.dumps(data)
        for secret in ["password", "private-token", "private-error", "private-event", "private-proof", "must-not-claim-loaded"]:
            self.assertNotIn(secret, public)

    def test_residency_requires_explicit_success_marker_and_valid_report(self):
        cases = [
            ({"reachable": True, "models_loaded_known": True, "models_loaded": []}, "reported", []),
            ({"reachable": True, "models_loaded_known": True, "models_loaded": [{"name": "exact:Q4_K_M"}]}, "reported", ["exact:Q4_K_M"]),
            ({"reachable": True, "models_loaded_known": False, "models_loaded": []}, "unknown", []),
            ({"reachable": True, "models_loaded_known": False, "models_loaded": ["ambiguous"]}, "unknown", []),
            ({"reachable": True, "models_loaded": []}, "unknown", []),
            ({"reachable": True, "models_loaded": ["unmarked"]}, "unknown", []),
            ({"reachable": False, "models_loaded_known": True, "models_loaded": []}, "unknown", []),
            ({"reachable": True, "models_loaded_known": True, "models_loaded": None}, "unknown", []),
            ({"reachable": True, "models_loaded_known": True, "models_loaded": [{"name": ""}]}, "unknown", []),
            ({"reachable": True, "models_loaded_known": True, "models_loaded": [None]}, "unknown", []),
            ({"reachable": True, "models_loaded_known": 1, "models_loaded": []}, "unknown", []),
            ({"reachable": True, "models_loaded_known": "true", "models_loaded": []}, "unknown", []),
            ({"reachable": True, "models_loaded_known": True, "models_loaded": ["valid", None]}, "unknown", []),
        ]
        now = datetime.now(timezone.utc)
        cases = [({**report, "models_loaded_checked_at": now.isoformat()}, state, ids) for report, state, ids in cases]
        for timestamp in (None, "invalid", (now-timedelta(seconds=121)).isoformat(),
                          (now+timedelta(seconds=30)).isoformat(), now.replace(tzinfo=None).isoformat()):
            cases.append(({"reachable": True, "models_loaded_known": True, "models_loaded": [],
                           **({"models_loaded_checked_at": timestamp} if timestamp is not None else {})}, "unknown", []))
        for report, state, ids in cases:
            with self.subTest(report=report):
                h = self.handler(); manager = mock.Mock()
                manager.snapshot.return_value = {"nodes": [{"node": {"id": "local", "provider_type": "ollama", "runner": "ollama"}, "ollama": report}]}
                with mock.patch.object(wus, "get_inference_node_manager", return_value=manager), \
                     mock.patch("scripts.model_provider_settings.connection_snapshot", return_value={}), \
                     mock.patch("scripts.model_provider_settings.role_descriptors", return_value={}):
                    h._api_model_visuals_get()
                residency = h._json.call_args.args[1]["hardware"]["hosts"][0]["residency"]
                self.assertEqual(residency["state"], state)
                self.assertEqual(residency["model_ids"], ids)
                if state == "reported":
                    self.assertEqual(residency["checked_at"], report["models_loaded_checked_at"])
                manager.snapshot.assert_called_once_with(refresh=False)

    def test_hardware_api_respects_existing_ops_authorization(self):
        h = self.handler(); h._require_ops_role.return_value = False
        with mock.patch.object(wus, "get_inference_node_manager") as manager:
            h._api_model_visuals_get()
        manager.assert_not_called(); h._json.assert_not_called()
        h._require_ops_role.assert_called_once_with({})

    def test_unauthenticated_routes_do_not_read_telemetry_or_catalog(self):
        for route in ["/api/config/model-identities", "/api/config/model-catalog"]:
            with self.subTest(route=route):
                h = self.handler(route, authenticated=False)
                with mock.patch.object(wus, "_first_run_setup_required", return_value=False), mock.patch.object(wus, "get_inference_node_manager") as manager:
                    h.do_GET()
                h._require_auth.assert_called_once_with(api_mode=True)
                manager.assert_not_called(); h._json.assert_not_called()

    def test_catalog_integer_errors_are_clear(self):
        for query in ["?page=invalid", "?page_size=nope", "?page=1.5"]:
            h = self.handler()
            h._api_model_catalog_get(urlparse("/api/config/model-catalog" + query))
            self.assertEqual(h._json.call_args.args[0], 400)
            self.assertIn("integers", h._json.call_args.args[1]["error"])

    def test_catalog_is_bounded_offline_and_never_claims_installation(self):
        h = self.handler()
        h._api_model_catalog_get(urlparse("/api/config/model-catalog?page=-1&page_size=99999"))
        status, result = h._json.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(result["catalog_total"], 100)
        self.assertEqual(result["page"], 1)
        self.assertLessEqual(len(result["records"]), 48)
        self.assertTrue(result["catalog_only"])
        for record in result["records"]:
            self.assertNotIn("installed", record)
            self.assertNotIn("assigned", record)
            self.assertNotIn("compatible", record)

    def test_catalog_exact_search_task_and_pagination(self):
        from scripts.model_library_metadata import imported_model_catalog
        initial = imported_model_catalog(page_size=12)
        second = imported_model_catalog(page=2, page_size=12)
        self.assertEqual(len(initial["records"]), 12)
        self.assertFalse({r["repository_id"] for r in initial["records"]} & {r["repository_id"] for r in second["records"]})
        record = initial["records"][0]
        result = imported_model_catalog(query=record["repository_id"])
        self.assertIn(record["repository_id"], [r["repository_id"] for r in result["records"]])
        if record.get("pipeline_tag"):
            result = imported_model_catalog(task=record["pipeline_tag"])
            self.assertTrue(all(r["pipeline_tag"] == record["pipeline_tag"] for r in result["records"]))

    def test_identity_assets_served_by_explicit_local_allowlist(self):
        keys = [key for key in wus.LEGION_PUBLIC_ASSETS if key.startswith("identities/")]
        self.assertGreater(len(keys), 15)
        for key in keys:
            with self.subTest(key=key):
                h = self.handler("/assets/legion/" + key, authenticated=False)
                h.do_GET()
                h.send_response.assert_called_once_with(200)
                h._require_auth.assert_not_called()
                self.assertGreater(len(h.wfile.getvalue()), 0)

    def test_missing_registered_artwork_returns_clear_404_for_local_fallback(self):
        h = self.handler("/assets/legion/identities/hardware/unknown.svg", authenticated=False)
        with mock.patch.object(Path, "read_bytes", side_effect=FileNotFoundError("fixture missing file")):
            h.do_GET()
        self.assertEqual(h._json.call_args.args[0], 404)
        self.assertIn("unavailable", h._json.call_args.args[1]["error"])
        h._require_auth.assert_not_called()

    def test_unregistered_asset_paths_never_read_files(self):
        for path in ["/assets/legion/identities/manifest.json", "/assets/legion/identities/../models/catalog.json", "/assets/legion/identities/hardware/../../../../config/ui.env", "/assets/legion/identities/hardware/unknown.svg/extra"]:
            with self.subTest(path=path):
                h = self.handler(path)
                with mock.patch.object(wus, "_first_run_setup_required", return_value=False), mock.patch.object(Path, "read_bytes", side_effect=AssertionError("Not allowlisted")):
                    h.do_GET()
                h.send_error.assert_called_once_with(404, "Not Found")
                h.send_response.assert_not_called()


if __name__ == "__main__":
    unittest.main()
