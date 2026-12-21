import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from services.synthetic_data import admin


class SyntheticAdminTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state = Path(self.temp.name)
        self.state_patch = patch.object(admin, "STATE", self.state)
        self.connection_patch = patch.object(admin, "connection", return_value={"id": "primary", "name": "Test Splunk", "url": "https://splunk.example:8089", "classification": "unknown", "connection_status": "unverified", "ingestion_authorized": False})
        self.state_patch.start()
        self.connection_patch.start()

    def tearDown(self):
        self.connection_patch.stop()
        self.state_patch.stop()
        self.temp.cleanup()

    def test_preview_has_no_storage_or_index_side_effect(self):
        result = admin.preview({"seed": 810000, "mode": "MIXED", "source_count": 6})
        self.assertEqual("PREVIEW_ONLY", result["status"])
        self.assertFalse(result["indexed"])
        self.assertEqual([], result["planned_indexes"])
        self.assertFalse(any(self.state.rglob("*")))
        self.assertGreater(result["event_count"], 0)

    def test_unknown_or_production_destination_cannot_be_designated(self):
        for classification in ("production", "unknown"):
            with self.assertRaises(admin.SyntheticRequestError):
                admin.authorize_destination({"connection_id": "primary", "classification": classification, "approved_indexes": ["legionbench_dev"], "hec_url": "https://splunk.example:8088", "hec_input_name": "http://synthetic_lab", "confirmation": "APPROVE LAB INGESTION"}, "administrator")
        self.assertEqual([], admin.destinations())

    def test_definition_is_immutable_and_live_path_fails_closed(self):
        first = admin.create({"seed": 810000}, "administrator")
        second = admin.create({"seed": 810000}, "administrator")
        self.assertEqual(first["definition_hash"], second["definition_hash"])
        self.assertEqual(1, admin.definitions()["total"])
        with self.assertRaises(admin.SyntheticRequestError):
            admin.start_run({"environment_id": first["environment_id"], "connection_id": "primary", "index_name": "legionbench_dev"}, "administrator")
        self.assertEqual(0, admin.status()["indexed_events_on_this_host"])

    def test_exact_policy_and_current_preflight_gate(self):
        saved = admin.create({"seed": 810000, "source_count": 2, "complexity": "SIMPLE"}, "administrator")
        payload = {"connection_id": "primary", "classification": "dedicated_lab", "approved_indexes": ["legionbench_dev"], "hec_url": "https://splunk.example:8088", "hec_input_name": "http://synthetic_lab", "confirmation": "APPROVE LAB INGESTION"}
        admin.authorize_destination(payload, "administrator")
        self.assertEqual("administrator", admin.load_policy(self.state, "primary").approved_by)
        request = {"environment_id": saved["environment_id"], "connection_id": "primary", "index_name": "legionbench_dev"}
        self.assertEqual("BLOCKED", admin.start_run(request, "administrator")["status"])
        self.assertIn("unavailable", admin.capabilities(saved["environment_id"])["blockers"][0].lower())
        with self.assertRaises(admin.SyntheticRequestError):
            admin.start_run(dict(request, index_name="main"), "administrator")
        with self.assertRaises(admin.SyntheticRequestError):
            admin.authorize_destination(dict(payload, approved_indexes=["main"]), "administrator")

    def test_ready_preflight_only_queues_same_definition_and_index(self):
        saved = admin.create({"seed": 810000, "source_count": 2, "complexity": "SIMPLE"}, "administrator")
        admin.authorize_destination({"connection_id": "primary", "classification": "dedicated_lab", "approved_indexes": ["legionbench_dev"], "hec_url": "https://splunk.example:8088", "hec_input_name": "http://synthetic_lab", "confirmation": "APPROVE LAB INGESTION"}, "administrator")
        request = {"environment_id": saved["environment_id"], "connection_id": "primary", "index_name": "legionbench_dev"}
        with patch.object(admin, "credential_store") as store, patch.object(admin, "preflight", return_value={"ready": True, "observed_at": admin.time.time(), "indexes": {"legionbench_dev": {"peer": {"retention_seconds": 172800}}}, "blockers": []}), patch.object(admin.jobs, "worker_status", return_value={"alive": True, "active_runs": 0}), patch.object(admin.jobs, "enqueue", return_value={"id": "sdj_" + "a" * 32}) as enqueue:
            store.return_value.load.return_value = object()
            self.assertTrue(admin.capabilities(saved["environment_id"])["ready"])
            self.assertEqual("sdj_" + "a" * 32, admin.start_run(request, "administrator")["id"])
            enqueue.assert_called_once()

    def test_risk_review_requires_observed_inventory_and_binds_hash(self):
        saved = admin.create({"seed": 810000, "source_count": 2, "complexity": "SIMPLE"}, "administrator")
        admin.authorize_destination({"connection_id": "primary", "classification": "dedicated_lab", "approved_indexes": ["legionbench_dev"], "hec_url": "https://splunk.example:8088", "hec_input_name": "http://synthetic_lab", "confirmation": "APPROVE LAB INGESTION"}, "administrator")
        receipt = {"ready": False, "observed_at": admin.time.time(), "blockers": ["SCHEDULED_SEARCH_OR_CIM_RISK_UNREVIEWED"],
                   "scheduled_search_risk": {"active_count": 1, "sample_names": ["alert-a"]},
                   "cim_acceleration_risk": {"active_count": 0, "sample_names": []}, "risk_inventory_hash": "a" * 64}
        with patch.object(admin, "credential_store") as store, patch.object(admin, "preflight", return_value=receipt):
            store.return_value.load.return_value = object()
            admin.capabilities(saved["environment_id"])
        result = admin.review_destination_risks({"connection_id": "primary", "confirmation": "REVIEWED SCHEDULED SEARCH AND CIM RISKS"}, "administrator")
        self.assertEqual("RISK_REVIEW_RECORDED_RECHECK_REQUIRED", result["status"])
        self.assertEqual("a" * 64, admin.load_policy(self.state, "primary").risk_inventory_hash)
        self.assertEqual("BLOCKED", admin.start_run({"environment_id": saved["environment_id"], "connection_id": "primary", "index_name": "legionbench_dev"}, "administrator")["status"])

    def test_real_and_fictional_profile_preview_is_deterministic_and_side_effect_free(self):
        for kind, query in (("REAL", "aws:cloudtrail"), ("FICTIONAL", "acme_payments")):
            profile = next(p for p in admin.profiles(query, kind=kind)["profiles"] if p["available"])
            payload = {"seed": 42, "connection_id": "primary", "mode": kind, "profile_ids": [profile["profile_id"]]}
            with patch.object(admin.time, "time", return_value=1700000120):
                first, second = admin.preview(payload), admin.preview(payload)
            self.assertEqual(first["sources"][0]["fixture_hash"], second["sources"][0]["fixture_hash"])
            self.assertEqual(52, first["event_count"])
            self.assertEqual([], first["planned_indexes"])
            self.assertFalse(first["indexed"])
            self.assertFalse(any(self.state.rglob("*")))

    def test_profile_definition_integrity_and_mode_gate(self):
        profile = next(p for p in admin.profiles("aws:cloudtrail", kind="REAL")["profiles"] if p["available"])
        payload = {"seed": 42, "mode": "REAL", "profile_ids": [profile["profile_id"]]}
        saved = admin.create(payload, "administrator")
        self.assertEqual(saved["definition_hash"], admin.detail(saved["environment_id"])["metadata"]["definition_hash"])
        self.assertEqual(1, admin.definitions()["total"])
        with self.assertRaises(admin.SyntheticRequestError):
            admin.preview(dict(payload, mode="FICTIONAL"))


if __name__ == "__main__":
    unittest.main()
