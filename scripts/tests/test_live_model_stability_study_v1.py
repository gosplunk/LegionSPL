"""Public-only tests for Live Model Stability Study V1 instrumentation."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from run_live_model_stability_study_v1 import (  # noqa: E402
    StabilityIntegrityError,
    _study_analysis,
    _write_once_json,
    product_state_fingerprint,
)
from run_public_adversarial_spl_challenge import (  # noqa: E402
    _bounded_spl_structure,
    _model_input_provenance,
    _writer_spl_signature,
)


class LiveModelStabilityStudyV1Tests(unittest.TestCase):
    def test_model_input_hashes_are_exact_and_componentized(self) -> None:
        base = dict(
            case_id="challenge-106",
            role="planner",
            configured_model="planner:1",
            resolved_model="planner:1",
            model_digest="d" * 64,
            endpoint="http://192.0.2.40:11434",
            system_prompt="system",
            user_payload={"question": "Return latest of _time by user."},
            analyst_contract={"measures": [{"function": "latest", "field": "_time"}]},
            schema_text="schema",
        )
        first = _model_input_provenance(**base)
        second = _model_input_provenance(**base)
        changed = _model_input_provenance(**{**base, "system_prompt": "changed"})
        self.assertEqual(first, second)
        self.assertNotEqual(
            first["effective_model_input_sha256"],
            changed["effective_model_input_sha256"],
        )
        for key in (
            "system_packet_sha256",
            "user_payload_sha256",
            "analyst_requirement_contract_sha256",
            "schema_sha256",
            "effective_model_input_sha256",
        ):
            self.assertEqual(len(first[key]), 64)

    def test_writer_signature_is_semantic_not_exact_spl_text(self) -> None:
        left = _writer_spl_signature({
            "query": "search index=x | stats latest(_time) AS observed BY user",
            "earliest_time": "-7d",
            "latest_time": "now",
        })
        right = _writer_spl_signature({
            "query": "search index=x   | STATS latest( _time ) as other by user",
            "earliest_time": "-7d",
            "latest_time": "now",
        })
        self.assertEqual(left, right)
        self.assertEqual(left["measures"], [{"function": "latest", "field": "_time"}])
        self.assertEqual(left["dimensions"], ["user"])

    def test_bounded_structure_check_never_requires_live_splunk(self) -> None:
        self.assertTrue(
            _bounded_spl_structure("search index=x | stats count BY user")["passed"]
        )
        self.assertFalse(
            _bounded_spl_structure('search index=x | where user="alice')["passed"]
        )

    def test_stability_artifacts_are_write_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "run.json"
            digest = _write_once_json(target, {"public": True})
            self.assertEqual(len(digest), 64)
            with self.assertRaisesRegex(StabilityIntegrityError, "already_exists"):
                _write_once_json(target, {"public": False})

    def test_product_state_fingerprint_is_deterministic_and_content_free(self) -> None:
        first = product_state_fingerprint()
        second = product_state_fingerprint()
        self.assertEqual(first, second)
        self.assertEqual(len(first["fingerprint_sha256"]), 64)
        self.assertIn("relevant_file_sha256", first)
        self.assertNotIn("content", str(first).casefold())

    def test_study_analysis_separates_raw_effective_and_repair_probe(self) -> None:
        planner_signature = {
            "measures": [{"function": "latest", "field": "_time"}],
            "dimensions": ["user"],
        }
        case = {
            "id": "challenge-106",
            "effective_strict_pass": True,
            "model_calls": 3,
            "raw_planner_findings": [],
            "effective_planner_findings": [],
            "planner_raw_signature": planner_signature,
            "planner_effective_signature": planner_signature,
            "planner_schema_result": {"passed": True},
            "planner_authority_corrections": [],
            "writer_diagnostic": {
                "query_policy": {"passed": True},
                "parser": {"passed": True},
                "semantic": {"passed": True},
                "output_schema": {"missing": []},
                "spl_signature": {"measures": [{"function": "latest", "field": "_time"}]},
            },
            "repair_probe_diagnostic": {
                "kind": "REPAIR_PROBE",
                "genuine_repair_accuracy": False,
                "transport_success": True,
                "query_policy": {"passed": True},
                "parser": {"passed": True},
                "spl_signature": {"measures": [{"function": "latest", "field": "_time"}]},
            },
            "model_call_records": [{"role": "planner"}],
        }
        report = {
            "case_count": 1,
            "summary": {"strict_pass": 1, "model_calls": 3},
            "live_model_summary": {
                "calls_by_role": {"planner": 1, "writer": 1, "repair": 1},
                "infrastructure_failure_categories": {},
                "usage_totals": {},
            },
            "cases": [case],
        }
        analysis = _study_analysis([report, report, report, report])
        self.assertFalse(analysis["model_variance_detected"])
        self.assertEqual(analysis["total_model_calls"], 12)
        self.assertEqual(
            analysis["aggregate_function_confusion_matrix"],
            {"latest": {"latest": 4}},
        )
        self.assertFalse(
            analysis["repair_probe_stability"]["challenge-106"]["genuine_repair_accuracy"]
        )


if __name__ == "__main__":
    unittest.main()
