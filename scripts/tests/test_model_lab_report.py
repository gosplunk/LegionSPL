"""Checkpoint-history/report integration; fake ledger stores synthetic receipts."""
from copy import deepcopy
from dataclasses import replace
import unittest
from unittest.mock import patch

from spl_qlora_model_lab.analytics import compare_checkpoints
from spl_qlora_model_lab.contracts import Checkpoint, ContractError, digest
from spl_qlora_model_lab.controller import Controller
from scripts.tests.test_model_lab_contracts import H, receipt, scenario


class ReportLedger:
    def __init__(self, checkpoints=4, population=100):
        self.entities = {}
        self.receipt_sets = {}
        self.run_sets = {}
        self.cases = [scenario(str(i)) for i in range(population)]
        self.put("campaign", "campaign", {"id": "campaign", "name": "Synthetic report plumbing", "baseline_id": "base", "benchmark_id": H})
        self.put("campaign_coverage_policy", "campaign", {"campaign_id": "campaign", "required_operations": ["stats"],
                    "reviewed_by": "test-only-reviewer", "review_reference": "synthetic test scope; no real quality claim"})
        base = Checkpoint("base", "repo", "revision", H, H, "tokenizer", "2026-10-24T00:00:00Z", H)
        for case in self.cases:
            self.put("scenario", case.case_id, case.to_dict())
        for index in range(checkpoints):
            checkpoint_id = "base" if index == 0 else f"step-{index * 10}"
            checkpoint = base if index == 0 else replace(base, checkpoint_id=checkpoint_id, step=index * 10,
                          adapter_digest=H, dataset_digest=H, recipe={"r": 16, "alpha": 32})
            self.put("checkpoint", checkpoint_id, checkpoint.to_dict())
            run_id = f"run-{index}"
            self.run_sets[run_id] = {"id": run_id, "campaign_id": "campaign", "checkpoint_id": checkpoint_id,
                                     "created": index, "state": "COMPLETED", "completion_digest": H,
                                     "tasks": [{"case_id": case.case_id, "state": "COMPLETED"} for case in self.cases]}
            passes = 0 if index == 0 else population - (index - 1) * (population // 10)
            self.receipt_sets[run_id] = [receipt(case, checkpoint_id, verdict="NATIVE_PASS" if i < passes else "NATIVE_FAIL",
                                           failure_category=None if i < passes else "AGGREGATION").to_dict() for i, case in enumerate(self.cases)]
    def get(self, kind, key):
        return deepcopy(self.entities[(kind, key)])
    def put(self, kind, key, value):
        self.entities[(kind, key)] = deepcopy(value)
    def list(self, kind):
        return [deepcopy(value) for (item_kind, _), value in self.entities.items() if item_kind == kind]
    def runs(self, *, campaign_id=None):
        return deepcopy([run for run in self.run_sets.values() if campaign_id is None or run["campaign_id"] == campaign_id])
    def run(self, run_id):
        return deepcopy(self.run_sets[run_id])
    def receipts(self, run_id, **kwargs):
        return deepcopy(self.receipt_sets[run_id])
    def attempts(self, run_id):
        return []


class ControllerReportTests(unittest.TestCase):
    def test_best_reference_and_repeated_regression_with_health_guard(self):
        ledger = ReportLedger()
        controller = Controller(ledger)
        report = controller.report("run-3")
        self.assertEqual(report["baseline_run_id"], "run-0")
        self.assertEqual(report["best_checkpoint"], "step-10")
        self.assertEqual(report["best_comparison"]["paired"]["delta"], -0.2)
        self.assertEqual(len(report["history_windows"]), 2)
        self.assertEqual(report["recommendation"]["action"], "CURRICULUM_REVIEW")
        controller.register_health({"checkpoint_id": "step-30", "observed_at": "2026-10-24T00:10:00Z", "checkpoint_integrity_verified": True})
        report = controller.report("run-3")
        self.assertEqual(report["recommendation"]["action"], "REVERT_TO_BEST")
        self.assertFalse(report["recommendation"]["automatic_training_change"])

    def test_no_false_native_evidence_and_health_pause(self):
        ledger = ReportLedger(checkpoints=2, population=10)
        controller = Controller(ledger)
        controller.register_health({"checkpoint_id": "step-10", "observed_at": "2026-10-24T00:10:00Z", "repeated_oom": True})
        report = controller.report("run-1")
        self.assertEqual(report["recommendation"]["action"], "PAUSE")
        self.assertFalse(report["recommendation"]["champion_eligible"])

    def test_no_completed_baseline_means_insufficient_evidence(self):
        ledger = ReportLedger(checkpoints=2, population=10)
        ledger.run_sets["run-0"]["state"] = "RUNNING"
        report = Controller(ledger).report("run-1")
        self.assertIsNone(report["baseline_run_id"])
        self.assertEqual(report["recommendation"]["action"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(report["evidence_status"], "NO_COMPARABLE_NATIVE_PAIRS")

    def test_default_scope_requires_full_mandatory_matrix(self):
        ledger = ReportLedger(checkpoints=2)
        del ledger.entities[("campaign_coverage_policy", "campaign")]
        report = Controller(ledger).report("run-1")
        self.assertEqual(report["coverage_scope"], "full_sme")
        self.assertFalse(report["recommendation"]["champion_eligible"])
        self.assertIn("explain", report["gates"]["missing_operations"])

    def test_reviewed_subset_is_explicitly_scoped_in_advice(self):
        report = Controller(ReportLedger(checkpoints=2)).report("run-1")
        self.assertEqual(report["coverage_scope"], "reviewed_subset")
        self.assertEqual(report["recommendation"]["champion_scope"], "reviewed_subset")
        self.assertIn("uncovered SME skills remain UNVERIFIED", report["recommendation"]["reasons"][0])

    def test_policy_cannot_change_after_campaign_runs_exist(self):
        controller = Controller(ReportLedger(checkpoints=2, population=1))
        with self.assertRaisesRegex(ContractError, "before campaign runs"):
            controller.register_coverage_policy({"campaign_id": "campaign", "required_operations": ["stats"],
                    "reviewed_by": "reviewer", "review_reference": "test-only review"})

    def test_repeated_baseline_does_not_change_frozen_reference(self):
        ledger = ReportLedger(checkpoints=2, population=10)
        ledger.run_sets["repeat-base"] = deepcopy(ledger.run_sets["run-0"])
        ledger.run_sets["repeat-base"].update(id="repeat-base", created=100)
        ledger.receipt_sets["repeat-base"] = []
        report = Controller(ledger).report("run-1")
        self.assertEqual(report["baseline_run_id"], "run-0")

    def test_repeat_checkpoint_does_not_count_as_another_training_window(self):
        ledger = ReportLedger()
        ledger.run_sets["repeat-previous"] = deepcopy(ledger.run_sets["run-1"])
        ledger.run_sets["repeat-previous"].update(id="repeat-previous", created=1.5)
        ledger.receipt_sets["repeat-previous"] = deepcopy(ledger.receipt_sets["run-1"])
        report = Controller(ledger).report("run-3")
        self.assertEqual(len(report["history_windows"]), 2)

    def test_completed_comparison_cache_refreshes_telemetry(self):
        ledger = ReportLedger(checkpoints=2)
        controller = Controller(ledger)
        with patch("spl_qlora_model_lab.controller.compare_checkpoints", wraps=compare_checkpoints) as compute:
            first = controller.report("run-1")
            calls = compute.call_count
            controller.register_health({"checkpoint_id": "step-10", "observed_at": "2026-10-24T00:10:00Z", "disk_critical": True})
            second = controller.report("run-1")
            self.assertEqual(compute.call_count, calls)
        self.assertEqual(first["recommendation"]["action"], "CONTINUE")
        self.assertEqual(second["recommendation"]["action"], "PAUSE")

    def test_plateau_against_best_detected_despite_large_gain_over_base(self):
        ledger = ReportLedger(checkpoints=5)
        # All trained checkpoints improve over base equally; only step-10 is a
        # credible new best. Step-20,30,40 establish three no-gain windows.
        for index in range(1, 5):
            checkpoint_id = f"step-{index * 10}"
            ledger.receipt_sets[f"run-{index}"] = [receipt(case, checkpoint_id).to_dict() for case in ledger.cases]
        controller = Controller(ledger)
        no_guard = controller.report("run-4")
        self.assertEqual(no_guard["best_checkpoint"], "step-10")
        self.assertFalse(no_guard["recommendation"]["champion_eligible"])
        controller.register_health({"checkpoint_id": "step-40", "observed_at": "2026-10-24T00:10:00Z",
                                    "checkpoint_integrity_verified": True, "compute_budget_exhausted": True})
        report = controller.report("run-4")
        self.assertEqual(report["recommendation"]["action"], "STOP")
        self.assertEqual(report["paired"]["delta"], 1)
        self.assertEqual(report["best_comparison"]["paired"]["delta"], 0)

    def test_invalid_telemetry_rejected(self):
        controller = Controller(ReportLedger(checkpoints=2, population=1))
        for changes in ({"repeated_oom": "true"}, {"observed_at": "2026-01-01T00:00:00Z"},
                        {"checkpoint_integrity_failed": True, "checkpoint_integrity_verified": True}):
            body = {"checkpoint_id": "step-10", "observed_at": "2026-10-24T00:10:00Z"} | changes
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                controller.register_health(body)


if __name__ == "__main__":
    unittest.main()
