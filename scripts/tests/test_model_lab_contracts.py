"""Pure contracts/statistical tests: synthetic values are never live evidence."""
from dataclasses import FrozenInstanceError, replace
import unittest

from spl_qlora_model_lab.contracts import (
    Checkpoint, ContractError, InferenceContract, Receipt, Scenario, compare_rows, digest, validate_pool,
)
from spl_qlora_model_lab.analytics import compare_checkpoints as compare_full_sme, clustered_paired_bootstrap, curriculum_proposals, paired_bootstrap, recommend


def compare_checkpoints(*args, **kwargs):
    # These pure math tests use a declared stats-only study scope. The separate
    # default-scope test proves this cannot stand in for the full SME matrix.
    kwargs.setdefault("required_operations", ("stats",))
    return compare_full_sme(*args, **kwargs)


H = "a" * 64
H2 = "b" * 64


def scenario(case_id="case-1", **changes):
    values = dict(
        case_id=case_id, prompt=f"Count failed Linux logins in fixture {case_id}", use_class="development",
        benchmark_digest=H, fixture_digest=H, oracle_digest=H,
        qualification_receipt="owner:witness-1", qualified=True, expires_at="2099-01-03T00:00:00Z",
        time_anchor="2026-01-01T00:00:00Z", earliest=1767225600, latest=1767312000,
        indexes=("lab_auth",), sourcetypes=("linux:auth",), fields=("user", "status"), operations=("stats",),
        environment_family="Linux", environment_template=f"linux-template-{case_id}",
        source_combination=f"source-family-{case_id}", entity_graph=f"graph-{case_id}", seed=f"seed-{case_id}",
        question_fingerprint=f"question-{case_id}", expected_rows=({"count": 2},), columns=("count",),
        column_types={"count": "integer"}, splunk_version="10.0.0", ta_versions={"linux": "1.0"},
        tenant_field="lab_run_id", tenant_value="fixture-1",
    )
    values.update(changes)
    return Scenario(**values)


def receipt(case, checkpoint="base", verdict="NATIVE_PASS", **changes):
    values = dict(
        receipt_id=f"{checkpoint}:{case.case_id}", checkpoint_id=checkpoint, case_id=case.case_id,
        benchmark_digest=case.benchmark_digest, fixture_digest=case.fixture_digest, inference_digest=H,
        scenario_digest=case.digest, oracle_digest=case.oracle_digest, use_class=case.use_class,
        verdict=verdict, evidence_source="native", completed_at="2026-10-24T00:00:00Z",
        native_job_id="owned-job-1", query_hash=H, response_hash=H,
        grader_digest=H,
    )
    values.update(changes)
    return Receipt(**values)


def report_population(size=100, candidate_pass=True, *, use_class="development"):
    cases = [scenario(str(index), use_class=use_class) for index in range(size)]
    base = [receipt(case, verdict="NATIVE_FAIL", failure_category="AGGREGATION") for case in cases]
    candidate = [receipt(case, "checkpoint", verdict="NATIVE_PASS" if candidate_pass else "NATIVE_FAIL",
                         failure_category=None if candidate_pass else "AGGREGATION") for case in cases]
    return cases, base, candidate


class ContractTests(unittest.TestCase):
    def test_serialization_frozen_and_digest(self):
        case = scenario()
        self.assertEqual(case, Scenario.from_dict(case.to_dict()))
        self.assertEqual(case.digest, digest(case.to_dict()))
        with self.assertRaises(FrozenInstanceError):
            case.case_id = "changed"
        with self.assertRaises(TypeError):
            case.expected_rows[0]["count"] = 10
        with self.assertRaises(TypeError):
            case.column_types["count"] = "string"

    def test_unknown_missing_and_strict_boolean_rejected(self):
        values = scenario().to_dict()
        values["model_says_qualified"] = True
        with self.assertRaises(ContractError):
            Scenario.from_dict(values)
        values.pop("model_says_qualified")
        values.pop("oracle_digest")
        with self.assertRaises(ContractError):
            Scenario.from_dict(values)
        with self.assertRaises(ContractError):
            scenario(qualified="true")
        with self.assertRaises(ContractError):
            scenario(ordered=1)

    def test_qualification_scope_fixture_expiry(self):
        for changes in ({"qualified": False}, {"indexes": ("*",)}, {"tenant_value": ""},
                        {"tenant_field": "foo OR index"}, {"latest": 0},
                        {"time_anchor": "2026-01-01"}, {"fixture_digest": "fake"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                scenario(**changes)
        scenario().ensure_live(now=1780000000)
        with self.assertRaisesRegex(ContractError, "FIXTURE_EXPIRED"):
            scenario(expires_at="2026-02-01T00:00:00Z").ensure_live(now=1780000000)

    def test_zero_oracle_requires_independent_negative_control(self):
        with self.assertRaises(ContractError):
            scenario(expected_rows=())
        with self.assertRaises(ContractError):
            scenario(expected_rows=(), qualified_zero=True)
        case = scenario(expected_rows=(), qualified_zero=True, negative_control_receipt="witness-zero")
        self.assertEqual(case.expected_rows, ())
        with self.assertRaises(ContractError):
            scenario(qualified_zero=True, negative_control_receipt="witness-zero")

    def test_oracle_shape_types_nonfinite_and_non_generation(self):
        for changes in ({"expected_rows": ({"wrong": 2},)}, {"expected_rows": ({"count": "2"},)},
                        {"expected_rows": ({"count": float("nan")},)}, {"task_family": "explain"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                scenario(**changes)
        for operation in ("explain", "repair", "invalid_spl"):
            with self.subTest(operation=operation), self.assertRaisesRegex(ContractError, "generation native rows"):
                scenario(operations=(operation,))

    def test_inference_contract_deep_freezes_recipe(self):
        decoding = {"temperature": 0.0, "seed": 42}
        contract = InferenceContract("chat-v1", "You write SPL.", "rev-1", "nf4", "engine-v1", decoding, 4096, "worker-tls-id")
        decoding["temperature"] = 1
        self.assertEqual(contract.decoding["temperature"], 0)
        self.assertEqual(contract, InferenceContract.from_dict(contract.to_dict()))
        with self.assertRaises(ContractError):
            replace(contract, decoding={"temperature": float("nan")})

    def test_checkpoint_completed_adapter_provenance_required(self):
        base = Checkpoint("base", "repo", "revision", H, H, "tokenizer", "2026-10-24T00:00:00Z", H)
        self.assertEqual(base, Checkpoint.from_dict(base.to_dict()))
        with self.assertRaises(ContractError):
            replace(base, ready=False)
        with self.assertRaises(ContractError):
            replace(base, adapter_digest=H)
        with self.assertRaises(ContractError):
            replace(base, step=10)
        adapter = replace(base, checkpoint_id="step-10", step=10, adapter_digest=H, dataset_digest=H,
                          recipe={"r": 16, "alpha": 32, "dropout": 0, "modules": ["q_proj"]})
        self.assertEqual(adapter.recipe["modules"], ("q_proj",))

    def test_worker_payload_never_contains_oracle(self):
        payload = scenario(use_class="promotion").worker_prompt()
        self.assertNotIn("expected_rows", payload)
        self.assertNotIn("oracle_digest", payload)
        self.assertNotIn("qualification_receipt", payload)
        self.assertEqual(payload["tenant_value"], "fixture-1")

    def test_receipt_native_evidence_and_failure_classes(self):
        case = scenario()
        for changes in ({"native_job_id": None}, {"query_hash": None}, {"evidence_source": "screen"},
                        {"failure_category": "SPLUNK_UNAVAILABLE"}, {"failure_category": "AGGREGATION"}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                receipt(case, **changes)
        for verdict in ("BLOCKED", "INCONCLUSIVE"):
            with self.assertRaises(ContractError):
                receipt(case, verdict=verdict, failure_category="AGGREGATION")
        with self.assertRaises(ContractError):
            receipt(case, costs={"gpu_seconds": -1})
        with self.assertRaisesRegex(ContractError, "grader fingerprint"):
            receipt(case, grader_digest=None)

    def test_sealed_public_receipt_contains_no_case_evidence(self):
        output = receipt(scenario(use_class="confirmation"), details={"query": "secret", "expected": [2]}).public_dict()
        self.assertNotIn("case_id", output)
        self.assertNotIn("details", output)
        self.assertNotIn("receipt_id", output)

    def test_cross_split_lineage_and_normalized_near_duplicate(self):
        original = scenario(use_class="training")
        for field in ("environment_template", "source_combination", "entity_graph", "seed", "question_fingerprint"):
            second = scenario("different", use_class="development", **{field: getattr(original, field)})
            with self.subTest(field=field), self.assertRaises(ContractError):
                validate_pool((original, second))
        with self.assertRaises(ContractError):
            validate_pool((original, scenario("different", prompt=original.prompt.upper() + "!")))
        with self.assertRaises(ContractError):
            validate_pool((original, original))

    def test_numeric_fixture_changes_do_not_create_a_holdout(self):
        train = scenario("1", use_class="training")
        dev = scenario("200", use_class="development")
        with self.assertRaisesRegex(ContractError, "near-duplicate|numeric_question"):
            validate_pool((train, dev))


class RowComparisonTests(unittest.TestCase):
    def compare(self, actual, expected=({"count": 2},), **changes):
        values = {"columns": ("count",), "column_types": {"count": "integer"}}
        values.update(changes)
        return compare_rows(actual, expected, **values)

    def test_correct_wrong_and_false_zero(self):
        self.assertTrue(self.compare([{"count": 2}]).matched)
        self.assertFalse(self.compare([{"count": 0}]).matched)
        self.assertFalse(self.compare([]).matched)
        self.assertFalse(self.compare([], expected=[]).matched)
        self.assertTrue(self.compare([], expected=[], qualified_zero=True).matched)

    def test_shape_cardinality_types_nulls(self):
        for actual in ([{"other": 2}], [{"count": "2"}], [{"count": True}], [{"count": 2}, {"count": 2}], [{"count": None}]):
            with self.subTest(actual=actual):
                self.assertFalse(self.compare(actual).matched)
        self.assertTrue(self.compare([{"count": None}], expected=[{"count": None}]).matched)

    def test_duplicate_multiplicity_and_order(self):
        expected = [{"count": 1}, {"count": 2}, {"count": 2}]
        actual = [{"count": 2}, {"count": 2}, {"count": 1}]
        self.assertTrue(self.compare(actual, expected).matched)
        self.assertFalse(self.compare(actual, expected, ordered=True).matched)
        self.assertFalse(self.compare([{"count": 1}, {"count": 1}, {"count": 2}], expected).matched)

    def test_multivalue_order_and_types(self):
        expected = [{"count": ["one", "two", None]}]
        types = {"count": "multivalue"}
        self.assertTrue(self.compare(expected, expected, column_types=types).matched)
        self.assertFalse(self.compare([{"count": ["two", "one", None]}], expected, column_types=types).matched)
        self.assertFalse(self.compare([{"count": [1]}], [{"count": [True]}], column_types=types).matched)

    def test_tolerance_uses_non_greedy_matching(self):
        # First actual can match either expected; second can match only first.
        actual, expected = [{"count": 1.5}, {"count": 0.5}], [{"count": 1.0}, {"count": 2.0}]
        self.assertTrue(self.compare(actual, expected, column_types={"count": "number"}, numeric_tolerance=0.6).matched)
        self.assertFalse(self.compare(actual, expected, column_types={"count": "number"}, numeric_tolerance=0.4).matched)

    def test_direct_comparator_rejects_invalid_oracle(self):
        self.assertEqual(self.compare([{"count": "2"}], expected=[{"count": "2"}]).category, "ORACLE_INVALID")
        self.assertEqual(self.compare([], expected=[{"other": 2}]).category, "ORACLE_INVALID")
        self.assertEqual(self.compare([{"count": 2}], numeric_tolerance=float("inf")).category, "ORACLE_INVALID")

    def test_large_integer_float_precision_is_not_erased(self):
        expected = [{"count": 9007199254740993}]
        actual = [{"count": 9007199254740992.0}]
        self.assertFalse(self.compare(actual, expected, column_types={"count": "number"}).matched)
        self.assertFalse(self.compare(actual, expected, column_types={"count": "number"}, numeric_tolerance=0.5).matched)
        self.assertTrue(self.compare(actual, expected, column_types={"count": "number"}, numeric_tolerance=1.0).matched)


class AnalyticsTests(unittest.TestCase):
    def test_true_pair_delta_and_bootstrap_gate(self):
        cases, base, candidate = report_population()
        report = compare_checkpoints(base, candidate, cases, bootstrap_samples=100)
        self.assertEqual(report["counts"]["comparable_native_pairs"], 100)
        self.assertEqual(report["paired"]["delta"], 1.0)
        self.assertEqual(report["paired"]["ci95"], [1.0, 1.0])
        self.assertTrue(report["recommendation"]["champion_eligible"])
        self.assertEqual(report["recommendation"]["action"], "CONTINUE")
        self.assertEqual(report["coverage"]["stats"]["status"], "NATIVE_PASS")
        self.assertEqual(report["coverage"]["cim"]["status"], "UNTESTED")
        self.assertEqual(report["recommendation"]["champion_scope"], "reviewed_subset")

    def test_default_full_sme_scope_blocks_stats_only_champion(self):
        cases, base, candidate = report_population()
        report = compare_full_sme(base, candidate, cases, bootstrap_samples=100)
        self.assertEqual(report["coverage_scope"], "full_sme")
        self.assertIn("explain", report["gates"]["missing_operations"])
        self.assertFalse(report["recommendation"]["champion_eligible"])

    def test_tiny_sample_never_champion(self):
        cases, base, candidate = report_population(10)
        report = compare_checkpoints(base, candidate, cases, bootstrap_samples=100)
        self.assertEqual(report["recommendation"]["action"], "INSUFFICIENT_EVIDENCE")
        self.assertFalse(report["recommendation"]["champion_eligible"])
        with self.assertRaises(ContractError):
            compare_checkpoints(base, candidate, cases, min_pairs=10)

    def test_many_seeds_from_one_family_never_certify_representative_suite(self):
        cases, base, candidate = report_population(100)
        cases = [replace(case, environment_template="one-family") for case in cases]
        base = [replace(item, scenario_digest=case.digest) for item, case in zip(base, cases)]
        candidate = [replace(item, scenario_digest=case.digest) for item, case in zip(candidate, cases)]
        report = compare_checkpoints(base, candidate, cases, bootstrap_samples=100)
        self.assertTrue(report["gates"]["sample_sufficient"])
        self.assertEqual(report["paired"]["independent_groups"], 1)
        self.assertFalse(report["gates"]["representative_sufficient"])
        self.assertEqual(report["recommendation"]["action"], "INSUFFICIENT_EVIDENCE")

    def test_shared_source_families_form_connected_dependence_groups(self):
        cases, base, candidate = report_population(100)
        cases = [replace(case, source_combination="one-source-family") for case in cases]
        base = [replace(item, scenario_digest=case.digest) for item, case in zip(base, cases)]
        candidate = [replace(item, scenario_digest=case.digest) for item, case in zip(candidate, cases)]
        report = compare_checkpoints(base, candidate, cases, bootstrap_samples=100)
        self.assertEqual(report["paired"]["independent_groups"], 1)
        self.assertFalse(report["recommendation"]["champion_eligible"])

    def test_mock_native_labels_do_not_become_live_evidence(self):
        cases, base, candidate = report_population(10)
        for source in ("mock", "simulation"):
            report = compare_checkpoints(base, [replace(item, evidence_source=source) for item in candidate], cases)
            self.assertEqual(report["counts"]["comparable_native_pairs"], 0)
            self.assertEqual(report["counts"]["excluded_simulation"], 10)
            self.assertIsNone(report["paired"]["delta"])

    def test_outage_and_screen_are_not_model_error(self):
        cases, base, candidate = report_population(3)
        candidate[0] = replace(candidate[0], verdict="BLOCKED", evidence_source="controller", failure_category="SPLUNK_UNAVAILABLE")
        candidate[1] = replace(candidate[1], verdict="SCREENED_ONLY", evidence_source="screen")
        report = compare_checkpoints(base, candidate, cases)
        self.assertEqual(report["counts"]["candidate_failed"], 0)
        self.assertEqual(report["counts"]["candidate_inconclusive"], 1)
        self.assertEqual(report["counts"]["screened_only"], 1)
        self.assertEqual(report["counts"]["comparable_native_pairs"], 1)

    def test_frozen_identity_config_and_duplicate_mismatches_rejected(self):
        cases, base, candidate = report_population(1)
        for field in ("benchmark_digest", "fixture_digest", "scenario_digest", "oracle_digest", "inference_digest"):
            with self.subTest(field=field), self.assertRaises(ContractError):
                compare_checkpoints(base, [replace(candidate[0], **{field: H2})], cases)
        with self.assertRaises(ContractError):
            compare_checkpoints(base, candidate * 2, cases)
        with self.assertRaisesRegex(ContractError, "grader fingerprints"):
            compare_checkpoints(base, [replace(candidate[0], grader_digest=H2)], cases)

    def test_native_receipt_must_complete_while_fixture_is_valid(self):
        cases, base, candidate = report_population(1)
        for completed_at in ("2025-12-31T23:59:59Z", "2099-01-03T00:00:00Z"):
            with self.subTest(completed_at=completed_at), self.assertRaisesRegex(ContractError, "fixture lifetime"):
                compare_checkpoints(base, [replace(candidate[0], completed_at=completed_at)], cases)
        # Current fixture expiry is irrelevant to historical evidence if the
        # immutable native receipt completed inside its qualified lifetime.
        historical = scenario("historic", expires_at="2026-03-01T00:00:00Z")
        report = compare_checkpoints([receipt(historical, completed_at="2026-02-01T00:00:00Z")],
                                     [receipt(historical, "candidate", completed_at="2026-02-01T00:00:00Z")], [historical])
        self.assertEqual(report["counts"]["comparable_native_pairs"], 1)

    def test_missing_and_required_coverage_fail_gate(self):
        cases, base, candidate = report_population()
        report = compare_checkpoints(base, candidate, cases, required_operations=("stats", "multivalue"), bootstrap_samples=100)
        self.assertEqual(report["gates"]["missing_operations"], ["multivalue"])
        self.assertFalse(report["recommendation"]["champion_eligible"])
        report = compare_checkpoints(base[:-1], candidate, cases, bootstrap_samples=100)
        self.assertEqual(report["counts"]["baseline_missing"], 1)
        self.assertFalse(report["gates"]["population_complete"])

    def test_operation_environment_source_diagnostics_costs_and_conflict(self):
        cases, base, candidate = report_population(2)
        base[0] = replace(base[0], verdict="NATIVE_PASS", failure_category=None)
        candidate[0] = replace(candidate[0], verdict="NATIVE_FAIL", failure_category="AGGREGATION", screen_verdict="PASS", costs={"gpu_seconds": 2.5})
        report = compare_checkpoints(base, candidate, cases)
        self.assertEqual(report["slices"]["operations"]["stats"]["regressions"], 1)
        self.assertEqual(report["slices"]["environments"]["Linux"]["pairs"], 2)
        self.assertEqual(report["costs"]["candidate"]["gpu_seconds"], 2.5)
        self.assertEqual(report["screen_native_disagreements"], 1)
        self.assertEqual(report["regression_receipts"][0]["receipt_id"], candidate[0].receipt_id)

    def test_sealed_reports_aggregate_only_and_no_curriculum(self):
        cases, base, candidate = report_population(2, use_class="promotion")
        report = compare_checkpoints(base, candidate, cases)
        self.assertEqual(report["slices"], {})
        self.assertEqual(report["coverage"], {})
        self.assertEqual(report["regression_receipts"], [])
        with self.assertRaises(ContractError):
            curriculum_proposals(report, [])

    def test_curriculum_only_training_lineage_no_answers(self):
        cases, base, candidate = report_population(1, candidate_pass=False)
        report = compare_checkpoints(base, candidate, cases)
        training = scenario("training-other", prompt="Compute a training source summary", use_class="training")
        proposals = curriculum_proposals(report, [training], cases)
        self.assertEqual(proposals[0]["training_case_ids"], ["training-other"])
        self.assertNotIn("expected_rows", str(proposals))
        self.assertNotIn(cases[0].prompt, str(proposals))
        with self.assertRaises(ContractError):
            curriculum_proposals(report, cases)
        leaked = replace(training, environment_template=cases[0].environment_template)
        with self.assertRaises(ContractError):
            curriculum_proposals(report, [leaked], cases)

    def test_health_pause_and_regression_requires_stability(self):
        cases, base, candidate = report_population()
        report = compare_checkpoints(candidate, base, cases, bootstrap_samples=100)
        self.assertEqual(report["recommendation"]["action"], "CURRICULUM_REVIEW")
        self.assertEqual(recommend(report, health={"repeated_oom": True})["action"], "PAUSE")
        self.assertEqual(recommend(report, history=[report], best_comparison=report, health={"checkpoint_integrity_verified": True})["action"], "REVERT_TO_BEST")
        self.assertNotEqual(recommend(report, history=[report], best_comparison=report)["action"], "REVERT_TO_BEST")

    def test_stop_requires_three_eligible_windows_and_compute_guard(self):
        cases, base, candidate = report_population(100, candidate_pass=False)
        report = compare_checkpoints(base, candidate, cases, bootstrap_samples=100)
        self.assertEqual(recommend(report, history=[report, report])["action"], "CONTINUE")
        self.assertEqual(recommend(report, history=[report, report], health={"compute_budget_exhausted": True, "checkpoint_integrity_verified": True})["action"], "STOP")

    def test_bootstrap_reproducible_and_retains_pairing(self):
        differences = [-1, 0, 0, 1, 1, 1]
        first = paired_bootstrap(differences, samples=200, seed=41)
        self.assertEqual(first, paired_bootstrap(differences, samples=200, seed=41))
        self.assertLessEqual(first[0], sum(differences) / len(differences))
        self.assertGreaterEqual(first[1], sum(differences) / len(differences))

    def test_cluster_bootstrap_keeps_correlated_cases_together(self):
        groups = [[1] * 50, [-1] * 50]
        low, high = clustered_paired_bootstrap(groups, samples=200)
        self.assertEqual((low, high), (-1, 1))
        independent = paired_bootstrap(groups[0] + groups[1], samples=200)
        self.assertGreater(independent[0], low)
        self.assertLess(independent[1], high)


if __name__ == "__main__":
    unittest.main()
