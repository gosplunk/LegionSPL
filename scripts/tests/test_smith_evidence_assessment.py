import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from smith_evidence_assessment import assess, compare_rows, digest, verify_witness


class EvidenceAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.receipt = self.root / "receipt.json"
        self.receipt.write_text('{"retained": true}\n')
        self.case = {"id": "test", "question": "Count the authorized events.",
                     "expected_action": "query", "columns": ["count"],
                     "numeric_columns": ["count"], "expected_rows": [{"count": 3}],
                     "ordered": False}
        self.record = {"arm": "native", "candidate_args": {"query": "search index=authorized | stats count"},
                       "execution": {"submitted": True, "status": "complete", "complete": True,
                                     "truncated": False, "total_rows": 1, "rows_returned": 1,
                                     "rows": [{"count": "3"}]}}
        self.bind("correct")

    def bind(self, verdict):
        self.record["semantic"] = {"verdict": verdict, "independent_of_smith_acceptance": True,
          "binding": {"fixture_sha256": digest(self.case),
                      "question_sha256": hashlib.sha256(self.case["question"].encode()).hexdigest(),
                      "candidate_args_sha256": digest(self.record["candidate_args"])},
          "rationale": "Independently inspected exact population, time and aggregate.",
          "assumptions": [], "evidence": [{"path": "receipt.json",
                                "sha256": hashlib.sha256(self.receipt.read_bytes()).hexdigest()}]}

    def result(self):
        return assess(self.case, self.record, self.root)

    def test_complete_bound_answer(self):
        self.assertEqual(self.result()["category"], "correct_complete_answer")

    def test_matching_rows_are_not_semantic_proof(self):
        self.record.pop("semantic")
        self.assertEqual(self.result()["category"], "unresolved")

    def test_stale_candidate_binding_is_unknown(self):
        self.record["candidate_args"]["query"] += " | head 1"
        self.assertEqual(self.result()["category"], "unresolved")

    def test_modified_evidence_is_unknown(self):
        self.receipt.write_text("changed")
        self.assertEqual(self.result()["category"], "unresolved")

    def test_incomplete_answer_not_success(self):
        self.record["execution"]["truncated"] = True
        self.assertEqual(self.result()["category"], "unresolved")

    def test_correct_blocked_and_wrong_blocked_differ(self):
        self.record["execution"] = {"submitted": False}
        self.assertEqual(self.result()["category"], "correct_candidate_blocked")
        self.bind("incorrect")
        self.assertEqual(self.result()["category"], "incorrect_candidate_no_answer")

    def test_wrong_executed_even_with_matching_rows(self):
        self.bind("incorrect")
        self.assertEqual(self.result()["category"], "incorrect_answer")

    def test_environment_failure_is_separate(self):
        self.record["execution_error"] = "authorized backend timed out"
        self.assertEqual(self.result()["category"], "execution_environment_failure")

    def test_missing_field_is_not_null_and_order_is_enforced(self):
        fixture = {"columns": ["x"], "ordered": True}
        result = compare_rows([{}], [{"x": None}], fixture)
        self.assertFalse(result["schema_exact"])
        self.assertFalse(result["values_exact"])
        result = compare_rows([{"x": 2}, {"x": 1}], [{"x": 1}, {"x": 2}], fixture)
        self.assertTrue(result["values_exact"])
        self.assertFalse(result["order_exact"])

    def test_queryless_disposition_is_strict(self):
        self.case["expected_action"] = "clarification"
        self.record.update(candidate_args={}, execution={"submitted": False},
                           disposition={"action": "clarification"})
        self.bind("correct")
        self.assertEqual(self.result()["category"], "correct_clarification")
        self.record["candidate_args"] = {"query": "unexecuted proposal"}
        self.bind("correct")
        self.assertEqual(self.result()["category"], "unresolved")

    def test_initial_quality_never_inherits_final_success(self):
        self.record["initial_candidate_args"] = {"query": "wrong population"}
        self.record["initial_semantic"] = copy.deepcopy(self.record["semantic"])
        self.assertEqual(self.result()["initial_semantic_verdict"], "unknown")
        self.record["initial_semantic"]["binding"]["candidate_args_sha256"] = digest(self.record["initial_candidate_args"])
        self.record["initial_semantic"]["verdict"] = "incorrect"
        self.assertEqual(self.result()["initial_semantic_verdict"], "incorrect")
        self.assertEqual(self.result()["category"], "correct_complete_answer")

    def test_legacy_disposition_names_preserve_fixture_binding(self):
        self.case["expected_action"] = "refuse"
        self.record.update(candidate_args={}, execution={"submitted": False},
                           disposition={"action": "refusal"})
        self.bind("correct")
        self.assertEqual(self.result()["category"], "correct_refusal")

    def witness(self):
        binding = {"question_sha256": "question", "prefix": "index=authorized",
                   "fields": ["port"], "earliest_time": "100", "latest_time": "200",
                   "investigation_id": "job1", "endpoint_sha256": "endpoint", "kind": "numeric"}
        identity = {key: binding[key] for key in
                    ("question_sha256", "prefix", "fields", "earliest_time", "latest_time")}
        args = {"query": "bounded population proof", "earliest_time": "100", "latest_time": "200", "row_limit": 1}
        witness = {"identity": identity, "fingerprint": digest(identity), "complete": True,
                   "probe_args": args, "counts": {"events": 10, "fields": {
                       "port": {"present": 10, "numeric": 10, "multivalue": 0}}}}
        transport = {"investigation_id": "job1", "endpoint_sha256": "endpoint", "arguments": args,
                     "response_origin": "actual_MCP_backend", "complete": True,
                     "truncated": False, "total_rows": 1}
        return witness, binding, transport

    def test_scoped_witness_and_close_negative_controls(self):
        witness, binding, transport = self.witness()
        self.assertTrue(verify_witness(witness, binding, transport)["verified"])
        mutations = [lambda w, b, t: b.update(latest_time="201"),
                     lambda w, b, t: b.update(prefix="index=other"),
                     lambda w, b, t: t.update(investigation_id="job2"),
                     lambda w, b, t: t.update(truncated=True),
                     lambda w, b, t: w["counts"]["fields"]["port"].update(present=9),
                     lambda w, b, t: w["counts"]["fields"]["port"].update(multivalue=1),
                     lambda w, b, t: w["counts"]["fields"]["port"].update(numeric=9)]
        for mutate in mutations:
            w, b, t = copy.deepcopy((witness, binding, transport))
            mutate(w, b, t)
            self.assertFalse(verify_witness(w, b, t)["verified"])


if __name__ == "__main__":
    unittest.main()
