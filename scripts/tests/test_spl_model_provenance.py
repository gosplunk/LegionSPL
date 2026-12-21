"""Deterministic tests for the revised derivative eligibility review."""
from copy import deepcopy
import unittest

from spl_model_provenance import evaluate_provenance


class ProvenanceTests(unittest.TestCase):
    def record(self, **changes):
        record = {
            "final_developer": {"name": "Example Research", "country": "United States"},
            "substantive_development": True,
            "evidence_verified": True,
            "evidence": ["https://example.org/model-card"],
            "base_model": {"name": "Qwen", "developer_country": "China"},
            "teacher_models": [{"name": "DeepSeek", "developer_country": "China"}],
            "quantizer": {"name": "Example Quantizer"},
        }
        return {**record, **changes}

    def test_chinese_base_and_teachers_do_not_exclude_qualifying_developer(self):
        record = self.record()
        original = deepcopy(record)
        result = evaluate_provenance(record)
        self.assertTrue(result["eligible"])
        self.assertEqual(result["base_model"], record["base_model"])
        self.assertEqual(result["teacher_models"], record["teacher_models"])
        self.assertEqual(result["quantizer"], record["quantizer"])
        self.assertEqual(record, original)
        result["base_model"]["name"] = "changed"
        self.assertEqual(record, original)

    def test_uncertain_base_is_informational(self):
        self.assertTrue(evaluate_provenance(self.record(base_model={"name": "unknown"}))["eligible"])

    def test_organization_jurisdiction_is_not_limited_to_american_developers(self):
        for country in ["Canada", "CAN", "UAE", "France"]:
            record = self.record(final_developer={"name": "Example Research", "country": country},
                                 base_model={"name": "uncertain"})
            with self.subTest(country=country):
                self.assertTrue(evaluate_provenance(record)["eligible"])

    def test_unmodified_chinese_models_remain_excluded(self):
        for name in ["Qwen", "DeepSeek"]:
            with self.subTest(name=name):
                result = evaluate_provenance(self.record(final_developer={"name": name, "country": "CN"}))
                self.assertEqual(result["status"], "excluded")

    def test_quantizing_and_renaming_unchanged_models_cannot_qualify(self):
        result = evaluate_provenance(self.record(unchanged_republication=True))
        self.assertEqual(result["status"], "excluded")
        self.assertFalse(result["eligible"])

    def test_ornith_explicit_permission_is_narrow_and_records_unknown_geography(self):
        for name in ["Ornith", "Ornith AI", "ornith-ai"]:
            result = evaluate_provenance({"final_developer": {"name": name}, "explicit_permission": True})
            self.assertTrue(result["eligible"])
            self.assertNotIn("country", result["final_developer"])
        self.assertEqual(evaluate_provenance({"final_developer": {"name": "Qwen"}, "explicit_permission": True})["status"], "pending")
        self.assertEqual(evaluate_provenance(self.record(final_developer={"name": "Ornith"}, explicit_permission=True, unchanged_republication=True))["status"], "excluded")

    def test_missing_developer_country_and_substantive_proof_remain_pending(self):
        for changes in [
            {"final_developer": None}, {"final_developer": {}},
            {"final_developer": {"name": None, "country": "US"}},
            {"final_developer": {"name": "Example", "country": None}},
            {"final_developer": {"name": "Example", "country": "unknown"}},
            {"substantive_development": False}, {"substantive_development": "true"},
            {"evidence_verified": False}, {"evidence_verified": "true"},
            {"evidence": []}, {"evidence": "https://example.org"}, {"evidence": [None]},
        ]:
            with self.subTest(changes=changes):
                self.assertEqual(evaluate_provenance(self.record(**changes))["status"], "pending")

    def test_invalid_input_fails_closed(self):
        for value in [None, [], "Ornith"]:
            with self.subTest(value=value), self.assertRaises(TypeError):
                evaluate_provenance(value)
        self.assertFalse(evaluate_provenance({})["eligible"])


if __name__ == "__main__":
    unittest.main()
