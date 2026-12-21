"""Generic field aggregate aliases, ranked groups, and bounded time outputs."""
import unittest
from question_intelligence import infer_analytical_shape_hints
from analyst_requirements import build_analyst_requirement_contract


class BoundedMeasureRankingGrammarTests(unittest.TestCase):
    def test_conjunctive_aliased_sums_preserve_fields_and_aliases(self):
        for question in (
            "By action count log records and sum packets as packets and sum bytes as traffic_bytes.",
            "In occupied UTC 30-minute buckets return sample_epoch, sum packets as packets and sum bytes as traffic_bytes.",
        ):
            hints = infer_analytical_shape_hints(question)
            sums = {(m["field_hint"], m["name_hint"], m["field_is_literal"]) for m in hints["measures"] if m["function"] == "sum"}
            self.assertEqual(sums, {("packets", "packets", True), ("bytes", "traffic_bytes", True)})

    def test_sum_used_by_following_arithmetic_keeps_exact_source(self):
        hints = infer_analytical_shape_hints("For each http_method, sum raw_bytes and divide that sum by 1024, naming the result kibibytes.")
        self.assertIn(("sum", "raw_bytes", True), [(m["function"], m.get("field_hint"), m.get("field_is_literal")) for m in hints["measures"]])
        self.assertEqual(hints["dimensions"], ["http_method"])

    def test_ranked_literal_groups_support_explicit_aggregate_metric(self):
        hints = infer_analytical_shape_hints("Return the seven resource_path values with greatest sum of response_bytes as traffic; break ties by resource_path alphabetically.")
        self.assertEqual(hints["dimensions"], ["resource_path"])
        self.assertEqual(hints["literal_dimensions"], ["resource_path"])
        self.assertEqual(hints["ranking"], {"direction": "desc", "limit": 7})
        self.assertIn(("sum", "response_bytes", "traffic"), [(m["function"], m.get("field_hint"), m["name_hint"]) for m in hints["measures"]])

    def test_bounded_result_nouns_and_chronology(self):
        for phrase, direction, limit in (
            ("Return the first 20 groups ordered by sample_epoch ascending", "asc", 20),
            ("Return the earliest twelve buckets ordered by sample_epoch ascending", "asc", 12),
            ("Return the latest 4 buckets", "desc", 4),
            ("Return up to 12 rows ordered by score descending", "desc", 12),
        ):
            hints = infer_analytical_shape_hints("Count events. " + phrase)
            self.assertEqual(hints["ranking"], {"direction": direction, "limit": limit})
            self.assertFalse(any(m["function"] in {"earliest", "latest"} for m in hints["measures"]))
        self.assertEqual(infer_analytical_shape_hints("Events in the earliest 12-minute timeout.")["ranking"], {})

    def test_occupied_bucket_group_keeps_additional_literal_dimensions(self):
        hints = infer_analytical_shape_hints("Group occupied UTC 15-minute buckets and status; return sample_epoch and status.")
        self.assertIn("status", hints["literal_dimensions"])
        self.assertNotIn("bucket", hints["dimensions"])
        self.assertEqual(hints["time_bin"], "15m")
        contract = build_analyst_requirement_contract("Group occupied UTC 15-minute buckets and status; return sample_epoch and status.")
        self.assertTrue(any(item.kind == "literal_dimension" and item.value == "status" for item in contract.required_literals))

    def test_word_number_metric_rankings_do_not_invent_count_or_groups(self):
        for clause, limit, direction in (
            ("Return the five groups with most files", 5, "desc"),
            ("Return the six COMMAND groups with largest endpoint_strings", 6, "desc"),
            ("Return the three clients with fewest names", 3, "asc"),
            ("Return the five greatest max_size values", 5, "desc"),
        ):
            hints = infer_analytical_shape_hints("By COMMAND count distinct NAME as files. " + clause + ".")
            self.assertEqual(hints["ranking"], {"direction": direction, "limit": limit})
            self.assertFalse(any(m["function"] == "count" for m in hints["measures"]))
            self.assertNotIn("max_size", hints["dimensions"])
        self.assertEqual(infer_analytical_shape_hints("Describe the five clients with most names.")["ranking"], {})
        self.assertEqual(infer_analytical_shape_hints("Return five minutes of records with most errors.")["ranking"], {})

    def test_presence_declared_group_fields_reuse_exact_source_identity(self):
        question = "Keep nonempty process. By process count events as events and distinct host as hosts."
        hints = infer_analytical_shape_hints(question)
        self.assertIn("process", hints["literal_dimensions"])
        contract = build_analyst_requirement_contract(question)
        self.assertTrue(any(item.kind == "literal_dimension" and item.value == "process" for item in contract.required_literals))
        conceptual = infer_analytical_shape_hints("By process count events.")
        self.assertNotIn("process", conceptual["literal_dimensions"])
        negated = infer_analytical_shape_hints("Do not require nonempty process. By process count events.")
        self.assertNotIn("process", negated["literal_dimensions"])

    def test_literal_distinct_string_counts_and_coordinated_events(self):
        question = "By COMMAND count distinct literal NAME strings as endpoint_strings and events as hits."
        hints = infer_analytical_shape_hints(question)
        measures = {(m["function"], m.get("field_hint", ""), m["name_hint"], m.get("field_is_literal", False)) for m in hints["measures"]}
        self.assertEqual(measures, {("dc", "NAME", "endpoint_strings", True), ("count", "", "hits", False)})
        contract = build_analyst_requirement_contract(question)
        self.assertEqual({(m.function, m.field, m.name) for m in contract.measures}, {("dc", "NAME", "endpoint_strings"), ("count", "", "hits")})
        values = infer_analytical_shape_hints("Return unique NAME strings as names by COMMAND.")
        self.assertFalse(any(m["function"] == "dc" for m in values["measures"]))
        renamed = infer_analytical_shape_hints("Return events as labels.")
        self.assertFalse(any(m["name_hint"] == "labels" for m in renamed["measures"]))
        conditional = infer_analytical_shape_hints("Count failed events as failed_count by host.")
        self.assertFalse(any(m["name_hint"] == "failed_count" and m.get("field_hint", "") == "" for m in conditional["measures"]))


if __name__ == "__main__":
    unittest.main()
