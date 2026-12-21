"""Explicit aggregate input/alias grammar and local explanatory negation."""
import unittest

from analyst_requirements import build_analyst_requirement_contract
from question_intelligence import infer_analytical_shape_hints


def measures(question):
    return [(m["function"], m.get("field_hint", ""), m["name_hint"], m.get("field_is_literal", False))
            for m in infer_analytical_shape_hints(question)["measures"]]


class SourceMeasureGrammarTests(unittest.TestCase):
    def test_numeric_extrema_preserve_exact_field_and_alias(self):
        for function, expected in (("maximum", "max"), ("minimum", "min")):
            for field in ("SIZE", "response.Bytes", "_duration"):
                question = f"Return {function} numeric {field} as chosen_value by COMMAND."
                self.assertEqual(measures(question), [(expected, field, "chosen_value", True)])
                contract = build_analyst_requirement_contract(question)
                self.assertEqual([(m.function, m.field, m.name, m.field_is_literal) for m in contract.measures],
                                 [(expected, field, "chosen_value", True)])

    def test_aliased_extrema_do_not_absorb_modifier_or_alias_into_field(self):
        self.assertEqual(measures("Return maximum numeric SIZE as max_size by COMMAND."),
                         [("max", "SIZE", "max_size", True)])
        self.assertEqual(measures("Return latest of _time as seen_time by host."),
                         [("latest", "_time", "seen_time", True)])

    def test_coordinated_field_counts_preserve_process_source_identity(self):
        question = "For each host count all events as events, non-null process values as process_values, and distinct process values as processes."
        self.assertEqual(set(measures(question)),
                         {("count", "", "events", False), ("count", "process", "process_values", True), ("dc", "process", "processes", True)})
        contract = build_analyst_requirement_contract(question)
        self.assertEqual({(m.function, m.field, m.name, m.field_is_literal) for m in contract.measures},
                         {("count", "", "events", False), ("count", "process", "process_values", True), ("dc", "process", "processes", True)})

    def test_negated_assumption_cannot_replace_literal_distinct_measure(self):
        base = "By host count records as records and distinct PID values as pids."
        annotated = base + " PID values are counted within each group, not assumed globally unique processes."
        self.assertEqual(measures(base), measures(annotated))
        self.assertIn(("dc", "PID", "pids", True), measures(annotated))
        self.assertFalse(any(m[1] == "process_name" for m in measures(annotated)))
        # A later independent analytical instruction remains active.
        mixed = annotated + " Count distinct Image as images by host."
        self.assertIn(("dc", "Image", "images", True), measures(mixed))

    def test_negated_explanation_is_not_global_negation_disable(self):
        question = "Count distinct destination_ip as destinations by host. Do not assume unique processes. Count non-null user values as user_values by host."
        self.assertIn(("dc", "destination_ip", "destinations", True), measures(question))
        self.assertIn(("count", "user", "user_values", True), measures(question))
        same_sentence = "Do not assume globally unique processes, but count distinct PID as pids by host."
        self.assertIn(("dc", "PID", "pids", True), measures(same_sentence))

    def test_literal_modifier_and_native_foreach_groups_preserve_source_fields(self):
        for clause in ("By host and literal USER", "For each http_method", "Per literal status", "Group by literal_FIELD"):
            question = clause + " count events as events."
            hints = infer_analytical_shape_hints(question)
            if "literal_FIELD" not in clause:
                self.assertFalse(any(field.startswith("literal_") for field in hints["dimensions"]))
            expected = "USER" if "USER" in clause else "http_method" if "http_method" in clause else "status" if "status" in clause else "literal_FIELD"
            self.assertIn(expected, hints["literal_dimensions"])
        conceptual = infer_analytical_shape_hints("For each method count events.")
        self.assertEqual(conceptual["literal_dimensions"], [])

    def test_elementwise_calculation_and_ordering_do_not_create_native_groups(self):
        hints = infer_analytical_shape_hints(
            "For each event calculate items_in_event as the number of extracted items. Count events for each items_in_event as events."
        )
        self.assertNotIn("event", hints["dimensions"])
        self.assertNotIn("items_in_event_as", hints["dimensions"])
        self.assertIn("items_in_event", hints["dimensions"])
        self.assertNotIn("items_in_event", hints["literal_dimensions"])
        hints = infer_analytical_shape_hints("Count events for each distinct extracted response_type.")
        self.assertIn("response_type", hints["dimensions"])
        self.assertNotIn("extracted_response_type", hints["dimensions"])
        ordered = infer_analytical_shape_hints("Count events. Return ordered by sample_epoch ascending, then by source_name.")
        self.assertNotIn("sample_epoch", ordered["literal_dimensions"])
        self.assertNotIn("source_name", ordered["literal_dimensions"])

    def test_arithmetic_is_not_grouping_and_sorted_cells_are_not_cardinality(self):
        hints = infer_analytical_shape_hints("For each http_method, sum raw_bytes and divide that sum by 1024, naming the result kibibytes.")
        self.assertEqual(hints["dimensions"], ["http_method"])
        sorted_cells = infer_analytical_shape_hints("Within each multivalue output cell return unique values sorted lexicographically.")
        self.assertFalse(any(m["function"] == "dc" and m.get("field_hint") == "value" for m in sorted_cells["measures"]))
        explanation = infer_analytical_shape_hints("Count events for each distinct extracted kind; an event with several distinct values contributes once to each value, without positional pairing.")
        self.assertFalse(any(m["function"] == "dc" and m.get("field_hint") == "value" for m in explanation["measures"]))
        explicit = infer_analytical_shape_hints("Count distinct values of Label by host.")
        self.assertTrue(any(m["function"] == "dc" and m.get("field_hint") == "Label" for m in explicit["measures"]))

    def test_value_sets_after_return_are_not_coordinated_count_fields(self):
        question = "Count events by host and return unique Label values as labels."
        self.assertFalse(any(m[0] == "dc" and m[1] == "Label" for m in measures(question)))


if __name__ == "__main__":
    unittest.main()
