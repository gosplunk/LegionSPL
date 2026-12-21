"""Dataset and extraction-source identities stay separate at their producer."""
import unittest

from question_intelligence import extract_explicit_dataset_locks, infer_analytical_shape_hints
from analyst_requirements import build_analyst_requirement_contract


class DatasetSourceIdentityTests(unittest.TestCase):
    def test_extraction_fields_cannot_become_reserved_indexes(self):
        for phrase in (
            "extract JSON array path answers{} from _raw into answers",
            "extract the top-level JSON path bytes from _payload into byte_count",
            "parse XML field RequestName from _message into request_name",
            "spath input field from _json_document into value",
            "rex capture from _original into client",
        ):
            question = "In index Web-Capture, sourcetype=stream:http, " + phrase
            with self.subTest(phrase=phrase):
                self.assertEqual(extract_explicit_dataset_locks(question)["indexes"], ["Web-Capture"])
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.dataset_locks.indexes, ("Web-Capture",))

    def test_explicit_reserved_index_and_legacy_from_remain_authoritative(self):
        for phrase in (
            "Count events from _internal",
            "Count events in _audit",
            "Extract JSON path message from index _archive into value",
            "Extract JSON values in the _raw index",
        ):
            with self.subTest(phrase=phrase):
                expected = "_internal" if "_internal" in phrase else "_audit" if "_audit" in phrase else "_archive" if "_archive" in phrase else "_raw"
                self.assertEqual(extract_explicit_dataset_locks(phrase)["indexes"], [expected])

    def test_extraction_context_does_not_spill_across_sentences(self):
        self.assertEqual(extract_explicit_dataset_locks(
            "Extract JSON path answer from _raw into answer. Count events from _internal."
        )["indexes"], ["_internal"])

    def test_distinct_aliased_measures_preserve_all_inputs_aliases_and_case(self):
        question = "For each http_method return distinct src_ip as clients and distinct uri_path as paths."
        hints = infer_analytical_shape_hints(question)
        measures = {(m["function"], m.get("field_hint"), m["name_hint"]) for m in hints["measures"]}
        self.assertEqual(measures, {("dc", "src_ip", "clients"), ("dc", "uri_path", "paths")})
        contract = build_analyst_requirement_contract(question)
        self.assertEqual({(m.function, m.field, m.name, m.field_is_literal) for m in contract.measures},
                         {("dc", "src_ip", "clients", True), ("dc", "uri_path", "paths", True)})
        case_hints = infer_analytical_shape_hints("By User return distinct Image as Images and distinct ParentImage as ParentImages.")
        self.assertEqual({(m["field_hint"], m["name_hint"]) for m in case_hints["measures"]},
                         {("Image", "Images"), ("ParentImage", "ParentImages")})

    def test_distinct_value_sets_do_not_become_cardinalities(self):
        for phrase in ("return unique question_type values as query_types", "return distinct Label values as labels"):
            hints = infer_analytical_shape_hints("For each transport " + phrase)
            self.assertFalse(any(m["function"] == "dc" and m.get("field_hint") in {"question_type", "Label"} for m in hints["measures"]))
        hints = infer_analytical_shape_hints("For each src_ip count distinct dest_ip as resolvers and distinct question_name values as names.")
        self.assertEqual({(m["function"], m.get("field_hint"), m["name_hint"]) for m in hints["measures"]},
                         {("dc", "dest_ip", "resolvers"), ("dc", "question_name", "names")})

    def test_rank_adjectives_and_order_adverbs_do_not_invent_analysis(self):
        for adjective in ("earliest", "latest"):
            hints = infer_analytical_shape_hints(
                f"Count events by bucket_epoch. Return the {adjective} 12 buckets ordered by bucket_epoch numerically."
            )
            self.assertEqual({m["function"] for m in hints["measures"]}, {"count"})
        for adverb in ("alphabetically", "numerically", "lexicographically"):
            hints = infer_analytical_shape_hints(f"Count events by uri_path {adverb}.")
            self.assertEqual(hints["dimensions"], ["uri_path"])
            self.assertNotIn("uri_path_" + adverb, hints["dimensions"])
        for function in ("earliest", "latest"):
            hints = infer_analytical_shape_hints(f"Return {function} of _time by user.")
            self.assertIn((function, "_time"), [(m["function"], m.get("field_hint")) for m in hints["measures"]])

    def test_field_function_and_count_after_distinct_grammar(self):
        for question in ("By transport return distinct question_name count as names.",
                         "By transport return dc(question_name) as names."):
            with self.subTest(question=question):
                hints = infer_analytical_shape_hints(question)
                self.assertIn(("dc", "question_name", "names"),
                              [(m["function"], m.get("field_hint"), m["name_hint"]) for m in hints["measures"]])


if __name__ == "__main__":
    unittest.main()
