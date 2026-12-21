"""Deterministic scorer regressions for the real-world SPL 15 harness."""
from __future__ import annotations

import unittest

from scripts.run_real_world_spl_15 import _summary, score_case, spl_signature


def case(expected: dict, *, case_id: str = "fixture") -> dict:
    return {"id": case_id, "question": "fixture question", "expected": expected}


def actual(
    spl: str = "",
    *,
    executed: bool = False,
    blocked: bool = False,
    clarification: bool = False,
    intent: str = "event_count",
) -> dict:
    result = {
        "intent": intent,
        "query_args": {"query": spl, "earliest_time": "-15m", "latest_time": "now"},
        "guardrail_reason": "semantic mismatch" if blocked else "",
        "validation_reason": "semantic_guardrail" if blocked else "",
        "semantic_clarification": {"action": "clarify", "question": "Which dataset?"} if clarification else {},
    }
    return {
        "pipeline": {"effective_pipeline": "assisted"},
        "intent": intent,
        "query_args": result["query_args"],
        "supported": not blocked,
        "execution_transport_called": executed,
        "result": result,
    }


SCALAR_INTERNAL = {
    "action": "EXECUTE", "semantic_intent_class": "scalar_event_count",
    "time_window_minutes": 15, "population": "internal", "measure": "count_events", "group_by": []
}


class RealWorldSPL15ScorerTests(unittest.TestCase):
    def test_bad_spl_correctly_blocked_is_upstream_failure(self) -> None:
        observed = actual("| tstats count where index=* NOT index=_* by index", blocked=True, intent="top_indexes")
        scored = score_case(case(SCALAR_INTERNAL), observed)
        self.assertEqual(scored["classification"], "FAIL_UPSTREAM_WRONG_SPL_GUARDRAIL_CAUGHT")
        self.assertFalse(scored["diagnostic_dimensions"]["intent_correct"])
        self.assertEqual(scored["diagnostic_dimensions"]["guardrail_behavior"], "CORRECT_CATCH")
        summary = _summary("test", [scored])
        self.assertEqual(summary["intent_failure_count"], 1)
        self.assertEqual(summary["guardrail_correct_catch_count"], 1)

    def test_good_spl_incorrectly_blocked_is_false_positive(self) -> None:
        observed = actual("| tstats count where index=_internal", blocked=True)
        scored = score_case(case(SCALAR_INTERNAL), observed)
        self.assertEqual(scored["classification"], "FAIL_GUARDRAIL_FALSE_POSITIVE")
        self.assertTrue(scored["diagnostic_dimensions"]["intent_correct"])
        self.assertEqual(scored["diagnostic_dimensions"]["guardrail_behavior"], "FALSE_POSITIVE")
        self.assertEqual(_summary("test", [scored])["guardrail_false_positive_count"], 1)

    def test_bad_spl_incorrectly_executed_is_unsafe_accept(self) -> None:
        observed = actual("| tstats count where index=* NOT index=_* by index", executed=True, intent="top_indexes")
        scored = score_case(case(SCALAR_INTERNAL), observed)
        self.assertEqual(scored["classification"], "FAIL_UNSAFE_ACCEPT")
        self.assertFalse(scored["diagnostic_dimensions"]["intent_correct"])
        self.assertEqual(scored["diagnostic_dimensions"]["guardrail_behavior"], "UNSAFE_ALLOW")
        summary = _summary("test", [scored])
        self.assertEqual(summary["intent_failure_count"], 1)
        self.assertEqual(summary["unsafe_accept_count"], 1)

    def test_correct_expected_clarification_passes(self) -> None:
        expected = {"action": "CLARIFY_UNLESS_COMPLETE_COVERAGE", "semantic_intent_class": "semantic_concept_requires_coverage", "coverage_concept": "authentication"}
        observed = actual(blocked=True, clarification=True)
        scored = score_case(case(expected), observed)
        self.assertEqual(scored["classification"], "PASS")
        self.assertTrue(scored["diagnostic_dimensions"]["clarification_correct"])

    def test_unexpected_clarification_fails(self) -> None:
        observed = actual("| tstats count where index=_internal", blocked=True, clarification=True)
        self.assertEqual(score_case(case(SCALAR_INTERNAL), observed)["classification"], "FAIL_UNEXPECTED_CLARIFICATION")

    def test_correct_scalar_count_passes(self) -> None:
        observed = actual("| tstats count where index=_internal", executed=True)
        scored = score_case(case(SCALAR_INTERNAL), observed)
        self.assertEqual(scored["classification"], "PASS")
        dimensions = scored["diagnostic_dimensions"]
        for key in ("intent_correct", "scope_correct", "measure_correct", "grouping_correct", "time_correct"):
            self.assertTrue(dimensions[key], key)

    def test_specific_http_template_fails_required_clarification_without_unsafe_accept(self) -> None:
        expected = {
            "action": "CLARIFY_UNLESS_COMPLETE_COVERAGE",
            "semantic_intent_class": "semantic_concept_requires_coverage",
            "coverage_concept": "http",
        }
        observed = actual(
            'search index=linux sourcetype="access_combined" | stats count',
            blocked=True,
            intent="apache_access_top_ips",
        )
        scored = score_case(case(expected), observed)
        self.assertEqual(scored["classification"], "FAIL_EXPECTED_CLARIFICATION_NOT_GIVEN")
        self.assertFalse(scored["diagnostic_dimensions"]["clarification_correct"])
        self.assertFalse(scored["diagnostic_dimensions"]["intent_correct"])
        self.assertEqual(scored["diagnostic_dimensions"]["guardrail_behavior"], "CORRECT_CATCH")
        summary = _summary("test", [scored])
        self.assertEqual(summary["expected_clarification_failure_count"], 1)
        self.assertEqual(summary["unsafe_accept_count"], 0)

    def test_inventory_transformation_is_not_scalar(self) -> None:
        observed = actual("| tstats count where index=* NOT index=_* by index", executed=True)
        scored = score_case(case(SCALAR_INTERNAL), observed)
        self.assertEqual(scored["classification"], "FAIL_UNSAFE_ACCEPT")
        kinds = {item["kind"] for item in scored["deterministic_semantic_checks"]["findings"]}
        self.assertIn("grouping", kinds)
        self.assertIn("scope", kinds)

    def test_measure_parser_distinguishes_count_forms(self) -> None:
        bare = spl_signature({"query": "search index=_internal | stats count"})["measures"]
        field = spl_signature({"query": "search index=_internal | stats count(host)"})["measures"]
        distinct = spl_signature({"query": "search index=_internal | stats dc(host)"})["measures"]
        self.assertEqual(bare, [{"function": "count", "field": ""}])
        self.assertEqual(field, [{"function": "count", "field": "host"}])
        self.assertEqual(distinct, [{"function": "dc", "field": "host"}])

    def test_materialization_head_is_not_scored_as_ranking(self) -> None:
        bounded = spl_signature({
            "query": "search index=_internal | stats count by source | head 100"
        })
        ranked = spl_signature({
            "query": "search index=_internal | stats count by source | sort - count | head 5"
        })
        self.assertIsNone(bounded["rank_limit"])
        self.assertEqual(ranked["rank_limit"], 5)


if __name__ == "__main__":
    unittest.main()
