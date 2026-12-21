"""Expansion G directional transport-port contract and binding regressions."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    extract_directional_port_predicates,
)
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy
from spl_plan_migration import compile_bound_analytical_plan
from spl_runtime_routing import pre_execution_routing


def _plan(role: str, value: object, operator: str = "eq", dimension: str | None = None) -> dict:
    return {
        "version": "1.1",
        "datasets": [{"index": "net", "sourcetype": "public:flow", "filters": [{"semantic_role": role, "operator": operator, "value": value}]}],
        "normalizations": [],
        "analysis": {
            "dimensions": [dimension] if dimension else [],
            "measures": [{"function": "count", "name": "events"}],
            "pre_aggregation_predicates": [], "post_aggregation_predicates": [],
            "time_bin": None, "ratios": [], "intersections": [], "ranking": [],
            "output_fields": ([dimension] if dimension else []) + ["events"],
            "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def _evidence(values: list[object], *, populated: int = 20, recognized: int | None = None) -> dict:
    return {
        "sampled_events": 20,
        "populated_events": populated,
        "recognized_events": populated if recognized is None else recognized,
        "recognized_distinct": len(set(map(str, values))),
        "required_literal_hits": 0,
        "observed_values": values,
    }


def _block(aliases: dict[str, list[str]]) -> dict:
    return {
        "description": "Public synthetic directional-port oracle.",
        "use_cases": ["network_flow"],
        "field_aliases": aliases,
        "confidence": "high",
        "sources": ["synthetic_public_oracle"],
    }


class DirectionalPortBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_field_verification_cache()

    def _resolve(
        self,
        question: str,
        role: str,
        field: str,
        aliases: dict[str, list[str]],
        *,
        values: list[object] | None = None,
        sourcetype: str = "public:flow",
    ) -> dict:
        contract = build_analyst_requirement_contract(question).to_dict()
        predicate = next(item for item in contract["predicates"] if item["semantic_role"] == role)
        plan = _plan(role, predicate["value"], predicate["operator"])
        plan["datasets"][0]["sourcetype"] = sourcetype
        with patch.dict(KNOWN_SOURCETYPE_SEMANTICS, {sourcetype: _block(aliases)}, clear=False):
            return resolve_field_strategy(
                question,
                {"intent": "network_flow", "analytical_plan": plan},
                field_bind_output={
                    "intent": "network_flow", "index_expr": "index=net", "sourcetype": sourcetype,
                    "candidate_domains": [{"index": "net", "sourcetype": sourcetype}],
                    "role_mappings": {role: [field]},
                },
                profile={},
                verifier=lambda *_args: {field, "_raw"},
                semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: _evidence(values or [22, 443, 53124])),
                analyst_requirement_contract=contract,
            )

    def test_explicit_directional_capture_set_and_ambiguity(self) -> None:
        cases = [
            ("source port 0", "src_port", "eq", 0),
            ("src_port=65535", "src_port", "eq", 65535),
            ("source-port 12345", "src_port", "eq", 12345),
            ("traffic to port 443", "dest_port", "eq", 443),
            ("destination_port=8080", "dest_port", "eq", 8080),
            ("destination ports 80 or 443", "dest_port", "in", [80, 443]),
        ]
        for question, role, operator, value in cases:
            predicate = extract_directional_port_predicates(question)[0]
            self.assertEqual((predicate.semantic_role, predicate.operator, predicate.value), (role, operator, value))
        for question in ("port 22", "port=443", "HTTP 404", "EventCode 4625", "PID 443", "top 22 hosts", "dest port 65536", "dest port 22.5", "destination ports 8000-8100"):
            self.assertEqual(extract_directional_port_predicates(question), (), question)

    def test_numeric_shape_never_proves_port_or_direction(self) -> None:
        unresolved = self._resolve("source port 443", "src_port", "src_port", {}, values=[0, 22, 443, 65535])
        binding = unresolved["roles"]["src_port"]
        self.assertEqual(binding["binding_status"], "unresolved")
        self.assertIn("SEMANTIC_BINDING_PORT_DIRECTION_UNPROVEN", binding["reason_codes"])
        malformed = self._resolve("destination port 443", "dest_port", "dport", {"dest_port": ["dport"]}, values=[443, "abc", 65536])
        self.assertEqual(malformed["roles"]["dest_port"]["binding_status"], "unresolved")
        self.assertIn("SEMANTIC_BINDING_VALUE_DOMAIN_MISMATCH", malformed["roles"]["dest_port"]["reason_codes"])

    def test_registered_directional_mapping_and_cache_roles_are_isolated(self) -> None:
        source = self._resolve("connections with source port 53124", "src_port", "sport", {"src_port": ["sport"]}, values=[443, 53124, 53125])
        self.assertEqual(source["roles"]["src_port"]["binding_status"], "verified")
        destination = self._resolve("connections to destination port 443", "dest_port", "dport", {"dest_port": ["dport"]}, values=[22, 443, 8080])
        self.assertEqual(destination["roles"]["dest_port"]["binding_status"], "verified")
        wrong_direction = self._resolve("destination port 443", "dest_port", "sport", {"src_port": ["sport"]}, values=[443, 53124, 53125])
        self.assertEqual(wrong_direction["roles"]["dest_port"]["binding_status"], "unresolved")

    def test_compile_set_group_distinct_top_and_time_series(self) -> None:
        question = "destination ports 80 or 443"
        strategy = self._resolve(question, "dest_port", "dport", {"dest_port": ["dport"]}, values=[80, 443, 8080])
        exact = compile_bound_analytical_plan(question, _plan("dest_port", [80, 443], "in"), field_strategy=strategy, require_supported=True)
        self.assertIn("dest_port IN (80,443)", exact["tool_args"]["query"])
        grouped = _plan("dest_port", 443, dimension="dest_port")
        grouped_result = compile_bound_analytical_plan("Count connections by destination port.", grouped, field_strategy=strategy, require_supported=True)
        self.assertIn("stats count as events by dest_port", grouped_result["tool_args"]["query"])
        distinct = _plan("dest_port", 443)
        distinct["analysis"]["measures"] = [{"function": "dc", "field": "dest_port", "name": "distinct_destinations"}]
        distinct["analysis"]["output_fields"] = ["distinct_destinations"]
        distinct_result = compile_bound_analytical_plan("How many distinct destination ports?", distinct, field_strategy=strategy, require_supported=True)
        self.assertIn("dc(dest_port) as distinct_destinations", distinct_result["tool_args"]["query"])
        top = _plan("dest_port", 443, dimension="dest_port")
        top["analysis"]["ranking"] = [{"field": "events", "direction": "desc", "limit": 10}]
        top_result = compile_bound_analytical_plan("Top 10 destination ports.", top, field_strategy=strategy, require_supported=True)
        self.assertIn("sort 0 -events", top_result["tool_args"]["query"])
        self.assertTrue(top_result["tool_args"]["query"].endswith("head 10"))
        series = _plan("dest_port", 443)
        series["analysis"]["time_bin"] = {"field": "_time", "span": "1h", "alias": "bucket"}
        series["analysis"]["output_fields"] = ["bucket", "events"]
        series_result = compile_bound_analytical_plan("Show traffic to destination port 443 over time.", series, field_strategy=strategy, require_supported=True)
        self.assertIn("bin _time span=1h", series_result["tool_args"]["query"])

    def test_coverage_zero_and_fast_path(self) -> None:
        question = "destination ports 80 or 443"
        contract = build_analyst_requirement_contract(question).to_dict()
        strategy = self._resolve(question, "dest_port", "dport", {"dest_port": ["dport"]}, values=[22, 8080, 8443])
        compiled = compile_bound_analytical_plan(question, _plan("dest_port", [80, 443], "in"), field_strategy=strategy, require_supported=True)
        self.assertTrue(evaluate_candidate_requirements(contract, compiled["tool_args"], analytical_plan=compiled["analytical_plan"], field_strategy=strategy)["passed"])
        rejected = evaluate_candidate_requirements(contract, {"query": "search index=net sourcetype=public:flow dport=443 | stats count"}, analytical_plan=_plan("dest_port", 443), field_strategy=strategy)
        self.assertFalse(rejected["passed"])
        self.assertIn("REQUIRED_PREDICATE_MISSING:dest_port:[80, 443]", rejected["failures"])
        state = {"validation_ok": True, "final_plan": {"source": "analytical_plan_compiler", "deterministic_capability": {"families": ["simple_count"]}}, "field_discovery_output": {"skipped": True}, "semantic_coverage_output": {"passed": True}, "semantic_candidate_output": {"blocked": False, "selected_candidate": {"validation_decision": "approved"}}}
        self.assertEqual(pre_execution_routing(state, state["final_plan"], review_profile="normal")["primary_path"], "FAST_PATH")


if __name__ == "__main__":
    unittest.main()
