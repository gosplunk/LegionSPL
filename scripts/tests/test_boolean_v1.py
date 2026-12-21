"""Bounded Boolean V1 regressions for explicit cross-role OR."""

from __future__ import annotations

import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    parse_analyst_requirement_contract,
    validate_plan_requirements,
)
from langgraph_multi_model_soc import _preferred_analytical_candidate  # noqa: E402
from spl_plan_compiler import (  # noqa: E402
    AnalyticalPlanCompileError,
    assess_analytical_plan_capability,
    compile_analytical_plan,
)
from spl_field_strategy import analytical_plan_required_roles  # noqa: E402
from spl_plan_migration import bind_analytical_plan, validate_planner_analytical_plan  # noqa: E402
from spl_query_schema import parse_analytical_plan, validate_analytical_plan  # noqa: E402
from spl_runtime_routing import FAST_PATH, pre_execution_routing  # noqa: E402


def _planner_plan(*predicates: dict) -> dict:
    return {
        "version": "1.1",
        "datasets": [{"index": "main", "sourcetype": "synthetic:boolean", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"function": "count", "name": "events"}],
            "pre_aggregation_predicates": list(predicates),
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["events"],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _concrete_group_plan(question: str, *flat_predicates: dict) -> tuple[object, dict]:
    contract = build_analyst_requirement_contract(question)
    planner_predicates = [
        {
            "semantic_role": member.semantic_role,
            "operator": member.operator,
            "value": deepcopy(member.value),
        }
        for group in contract.predicate_groups
        for member in group.members
    ]
    planner_predicates.extend(deepcopy(list(flat_predicates)))
    status = validate_planner_analytical_plan(
        question,
        _planner_plan(*planner_predicates),
        requirement_contract=contract,
    )
    if not status["valid"]:
        raise AssertionError(status["errors"])
    plan = status["plan"]
    for predicate in plan["analysis"]["pre_aggregation_predicates"]:
        if "semantic_role" in predicate:
            predicate["field"] = predicate.pop("semantic_role")
    for group in plan["analysis"]["pre_aggregation_predicate_groups"]:
        for predicate in group["members"]:
            predicate["field"] = predicate.pop("semantic_role")
    return contract, plan


class BooleanV1Tests(unittest.TestCase):
    def test_flat_cross_role_or_is_grouped_without_literal_contamination(self) -> None:
        contract = build_analyst_requirement_contract("user=alice OR src_ip=10.0.0.5")
        self.assertEqual(contract.version, "1.1")
        self.assertEqual(contract.predicates, ())
        self.assertEqual(len(contract.predicate_groups), 1)
        self.assertEqual(
            [(item.semantic_role, item.operator, item.value) for item in contract.predicate_groups[0].members],
            [("user", "eq", "alice"), ("src_ip", "eq", "10.0.0.5")],
        )
        self.assertNotIn("src_ip=10.0.0.5", [item.value for item in contract.required_literals])

    def test_top_level_and_parenthesized_or_and_sibling_groups(self) -> None:
        contract = build_analyst_requirement_contract(
            "failed logins AND (user=alice OR src_ip=10.0.0.5)"
        )
        self.assertEqual(
            [(item.semantic_role, item.value) for item in contract.predicates],
            [("authentication_outcome", "failure")],
        )
        self.assertEqual(len(contract.predicate_groups), 1)

        siblings = build_analyst_requirement_contract(
            "(user=alice OR src_ip=10.0.0.5) AND "
            "(process=cmd.exe OR dest_port=443)"
        )
        self.assertEqual(len(siblings.predicate_groups), 2)
        self.assertEqual(
            [set(member.semantic_role for member in group.members) for group in siblings.predicate_groups],
            [{"user", "src_ip"}, {"process_name", "dest_port"}],
        )

    def test_same_role_sets_and_implicit_and_remain_legacy(self) -> None:
        positive = build_analyst_requirement_contract("user=alice OR user=bob")
        self.assertEqual(positive.version, "1.0")
        self.assertEqual(positive.predicate_groups, ())
        self.assertEqual(positive.predicates[0].operator, "in")
        parenthesized = build_analyst_requirement_contract("(user=alice OR user=bob)")
        self.assertEqual(parenthesized.predicate_groups, ())
        self.assertEqual(parenthesized.predicates[0].value, ["alice", "bob"])
        negative = build_analyst_requirement_contract("exclude users SYSTEM and svc_backup")
        self.assertEqual(negative.predicates[0].operator, "not_in")
        implicit = build_analyst_requirement_contract(
            "failed logins from 10.0.0.5 for user jsmith"
        )
        self.assertEqual(implicit.predicate_groups, ())
        self.assertEqual(
            {item.semantic_role for item in implicit.predicates},
            {"authentication_outcome", "src_ip", "user"},
        )

    def test_ambiguous_nested_and_mixed_polarity_fail_closed(self) -> None:
        questions = (
            "user=alice AND src_ip=10.0.0.5 OR process=cmd.exe",
            "user=alice OR (src_ip=10.0.0.5 AND process=cmd.exe)",
            "(user=alice OR user not bob)",
            "(source network 10.0.0.0/8 OR user=alice)",
        )
        for question in questions:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertTrue(
                    any(item.kind == "unsupported_boolean_expression" for item in contract.required_literals),
                    contract.to_dict(),
                )

    def test_compound_or_of_subexpressions_is_atomically_purged(self) -> None:
        question = (
            "Top processes where (user=alice OR src_ip=10.0.0.5) OR "
            "(dest_port=443 AND http_status=404)."
        )
        contract = build_analyst_requirement_contract(question)
        self.assertEqual(contract.predicates, (), contract.to_dict())
        self.assertEqual(contract.predicate_groups, (), contract.to_dict())
        self.assertEqual(
            [item.kind for item in contract.required_literals],
            ["unsupported_boolean_expression"],
            contract.to_dict(),
        )
        self.assertEqual(set(contract.domain_hints), {"web_access", "network"})
        self.assertNotIn(
            "443",
            [item.value for item in contract.required_literals],
            contract.to_dict(),
        )

    def test_unsupported_boolean_preserves_independent_contract_state(self) -> None:
        question = (
            "Show user and source IP. Count events in index=security today where "
            "(user=alice OR src_ip=10.0.0.5) OR "
            "(dest_port=443 AND http_status=404)."
        )
        contract = build_analyst_requirement_contract(question)
        self.assertEqual(contract.predicates, (), contract.to_dict())
        self.assertEqual(contract.predicate_groups, (), contract.to_dict())
        self.assertEqual(contract.dataset_locks.indexes, ("security",))
        self.assertEqual((contract.time.earliest, contract.time.latest), ("@d", "now"))
        self.assertEqual([item.function for item in contract.measures], ["count"])
        self.assertEqual(
            contract.required_outputs,
            ("user", "src_ip", "events"),
        )

    def test_compound_or_mutations_cannot_restore_partial_authority(self) -> None:
        original = (
            "Top processes where (user=alice OR src_ip=10.0.0.5) OR "
            "(dest_port=443 AND http_status=404)."
        )
        reduced_member = (
            "Top processes where (user=alice) OR "
            "(dest_port=443 AND http_status=404)."
        )
        for question in (original, reduced_member):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.predicates, (), contract.to_dict())
                self.assertEqual(contract.predicate_groups, (), contract.to_dict())
                self.assertTrue(
                    any(
                        item.kind == "unsupported_boolean_expression"
                        for item in contract.required_literals
                    ),
                    contract.to_dict(),
                )

        approximations = (
            ({"semantic_role": "user", "operator": "eq", "value": "alice"},),
            (
                {"semantic_role": "dest_port", "operator": "eq", "value": 443},
                {"semantic_role": "http_status", "operator": "eq", "value": 404},
            ),
            (
                {"semantic_role": "user", "operator": "eq", "value": "alice"},
                {"semantic_role": "src_ip", "operator": "eq", "value": "10.0.0.5"},
                {"semantic_role": "dest_port", "operator": "eq", "value": 443},
                {"semantic_role": "http_status", "operator": "eq", "value": 404},
            ),
        )
        contract = build_analyst_requirement_contract(original)
        for predicates in approximations:
            with self.subTest(predicates=predicates):
                candidate, diagnostics = _preferred_analytical_candidate(
                    {
                        "analyst_requirement_contract": contract.to_dict(),
                        "planner_output": {
                            "analytical_plan_status": {"valid": True},
                            "analytical_plan": _planner_plan(*predicates),
                        },
                    }
                )
                self.assertIsNone(candidate)
                self.assertTrue(diagnostics["terminal_failure"])
                self.assertFalse(diagnostics["writer_path_used"])
                self.assertFalse(diagnostics["repair_attempted"])

    def test_symbolic_mixed_polarity_and_negated_groups_do_not_leak_atoms(self) -> None:
        questions = (
            "user=alice OR user!=bob",
            "user=alice OR src_ip!=10.0.0.1",
            "user=alice OR user<>bob",
            "NOT (user=SYSTEM OR src_ip=10.0.0.1)",
            "NOT(user=SYSTEM OR src_ip=10.0.0.1)",
            "exclude (user=SYSTEM OR src_ip=10.0.0.1)",
        )
        for question in questions:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertTrue(
                    any(
                        item.kind == "unsupported_boolean_expression"
                        for item in contract.required_literals
                    ),
                    contract.to_dict(),
                )
                self.assertEqual(contract.predicates, (), contract.to_dict())
                self.assertEqual(contract.predicate_groups, (), contract.to_dict())
                self.assertFalse(
                    any(
                        item.kind != "unsupported_boolean_expression"
                        for item in contract.required_literals
                    ),
                    contract.to_dict(),
                )

    def test_or_inside_quoted_literal_is_not_boolean(self) -> None:
        contract = build_analyst_requirement_contract('user="alice or bob"')
        self.assertEqual(contract.version, "1.0")
        self.assertEqual(contract.predicate_groups, ())
        self.assertEqual(contract.predicates[0].value, "alice or bob")

        cross_role = build_analyst_requirement_contract(
            'user="alice not bob" OR src_ip=10.0.0.5'
        )
        self.assertFalse(
            any(
                item.kind == "unsupported_boolean_expression"
                for item in cross_role.required_literals
            ),
            cross_role.to_dict(),
        )
        self.assertEqual(len(cross_role.predicate_groups), 1)
        self.assertEqual(
            [member.value for member in cross_role.predicate_groups[0].members],
            ["alice not bob", "10.0.0.5"],
        )

    def test_group_schema_is_versioned_bounded_and_nonrecursive(self) -> None:
        contract, plan = _concrete_group_plan("user=alice OR src_ip=10.0.0.5")
        parsed = parse_analytical_plan(plan)
        self.assertIsNotNone(parsed)
        valid, errors = validate_analytical_plan(parsed)
        self.assertTrue(valid, errors)
        self.assertEqual(parsed.version, "1.2")

        legacy = deepcopy(plan)
        legacy["version"] = "1.1"
        valid, errors = validate_analytical_plan(parse_analytical_plan(legacy))
        self.assertFalse(valid)
        self.assertIn("boolean_group_version_required", errors)

        nested = deepcopy(plan)
        nested["analysis"]["pre_aggregation_predicate_groups"][0]["members"][0]["members"] = []
        valid, errors = validate_analytical_plan(parse_analytical_plan(nested))
        self.assertFalse(valid)
        self.assertIn("boolean_group_depth_invalid", errors)
        self.assertIsNotNone(parse_analyst_requirement_contract(contract.to_dict()))

    def test_contract_overlay_removes_flat_duplicates_and_compiles_group(self) -> None:
        question = "failed logins AND (user=alice OR src_ip=10.0.0.5)"
        contract, plan = _concrete_group_plan(
            question,
            {"semantic_role": "authentication_outcome", "operator": "eq", "value": "failure"},
        )
        self.assertEqual(
            [item["field"] for item in plan["analysis"]["pre_aggregation_predicates"]],
            ["authentication_outcome"],
        )
        query = compile_analytical_plan(plan)
        self.assertIn('| where authentication_outcome="failure"', query)
        self.assertIn('| where (user="alice" OR src_ip="10.0.0.5")', query)
        self.assertEqual(query.count('user="alice"'), 1)
        self.assertTrue(assess_analytical_plan_capability(plan).supported)

        plan_report = validate_plan_requirements(
            contract, plan, allow_unverified_semantic_aliases=True
        )
        self.assertTrue(plan_report["passed"], plan_report["failures"])
        query_report = evaluate_candidate_requirements(
            contract,
            {"query": query},
            analytical_plan=plan,
            allow_unverified_semantic_aliases=True,
        )
        self.assertTrue(query_report["passed"], query_report["failures"])

    def test_boolean_structure_mutations_are_rejected(self) -> None:
        contract, plan = _concrete_group_plan("user=alice OR src_ip=10.0.0.5")
        query = compile_analytical_plan(plan)
        mutations = (
            query.replace(" OR ", " AND "),
            query.replace(' OR src_ip="10.0.0.5"', ""),
            query.replace('| where (user="alice" OR src_ip="10.0.0.5")', '| where user="alice" | where src_ip="10.0.0.5"'),
            query.replace(
                'src_ip="10.0.0.5")',
                'src_ip="10.0.0.5" AND process_name="cmd.exe")',
            ),
        )
        for mutation in mutations:
            with self.subTest(query=mutation):
                report = evaluate_candidate_requirements(
                    contract,
                    {"query": mutation},
                    analytical_plan=plan,
                    allow_unverified_semantic_aliases=True,
                )
                self.assertFalse(report["passed"])
                self.assertIn("REQUIRED_PREDICATE_GROUP_MISSING", report["failures"])

    def test_plan_group_membership_is_exact_and_order_insensitive(self) -> None:
        contract, plan = _concrete_group_plan("user=alice OR src_ip=10.0.0.5")
        reordered = deepcopy(plan)
        reordered["analysis"]["pre_aggregation_predicate_groups"][0]["members"].reverse()
        self.assertTrue(
            validate_plan_requirements(
                contract, reordered, allow_unverified_semantic_aliases=True
            )["passed"]
        )
        dropped = deepcopy(plan)
        dropped["analysis"]["pre_aggregation_predicate_groups"][0]["members"].pop()
        report = validate_plan_requirements(
            contract, dropped, allow_unverified_semantic_aliases=True
        )
        self.assertFalse(report["passed"])
        self.assertIn("REQUIRED_PREDICATE_GROUP_MISSING", report["failures"])

    def test_grouped_plan_rejects_multiple_dataset_branches(self) -> None:
        _contract, plan = _concrete_group_plan("user=alice OR src_ip=10.0.0.5")
        plan["datasets"].append(
            {"index": "other", "sourcetype": "synthetic:boolean", "platform": "", "filters": []}
        )
        valid, errors = validate_analytical_plan(parse_analytical_plan(plan))
        self.assertFalse(valid)
        self.assertIn("boolean_group_dataset_branch_count_invalid", errors)

    def test_supported_group_remains_fast_path_compatible(self) -> None:
        state = {
            "validation_ok": True,
            "final_plan": {
                "source": "analytical_plan_compiler",
                "deterministic_capability": {"families": ["simple_count"]},
            },
            "field_discovery_output": {"skipped": True},
            "semantic_coverage_output": {"passed": True},
            "semantic_candidate_output": {
                "blocked": False,
                "selected_candidate": {"validation_decision": "approved"},
            },
        }
        route = pre_execution_routing(
            state, state["final_plan"], review_profile="normal"
        )
        self.assertEqual(route["primary_path"], FAST_PATH)

    def test_unsupported_boolean_blocks_before_writer_or_repair(self) -> None:
        questions = (
            "user=alice AND src_ip=10.0.0.5 OR process=cmd.exe",
            "user=alice OR user!=bob",
            "NOT (user=SYSTEM OR src_ip=10.0.0.1)",
            "Top processes where (user=alice OR src_ip=10.0.0.5) OR "
            "(dest_port=443 AND http_status=404).",
        )
        for question in questions:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                candidate, diagnostics = _preferred_analytical_candidate(
                    {
                        "analyst_requirement_contract": contract.to_dict(),
                        "planner_output": {},
                    }
                )
                self.assertIsNone(candidate)
                self.assertTrue(diagnostics["terminal_failure"])
                self.assertEqual(
                    diagnostics["fallback_reason"],
                    "BOOLEAN_EXPRESSION_UNSUPPORTED",
                )
                self.assertFalse(diagnostics["writer_path_used"])
                self.assertFalse(diagnostics["repair_attempted"])

    def test_every_group_member_binds_independently(self) -> None:
        question = "user=alice OR src_ip=10.0.0.5"
        contract = build_analyst_requirement_contract(question)
        predicates = [
            {"semantic_role": "user", "operator": "eq", "value": "alice"},
            {"semantic_role": "src_ip", "operator": "eq", "value": "10.0.0.5"},
        ]
        status = validate_planner_analytical_plan(
            question,
            _planner_plan(*predicates),
            requirement_contract=contract,
        )
        self.assertEqual(
            analytical_plan_required_roles(status["plan"]), ["user", "src_ip"]
        )
        strategy = {
            "roles": {
                "user": {
                    "semantic_role": "user",
                    "binding_status": "verified",
                    "trusted_fields": ["username"],
                    "normalization": {"output": "user", "kind": "native", "fields": ["username"]},
                },
                "src_ip": {
                    "semantic_role": "src_ip",
                    "binding_status": "verified",
                    "trusted_fields": ["client_ip"],
                    "normalization": {"output": "src_ip", "kind": "native", "fields": ["client_ip"]},
                },
            }
        }
        bound = bind_analytical_plan(question, status["plan"], field_strategy=strategy)
        members = bound.pre_aggregation_predicate_groups[0].members
        self.assertEqual({item["field"] for item in members}, {"user", "src_ip"})
        self.assertEqual({item.output for item in bound.normalizations}, {"user", "src_ip"})

        unresolved_strategy = deepcopy(strategy)
        unresolved_strategy["roles"]["src_ip"] = {
            "semantic_role": "src_ip",
            "binding_status": "unresolved",
            "trusted_fields": [],
            "reason_codes": ["SEMANTIC_BINDING_UNRESOLVED:src_ip"],
        }
        with self.assertRaises(AnalyticalPlanCompileError) as raised:
            bind_analytical_plan(
                question, status["plan"], field_strategy=unresolved_strategy
            )
        self.assertIn("SEMANTIC_ROLE_UNRESOLVED:src_ip", str(raised.exception))

    def test_authentication_projection_is_preserved_inside_group(self) -> None:
        question = "failed authentication OR user=alice"
        contract = build_analyst_requirement_contract(question)
        predicates = [
            {
                "semantic_role": member.semantic_role,
                "operator": member.operator,
                "value": deepcopy(member.value),
            }
            for group in contract.predicate_groups
            for member in group.members
        ]
        status = validate_planner_analytical_plan(
            question,
            _planner_plan(*predicates),
            requirement_contract=contract,
        )
        strategy = {
            "roles": {
                "authentication_outcome": {
                    "semantic_role": "authentication_outcome",
                    "binding_status": "verified",
                    "trusted_fields": ["result"],
                    "predicate_projection": {
                        "failure": {
                            "field": "result",
                            "operator": "eq",
                            "value": "Failed",
                        },
                        "success": {
                            "field": "result",
                            "operator": "eq",
                            "value": "Success",
                        },
                    },
                },
                "user": {
                    "semantic_role": "user",
                    "binding_status": "verified",
                    "trusted_fields": ["username"],
                    "normalization": {
                        "output": "user",
                        "kind": "native",
                        "fields": ["username"],
                    },
                },
            }
        }
        bound = bind_analytical_plan(question, status["plan"], field_strategy=strategy)
        query = compile_analytical_plan(bound)
        self.assertIn('(result="Failed" OR user="alice")', query)
        report = evaluate_candidate_requirements(
            contract,
            {"query": query},
            analytical_plan=bound,
            field_strategy=strategy,
        )
        self.assertTrue(report["passed"], report["failures"])


if __name__ == "__main__":
    unittest.main()
