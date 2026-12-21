from __future__ import annotations

import os
from copy import deepcopy
import unittest
from unittest.mock import patch

from scripts.inference_tasks import InferenceTaskTracker, tracked_investigation
from spl_result_render import render_factual_result
from spl_runtime_routing import (
    DISCOVERY_PATH,
    ESCALATED_REVIEW_PATH,
    FAST_PATH,
    WRITER_PATH,
    deterministic_factual_eligibility,
    peer_routing,
    post_execution_routing,
    pre_execution_routing,
)


def _compiler_plan(*, families: list[str] | None = None) -> dict:
    return {
        "source": "analytical_plan_compiler",
        "selected_tool": "splunk_run_query",
        "intent": "apache_access_top_ips",
        "tool_args": {"query": 'index="web" | stats count as request_count'},
        "deterministic_capability": {"families": families or ["simple_count"]},
    }


def _approved_state(plan: dict | None = None) -> dict:
    selected = {
        "validation_decision": "approved",
        "zero_classification": {"status": "VALIDATED_ZERO"},
    }
    return {
        "validation_ok": True,
        "final_plan": plan or _compiler_plan(),
        "semantic_coverage_output": {"passed": True},
        "semantic_candidate_output": {
            "version": "2.0",
            "blocked": False,
            "selected_candidate": selected,
        },
        "post_execution_output": {"live_evidence": {"rejected": False}},
    }


class Phase6RuntimeRoutingTests(unittest.TestCase):
    def test_graph_description_exposes_conditional_runtime_branches(self) -> None:
        import langgraph_multi_model_soc as mm

        graph = mm.describe_multi_model_graph()
        nodes = {row["id"] for row in graph["canonical"]["nodes"]}
        edges = {(row["from"], row["to"], row["kind"]) for row in graph["canonical"]["edges"]}
        self.assertIn("post_execution", nodes)
        self.assertIn("deterministic_evidence_pack", nodes)
        self.assertIn(("peer_review", "validate_final_plan", "conditional"), edges)
        self.assertIn(("post_execution", "investigation_evidence", "direct"), edges)
        self.assertIn(("investigation_evidence", "deterministic_evidence_pack", "conditional"), edges)

    def test_topology_metrics_report_calls_loads_tokens_and_route(self) -> None:
        from scripts.run_langgraph_topology_eval import _runtime_metrics

        metrics = _runtime_metrics(
            {
                "actual_model_switch_count": 1,
                "actual_model_calls": [
                    {
                        "role": "planner",
                        "metrics": {
                            "prompt_eval_count": 40,
                            "eval_count": 10,
                            "eval_duration_ms": 125,
                            "load_duration_ms": 75,
                        },
                    }
                ],
                "runtime_routing": {"primary_path": FAST_PATH, "overlays": [], "mode": "prefer"},
                "query_budget": {"used": 2},
            }
        )
        self.assertEqual(metrics["model_call_count"], 1)
        self.assertEqual(metrics["model_calls_by_role"], {"planner": 1})
        self.assertEqual(metrics["prompt_tokens"], 40)
        self.assertEqual(metrics["load_ms"], 75.0)
        self.assertEqual(metrics["splunk_query_count"], 2)
        self.assertEqual(metrics["runtime_path"], FAST_PATH)

    def test_authoritative_writer_node_does_not_call_granite(self) -> None:
        from analyst_requirements import build_analyst_requirement_contract
        import langgraph_multi_model_soc as mm

        plan = {
            "version": "1.0",
            "datasets": [{"index": "web", "sourcetype": "access_combined", "filters": []}],
            "normalizations": [],
            "analysis": {
                "dimensions": [],
                "measures": [{"name": "request_count", "function": "count"}],
                "post_aggregation_predicates": [], "ratios": [], "intersections": [],
                "ranking": [], "output_fields": ["request_count"], "unresolved_requirements": [],
            },
            "execution": {"earliest": "-24h", "latest": "now", "row_limit": 20, "materialization": "bounded"},
        }
        question = "How many requests are in index=web sourcetype=access_combined?"
        state = {
            "question": question, "supported": True, "review_profile": "operational",
            "analyst_requirement_contract": build_analyst_requirement_contract(question).to_dict(),
            "planner_output": {
                "intent": "apache_access_top_ips", "confidence": 0.9, "analytical_plan": plan,
                "analytical_plan_status": {"valid": True, "errors": [], "repair_attempted": False, "dataset_locks": {}},
            },
            "field_bind_output": {"indexes": ["web"], "index_expr": "index=web", "sourcetype": "access_combined"},
            "field_strategy_output": {"roles": {}, "trusted_fields": []},
            "field_discovery_output": {"skipped": True}, "domain_knowledge_output": {},
        }
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}), patch.object(
            mm, "_call_ollama_json", side_effect=AssertionError("model writer must not run")
        ):
            result = mm.writer_node(state)
        self.assertEqual(result["writer_output"]["source"], "analytical_plan_compiler")
        self.assertEqual(result["runtime_routing_output"]["primary_path"], FAST_PATH)

    def test_observe_preserves_legacy_evidence_and_summary_calls(self) -> None:
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "observe"}):
            state = _approved_state()
            state["runtime_routing_output"] = pre_execution_routing(
                state, state["final_plan"], review_profile="operational"
            )
            routed = post_execution_routing(state, review_profile="operational")
        self.assertTrue(routed["decisions"]["evidence_review"]["required"])
        self.assertEqual(routed["decisions"]["summary"]["summary_mode"], "analyst_model")

    def test_prefer_compiler_fast_path_skips_redundant_models(self) -> None:
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}):
            state = _approved_state()
            routing = pre_execution_routing(state, state["final_plan"], review_profile="operational")
            state["runtime_routing_output"] = routing
            routed = post_execution_routing(state, review_profile="operational")
        self.assertEqual(routed["primary_path"], FAST_PATH)
        self.assertFalse(routed["decisions"]["writer"]["required"])
        self.assertFalse(routed["decisions"]["spl_validate"]["required"])
        self.assertFalse(routed["decisions"]["evidence_review"]["required"])
        self.assertEqual(routed["decisions"]["summary"]["summary_mode"], "deterministic")

    def test_discovery_path_does_not_imply_model_escalation(self) -> None:
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}):
            state = _approved_state()
            state["field_discovery_output"] = {"skipped": False, "reason": "cold_profile"}
            routing = pre_execution_routing(state, state["final_plan"], review_profile="operational")
        self.assertEqual(routing["primary_path"], DISCOVERY_PATH)
        self.assertFalse(routing["decisions"]["security_review"]["required"])

    def test_writer_path_retains_profile_specific_review(self) -> None:
        writer = {
            **_compiler_plan(),
            "source": "writer_model",
        }
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}):
            operational = pre_execution_routing({}, writer, review_profile="operational")
            security = pre_execution_routing({}, writer, review_profile="security")
        self.assertEqual(operational["primary_path"], WRITER_PATH)
        self.assertTrue(operational["decisions"]["spl_validate"]["required"])
        self.assertTrue(security["decisions"]["security_review"]["required"])
        self.assertIn(ESCALATED_REVIEW_PATH, security["overlays"])

    def test_prefer_uses_one_peer_for_distinct_contested_candidates(self) -> None:
        writer = _compiler_plan()
        reviewer = {**writer, "tool_args": {"query": 'index="web" | stats dc(host) as hosts'}}
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}):
            routing = peer_routing(
                {},
                writer_candidate=writer,
                reviewer_candidate=reviewer,
                reviewer_issues=["material_issue"],
            )
        self.assertTrue(routing["decisions"]["peer_review"]["required"])
        self.assertFalse(routing["decisions"]["peer_review_2"]["required"])

    def test_same_candidate_does_not_create_consensus_theater(self) -> None:
        writer = _compiler_plan()
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}):
            routing = peer_routing(
                {}, writer_candidate=writer, reviewer_candidate=dict(writer), reviewer_issues=["cosmetic"]
            )
        self.assertFalse(routing["decisions"]["peer_review"]["required"])

    def test_repair_and_interpretive_families_are_not_factual_fast_path(self) -> None:
        state = _approved_state(_compiler_plan(families=["percentage"]))
        eligible, reasons = deterministic_factual_eligibility(state)
        self.assertFalse(eligible)
        self.assertIn("analytical_family_requires_interpretation", reasons)
        state = _approved_state()
        state["query_repair"] = {"attempted": True}
        eligible, reasons = deterministic_factual_eligibility(state)
        self.assertFalse(eligible)
        self.assertIn("repair_path_used", reasons)

    def test_factual_renderer_distinguishes_validated_zero_and_no_data(self) -> None:
        base = {
            "query_args": {"earliest_time": "-24h", "latest_time": "now"},
            "spl_results_preview": [],
            "semantic_candidates": {
                "selected_candidate": {"zero_classification": {"status": "VALIDATED_ZERO"}}
            },
        }
        self.assertIn("zero matching events", render_factual_result(base))
        base["semantic_candidates"]["selected_candidate"]["zero_classification"]["status"] = "NO_DATA_IN_SCOPE"
        self.assertIn("No events were present", render_factual_result(base))

    def test_inference_tasks_are_scoped_to_investigation(self) -> None:
        tracker = InferenceTaskTracker()
        with tracked_investigation("investigation-a"):
            task = tracker.begin(role="planner", model="planner", node_id="node-a")
            tracker.finish(task, success=True)
        self.assertEqual(len(tracker.for_investigation("investigation-a")["recent"]), 1)
        self.assertEqual(tracker.for_investigation("investigation-b")["recent"], [])

    def test_required_security_review_unavailable_fails_closed_in_prefer(self) -> None:
        import langgraph_multi_model_soc as mm

        writer = {**_compiler_plan(), "source": "writer_model"}
        state = {
            "question": "Investigate suspicious failed logins.",
            "supported": True,
            "review_profile": "security",
            "planner_output": {"intent": "failed_login_activity"},
            "writer_output": writer,
            "field_strategy_output": {},
            "runtime_routing_output": pre_execution_routing({}, writer, review_profile="security"),
        }
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}), patch.object(
            mm, "_call_ollama_json", side_effect=TimeoutError("offline")
        ):
            result = mm.security_review_node(state)
        self.assertFalse(result["supported"])
        self.assertEqual(result["validation_reason"], "ESCALATION_MODEL_UNAVAILABLE")

    def test_owner_cancellation_and_request_deadline_are_not_optional_model_failure(self) -> None:
        import langgraph_multi_model_soc as mm
        from scripts.investigation_context import InvestigationCancelled
        from scripts.runtime_config import InvestigationTimeout
        state = {'question': 'Investigate suspicious failed logins.', 'review_profile': 'security',
                 'planner_output': {'intent': 'failed_login_activity'}, 'writer_output': _compiler_plan()}
        for failure in (InvestigationCancelled('cancelled'), InvestigationTimeout('deadline')):
            with self.subTest(error=type(failure).__name__), patch.object(mm, '_call_ollama_json', side_effect=failure):
                with self.assertRaises(type(failure)) as caught:
                    mm.security_review_node(state)
                self.assertIs(caught.exception, failure)

    def test_optional_evidence_review_timeout_preserves_confidence_facts_and_deterministic_summary(self) -> None:
        import langgraph_multi_model_soc as mm
        from investigation_evidence import build_evidence_packet

        writer = {**_compiler_plan(families=["percentage"]), "source": "writer_model"}
        writer["tool_args"] = {
            "query": 'search index="web" | stats count as total count(eval(matched="true")) as matching '
                     '| eval percentage=100*matching/total | fields percentage',
            "earliest_time": "1792699200", "latest_time": "1792702800", "row_limit": 100,
        }
        state = _approved_state(writer)
        rows = [{"percentage": "50"}]
        state.update({"question": "What percentage matched?", "review_profile": "security",
            "supported": True, "confidence_cap": 0.73,
            "splunk_data": {"structured": {"results": rows, "total_rows": 1, "truncated": False}}})
        state["investigation_evidence"] = build_evidence_packet(state["question"], {
            "selected_tool": "splunk_run_query", "query_args": writer["tool_args"],
            "execution_status": "complete", "supported": True, "results_complete": True,
            "requested_answer_complete": True, "spl_results_preview": rows,
            "rows_returned": 1, "total_rows": 1,
        })
        with patch.dict(os.environ, {"AGTSMITH_RUNTIME_ROUTING_MODE": "prefer"}):
            state["runtime_routing_output"] = post_execution_routing(state, review_profile="security")
            original = deepcopy(state)
            with patch.object(mm, "_call_ollama_json", side_effect=TimeoutError("offline")) as provider:
                result = mm.security_evidence_review_node(state)
        provider.assert_called_once()
        call = provider.call_args.kwargs
        self.assertEqual(call["call_role"], "security_reviewer")
        self.assertEqual(call["context_manifest"]["purpose"], "security_evidence_analysis")
        self.assertTrue(any(anchor["field_path"] == "record.percentage" and anchor["text"] == "50"
                            for anchor in call["user_payload"]["anchors"]))
        self.assertEqual(state, original)
        self.assertTrue(state["supported"])
        self.assertEqual(state["investigation_evidence"]["query"]["execution_status"], "complete")
        self.assertEqual(state["investigation_evidence"]["records"][0]["fields"], rows[0])
        self.assertEqual(result["investigation_analysis"]["status"], "unavailable")
        self.assertEqual(result["investigation_analysis"]["interpretations"], [])
        self.assertEqual(result["evidence_review_output"]["source"], "review_unavailable")
        self.assertEqual(result["confidence_cap"], original["confidence_cap"])
        self.assertEqual(result["runtime_routing_output"]["decisions"]["summary"]["summary_mode"], "deterministic")


if __name__ == "__main__":
    unittest.main()
