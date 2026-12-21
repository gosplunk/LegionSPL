"""Offline topology coverage. No engine import, models, MCP or live queries."""
from __future__ import annotations

import ast
import copy
import itertools
import json
import re
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import playbook_topology as topology


class Recorder:
    """Run the real build_graph body against a recording-only StateGraph."""
    def __init__(self, _state):
        self.nodes = []
        self.direct = []
        self.routers = []

    def add_node(self, identity, function):
        self.nodes.append((identity, function.__name__))

    def add_edge(self, source, target):
        self.direct.append((source, target))

    def add_conditional_edges(self, source, function):
        self.routers.append((source, function.__name__))

    def compile(self, *, checkpointer=None):
        self.checkpointer = checkpointer
        return self


def isolated_functions(source, names, extra=None):
    functions = []
    for name in names:
        function = copy.deepcopy(source.functions[name])
        function.decorator_list = []
        functions.append(function)
    tree = ast.Module(body=[ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0), *functions], type_ignores=[])
    namespace = {"__builtins__": __builtins__, **(extra or {})}
    exec(compile(ast.fix_missing_locations(tree), source.path, "exec"), namespace)
    return namespace


class PlaybookTopologyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = topology.read_source(topology.GRAPH_PATH)
        cls.graph = topology.extract_graph(cls.source)

    def test_real_registration_body_agrees_with_ast_extraction(self):
        build = copy.deepcopy(self.source.functions["build_graph"])
        build.body = [node for node in build.body if not isinstance(node, (ast.ImportFrom, ast.Import))]
        namespace = {"StateGraph": Recorder, "MultiModelState": dict, "START": "START", "END": "END", "traced_node": lambda _, fn: fn}
        for name in {row["function"] for row in self.graph["nodes"]} | {row["id"] for row in self.graph["routes"]}:
            def inert(_state):
                raise AssertionError("Registration test must never execute a graph node/router")
            inert.__name__ = name
            namespace[name] = inert
        exec(compile(ast.fix_missing_locations(ast.Module(body=[build], type_ignores=[])), "registration-only", "exec"), namespace)
        checkpoint = object()
        recorded = namespace["build_graph"](checkpointer=checkpoint)
        self.assertIs(checkpoint, recorded.checkpointer)
        self.assertEqual(recorded.nodes, [(row["id"], row["function"]) for row in self.graph["nodes"]])
        self.assertEqual(recorded.direct, [(row["source"], row["target"]) for row in self.graph["edges"] if row["kind"] == "direct"])
        self.assertEqual(recorded.routers, [(row["source_node"], row["id"]) for row in self.graph["routes"]])

    def test_every_node_router_and_boundary_is_covered_once(self):
        value = topology.describe_playbook_topology()
        self.assertEqual(33, sum(node["graph_node"] for node in value["nodes"]))
        self.assertEqual(16, sum(node["kind"] == "decision" for node in value["nodes"]))
        self.assertEqual(56, len(value["graph_edges"]))
        self.assertTrue(any(edge["source"] == "detect_regex_slots" and edge["target"] == "validate_regex"
                            for edge in value["graph_edges"]))
        ids = [node["id"] for node in value["nodes"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue({"START", "END"} <= set(ids))
        stage_members = [identity for stage in value["stages"] for identity in stage["node_ids"]]
        self.assertCountEqual(ids, stage_members)
        self.assertTrue(all(edge["source"] in ids and edge["target"] in ids for edge in value["edges"]))
        self.assertTrue(all(not node["graph_node"] for node in value["nodes"] if node["kind"] == "decision"))
        self.assertTrue(all(not item["graph_node"] for item in value["lifecycle"]))
        self.assertNotIn("package_response", ids)

    def test_route_conditions_match_real_function_precedence_all_settings(self):
        from investigation_progress import classify_review_profile
        from minimal_question_to_answer import map_question_to_template
        flags = list(topology.describe_playbook_topology()["settings_definitions"])
        states = [
            {"field_strategy_output": {"model_first_writer": {"status": "accepted"}}},
            {"model_first_intent": {"model": "local"}, "supported": False},
            {"semantic_clarification": {"required": True, "reasons": ["clarification_required:scalar_family_unit"]}},
            {"environment_planning": True, "environment_interpretation": {"action": "verify"}},
            {"environment_planning": True, "environment_interpretation": {"action": "ask_measure"}},
            {"investigation_analysis": {"reason": "evidence_collection_separate_case_review"}},
            {}, {"supported": True}, {"supported": False}, {"validation_ok": True},
            {"regex_needed": True}, {"regex_needed": True, "supported": False},
            {"regex_needed": True, "regex_telemetry": {"pattern_source": "analyst"}},
            {"planner_output": {"analytical_plan_execution": {"terminal_failure": True}}},
            {"planner_output": {"analytical_plan_execution": {"selected": True}}, "runtime_routing_output": {"decisions": {"spl_validate": {"required": True}}}},
            {"runtime_routing_output": {"decisions": {"spl_validate": {"required": True}, "security_review": {"required": True}}}},
            {"runtime_routing_output": {"decisions": {"security_review": {"required": True}}}},
            {"runtime_routing_output": {"decisions": {"peer_review": {"required": True}}}},
            {"runtime_routing_output": {"decisions": {"peer_review_2": {"required": True}}}},
            {"runtime_routing_output": {"decisions": {"evidence_review": {"required": True, "role": "security"}}}},
            {"runtime_routing_output": {"decisions": {"evidence_review": {"required": True, "role": "analyst"}}}},
            {"discovery_state": {"done": False}},
            {"discovery_state": {"done": True}},
            {"investigation_evidence": {}, "investigation_analysis": {"status": "pending"}},
            {"investigation_evidence": {"records": []}},
            {"question": "List indexes", "investigation_evidence": {"records": [{"index": "fixture"}]}},
            {"question": "Show errors", "investigation_evidence": {"records": [{"error": "fixture"}]}},
            {"question": "Explain errors", "investigation_evidence": {"records": [{"error": "fixture"}]}},
            {"question": "Explain errors", "investigation_evidence": {"records": [{"error": "fixture"}]},
             "runtime_routing_output": {"decisions": {"evidence_review": {"required": True, "role": "security"}}}},
            {"question": "Explain errors", "investigation_evidence": {"records": [{"error": "fixture"}]},
             "runtime_routing_output": {"decisions": {"evidence_review": {"required": True, "role": "analyst"}}}},
        ]
        visits = set()
        for values in itertools.product([False, True], repeat=len(flags)):
            settings = dict(zip(flags, values))
            namespace = isolated_functions(self.source, ["_review_profile_for_state", *[route["id"] for route in self.graph["routes"]]], {
                "_topology_settings": lambda: settings, "re": re,
                "classify_review_profile": classify_review_profile, "map_question_to_template": map_question_to_template})
            for route in self.graph["routes"]:
                for state in states:
                    with self.subTest(route=route["id"], settings=settings, state=state):
                        actual = namespace[route["id"]](copy.deepcopy(state))
                        local = {"state": state}
                        for binding in route["bindings"]:
                            if eval(binding.get("predicate", "True"), namespace, local):
                                local[binding["target"]] = eval(binding["expression"], namespace, local)
                        selected = [branch for branch in route["branches"] if eval(branch["predicate"], namespace, local)]
                        self.assertEqual(1, len(selected))
                        self.assertEqual(actual, selected[0]["target"])
                        self.assertIn((route["source_node"], actual), {(edge["source"], edge["target"]) for edge in self.graph["edges"]})
                        visits.add(selected[0]["id"])
        self.assertEqual({branch["id"] for route in self.graph["routes"] for branch in route["branches"]}, visits)

    def test_flags_and_profiles_never_claim_a_different_compiled_graph(self):
        base = topology.describe_playbook_topology()
        flags = list(base["settings_definitions"])
        for values in itertools.product([False, True], repeat=len(flags)):
            for profile in ["operational", "metadata", "security"]:
                described = topology.describe_playbook_topology(dict(zip(flags, values)), profile=profile)
                self.assertEqual(base["graph_edges"], described["graph_edges"])
                self.assertEqual([node["id"] for node in base["nodes"]], [node["id"] for node in described["nodes"]])
                self.assertFalse(described["compiled_graph_settings_dependent"])
                self.assertEqual("provided", described["settings_origin"])
        with self.assertRaises(ValueError):
            topology.describe_playbook_topology({"peer_review": "false"})
        with self.assertRaises(ValueError):
            topology.describe_playbook_topology(profile="invented")

    def test_runtime_profile_routing_modes_remain_conditional(self):
        import spl_runtime_routing as policy  # stdlib-only; no config read after patch below.
        original = policy.runtime_routing_mode
        try:
            routers = isolated_functions(self.source, [route["id"] for route in self.graph["routes"]], {"_topology_settings": lambda: {"security_review": True, "peer_review": True}})
            for mode in ["observe", "prefer", "enforce"]:
                policy.runtime_routing_mode = lambda: mode
                for profile in ["metadata", "operational", "security"]:
                    compiled = {"source": "analytical_plan_compiler", "selected_tool": "splunk_run_query", "tool_args": {"query": "synthetic"}, "deterministic_capability": {"families": ["simple_count"]}}
                    writer = {**compiled, "source": "writer_model"}
                    for candidate in [compiled, writer]:
                        routing = policy.pre_execution_routing({}, candidate, review_profile=profile)
                        target = routers["route_after_regex_detection"]({"runtime_routing_output": routing})
                        expected = "validate_final_plan" if candidate is compiled or profile == "metadata" else "security_review" if profile == "security" else "spl_validate"
                        self.assertEqual(expected, target)
                    factual = {"validation_ok": True, "final_plan": compiled}
                    routing = policy.post_execution_routing(factual, review_profile=profile)
                    target = routers["route_after_run_tool"]({"runtime_routing_output": routing})
                    expected = "deterministic_evidence_pack" if profile == "metadata" or mode != "observe" else "security_evidence_review" if profile == "security" else "analyst_evidence_review"
                    self.assertEqual(expected, target)
                peer = policy.peer_routing({}, writer_candidate={**writer, "tool_args": {"query": "synthetic writer"}}, reviewer_candidate=compiled, reviewer_issues=["synthetic discrepancy"])
                self.assertTrue(peer["decisions"]["peer_review"]["required"])
                self.assertEqual(mode == "observe", peer["decisions"]["peer_review_2"]["required"])
                same_query = policy.peer_routing({}, writer_candidate=writer, reviewer_candidate=compiled, reviewer_issues=["synthetic issue without different query"])
                self.assertEqual(mode == "observe", same_query["decisions"]["peer_review"]["required"])
        finally:
            policy.runtime_routing_mode = original

    def test_missing_node_router_and_unknown_target_fail_coverage(self):
        changed = self.source.text.replace('graph.add_node("finalize", finalize)', 'graph.add_node("finalize", finalize)\n    graph.add_node("unmapped", finalize)')
        modified = topology.extract_graph(topology.Source(self.source.path, changed, ast.parse(changed)))
        with self.assertRaisesRegex(topology.TopologyCoverageError, "unmapped"):
            topology.validate_graph_metadata(modified)
        changed = self.source.text.replace('graph.add_edge("spl_validate", "validate_final_plan")', 'graph.add_conditional_edges("spl_validate", route_after_spl_validate)')
        modified = topology.extract_graph(topology.Source(self.source.path, changed, ast.parse(changed)))
        with self.assertRaisesRegex(topology.TopologyCoverageError, "route_after_spl_validate"):
            topology.validate_graph_metadata(modified)
        changed = self.source.text.replace('return "planner" if state.get("supported", False)', 'return "unknown_target" if state.get("supported", False)')
        with self.assertRaisesRegex(topology.TopologyCoverageError, "unknown_target"):
            topology.extract_graph(topology.Source(self.source.path, changed, ast.parse(changed)))
        changed = self.source.text.replace('graph.add_node("finalize", finalize)', 'if True:\n        graph.add_node("finalize", finalize)')
        with self.assertRaisesRegex(topology.TopologyCoverageError, "dynamic graph"):
            topology.extract_graph(topology.Source(self.source.path, changed, ast.parse(changed)))

    def test_discovery_loop_is_real_while_query_repair_remains_internal(self):
        described = topology.describe_playbook_topology()
        adjacency = {}
        for edge in described["graph_edges"]:
            if edge["source"] == edge["target"]:
                self.assertEqual("discovery_step", edge["source"])
                continue
            adjacency.setdefault(edge["source"], set()).add(edge["target"])
        def visit(node, path):
            self.assertNotIn(node, path)
            for target in adjacency.get(node, []):
                visit(target, path | {node})
        visit("START", set())
        self.assertEqual(["discovery_step"], [edge["source"] for edge in described["graph_edges"] if edge["source"] == edge["target"]])
        discovery = next(node for node in described["nodes"] if node["id"] == "discovery_step")
        self.assertTrue(discovery["graph_node"])
        self.assertEqual("conditional_data", discovery["execution_type"])
        self.assertTrue(all(not group["graph_node"] for group in described["groups"]))
        retry = next(group for group in described["groups"] if group["id"] == "validation_repair")
        self.assertIn("range(3)", [row["expression"] for row in retry["source_loops"]])
        agentic = next(row for row in described["variants"] if row["id"] == "agentic")
        self.assertFalse(agentic["same_compiled_graph"])
        pivot = next(row for row in described["variants"] if row["id"] == "structured_pivot")
        self.assertTrue(pivot["same_compiled_graph"])
        self.assertIn(("evaluate_step", "execute_step"), {(row["source"], row["target"]) for row in agentic["topology"]["edges"]})
        self.assertEqual([], described["subgraphs"])

    def test_legacy_fidelity_and_event_ambiguity_are_explicit(self):
        described = topology.describe_playbook_topology()
        for key in ("missing_nodes", "extra_nodes", "missing_edges", "extra_edges"):
            self.assertEqual([], described["fidelity"][key])
        self.assertTrue(described["fidelity"]["active_projection_is_compiled_graph"])
        namespace = isolated_functions(self.source, ["describe_multi_model_graph"], {"_topology_settings": lambda: {}})
        for enabled in (False, True):
            value = namespace["describe_multi_model_graph"]({"security_review": enabled, "peer_review": enabled})
            self.assertEqual(value["canonical"], value["active"])
            nodes, edges = value["canonical"]["nodes"], value["canonical"]["edges"]
            self.assertCountEqual([row["id"] for row in self.graph["nodes"]] + ["START", "END"], [row["id"] for row in nodes])
            self.assertCountEqual([(row["source"], row["target"], row["kind"]) for row in self.graph["edges"]], [(row["from"], row["to"], row["kind"]) for row in edges])
        mapping = described["event_contract"]["node_to_reported_stage"]
        self.assertIsNone(mapping["ingest_question"])
        for node in ("detect_regex_slots", "resolve_regex_sme", "generate_regex", "validate_regex", "assemble_regex_slots"):
            self.assertEqual(mapping[node], "regex_extraction")
        self.assertEqual({"evidence_review"}, {mapping[key] for key in ["deterministic_evidence_pack", "analyst_evidence_review", "security_evidence_review"]})

    def test_producer_is_stdlib_only_and_json_safe(self):
        command = [sys.executable, "-S", "-c", "import sys,json;sys.path.insert(0,'scripts');import playbook_topology as p;d=p.describe_playbook_topology();assert not {'langgraph','httpx','runtime_config','minimal_question_to_answer'}&sys.modules.keys();print(json.dumps(d))"]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
        described = json.loads(result.stdout)
        self.assertFalse(described["provenance"]["executes_pipeline"])
        self.assertEqual(1, described["schema_version"])


if __name__ == "__main__":
    unittest.main()
