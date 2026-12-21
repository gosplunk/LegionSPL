"""Regex SME integration using real LangGraph conditional edges and mocked IO."""
from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
import unittest
from unittest.mock import Mock, patch

import langgraph_multi_model_soc as mm
from scripts.tests.test_regex_sme import request, requirement, response


def initial_state(query=None, requirements=None):
    return {"question": "Extract latency from index=foo and show its average", "supported": True,
            "writer_output": {"selected_tool": "splunk_run_query", "intent": "custom_query",
                "tool_args": {"query": query or 'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__" | eval latency=tonumber(latency) | stats avg(latency) as mean',
                    "earliest_time": "-1h", "latest_time": "now", "row_limit": 10},
                "regex_requirements": [requirement(request())] if requirements is None else requirements},
            "field_discovery_output": {"raw_events": ["latency=42"]}, "stage_logs": []}


def resolution(mode="inherit", healthy=True):
    return {"role": "regex_sme", "mode": mode, "provider": "ollama", "model": "writer" if mode == "inherit" else "tiny-specialist",
            "endpoint": "http://writer:11434" if mode == "inherit" else "http://regex:11434", "healthy": healthy,
            "health_result": "available" if healthy else "unavailable", "runtime_settings": {}}


class RegexGraphNodeTests(unittest.TestCase):
    def run_specialist_stages(self, state, mode="inherit", responses=None):
        state = {**state, **mm.detect_regex_slots_node(state)}
        with patch("regex_role.resolve_regex_role", return_value=resolution(mode)) as resolver:
            state.update(mm.resolve_regex_sme_node(state))
        with patch("regex_role.call_regex_json", side_effect=responses or [response()]) as generator:
            state.update(mm.generate_regex_node(state))
        with patch.object(mm, "run_splunk_query_args", return_value={"structured": {"results": [{"events":1,"valid":1,"matched":1}]}}) as qualifier:
            state.update(mm.validate_regex_node(state))
        state.update(mm.assemble_regex_slots_node(state))
        return state, resolver, generator, qualifier

    def test_inherit_separate_node_and_native_validation(self):
        state, resolver, generator, qualifier = self.run_specialist_stages(initial_state())
        self.assertEqual(state["regex_model_resolution"]["mode"], "inherit")
        self.assertEqual(state["regex_model_resolution"]["model"], "writer")
        self.assertEqual(generator.call_count, 1)
        self.assertEqual(generator.call_args.args[0]["model"], "writer")
        self.assertIn("Do not write SPL", generator.call_args.args[1])
        self.assertNotIn("query", generator.call_args.args[2])
        self.assertEqual(qualifier.call_args.kwargs["max_attempts"], 1)
        self.assertEqual(qualifier.call_args.kwargs["timeout_seconds"], 5.)
        self.assertNotIn("__LEGION_REX_SLOT", state["assembled_spl"])
        self.assertEqual(state["final_plan"]["tool_args"]["query"], state["assembled_spl"])
        self.assertEqual(state["regex_telemetry"]["final_assembly_result"], "passed")
        self.assertEqual(mm.route_after_regex_assembly(state), "validate_final_plan")
        stage = state["stage_logs"][-1]
        self.assertEqual(stage["stage"], "regex_extraction")
        self.assertIn("Validated", stage["details"])
        self.assertNotIn("latency=42", str(stage))

    def test_explicit_distinct_model_and_endpoint(self):
        state, resolver, generator, qualifier = self.run_specialist_stages(initial_state(), "explicit")
        self.assertEqual(generator.call_args.args[0]["model"], "tiny-specialist")
        self.assertEqual(generator.call_args.args[0]["endpoint"], "http://regex:11434")
        self.assertEqual(state["regex_telemetry"]["regex_role_mode"], "explicit")

    def test_unavailable_explicit_fails_without_model_fallback(self):
        state = initial_state()
        state.update(mm.detect_regex_slots_node(state))
        with patch("regex_role.resolve_regex_role", return_value=resolution("explicit", False)), patch("regex_role.call_regex_json") as generator:
            state.update(mm.resolve_regex_sme_node(state))
        self.assertEqual(mm.route_after_regex_resolution(state), "summarize")
        self.assertFalse(state["supported"])
        self.assertEqual(state["regex_model_resolution"]["mode"], "explicit")
        self.assertEqual(state["validation_reason"], "REGEX_MODEL_UNAVAILABLE")
        generator.assert_not_called()

    def test_misconfigured_explicit_fixed_safe_failure(self):
        state = {**initial_state(), **mm.detect_regex_slots_node(initial_state())}
        with patch("regex_role.resolve_regex_role", side_effect=ValueError("private endpoint/token")):
            update = mm.resolve_regex_sme_node(state)
        self.assertEqual(update["validation_reason"], "REGEX_MODEL_CONFIGURATION_INVALID")
        self.assertNotIn("token", str(update))

    def test_multiple_slots_generate_sequentially(self):
        query = 'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__" | rex field=_raw "__LEGION_REX_SLOT_rx1__" | stats avg(latency) by user'
        state = initial_state(query, [requirement(request()), requirement(request("rx1", "user", "string"))])
        state, _, generator, qualifier = self.run_specialist_stages(state, responses=[response(), response("rx1", "user", "string", r"user=(?<user>\w+)")])
        self.assertEqual([call.args[2]["slot_id"] for call in generator.call_args_list], ["rx0", "rx1"])
        self.assertEqual(qualifier.call_count, 2)
        self.assertEqual(state["regex_telemetry"]["number_of_slots"], 2)

    def test_abstention_blocks_and_never_calls_spl_writer(self):
        state = initial_state()
        state.update(mm.detect_regex_slots_node(state))
        state["regex_model_resolution"] = resolution()
        with patch("regex_role.call_regex_json", return_value={**response(), "pattern":None,"captures":[],"confidence":0}), patch.object(mm, "_call_ollama_json") as writer:
            state.update(mm.generate_regex_node(state))
        self.assertEqual(mm.route_after_regex_generation(state), "summarize")
        self.assertEqual(state["validation_reason"], "REGEX_INSUFFICIENT_EXTRACTION_GROUNDING")
        writer.assert_not_called()

    def test_safe_provider_error_codes_survive_without_response_or_fallback(self):
        from regex_role import RegexRoleError
        codes = ("REGEX_PROVIDER_REQUEST_REJECTED", "REGEX_PROVIDER_AUTHENTICATION_FAILED",
                 "REGEX_PROVIDER_UNAVAILABLE", "REGEX_GENERATION_TIMEOUT", "REGEX_RESPONSE_MALFORMED")
        for code in codes:
            with self.subTest(code=code):
                state = initial_state()
                state.update(mm.detect_regex_slots_node(state))
                state["regex_model_resolution"] = resolution("explicit")
                with patch("regex_role.call_regex_json", side_effect=RegexRoleError(code)) as generate, patch.object(mm, "_call_ollama_json") as writer:
                    update = mm.generate_regex_node(state)
                self.assertEqual(update["validation_reason"], code)
                self.assertEqual(update["regex_telemetry"]["validation_result"], code)
                self.assertEqual(update["regex_telemetry"]["retries"], 0)
                self.assertEqual(mm.route_after_regex_generation({**state, **update}), "summarize")
                self.assertEqual(generate.call_count, 1)
                self.assertNotIn("latency=42", str(update))
                writer.assert_not_called()

    def test_invalid_native_qualification_blocks_assembly(self):
        state = initial_state()
        state.update(mm.detect_regex_slots_node(state))
        state["regex_results"] = [response()]
        with patch.object(mm, "run_splunk_query_args", return_value={"structured":{"results":[{"events":1,"valid":0,"matched":1}]}}):
            state.update(mm.validate_regex_node(state))
        self.assertEqual(mm.route_after_regex_validation(state), "summarize")
        self.assertFalse(state["regex_validation"]["passed"])

    def test_no_regex_preserves_existing_review_routing(self):
        for query in ('search index=foo | stats count', 'search index=foo | spath path=latency output=latency | stats avg(latency)'):
            state = initial_state(query, [])
            state["runtime_routing_output"] = {"decisions":{"spl_validate":{"required":True}}}
            with patch("regex_role.resolve_regex_role") as resolver, patch("regex_role.call_regex_json") as model:
                state.update(mm.detect_regex_slots_node(state))
                self.assertFalse(state["regex_needed"])
                self.assertEqual(mm.route_after_regex_detection(state), "spl_validate")
            resolver.assert_not_called()
            model.assert_not_called()

    def test_lazy_exact_sampling_only_when_regex_needs_omitted_evidence(self):
        state = initial_state()
        state["field_discovery_output"] = {"raw_sample_collected": False}
        state["field_bind_output"] = {"index_expr": "index=foo", "sourcetype": "app:log"}
        exact = "  prefix\t" + "x" * 400 + "\nlatency=42  "
        def collect(*args, **kwargs):
            kwargs["raw_events"].append(exact)
            return "legacy snippet"
        with patch("spl_field_discovery._sample_raw_snippet", side_effect=collect) as sample:
            update = mm.detect_regex_slots_node(state)
        self.assertEqual(sample.call_count, 1)
        self.assertEqual(sample.call_args.args, ("index=foo", "app:log"))
        self.assertEqual(sample.call_args.kwargs["timeout_seconds"], 5.)
        self.assertEqual(update["regex_requests"][0]["representative_events"], [exact])
        self.assertTrue(update["regex_telemetry"]["regex_evidence_sampled"])

    def test_no_repeat_sampling_after_oversize_or_unavailable_evidence(self):
        state = initial_state()
        state["field_discovery_output"] = {"raw_sample_collected": True, "raw_events": []}
        state["field_bind_output"] = {"index_expr": "index=foo", "sourcetype": "app:log"}
        with patch("spl_field_discovery._sample_raw_snippet") as sample:
            update = mm.detect_regex_slots_node(state)
        sample.assert_not_called()
        self.assertEqual(update["regex_requests"][0]["representative_events"], [])

    def test_no_regex_or_spath_never_triggers_lazy_sampling(self):
        for query in ("search index=foo | stats count", "search index=foo | spath path=latency output=latency"):
            state = initial_state(query, [])
            state["field_discovery_output"] = {"raw_sample_collected": False}
            state["field_bind_output"] = {"index_expr": "index=foo", "sourcetype": "app:log"}
            with patch("spl_field_discovery._sample_raw_snippet") as sample:
                update = mm.detect_regex_slots_node(state)
            sample.assert_not_called()
            self.assertFalse(update["regex_needed"])

    def test_malformed_requirement_visible_failure(self):
        for requirements in ([{**requirement(request()),"slot_id":[]}], [{**requirement(request()),"requested_captures":[{"field":"latency","type":[]}]}]):
            state = initial_state(requirements=requirements)
            update = mm.detect_regex_slots_node(state)
            self.assertFalse(update["supported"])
            self.assertEqual(mm.route_after_regex_detection({**state, **update}), "summarize")

    def test_execution_rejects_modified_specialist_result(self):
        state, *_ = self.run_specialist_stages(initial_state())
        state["validation_ok"] = True
        state["final_plan"]["tool_args"]["query"] += ' | eval injected=1'
        with patch.object(mm, "run_splunk_query_args") as execute:
            update = mm.run_tool_node(state)
        self.assertFalse(update["validation_ok"])
        self.assertEqual(update["validation_reason"], "REGEX_EXECUTION_ASSEMBLY_MISMATCH")
        execute.assert_not_called()

    def test_field_policy_preserves_native_qualified_payload(self):
        state, *_ = self.run_specialist_stages(initial_state())
        with patch("spl_field_strategy.apply_field_policy_to_plan") as rewriter, patch.object(mm, "_validate_field_policy_plan", return_value=(True, "ok")):
            update = mm.field_policy_node(state)
        rewriter.assert_not_called()
        self.assertEqual(update["final_plan"]["tool_args"]["query"], state["assembled_spl"])

    def test_final_validation_never_repairs_or_substitutes_assembled_query(self):
        state, *_ = self.run_specialist_stages(initial_state())
        with patch.object(mm, "validate_query_args", return_value=(False, "fixture_invalid")), patch.object(mm, "attempt_query_repair_once") as repair, patch.object(mm, "_apply_learning_assets") as learned:
            update = mm._validate_final_plan_with_numeric_evidence(state)
        self.assertFalse(update["validation_ok"])
        self.assertEqual(update["final_plan"]["tool_args"]["query"], state["assembled_spl"])
        repair.assert_not_called()
        learned.assert_not_called()

    def test_reviewer_introduced_regex_cannot_reach_native_proofs_or_execution(self):
        state = initial_state()
        state["final_plan"] = state["writer_output"]
        state["validation_ok"] = True
        state["regex_needed"] = False
        with patch.object(mm, "run_splunk_query_args") as execute:
            update = mm.validate_final_plan_node(state)
            self.assertEqual(update["validation_reason"], "REGEX_UNDELEGATED_EXTRACTION")
            update = mm.run_tool_node(state)
            self.assertEqual(update["validation_reason"], "REGEX_UNDELEGATED_EXTRACTION")
        execute.assert_not_called()

    def test_topology_contains_distinct_role_nodes(self):
        description = mm.describe_multi_model_graph()
        for kind in ("active", "canonical"):
            ids = {node["id"] for node in description[kind]["nodes"]}
            self.assertTrue({"writer","detect_regex_slots","resolve_regex_sme","generate_regex","validate_regex","assemble_regex_slots"} <= ids)
            edges = {(edge["from"],edge["to"]) for edge in description[kind]["edges"]}
            self.assertIn(("writer","detect_regex_slots"), edges)
            self.assertIn(("assemble_regex_slots","validate_final_plan"), edges)


class RegexCompiledGraphTests(unittest.TestCase):
    def invoke(self, state, mode="inherit", healthy=True):
        seen = []
        def passthrough(name):
            def node(state):
                seen.append(name)
                return {}
            return node
        replacements = {
            "ingest_question": passthrough("ingest"), "guardrail_check": lambda state:{"supported":True},
            "planner_node": passthrough("planner"), "field_bind_node": passthrough("field_bind"),
            "field_discovery_node": passthrough("field_discovery"), "field_strategy_node": passthrough("field_strategy"),
            "domain_resolve_node": passthrough("domain"), "writer_node": passthrough("writer"),
            "validate_final_plan_node": lambda state:{"validation_ok":True,"final_plan":state["writer_output"]},
            "field_policy_node": passthrough("field_policy"), "semantic_gate_node": passthrough("semantic_gate"),
            "semantic_candidate_select_node": passthrough("candidate"), "run_tool_node": passthrough("execute"),
            "post_execution_node": passthrough("post"), "deterministic_evidence_pack_node": passthrough("evidence"),
            "summarize_node": passthrough("summarize"), "finalize": passthrough("finalize"),
        }
        with patch.multiple(mm, **replacements), patch("regex_role.resolve_regex_role", return_value=resolution(mode, healthy)) as resolver, patch("regex_role.call_regex_json", return_value=response()) as model, patch.object(mm,"run_splunk_query_args",return_value={"structured":{"results":[{"events":1,"valid":1,"matched":1}]}}):
            result = mm.build_graph().invoke(state, {"recursion_limit":50})
        return result, seen, resolver, model

    def test_actual_graph_inherited_role_runs_and_assembles(self):
        result, seen, resolver, model = self.invoke(initial_state())
        self.assertEqual(model.call_count,1)
        self.assertEqual(resolver.call_count,1)
        self.assertIn("execute",seen)
        self.assertEqual(result["regex_telemetry"]["final_assembly_result"],"passed")
        self.assertEqual(result["regex_model_resolution"]["mode"],"inherit")

    def test_actual_graph_no_regex_skips_all_specialist_calls(self):
        result, seen, resolver, model = self.invoke(initial_state("search index=foo | stats count",[]))
        self.assertFalse(result["regex_needed"])
        self.assertIn("execute",seen)
        resolver.assert_not_called()
        model.assert_not_called()

    def test_actual_graph_dedicated_model_runs_through_same_nodes(self):
        result, seen, resolver, model = self.invoke(initial_state(), "explicit")
        self.assertEqual(model.call_count, 1)
        self.assertEqual(model.call_args.args[0]["model"], "tiny-specialist")
        self.assertEqual(result["regex_model_resolution"]["mode"], "explicit")
        self.assertEqual(result["regex_validation"]["status"], "validated")
        self.assertIn("execute", seen)

    def test_actual_graph_spath_bypasses_regex(self):
        result, seen, resolver, model = self.invoke(initial_state("search index=foo | spath input=_raw path=latency output=latency | stats avg(latency)", []))
        self.assertFalse(result["regex_needed"])
        self.assertIn("execute", seen)
        resolver.assert_not_called()
        model.assert_not_called()

    def test_actual_graph_unavailable_explicit_is_terminal(self):
        result, seen, resolver, model = self.invoke(initial_state(),"explicit",False)
        self.assertFalse(result["supported"])
        self.assertNotIn("execute",seen)
        model.assert_not_called()
