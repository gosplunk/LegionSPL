"""Expansion E regressions for scoped canonical process-name binding."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyst_requirements import (  # noqa: E402
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
    extract_process_name_predicates,
)
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS  # noqa: E402
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy  # noqa: E402
from spl_plan_compiler import AnalyticalPlanCompileError  # noqa: E402
from spl_plan_migration import compile_bound_analytical_plan  # noqa: E402
from spl_plan_migration import validate_planner_analytical_plan  # noqa: E402
from spl_runtime_routing import DISCOVERY_PATH, FAST_PATH, pre_execution_routing  # noqa: E402


def _mapping(
    fields: list[str],
    *,
    kind: str = "native",
    binding_kind: str = "registered_native",
) -> dict:
    return {
        "kind": kind,
        "fields": fields,
        "binding_kind": binding_kind,
        "mapping_version": f"test_process_{kind}_v1",
    }


def _block(mapping: dict | None, *, aliases: list[str] | None = None) -> dict:
    return {
        "description": "Public synthetic process telemetry.",
        "use_cases": ["endpoint_process_activity"],
        "field_aliases": {"process_name": list(aliases or [])},
        "semantic_mappings": {"process_name": mapping} if mapping else {},
        "confidence": "high",
        "sources": ["synthetic_public_oracle"],
    }


def _evidence(
    values: list[str] | None = None,
    *,
    sampled: int = 20,
    populated: int = 20,
    recognized: int | None = None,
) -> dict:
    values = list(values or ["powershell.exe", "cmd.exe", "svchost.exe"])
    return {
        "sampled_events": sampled,
        "populated_events": populated,
        "recognized_events": populated if recognized is None else recognized,
        "recognized_distinct": len(values),
        "required_literal_hits": 0,
        "observed_values": values,
    }


def _plan(
    *,
    index: str = "endpoint",
    sourcetype: str = "synthetic:process",
    value: str | None = "powershell.exe",
    dimensions: list[str] | None = None,
    measures: list[dict] | None = None,
    ranking: list[dict] | None = None,
    time_bin: dict | None = None,
    extra_filters: list[dict] | None = None,
) -> dict:
    dimensions = list(dimensions or [])
    filters = list(extra_filters or [])
    if value is not None:
        filters.insert(
            0,
            {
                "semantic_role": "process_name",
                "operator": "eq",
                "value": value,
            },
        )
    measures = list(measures or [{"function": "count", "name": "event_count"}])
    outputs = [*dimensions, *(str(item["name"]) for item in measures)]
    if time_bin:
        outputs.insert(0, str(time_bin.get("alias", "bucket")))
    return {
        "version": "1.1",
        "datasets": [{"index": index, "sourcetype": sourcetype, "filters": filters}],
        "normalizations": [],
        "analysis": {
            "dimensions": dimensions,
            "measures": measures,
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": [],
            "time_bin": time_bin,
            "ratios": [],
            "intersections": [],
            "ranking": list(ranking or []),
            "output_fields": outputs,
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def _resolve(
    question: str,
    *,
    field: str,
    mapping: dict | None,
    sourcetype: str = "synthetic:process",
    plan: dict | None = None,
    evidence: dict | None = None,
    aliases: list[str] | None = None,
    live_fields: set[str] | None = None,
    semantic_verifier=None,
) -> dict:
    contract = build_analyst_requirement_contract(question).to_dict()
    plan = plan or _plan(
        sourcetype=sourcetype,
        value=(
            str(contract["predicates"][0]["value"])
            if contract["predicates"]
            else None
        ),
        dimensions=list(contract.get("dimensions", [])),
    )
    clear_field_verification_cache()
    with patch.dict(
        KNOWN_SOURCETYPE_SEMANTICS,
        {sourcetype: _block(mapping, aliases=aliases)},
        clear=False,
    ):
        return resolve_field_strategy(
            question,
            {"intent": "endpoint_process_activity", "analytical_plan": plan},
            field_bind_output={
                "intent": "endpoint_process_activity",
                "index_expr": "index=endpoint",
                "sourcetype": sourcetype,
                "candidate_domains": [
                    {"index": "endpoint", "sourcetype": sourcetype}
                ],
                "role_mappings": {"process_name": [field]},
            },
            profile={},
            verifier=lambda *_args: set(live_fields or {field, "_raw"}),
            semantic_value_verifier=(
                complete_semantic_probe_verifier(semantic_verifier
                if semantic_verifier is not None
                else lambda _request: evidence or _evidence())
            ),
            analyst_requirement_contract=contract,
        )


class ProcessNameRequirementTests(unittest.TestCase):
    def test_explicit_process_literals_and_case_are_preserved(self) -> None:
        cases = {
            "process powershell.exe": "powershell.exe",
            "process=powershell.exe": "powershell.exe",
            "process name cmd.exe": "cmd.exe",
            "executable bash": "bash",
            "events for process python3": "python3",
            "Count process powershell.exe from 2026-08-31T23:30:00Z to 2026-09-01T00:30:00Z.": "powershell.exe",
            "Count process sshd today.": "sshd",
            "Percentage of failed events by user for process powershell.exe, with no authoritative field mapping.": "powershell.exe",
            "show Powershell.EXE executions": "Powershell.EXE",
            "find sshd processes": "sshd",
        }
        for question, expected in cases.items():
            with self.subTest(question=question):
                predicates = extract_process_name_predicates(question)
                self.assertEqual(len(predicates), 1)
                self.assertEqual(predicates[0].value, expected)

    def test_dimensions_distinct_top_and_false_positive_controls(self) -> None:
        self.assertEqual(
            build_analyst_requirement_contract("Count events by process.").dimensions,
            ("process_name",),
        )
        top = build_analyst_requirement_contract("Top 10 processes.")
        self.assertEqual(top.dimensions, ("process_name",))
        self.assertEqual([item.function for item in top.measures], ["count"])
        distinct = build_analyst_requirement_contract("How many distinct processes?")
        self.assertEqual([item.function for item in distinct.measures], ["dc"])
        for question in (
            "process cardinality",
            "collect unique process values",
            "file powershell.exe",
            "downloaded powershell.exe",
            "hash for powershell.exe",
            "Count process activity.",
            "Show process name and user.",
            "Return process and user.",
        ):
            with self.subTest(question=question):
                self.assertEqual(extract_process_name_predicates(question), ())

    def test_command_and_filter_phrases_preserve_clause_boundaries(self) -> None:
        command = extract_process_name_predicates(
            "Count process powershell.exe from source IP 192.0.2.4 today."
        )
        self.assertEqual(
            [(item.semantic_role, item.operator, item.value) for item in command],
            [("process_name", "eq", "powershell.exe")],
        )
        filtered = extract_process_name_predicates(
            "Percentage of failed events by user for process powershell.exe, "
            "with no authoritative field mapping."
        )
        self.assertEqual([item.value for item in filtered], ["powershell.exe"])
        process_set = extract_process_name_predicates(
            "Count process powershell.exe or cmd.exe today."
        )
        self.assertEqual([item.value for item in process_set], ["powershell.exe", "cmd.exe"])

    def test_process_path_phrases_do_not_become_process_names(self) -> None:
        for question in (
            r"Count process path C:\Windows\System32\cmd.exe.",
            "Show user for process path /usr/bin/bash.",
            r"Count process C:\Windows\System32\cmd.exe today.",
        ):
            with self.subTest(question=question):
                self.assertEqual(extract_process_name_predicates(question), ())

    def test_explicit_full_paths_are_not_process_name_requirements(self) -> None:
        for question, expected in (
            (r"process C:\Windows\System32\cmd.exe", r"C:\Windows\System32\cmd.exe"),
            ("process /usr/bin/bash", "/usr/bin/bash"),
        ):
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(contract.predicates[0].value, expected)
                self.assertEqual(contract.predicates[0].semantic_role, "process_path")
                self.assertEqual(contract.required_literals[0].kind, "process_path")
                self.assertEqual(extract_process_name_predicates(question), ())

    def test_planner_alias_becomes_placeholder_but_parent_field_does_not(self) -> None:
        question = "process=powershell.exe"
        contract = build_analyst_requirement_contract(question).to_dict()
        candidate = _plan(value=None)
        candidate["datasets"][0]["filters"] = [
            {"field": "process", "operator": "eq", "value": "powershell.exe"}
        ]
        report = validate_planner_analytical_plan(
            question,
            candidate,
            requirement_contract=contract,
        )
        self.assertTrue(report["valid"], report["errors"])
        predicate = report["plan"]["datasets"][0]["filters"][0]
        self.assertEqual(predicate.get("semantic_role"), "process_name")
        self.assertNotIn("field", predicate)

        invented = _plan(value=None)
        invented["datasets"][0]["filters"] = [
            {"field": "ParentImage", "operator": "eq", "value": "powershell.exe"}
        ]
        rejected = validate_planner_analytical_plan(
            question,
            invented,
            requirement_contract=contract,
        )
        self.assertFalse(rejected["valid"])
        self.assertIn(
            "REQUIRED_PREDICATE_MISSING:process_name:powershell.exe",
            rejected["errors"],
        )


class ProcessNameEvidenceTests(unittest.TestCase):
    def test_registered_native_and_basename_mappings_verify(self) -> None:
        native = _resolve(
            "process powershell.exe",
            field="process_name",
            mapping=_mapping(["process_name"]),
        )["roles"]["process_name"]
        self.assertEqual(native["binding_status"], "verified")
        self.assertEqual(native["normalization"]["kind"], "native")
        path = _resolve(
            "process powershell.exe",
            field="Image",
            mapping=_mapping(["Image"], kind="basename"),
            evidence=_evidence(["powershell.exe", "cmd.exe"]),
        )["roles"]["process_name"]
        self.assertEqual(path["binding_status"], "verified")
        self.assertEqual(path["normalization"]["kind"], "basename")

    def test_names_values_parent_and_file_fields_do_not_prove_process(self) -> None:
        for field in ("process_name", "ParentImage", "TargetFilename"):
            with self.subTest(field=field):
                binding = _resolve(
                    "process powershell.exe",
                    field=field,
                    mapping=None,
                    aliases=[field],
                )["roles"]["process_name"]
                self.assertEqual(binding["binding_status"], "unresolved")
                self.assertIn(
                    "SEMANTIC_BINDING_PROCESS_CONTEXT_UNPROVEN",
                    binding["reason_codes"],
                )

    def test_empty_and_malformed_mapped_values_fail_but_requested_absence_is_valid(self) -> None:
        empty = _resolve(
            "process powershell.exe",
            field="process_name",
            mapping=_mapping(["process_name"]),
            evidence=_evidence([], populated=0, recognized=0),
        )["roles"]["process_name"]
        self.assertEqual(empty["binding_status"], "unresolved")
        malformed = _resolve(
            "process powershell.exe",
            field="process_name",
            mapping=_mapping(["process_name"]),
            evidence=_evidence(["cmd.exe", "bad/path"], recognized=10),
        )["roles"]["process_name"]
        self.assertEqual(malformed["binding_status"], "unresolved")
        absent = _resolve(
            "process powershell.exe",
            field="process_name",
            mapping=_mapping(["process_name"]),
            evidence=_evidence(["cmd.exe", "svchost.exe"]),
        )["roles"]["process_name"]
        self.assertEqual(absent["binding_status"], "verified")

    def test_registered_coalesce_and_structured_field_are_scoped(self) -> None:
        def coalesce_only(request: dict) -> dict:
            return _evidence() if "coalesce(" in str(request.get("prelude", "")) else _evidence([], populated=0, recognized=0)

        coalesced = _resolve(
            "process powershell.exe",
            field="Image",
            mapping=_mapping(["Image", "ProcessName"], kind="basename"),
            live_fields={"Image", "ProcessName"},
            semantic_verifier=coalesce_only,
        )["roles"]["process_name"]
        self.assertEqual(coalesced["binding_status"], "verified")
        self.assertEqual(coalesced["normalization"]["kind"], "basename")
        self.assertEqual(coalesced["trusted_fields"], ["Image", "ProcessName"])
        structured = _resolve(
            "process bash",
            field="columns.path",
            mapping=_mapping(
                ["columns.path"],
                kind="basename",
                binding_kind="registered_structured",
            ),
        )["roles"]["process_name"]
        self.assertEqual(structured["binding_status"], "verified")

    def test_cross_sourcetype_and_normalization_cache_are_isolated(self) -> None:
        mapped = _resolve(
            "process powershell.exe",
            field="Image",
            mapping=_mapping(["Image"], kind="basename"),
            sourcetype="synthetic:sysmon",
        )["roles"]["process_name"]
        self.assertEqual(mapped["binding_status"], "verified")
        unmapped = _resolve(
            "process powershell.exe",
            field="Image",
            mapping=None,
            sourcetype="synthetic:file-events",
        )["roles"]["process_name"]
        self.assertEqual(unmapped["binding_status"], "unresolved")


class ProcessNameCompilerAndEnforcementTests(unittest.TestCase):
    def test_exact_windows_posix_grouped_distinct_top_and_time_series_compile(self) -> None:
        strategy = _resolve(
            "process powershell.exe",
            field="Image",
            mapping=_mapping(["Image"], kind="basename"),
        )
        exact = compile_bound_analytical_plan(
            "process powershell.exe",
            _plan(),
            field_strategy=strategy,
            require_supported=True,
        )
        query = exact["tool_args"]["query"]
        self.assertIn('eval process_name=replace(Image,"^.*[\\\\/]","")', query)
        self.assertIn('where process_name="powershell.exe"', query)
        self.assertEqual(
            query.count('eval process_name=replace(Image,"^.*[\\\\/]","")'),
            1,
        )

        grouped_plan = _plan(value=None, dimensions=["process_name"])
        grouped = compile_bound_analytical_plan(
            "Count events by process.",
            grouped_plan,
            field_strategy=strategy,
            require_supported=True,
        )["tool_args"]["query"]
        self.assertIn("stats count as event_count by process_name", grouped)

        distinct_plan = _plan(
            value=None,
            measures=[
                {"function": "dc", "field": "process_name", "name": "distinct_processes"}
            ],
        )
        distinct = compile_bound_analytical_plan(
            "How many distinct processes?",
            distinct_plan,
            field_strategy=strategy,
            require_supported=True,
        )["tool_args"]["query"]
        self.assertIn("dc(process_name) as distinct_processes", distinct)

        top_plan = _plan(
            value=None,
            dimensions=["process_name"],
            ranking=[{"field": "event_count", "direction": "desc", "limit": 10}],
        )
        top = compile_bound_analytical_plan(
            "Top 10 processes.", top_plan, field_strategy=strategy, require_supported=True
        )["tool_args"]["query"]
        self.assertIn("sort 0 -event_count", top)
        self.assertTrue(top.endswith("head 10"))

        series_plan = _plan(
            time_bin={"field": "_time", "span": "1h", "alias": "bucket"}
        )
        series = compile_bound_analytical_plan(
            "Show powershell.exe executions over time.",
            series_plan,
            field_strategy=strategy,
            require_supported=True,
        )["tool_args"]["query"]
        self.assertIn("bin _time span=1h", series)

    def test_parent_file_missing_and_wrong_grouping_fail_semantic_enforcement(self) -> None:
        question = "Count powershell.exe executions."
        strategy = _resolve(
            question,
            field="Image",
            mapping=_mapping(["Image"], kind="basename"),
        )
        contract = build_analyst_requirement_contract(question).to_dict()
        for query in (
            'search index="endpoint" sourcetype="synthetic:process" | stats count',
            'search index="endpoint" sourcetype="synthetic:process" ParentImage="powershell.exe" | stats count',
            'search index="endpoint" sourcetype="synthetic:process" TargetFilename="powershell.exe" | stats count',
        ):
            with self.subTest(query=query):
                report = evaluate_candidate_requirements(
                    contract,
                    {"query": query},
                    analytical_plan=_plan(),
                    field_strategy=strategy,
                )
                self.assertFalse(report["passed"])
                self.assertIn(
                    "REQUIRED_PREDICATE_MISSING:process_name:powershell.exe",
                    report["failures"],
                )
        grouped_contract = build_analyst_requirement_contract("Count events by process.").to_dict()
        wrong_group = evaluate_candidate_requirements(
            grouped_contract,
            {
                "query": 'search index="endpoint" sourcetype="synthetic:process" | stats count by ParentImage'
            },
            analytical_plan=_plan(value=None, dimensions=["ParentImage"]),
            field_strategy=strategy,
        )
        self.assertFalse(wrong_group["passed"])
        self.assertIn("REQUIRED_DIMENSION_MISSING:process_name", wrong_group["failures"])

    def test_zero_unresolved_and_runtime_paths_remain_distinct(self) -> None:
        question = "process powershell.exe"
        verified = _resolve(
            question,
            field="process_name",
            mapping=_mapping(["process_name"]),
            evidence=_evidence(["cmd.exe", "svchost.exe"]),
        )
        compiled = compile_bound_analytical_plan(
            question, _plan(), field_strategy=verified, require_supported=True
        )
        report = evaluate_candidate_requirements(
            build_analyst_requirement_contract(question).to_dict(),
            compiled["tool_args"],
            analytical_plan=compiled["analytical_plan"],
            field_strategy=verified,
        )
        self.assertTrue(report["passed"], report["failures"])

        unresolved = _resolve(
            question,
            field="process_name",
            mapping=None,
        )
        with self.assertRaises(AnalyticalPlanCompileError):
            compile_bound_analytical_plan(
                question, _plan(), field_strategy=unresolved, require_supported=True
            )

        base_state = {
            "validation_ok": True,
            "final_plan": {
                "source": "analytical_plan_compiler",
                "deterministic_capability": {"families": ["simple_count"]},
            },
            "semantic_coverage_output": {"passed": True},
            "semantic_candidate_output": {
                "blocked": False,
                "selected_candidate": {"validation_decision": "approved"},
            },
        }
        fast = pre_execution_routing(
            {**base_state, "field_discovery_output": {"skipped": True}},
            base_state["final_plan"],
            review_profile="normal",
        )
        self.assertEqual(fast["primary_path"], FAST_PATH)
        self.assertFalse(fast["decisions"]["writer"]["required"])
        discovery = pre_execution_routing(
            {**base_state, "field_discovery_output": {"skipped": False}},
            base_state["final_plan"],
            review_profile="normal",
        )
        self.assertEqual(discovery["primary_path"], DISCOVERY_PATH)

    def test_process_composes_with_user_src_ip_and_authentication_outcome(self) -> None:
        sourcetype = "synthetic:process-auth"
        block = _block(_mapping(["exe"], kind="basename"), aliases=["exe"])
        block["field_aliases"].update(
            {"user": ["user"], "src_ip": ["src_ip"]}
        )
        block["semantic_mappings"]["authentication_outcome"] = {
            "kind": "value_map",
            "fields": ["result"],
            "values": {"success": ["success"], "failure": ["failure"]},
            "complete_attempt_universe": True,
            "mapping_version": "test_process_auth_v1",
        }
        question = "process sshd for user alice from 10.0.0.5 with failed authentication"
        contract = build_analyst_requirement_contract(question).to_dict()
        filters = [
            {
                "semantic_role": item["semantic_role"],
                "operator": item["operator"],
                "value": item["value"],
            }
            for item in contract["predicates"]
        ]
        plan = _plan(sourcetype=sourcetype, value=None, extra_filters=filters)

        def evidence_for(request: dict) -> dict:
            if request.get("semantic_role") == "authentication_outcome":
                return _evidence(["success", "failure"])
            if request.get("semantic_role") in {"src_ip", "dest_ip"}:
                return _evidence(["10.0.0.1", "10.0.0.2"])
            return _evidence(["sshd", "bash"])

        clear_field_verification_cache()
        with patch.dict(KNOWN_SOURCETYPE_SEMANTICS, {sourcetype: block}, clear=False):
            strategy = resolve_field_strategy(
                question,
                {"intent": "endpoint_process_activity", "analytical_plan": plan},
                field_bind_output={
                    "intent": "endpoint_process_activity",
                    "index_expr": "index=endpoint",
                    "sourcetype": sourcetype,
                    "candidate_domains": [
                        {"index": "endpoint", "sourcetype": sourcetype}
                    ],
                },
                profile={},
                verifier=lambda *_args: {"exe", "user", "src_ip", "result"},
                semantic_value_verifier=complete_semantic_probe_verifier(evidence_for),
                analyst_requirement_contract=contract,
            )
        self.assertEqual(strategy["roles"]["process_name"]["binding_status"], "verified")
        self.assertEqual(strategy["roles"]["user"]["binding_status"], "verified")
        self.assertEqual(strategy["roles"]["src_ip"]["binding_status"], "verified")
        self.assertEqual(
            strategy["roles"]["authentication_outcome"]["binding_status"],
            "verified",
        )
        compiled = compile_bound_analytical_plan(
            question, plan, field_strategy=strategy, require_supported=True
        )
        report = evaluate_candidate_requirements(
            contract,
            compiled["tool_args"],
            analytical_plan=compiled["analytical_plan"],
            field_strategy=strategy,
        )
        self.assertTrue(report["passed"], report["failures"])


if __name__ == "__main__":
    unittest.main()
