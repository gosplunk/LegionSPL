"""Expansion F regressions for scoped canonical process-path binding."""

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
    extract_process_path_predicates,
)
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS  # noqa: E402
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy  # noqa: E402
from spl_plan_compiler import AnalyticalPlanCompileError  # noqa: E402
from spl_plan_migration import compile_bound_analytical_plan  # noqa: E402
from spl_runtime_routing import DISCOVERY_PATH, FAST_PATH, pre_execution_routing  # noqa: E402


def _mapping(fields: list[str], *, binding_kind: str = "registered_native") -> dict:
    return {
        "kind": "native",
        "fields": fields,
        "binding_kind": binding_kind,
        "mapping_version": "test_process_path_v1",
    }


def _block(mapping: dict | None, *, aliases: list[str] | None = None) -> dict:
    return {
        "description": "Public synthetic process-path telemetry.",
        "use_cases": ["endpoint_process_activity"],
        "field_aliases": {"process_path": list(aliases or [])},
        "semantic_mappings": {"process_path": mapping} if mapping else {},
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
    values = list(values or [r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\svchost.exe"])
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
    sourcetype: str = "synthetic:process-path",
    value: str | None = r"C:\Windows\System32\cmd.exe",
    dimensions: list[str] | None = None,
    measures: list[dict] | None = None,
    ranking: list[dict] | None = None,
    time_bin: dict | None = None,
    extra_filters: list[dict] | None = None,
) -> dict:
    dimensions = list(dimensions or [])
    filters = list(extra_filters or [])
    if value is not None:
        filters.insert(0, {"semantic_role": "process_path", "operator": "eq", "value": value})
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
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def _resolve(
    question: str,
    *,
    field: str,
    mapping: dict | None,
    sourcetype: str = "synthetic:process-path",
    plan: dict | None = None,
    evidence: dict | None = None,
    aliases: list[str] | None = None,
    live_fields: set[str] | None = None,
    semantic_verifier=None,
) -> dict:
    contract = build_analyst_requirement_contract(question).to_dict()
    plan = plan or _plan(
        sourcetype=sourcetype,
        value=str(contract["predicates"][0]["value"]) if contract["predicates"] else None,
        dimensions=list(contract.get("dimensions", [])),
    )
    clear_field_verification_cache()
    with patch.dict(KNOWN_SOURCETYPE_SEMANTICS, {sourcetype: _block(mapping, aliases=aliases)}, clear=False):
        return resolve_field_strategy(
            question,
            {"intent": "endpoint_process_activity", "analytical_plan": plan},
            field_bind_output={
                "intent": "endpoint_process_activity",
                "index_expr": "index=endpoint",
                "sourcetype": sourcetype,
                "candidate_domains": [{"index": "endpoint", "sourcetype": sourcetype}],
                "role_mappings": {"process_path": [field]},
            },
            profile={},
            verifier=lambda *_args: set(live_fields or {field, "_raw"}),
            semantic_value_verifier=(complete_semantic_probe_verifier(semantic_verifier if semantic_verifier is not None else lambda _request: evidence or _evidence())),
            analyst_requirement_contract=contract,
        )


class ProcessPathRequirementTests(unittest.TestCase):
    def test_absolute_windows_posix_and_explicit_path_grammar(self) -> None:
        cases = {
            r"process path C:\Windows\System32\cmd.exe": r"C:\Windows\System32\cmd.exe",
            r"process path \\server\share\tool.exe": r"\\server\share\tool.exe",
            r'process_path="C:\Windows\System32\cmd.exe"': r"C:\Windows\System32\cmd.exe",
            "executable path /usr/bin/bash": "/usr/bin/bash",
            "process at /usr/sbin/sshd": "/usr/sbin/sshd",
            "run from /opt/app/bin/service": "/opt/app/bin/service",
        }
        for question, expected in cases.items():
            with self.subTest(question=question):
                predicates = extract_process_path_predicates(question)
                self.assertEqual([(item.semantic_role, item.value) for item in predicates], [("process_path", expected)])

    def test_name_dimension_and_false_positive_boundaries(self) -> None:
        self.assertEqual(extract_process_name_predicates("process powershell.exe")[0].semantic_role, "process_name")
        self.assertEqual(build_analyst_requirement_contract("Top 10 processes.").dimensions, ("process_name",))
        self.assertEqual(build_analyst_requirement_contract("Top 10 process paths.").dimensions, ("process_path",))
        self.assertEqual(build_analyst_requirement_contract("How many distinct process paths?").measures[0].name, "distinct_process_path")
        for question in ("file /usr/bin/bash", "target file path /tmp/a", "downloaded executable path /tmp/a", "process cardinality"):
            with self.subTest(question=question):
                self.assertEqual(extract_process_path_predicates(question), ())

    def test_explicit_clause_and_command_process_path_phrases_preserve_boundaries(self) -> None:
        cases = {
            r"Count process path C:\Windows\System32\cmd.exe.": r"C:\Windows\System32\cmd.exe",
            "Show activity for process path /usr/bin/bash.": "/usr/bin/bash",
            "Show user for process path /opt/app/bin/server.": "/opt/app/bin/server",
            "for process path /usr/bin/bash, with no mapping": "/usr/bin/bash",
            r'process path "C:\Program Files\App\app.exe"': r"C:\Program Files\App\app.exe",
        }
        for question, expected in cases.items():
            with self.subTest(question=question):
                self.assertEqual(
                    [(item.semantic_role, item.value) for item in extract_process_path_predicates(question)],
                    [("process_path", expected)],
                )

        self.assertEqual(
            [(item.semantic_role, item.value) for item in extract_process_name_predicates("Count process powershell.exe")],
            [("process_name", "powershell.exe")],
        )
        for question in (
            "file path /tmp/foo.",
            r"target file C:\temp\evil.exe.",
            r"parent process path C:\Windows\explorer.exe.",
            "command line /usr/bin/bash -c id.",
            "working directory /opt/app.",
            "downloaded file /tmp/bash.",
            'message="process path /usr/bin/bash"',
            r'search for phrase "process path C:\Windows\cmd.exe"',
        ):
            with self.subTest(question=question):
                self.assertEqual(extract_process_path_predicates(question), ())

    def test_relative_path_is_preserved_and_fails_closed(self) -> None:
        contract = build_analyst_requirement_contract("process ./tool")
        self.assertEqual(contract.predicates[0].semantic_role, "process_path")
        self.assertEqual(contract.required_literals[0].kind, "process_path_relative_unsupported")
        strategy = _resolve("process ./tool", field="Image", mapping=_mapping(["Image"]))
        self.assertIn("RELATIVE_PROCESS_PATH_UNSUPPORTED", strategy["roles"]["process_path"]["reason_codes"])


class ProcessPathEvidenceTests(unittest.TestCase):
    def test_registered_windows_linux_and_structured_mappings_verify(self) -> None:
        for question, field, values, kind in (
            (r"process path C:\Windows\System32\cmd.exe", "Image", [r"C:\Windows\System32\cmd.exe"], "registered_native"),
            ("executable path /usr/bin/bash", "exe", ["/usr/bin/bash"], "registered_native"),
            ("executable path /usr/bin/bash", "event.process.executable", ["/usr/bin/bash"], "registered_structured"),
        ):
            with self.subTest(field=field):
                role = _resolve(question, field=field, mapping=_mapping([field], binding_kind=kind), evidence=_evidence(values))["roles"]["process_path"]
                self.assertEqual(role["binding_status"], "verified")
                self.assertEqual(role["normalization"]["kind"], "native")

    def test_names_shapes_parent_and_file_fields_are_not_proof(self) -> None:
        question = r"process path C:\Windows\System32\cmd.exe"
        for field in ("Image", "process_path", "ParentImage", "TargetFilename"):
            with self.subTest(field=field):
                role = _resolve(question, field=field, mapping=None, aliases=[field])["roles"]["process_path"]
                self.assertEqual(role["binding_status"], "unresolved")
                self.assertIn("SEMANTIC_BINDING_PROCESS_PATH_CONTEXT_UNPROVEN", role["reason_codes"])

    def test_population_path_purity_requested_absence_scope_and_role_cache_are_safe(self) -> None:
        question = r"process path C:\Windows\System32\cmd.exe"
        empty = _resolve(question, field="Image", mapping=_mapping(["Image"]), evidence=_evidence([], populated=0, recognized=0))["roles"]["process_path"]
        self.assertEqual(empty["binding_status"], "unresolved")
        malformed = _resolve(question, field="Image", mapping=_mapping(["Image"]), evidence=_evidence(["cmd.exe", "not/a/path"], recognized=10))["roles"]["process_path"]
        self.assertEqual(malformed["binding_status"], "unresolved")
        absent = _resolve(question, field="Image", mapping=_mapping(["Image"]), evidence=_evidence([r"C:\Windows\System32\svchost.exe"]))["roles"]["process_path"]
        self.assertEqual(absent["binding_status"], "verified")
        isolated = _resolve(question, field="Image", mapping=None, sourcetype="synthetic:unmapped", aliases=["Image"])["roles"]["process_path"]
        self.assertEqual(isolated["binding_status"], "unresolved")


class ProcessPathCompilerAndRuntimeTests(unittest.TestCase):
    def test_exact_escaping_group_distinct_top_and_time_series_compile(self) -> None:
        question = r'process path "C:\Program Files\Tool$(x)\agent.exe"'
        strategy = _resolve(question, field="Image", mapping=_mapping(["Image"]), evidence=_evidence([r"C:\Program Files\Tool$(x)\agent.exe"]))
        exact = compile_bound_analytical_plan(question, _plan(value=r"C:\Program Files\Tool$(x)\agent.exe"), field_strategy=strategy, require_supported=True)["tool_args"]["query"]
        self.assertIn("eval process_path=Image", exact)
        self.assertIn(r'where process_path="C:\\Program Files\\Tool$(x)\\agent.exe"', exact)

        grouped = compile_bound_analytical_plan("Count events by process path.", _plan(value=None, dimensions=["process_path"]), field_strategy=strategy, require_supported=True)["tool_args"]["query"]
        self.assertIn("stats count as event_count by process_path", grouped)
        distinct = compile_bound_analytical_plan("How many distinct process paths?", _plan(value=None, measures=[{"function": "dc", "field": "process_path", "name": "distinct_process_paths"}]), field_strategy=strategy, require_supported=True)["tool_args"]["query"]
        self.assertIn("dc(process_path) as distinct_process_paths", distinct)
        top = compile_bound_analytical_plan("Top 10 process paths.", _plan(value=None, dimensions=["process_path"], ranking=[{"field": "event_count", "direction": "desc", "limit": 10}]), field_strategy=strategy, require_supported=True)["tool_args"]["query"]
        self.assertTrue(top.endswith("head 10"))
        series_question = r'Show executions of "C:\Program Files\Tool$(x)\agent.exe" over time.'
        series = compile_bound_analytical_plan(series_question, _plan(value=r"C:\Program Files\Tool$(x)\agent.exe", time_bin={"field": "_time", "span": "1h", "alias": "bucket"}), field_strategy=strategy, require_supported=True)["tool_args"]["query"]
        self.assertIn("bin _time span=1h", series)

    def test_path_cannot_be_satisfied_by_name_parent_or_file(self) -> None:
        question = r"executions of C:\Windows\System32\cmd.exe"
        strategy = _resolve(question, field="Image", mapping=_mapping(["Image"]))
        contract = build_analyst_requirement_contract(question).to_dict()
        for query in (
            'search index="endpoint" sourcetype="synthetic:process-path" process_name="cmd.exe" | stats count',
            r'search index="endpoint" sourcetype="synthetic:process-path" ParentImage="C:\Windows\System32\cmd.exe" | stats count',
            r'search index="endpoint" sourcetype="synthetic:process-path" TargetFilename="C:\Windows\System32\cmd.exe" | stats count',
        ):
            with self.subTest(query=query):
                report = evaluate_candidate_requirements(contract, {"query": query}, analytical_plan=_plan(), field_strategy=strategy)
                self.assertFalse(report["passed"])
                self.assertIn(r"REQUIRED_PREDICATE_MISSING:process_path:C:\Windows\System32\cmd.exe", report["failures"])

    def test_multi_role_zero_unresolved_and_runtime_paths(self) -> None:
        question = "failed authentication involving process path /usr/sbin/sshd for user alice from 10.0.0.5"
        contract = build_analyst_requirement_contract(question).to_dict()
        self.assertEqual({item["semantic_role"] for item in contract["predicates"]}, {"authentication_outcome", "process_path", "user", "src_ip"})
        verified = _resolve("executable path /usr/bin/bash", field="exe", mapping=_mapping(["exe"]), evidence=_evidence(["/usr/bin/ssh"]))
        compiled = compile_bound_analytical_plan("executable path /usr/bin/bash", _plan(value="/usr/bin/bash"), field_strategy=verified, require_supported=True)
        report = evaluate_candidate_requirements(build_analyst_requirement_contract("executable path /usr/bin/bash").to_dict(), compiled["tool_args"], analytical_plan=compiled["analytical_plan"], field_strategy=verified)
        self.assertTrue(report["passed"], report["failures"])
        unresolved = _resolve("executable path /usr/bin/bash", field="exe", mapping=None)
        with self.assertRaises(AnalyticalPlanCompileError):
            compile_bound_analytical_plan("executable path /usr/bin/bash", _plan(value="/usr/bin/bash"), field_strategy=unresolved, require_supported=True)
        state = {"validation_ok": True, "final_plan": {"source": "analytical_plan_compiler", "deterministic_capability": {"families": ["simple_count"]}}, "semantic_coverage_output": {"passed": True}, "semantic_candidate_output": {"blocked": False, "selected_candidate": {"validation_decision": "approved"}}}
        self.assertEqual(pre_execution_routing({**state, "field_discovery_output": {"skipped": True}}, state["final_plan"], review_profile="normal")["primary_path"], FAST_PATH)
        self.assertEqual(pre_execution_routing({**state, "field_discovery_output": {"skipped": False}}, state["final_plan"], review_profile="normal")["primary_path"], DISCOVERY_PATH)

    def test_process_path_composes_with_user_source_ip_and_authentication_outcome(self) -> None:
        sourcetype = "synthetic:process-path-auth"
        question = "failed authentication involving process path /usr/sbin/sshd for user alice from 10.0.0.5"
        contract = build_analyst_requirement_contract(question).to_dict()
        block = _block(_mapping(["exe"]), aliases=["exe"])
        block["field_aliases"].update({"user": ["user"], "src_ip": ["src_ip"]})
        block["semantic_mappings"]["authentication_outcome"] = {
            "kind": "value_map",
            "fields": ["result"],
            "values": {"success": ["success"], "failure": ["failure"]},
            "complete_attempt_universe": True,
            "mapping_version": "test_process_path_auth_v1",
        }
        filters = [{"semantic_role": item["semantic_role"], "operator": item["operator"], "value": item["value"]} for item in contract["predicates"]]
        plan = _plan(sourcetype=sourcetype, value=None, extra_filters=filters)

        def evidence_for(request: dict) -> dict:
            role = request.get("semantic_role")
            if role == "authentication_outcome":
                return _evidence(["success", "failure"])
            if role == "src_ip":
                return _evidence(["10.0.0.1", "10.0.0.2"])
            if role == "user":
                return _evidence(["alice", "bob"])
            return _evidence(["/usr/sbin/sshd", "/usr/bin/bash"])

        clear_field_verification_cache()
        with patch.dict(KNOWN_SOURCETYPE_SEMANTICS, {sourcetype: block}, clear=False):
            strategy = resolve_field_strategy(
                question,
                {"intent": "endpoint_process_activity", "analytical_plan": plan},
                field_bind_output={"intent": "endpoint_process_activity", "index_expr": "index=endpoint", "sourcetype": sourcetype, "candidate_domains": [{"index": "endpoint", "sourcetype": sourcetype}]},
                profile={},
                verifier=lambda *_args: {"exe", "user", "src_ip", "result", "_raw"},
                semantic_value_verifier=complete_semantic_probe_verifier(evidence_for),
                analyst_requirement_contract=contract,
            )
        for role in ("process_path", "user", "src_ip", "authentication_outcome"):
            self.assertEqual(strategy["roles"][role]["binding_status"], "verified")
        compiled = compile_bound_analytical_plan(question, plan, field_strategy=strategy, require_supported=True)
        report = evaluate_candidate_requirements(contract, compiled["tool_args"], analytical_plan=compiled["analytical_plan"], field_strategy=strategy)
        self.assertTrue(report["passed"], report["failures"])


if __name__ == "__main__":
    unittest.main()
