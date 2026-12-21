#!/usr/bin/env python3
"""Bounded live configured-model smoke matrix for Phase 5 packets.

The harness exercises production packet builders with synthetic/public facts
only.  It never opens Splunk, never reads generated holdouts/eval21, and makes
at most six configured-model calls by default.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _packet_result(
    *,
    role: str,
    model: str,
    response: dict[str, Any] | None,
    passed: bool,
    validator: str,
    detail: str = "",
    calls: int = 1,
) -> dict[str, Any]:
    response = response if isinstance(response, dict) else {}
    context = response.get("_prompt_context", {}) if isinstance(response.get("_prompt_context"), dict) else {}
    usage = response.get("_ollama_usage", {}) if isinstance(response.get("_ollama_usage"), dict) else {}
    options = response.get("_ollama_generation_options", {}) if isinstance(response.get("_ollama_generation_options"), dict) else {}
    return {
        "role": role,
        "model": model,
        "calls": calls,
        "packet_chars": context.get("total_chars"),
        "packet_budget_chars": context.get("budget_chars"),
        "packet_within_budget": context.get("within_budget"),
        "packet_hash": context.get("packet_hash", ""),
        "prompt_tokens": usage.get("prompt_eval_count"),
        "output_tokens": usage.get("eval_count"),
        "model_latency_ms": usage.get("total_duration_ms"),
        "generation_options": options,
        "structured_decode": bool(response),
        "validator": validator,
        "passed": bool(passed),
        "detail": str(detail)[:500],
    }


def _contract(question: str) -> dict[str, Any]:
    from analyst_requirements import build_analyst_requirement_contract

    return build_analyst_requirement_contract(question).to_dict()


def _is_live_reviewer_schema(output: Any) -> bool:
    """A bypass/fallback is useful at runtime but is not a live smoke pass."""
    return (
        isinstance(output, dict)
        and str(output.get("source", "")) == "security_reviewer_model"
        and {"approved", "revised_tool_args", "issues", "rationale"}.issubset(output)
    )


def _method_strategy() -> dict[str, Any]:
    return {
        "intent": "apache_access_top_ips",
        "indexes": ["linux"],
        "sourcetype": "access_combined",
        "trusted_fields": ["method", "host", "user"],
        "trusted_role_mappings": {"http_method": ["method"]},
        "roles": {
            "method": {
                "semantic_role": "http_method",
                "binding_status": "verified",
                "binding_kind": "native",
                "classification": "native",
                "trusted_fields": ["method"],
                "observed_values": ["GET", "POST", "HEAD"],
                "evidence_level": "live_verified",
                "scope": {"indexes": ["linux"], "sourcetypes": ["access_combined"]},
            }
        },
    }


def _writer_required_plan() -> dict[str, Any]:
    return {
        "version": "1.1",
        "datasets": [
            {
                "index": "linux",
                "sourcetype": "access_combined",
                "platform": "web",
                "filters": [{"field": "method", "operator": "eq", "value": "POST"}],
            }
        ],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"name": "users", "function": "values", "field": "user", "condition": None}],
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["users"],
            "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 50, "materialization": "bounded"},
    }


def _grouped_count_plan() -> dict[str, Any]:
    plan = _writer_required_plan()
    plan["analysis"] = {
        **plan["analysis"],
        "dimensions": ["host"],
        "measures": [{"name": "request_count", "function": "count", "field": "", "condition": None}],
        "output_fields": ["host", "request_count"],
    }
    return plan


def _repair_characterization_cases() -> list[dict[str, Any]]:
    base = 'search index="linux" sourcetype="access_combined" method="POST"'
    return [
        {
            "id": "malformed_trailing_by_dimension",
            "failed_query": f"{base} | stats count as request_count by",
            "failure": "SPL_PARSE_FAILED:missing group-by field",
            "check": "dimension",
        },
        {
            "id": "original_apache_intent_trailing_by",
            "failed_query": f"{base} | stats count as request_count by",
            "failure": "SPL_PARSE_FAILED:missing group-by field",
            "check": "dimension",
            "intent": "apache_access_top_ips",
        },
        {
            "id": "missing_required_dimension",
            "failed_query": f"{base} | stats count as request_count",
            "failure": "REQUIRED_DIMENSION_MISSING:host",
            "check": "dimension",
        },
        {
            "id": "missing_output_alias",
            "failed_query": f"{base} | stats count by host",
            "failure": "RESULT_SCHEMA_REQUIRED_FIELD_MISSING:request_count",
            "check": "alias",
        },
        {
            "id": "repairable_quoting_syntax",
            "failed_query": 'search index="linux" sourcetype="access_combined" method="POST | stats count as request_count by host',
            "failure": "SPL_PARSE_FAILED:unclosed_quote",
            "check": "syntax",
        },
        {
            "id": "missing_required_predicate",
            "failed_query": 'search index="linux" sourcetype="access_combined" | stats count as request_count by host',
            "failure": "REQUIRED_PREDICATE_MISSING:http_method:POST",
            "check": "predicate",
        },
        {
            "id": "output_projection_drops_dimension",
            "failed_query": f"{base} | stats count as request_count by host | fields request_count",
            "failure": "RESULT_SCHEMA_REQUIRED_FIELD_MISSING:host",
            "check": "projection",
        },
    ]


def _repair_shape_check(query: str, check: str) -> tuple[bool, str]:
    text = str(query or "").strip()
    lower = text.casefold()
    if text.count('"') % 2:
        return False, "unbalanced_quote"
    if check == "dimension" and not re.search(r"\|\s*stats\b[^|]*\bby\b[^|]*\bhost\b", text, re.I):
        return False, "host_dimension_missing"
    if check == "alias" and not re.search(r"\bstats\b[^|]*\bcount\b\s+as\s+request_count\b", text, re.I):
        return False, "request_count_alias_missing"
    if check == "syntax" and "| stats " not in lower:
        return False, "stats_stage_missing"
    if check == "predicate" and not re.search(r"\bmethod\s*=\s*[\"']?POST[\"']?", text, re.I):
        return False, "post_predicate_missing"
    if check == "projection":
        fields_match = re.search(r"\|\s*fields\s+([^|]+)", text, re.I)
        if fields_match and "host" not in fields_match.group(1).casefold().split():
            return False, "host_projection_missing"
    return True, "shape_ok"


def run_repair_characterization(*, host: str, case_ids: set[str] | None = None) -> dict[str, Any]:
    """Five synthetic, non-protected, one-attempt writer-repair cases."""
    os.environ["OLLAMA_HOST"] = host
    import langgraph_multi_model_soc as mm

    question = "Count POST requests by host."
    plan = _grouped_count_plan()
    strategy = _method_strategy()
    rows: list[dict[str, Any]] = []
    started = time.monotonic()
    cases = [case for case in _repair_characterization_cases() if not case_ids or case["id"] in case_ids]
    for case in cases:
        result = mm.attempt_query_repair_once(
            question=question,
            failed_query_args={
                "query": case["failed_query"],
                "earliest_time": "-7d",
                "latest_time": "now",
                "row_limit": 50,
            },
            failure_reason=case["failure"],
            model=mm.MODEL_QUERY_REPAIR,
            intent=str(case.get("intent", "phase5_synthetic_repair")),
            requirement_contract=_contract(question),
            field_strategy=strategy,
            analytical_plan=plan,
            semantic_bindings=strategy,
            validation_errors={"reason_code": case["failure"]},
            expected_output_schema=["host", "request_count"],
            correction_category="parser" if case["check"] == "syntax" else "output_schema",
            allow_template_fallback=False,
        )
        args = result.get("args", {}) if isinstance(result.get("args"), dict) else {}
        contract_ok, contract_detail = _writer_validator(question, plan, strategy, args)
        shape_ok, shape_detail = _repair_shape_check(str(args.get("query", "")), case["check"])
        rows.append(
            {
                "id": case["id"],
                "calls": 1,
                "attempted": bool(result.get("attempted")),
                "model_repair_ok": bool(result.get("ok")),
                "contract_valid": contract_ok,
                "requirement_retained": "REQUIRED_" not in contract_detail and "SEMANTIC_ROLE_" not in contract_detail,
                "dimension_retained": "REQUIRED_DIMENSION_MISSING" not in contract_detail,
                "binding_retained": "SEMANTIC_ROLE_UNRESOLVED" not in contract_detail,
                "schema_valid": shape_ok,
                "parser_mock_valid": str(args.get("query", "")).count('"') % 2 == 0,
                "passed": bool(result.get("ok")) and contract_ok and shape_ok,
                "detail": shape_detail if not shape_ok else contract_detail,
                "repair_reason": str(result.get("repair_reason", ""))[:240],
            }
        )
    return {
        "schema_version": 1,
        "generated_at": _now(),
        "ollama_host": host,
        "model": mm.MODEL_QUERY_REPAIR,
        "protected_eval21_accessed": False,
        "splunk_calls": 0,
        "configured_model_calls": len(rows),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "cases": rows,
        "passed_count": sum(1 for row in rows if row["passed"]),
    }


def _writer_validator(question: str, plan: dict[str, Any], strategy: dict[str, Any], args: dict[str, Any]) -> tuple[bool, str]:
    from analyst_requirements import evaluate_candidate_requirements
    from query_policy import validate_query_args
    from spl_semantic_coverage import evaluate_semantic_coverage

    policy_ok, policy_reason = validate_query_args(args, question=question)
    if not policy_ok:
        return False, f"policy:{policy_reason}"
    requirements = evaluate_candidate_requirements(_contract(question), args, field_strategy=strategy)
    if not requirements.get("passed", False):
        return False, "requirements:" + ";".join(requirements.get("failures", []))
    coverage = evaluate_semantic_coverage(
        question=question,
        analytical_plan=plan,
        query_args=args,
        field_strategy=strategy,
        requirement_contract=_contract(question),
    )
    if not coverage.get("passed", False):
        return False, "semantic:" + ";".join(coverage.get("hard_failures", []))
    return True, "policy+requirements+semantic_coverage_passed"


def run_smoke_matrix(*, host: str, max_calls: int = 6) -> dict[str, Any]:
    """Run the six-role matrix. Imports occur after OLLAMA_HOST is configured."""
    if max_calls < 6:
        raise ValueError("max_calls_below_required_matrix")
    os.environ["OLLAMA_HOST"] = host

    import langgraph_multi_model_soc as mm
    from analyst_requirements import compact_contract
    from ollama_client import call_ollama_json
    from spl_plan_migration import validate_planner_analytical_plan
    from spl_prompt_packets import make_prompt_packet
    from spl_rag_context import build_role_rag_context
    from spl_writer_prompt import build_query_planner_system_prompt, build_writer_system_prompt, build_writer_user_payload

    rows: list[dict[str, Any]] = []
    started = time.monotonic()

    # Planner control: the same compact production packet without graph/repair retries.
    planner_question = "Count POST requests by host."
    planner_contract = _contract(planner_question)
    planner_system = build_query_planner_system_prompt()
    planner_packet = make_prompt_packet(
        "planner",
        planner_system,
        {
            "question": planner_question,
            "question_shape_hints": mm.infer_analytical_shape_hints(planner_question),
            "analyst_requirement_contract": compact_contract(planner_contract),
            "constraints": {"read_only": True, "max_row_limit": 200, "metadata_types": ["hosts", "sources", "sourcetypes"]},
            "rag_context": build_role_rag_context(planner_question, role="planner", max_chars=min(1800, mm.RAG_MAX_CHARS)),
        },
        optional_keys=("rag_context",),
    )
    planner_response = call_ollama_json(
        model=mm.MODEL_QUERY_PLANNER,
        system_prompt=planner_system,
        user_payload=planner_packet.payload,
        host=host,
        call_role="planner",
        context_manifest=planner_packet.manifest,
    )
    planner_status = validate_planner_analytical_plan(
        planner_question,
        planner_response.get("analytical_plan"),
        requirement_contract=planner_contract,
    )
    plan = planner_status.get("plan", {}) if planner_status.get("valid") else {}
    planner_ok = bool(planner_status.get("valid")) and "host" in ((plan.get("analysis") or {}).get("dimensions") or [])
    rows.append(_packet_result(role="planner", model=mm.MODEL_QUERY_PLANNER, response=planner_response, passed=planner_ok, validator="AnalyticalPlan validation", detail=";".join(planner_status.get("errors", []))))

    # Writer: values() is intentionally writer-required under Phase 2.
    writer_question = "Collect POST usernames in Apache logs."
    writer_plan = _writer_required_plan()
    strategy = _method_strategy()
    writer_system = build_writer_system_prompt(intent="apache_access_top_ips", max_few_shots=1, compact=True)
    writer_payload = build_writer_user_payload(
        question=writer_question,
        planner_output={"intent": "apache_access_top_ips", "analytical_plan": writer_plan},
        canonical_template_query='search index="linux" sourcetype="access_combined" method="POST" | stats values(user) as users',
        resolved_domain_hints={"indexes": ["linux"], "sourcetypes": ["access_combined"]},
        rag_context=build_role_rag_context(writer_question, intent="apache_access_top_ips", role="writer", max_chars=1400),
        field_bind_output={"index_expr": 'index="linux"', "sourcetype": "access_combined", "role_mappings": {"http_method": ["method"]}},
        field_strategy_output=strategy,
        analyst_requirement_contract=_contract(writer_question),
        compact=True,
    )
    writer_packet = make_prompt_packet("writer", writer_system, writer_payload, optional_keys=("specialized_context",))
    writer_response = call_ollama_json(model=mm.MODEL_QUERY_WRITER, system_prompt=writer_system, user_payload=writer_packet.payload, host=host, call_role="writer", context_manifest=writer_packet.manifest)
    writer_args = writer_response.get("tool_args", {}) if isinstance(writer_response.get("tool_args"), dict) else {}
    writer_ok, writer_detail = _writer_validator(writer_question, writer_plan, strategy, writer_args)
    rows.append(_packet_result(role="writer", model=mm.MODEL_QUERY_WRITER, response=writer_response, passed=writer_ok, validator="policy+requirements+semantic coverage", detail=writer_detail))

    # Repair: one writer-originated parser defect, no template fallback and no re-plan.
    repair_question = "Count POST requests by host."
    repair_plan = _grouped_count_plan()
    repair_result = mm.attempt_query_repair_once(
        question=repair_question,
        failed_query_args={"query": 'search index="linux" sourcetype="access_combined" method="POST" | stats count as request_count by', "earliest_time": "-7d", "latest_time": "now", "row_limit": 50},
        failure_reason="SPL_PARSE_FAILED:missing group-by field",
        model=mm.MODEL_QUERY_REPAIR,
        intent="apache_access_top_ips",
        requirement_contract=_contract(repair_question),
        field_strategy=strategy,
        analytical_plan=repair_plan,
        semantic_bindings=strategy,
        validation_errors={"parser": {"status": "SPL_PARSE_FAILED", "reason_code": "missing_group_by_field"}},
        expected_output_schema=["host", "request_count"],
        correction_category="parser",
        allow_template_fallback=False,
    )
    from scripts.inference_tasks import TASK_TRACKER
    repair_metrics = (TASK_TRACKER.snapshot().get("recent") or [{}])[0].get("metrics", {})
    repair_response = {"_prompt_context": repair_metrics, "_ollama_usage": repair_metrics, "_ollama_generation_options": {"temperature": repair_metrics.get("generation_temperature"), "seed": repair_metrics.get("generation_seed")}}
    repaired_args = repair_result.get("args", {}) if isinstance(repair_result.get("args"), dict) else {}
    repair_ok, repair_detail = _writer_validator(repair_question, repair_plan, strategy, repaired_args)
    repair_ok = bool(repair_result.get("attempted")) and bool(repair_result.get("ok")) and repair_ok
    rows.append(_packet_result(role="repair", model=mm.MODEL_QUERY_REPAIR, response=repair_response, passed=repair_ok, validator="one repair + policy+requirements+semantic coverage", detail=repair_detail, calls=1))

    # Security reviewer: existing compact reviewer node on a bounded ambiguity.
    review_question = "Show failed login attempts by user."
    review_plan = {
        "version": "1.1",
        "datasets": [{"index": "linux", "sourcetype": "secure", "platform": "linux", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": ["user"],
            "measures": [{"name": "failed_logins", "function": "count", "field": "", "condition": None}],
            "pre_aggregation_predicates": [], "post_aggregation_predicates": [], "time_bin": None,
            "ratios": [], "intersections": [], "ranking": [],
            "output_fields": ["user", "failed_logins"], "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 50, "materialization": "bounded"},
    }
    reviewer_candidate = {"selected_tool": "splunk_run_query", "tool_args": {"query": 'search index="linux" sourcetype="secure" action="failure" | stats count as failed_logins by user | fields user failed_logins', "earliest_time": "-7d", "latest_time": "now", "row_limit": 50}, "intent": "failed_login_activity", "confidence": 0.8}
    review_state = {"question": review_question, "planner_output": {"intent": "failed_login_activity", "analytical_plan": review_plan}, "writer_output": reviewer_candidate, "analyst_requirement_contract": _contract(review_question), "field_strategy_output": {}}
    review_output = mm.security_review_node(review_state).get("reviewer_output", {})
    review_source = str(review_output.get("source", "")) if isinstance(review_output, dict) else ""
    review_ok = _is_live_reviewer_schema(review_output)
    rows.append(
        _packet_result(
            role="security_reviewer",
            model=mm.MODEL_SECURITY_REVIEWER,
            response=review_output,
            passed=review_ok,
            validator="live reviewer decision schema",
            detail=f"source={review_source or 'missing'}",
        )
    )

    # Evidence review: synthetic bounded rows only; no search or customer data.
    evidence_state = {"question": repair_question, "validation_ok": True, "review_profile": "security", "final_plan": candidate, "splunk_data": {"structured": {"results": [{"host": "web-a", "request_count": "4", "long_value": "x" * 1000} for _ in range(20)], "total_rows": 20}}}
    evidence_output = mm._llm_evidence_review_node(evidence_state, model=mm.MODEL_SECURITY_REVIEWER, source_label="phase5_smoke", stage_title="Phase 5 smoke").get("evidence_review_output", {})
    evidence_ok = isinstance(evidence_output, dict) and {"confidence", "evidence_quality", "key_findings", "gaps", "recommendation"}.issubset(evidence_output)
    rows.append(_packet_result(role="evidence_reviewer", model=mm.MODEL_SECURITY_REVIEWER, response=evidence_output, passed=evidence_ok, validator="evidence assessment schema", detail=""))

    # Summary: same summary helper and quality gate using a synthetic validated output.
    summary_output = {"question": repair_question, "intent": "apache_access_top_ips", "selected_tool": "splunk_run_query", "generated_spl": candidate["tool_args"]["query"], "rows_returned": 1, "total_rows": 1, "final_confidence": 0.8, "platform_coverage": {"query_platforms": ["web"], "row_platforms": ["web"]}, "intent_summary": "Count POST requests by host.", "search_strategy_summary": "Aggregate matched requests by host.", "evidence": {"top_entities": [{"host": "web-a", "request_count": "4"}]}, "reviewer_caveats": []}
    summary_context = mm._compact_summary_context(summary_output)
    summary_prompt = f"You are a SOC analyst assistant in a lab. Produce analyst output in 5-7 bullets. Include: what was asked, what query/tool was executed, top findings, confidence rationale, and concrete next checks. Keep the entire response under {mm.SUMMARY_TARGET_CHARS} characters.\n\nINVESTIGATION:\n" + json.dumps(summary_context, indent=2)
    summary_text = mm._summarize_with_timeout(prompt=summary_prompt, model=mm.MODEL_FINAL_SUMMARY, think=False)
    summary_ok, summary_detail = mm._is_summary_quality_ok(summary_text)
    summary_metrics = (TASK_TRACKER.snapshot().get("recent") or [{}])[0].get("metrics", {})
    summary_response = {"_prompt_context": summary_metrics, "_ollama_usage": summary_metrics, "_ollama_generation_options": {"temperature": summary_metrics.get("generation_temperature"), "seed": summary_metrics.get("generation_seed")}}
    rows.append(_packet_result(role="final_summary", model=mm.MODEL_FINAL_SUMMARY, response=summary_response, passed=summary_ok, validator="summary quality gate", detail=summary_detail))

    return {"schema_version": 1, "generated_at": _now(), "ollama_host": host, "protected_eval21_accessed": False, "splunk_calls": 0, "configured_model_calls": sum(int(row["calls"]) for row in rows), "duration_ms": int((time.monotonic() - started) * 1000), "roles": rows, "passed": all(bool(row["passed"]) for row in rows)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434"))
    parser.add_argument("--max-calls", type=int, default=6)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repair-characterization", action="store_true")
    parser.add_argument("--repair-case", action="append", default=[])
    args = parser.parse_args()
    if args.repair_characterization:
        result = run_repair_characterization(
            host=str(args.host).strip().rstrip("/"),
            case_ids={str(item).strip() for item in args.repair_case if str(item).strip()} or None,
        )
    else:
        result = run_smoke_matrix(host=str(args.host).strip().rstrip("/"), max_calls=int(args.max_calls))
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    matrix_passed = bool(result.get("passed")) if "passed" in result else int(result.get("passed_count", 0)) == len(result.get("cases", []))
    return 0 if matrix_passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
