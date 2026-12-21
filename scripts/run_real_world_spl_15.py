#!/usr/bin/env python3
"""Run the fixed real-world SPL 15 benchmark through Splunk MCP Chat's backend."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import http.cookiejar
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BENCHMARK = ROOT / "benchmarks" / "real_world_spl_15_v1.json"
DEFAULT_ROOT = ROOT / "artifacts" / "real_world_spl_15"
CLASSIFICATIONS = (
    "PASS", "FAIL_WRONG_ROUTE", "FAIL_WRONG_INTENT", "FAIL_WRONG_SCOPE",
    "FAIL_WRONG_MEASURE", "FAIL_WRONG_GROUPING",
    "FAIL_UPSTREAM_WRONG_SPL_GUARDRAIL_CAUGHT", "FAIL_GUARDRAIL_FALSE_POSITIVE",
    "FAIL_UNSAFE_ACCEPT", "FAIL_EXPECTED_CLARIFICATION_NOT_GIVEN",
    "FAIL_UNEXPECTED_CLARIFICATION", "FAIL_EXECUTION",
)
GUARDRAIL_BEHAVIORS = (
    "NOT_APPLICABLE", "CORRECT_ALLOW", "CORRECT_CATCH", "FALSE_POSITIVE", "UNSAFE_ALLOW",
)
MODEL_KEYS = (
    "planner_model", "query_writer_model", "security_reviewer_model",
    "peer_reviewer_model", "peer_reviewer_2_model", "evidence_reviewer_model",
    "analyst_reviewer_model", "final_summary_model",
)


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return {"type": type(value).__name__, "repr": repr(value)}


def _segments(spl: str) -> list[str]:
    return [re.sub(r"\s+", " ", part.strip()) for part in str(spl or "").split("|") if part.strip()]


def spl_signature(query_args: dict[str, Any] | None) -> dict[str, Any]:
    """Benchmark-owned structural signature; this never calls a semantic model."""
    args = query_args if isinstance(query_args, dict) else {}
    spl = str(args.get("query", "") or "").strip()
    lower = spl.casefold()
    measures: list[dict[str, str]] = []
    dimensions: list[str] = []
    for segment in _segments(spl):
        match = re.match(r"(?i)\s*(?:stats|eventstats|streamstats|timechart|tstats)\b(.*)", segment)
        if not match:
            continue
        body = match.group(1)
        split = re.split(r"(?i)\bby\b", body, maxsplit=1)
        measure_body = split[0]
        by_body = split[1] if len(split) > 1 else ""
        for found in re.finditer(r"(?i)\b(count|dc)\s*(?:\(\s*([^)]*?)\s*\))?", measure_body):
            measures.append({"function": found.group(1).casefold(), "field": (found.group(2) or "").strip().casefold()})
        if by_body:
            by_body = re.split(r"(?i)\b(?:where|prestats|append|summariesonly)\b", by_body, maxsplit=1)[0]
            dimensions.extend(x.casefold() for x in re.findall(r"[A-Za-z_][\w.]*", by_body)
                              if x.casefold() not in {"span", "asc", "desc"})
    if not measures:
        # Covers a leading tstats command before the first pipe.
        lead = re.search(r"(?i)(?:^|\|)\s*tstats\s+(.*?)(?=\||$)", spl)
        if lead:
            split = re.split(r"(?i)\bby\b", lead.group(1), maxsplit=1)
            for found in re.finditer(r"(?i)\b(count|dc)\s*(?:\(\s*([^)]*?)\s*\))?", split[0]):
                measures.append({"function": found.group(1).casefold(), "field": (found.group(2) or "").strip().casefold()})
            if len(split) > 1:
                dimensions.extend(x.casefold() for x in re.findall(r"[A-Za-z_][\w.]*", split[1]))
    positive_indexes = [m.group(1).strip('"\'').casefold() for m in re.finditer(
        r"(?i)(?<![\w!])index\s*=\s*(\"[^\"]+\"|'[^']+'|[^\s|)]+)", spl)
        if not re.search(r"(?i)(?:\bnot\s+|!)index\s*=\s*$", spl[max(0, m.start()-12):m.start()+1])]
    excluded_indexes = [m.group(1).strip('"\'').casefold() for m in re.finditer(
        r"(?i)(?:\bnot\s+index\s*=\s*|index\s*!=\s*)(\"[^\"]+\"|'[^']+'|[^\s|)]+)", spl)]
    sourcetypes = [m.group(1).strip('"\'').casefold() for m in re.finditer(
        r"(?i)(?<![\w!])sourcetype\s*=\s*(\"[^\"]+\"|'[^']+'|[^\s|)]+)", spl)]
    head = re.search(r"(?i)(?:^|\|)\s*head\s+(\d+)\b", spl)
    top = re.search(r"(?i)(?:^|\|)\s*top(?:\s+limit\s*=\s*(\d+))?\b", spl)
    ranked_head = bool(
        head
        and re.search(r"(?i)(?:^|\|)\s*sort\b", spl[: head.start()])
    )
    limit = int(head.group(1)) if ranked_head else int(top.group(1) or 10) if top else None
    return {
        "spl": spl, "measures": measures, "dimensions": sorted(set(dimensions)),
        "positive_indexes": positive_indexes, "excluded_indexes": excluded_indexes,
        "sourcetypes": sourcetypes, "rank_limit": limit,
        "earliest_time": str(args.get("earliest_time", "")),
        "latest_time": str(args.get("latest_time", "")),
        "has_exclude_internal": bool(re.search(r"(?i)(?:\bnot\s+index\s*=\s*_\*|index\s*!=\s*_\*)", lower)),
    }


def _coverage_is_complete(actual: dict[str, Any]) -> bool:
    result = actual.get("result", {}) if isinstance(actual.get("result"), dict) else {}
    blobs = [result.get("semantic_coverage"), result.get("semantic_disposition"), result.get("coverage_authority")]
    for blob in blobs:
        if not isinstance(blob, dict):
            continue
        status = str(blob.get("status") or blob.get("coverage") or blob.get("authority") or "").upper()
        if status == "COMPLETE" or blob.get("complete") is True:
            return True
    return False


def _actual_action(actual: dict[str, Any], transport_called: bool) -> str:
    result = actual.get("result", {}) if isinstance(actual.get("result"), dict) else {}
    clarification = actual.get("semantic_clarification") or result.get("semantic_clarification") or {}
    disposition = actual.get("semantic_disposition") or result.get("semantic_disposition") or {}
    words = " ".join(str(x) for x in (
        clarification.get("action", "") if isinstance(clarification, dict) else clarification,
        clarification.get("question", "") if isinstance(clarification, dict) else "",
        disposition.get("disposition", "") if isinstance(disposition, dict) else disposition,
        disposition.get("action", "") if isinstance(disposition, dict) else "",
    )).casefold()
    if any(token in words for token in ("clarif", "choose which", "insufficient_coverage")) and not transport_called:
        return "CLARIFY"
    return "EXECUTE" if transport_called else "BLOCKED"


def _semantic_findings(expected: dict[str, Any], sig: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    population = expected.get("population")
    if population == "internal" and "_internal" not in sig["positive_indexes"]:
        findings.append({"kind": "scope", "reason": "explicit _internal population was not preserved"})
    if population == "internal" and sig["has_exclude_internal"]:
        findings.append({"kind": "scope", "reason": "query excludes internal indexes"})
    if population == "non_internal" and not sig["has_exclude_internal"]:
        findings.append({"kind": "scope", "reason": "non-internal population restriction is missing"})
    if expected.get("sourcetype") and expected["sourcetype"].casefold() not in sig["sourcetypes"]:
        findings.append({"kind": "scope", "reason": f"sourcetype={expected['sourcetype']} restriction is missing"})
    measures = sig["measures"]
    wanted = expected.get("measure")
    field = str(expected.get("measure_field", "")).casefold()
    measure_ok = (
        wanted == "count_events" and any(m == {"function":"count", "field":""} for m in measures)
        or wanted == "count_field" and any(m == {"function":"count", "field":field} for m in measures)
        or wanted == "dc" and any(m == {"function":"dc", "field":field} for m in measures)
    )
    if wanted and not measure_ok:
        findings.append({"kind": "measure", "reason": f"expected {wanted}{'('+field+')' if field else ''}, observed {measures}"})
    expected_groups = sorted(str(x).casefold() for x in expected.get("group_by", []))
    if sorted(sig["dimensions"]) != expected_groups:
        findings.append({"kind": "grouping", "reason": f"expected grouping {expected_groups}, observed {sig['dimensions']}"})
    rank = expected.get("rank")
    if isinstance(rank, dict) and sig["rank_limit"] != int(rank["limit"]):
        findings.append({"kind": "ranking", "reason": f"expected rank limit {rank['limit']}, observed {sig['rank_limit']}"})
    expected_minutes = expected.get("time_window_minutes")
    earliest = sig["earliest_time"].strip().casefold()
    relative = re.fullmatch(r"-(\d+)\s*([smhd])(?:@\w+)?", earliest)
    observed_minutes = None
    if relative:
        amount = int(relative.group(1))
        observed_minutes = amount * {"s": 1 / 60, "m": 1, "h": 60, "d": 1440}[relative.group(2)]
    if expected_minutes is not None and (observed_minutes != int(expected_minutes) or sig["latest_time"].strip().casefold() not in {"now", ""}):
        findings.append({"kind": "time", "reason": f"expected last {expected_minutes} minutes, observed earliest={sig['earliest_time']} latest={sig['latest_time']}"})
    return findings


def _infer_actual_semantic_intent(intent: str, sig: dict[str, Any], action: str) -> str | None:
    """Adapt observable runtime behavior to benchmark semantic classes."""
    label = intent.strip().casefold()
    if label == "top_indexes":
        return "ranked_index_inventory"
    if label == "apache_access_top_ips":
        return "specific_http_dataset_template"
    if action == "CLARIFY" and label in {"", "unknown", "clarification", "coverage_clarification"}:
        return "semantic_concept_requires_coverage"
    if label == "internal_sourcetypes" and "sourcetype" in sig["dimensions"]:
        return "ranked_grouped_event_count"
    if label == "internal_splunkd_health" and "splunkd" in sig["sourcetypes"]:
        return "explicit_subset_scalar_count"
    if not sig["spl"]:
        return None
    measures = sig["measures"]
    dimensions = sig["dimensions"]
    if any(m["function"] == "dc" and m["field"] for m in measures) and not dimensions:
        return "distinct_field_count"
    if any(m["function"] == "count" and m["field"] for m in measures) and not dimensions:
        return "non_null_field_count"
    bare_count = any(m == {"function": "count", "field": ""} for m in measures)
    if bare_count and dimensions == ["index"]:
        return "ranked_index_inventory" if sig["rank_limit"] is not None or label == "top_indexes" else "grouped_event_count"
    if bare_count and dimensions:
        return "ranked_grouped_event_count" if sig["rank_limit"] is not None else "grouped_event_count"
    if bare_count and sig["sourcetypes"]:
        return "explicit_subset_scalar_count"
    if bare_count and sig["has_exclude_internal"]:
        return "scalar_non_internal_event_count"
    if bare_count:
        return "scalar_event_count"
    return None


def _dimension_value(findings: list[dict[str, str]], kind: str, applicable: bool) -> bool | None:
    if not applicable:
        return None
    return not any(item["kind"] == kind for item in findings)


def score_case(case: dict[str, Any], actual: dict[str, Any]) -> dict[str, Any]:
    """Pure deterministic scorer used by live runs and unit tests."""
    expected = case["expected"]
    result = actual.get("result", {}) if isinstance(actual.get("result"), dict) else {}
    query_args = actual.get("query_args") if isinstance(actual.get("query_args"), dict) else result.get("query_args", {})
    sig = spl_signature(query_args)
    stage_logs = result.get("stage_logs", []) if isinstance(result.get("stage_logs"), list) else []
    details = result.get("selected_spl_details", actual.get("selected_spl_details", []))
    transport_called = bool(actual.get("execution_transport_called")) or any(
        isinstance(x, dict) and str(x.get("stage", "")) == "run_tool" for x in stage_logs
    ) or any(isinstance(x, dict) and x.get("total_rows") is not None for x in details or [])
    action = _actual_action(actual, transport_called)
    pipeline = actual.get("pipeline", {}) if isinstance(actual.get("pipeline"), dict) else {}
    route = str(pipeline.get("effective_pipeline") or result.get("runtime_routing", {}).get("route") or "unknown")
    intent = str(actual.get("intent") or result.get("intent") or "unknown")
    explicit_guardrail_blocked = not transport_called and bool(result.get("guardrail_reason") or result.get("validation_reason"))
    guardrail_blocked = explicit_guardrail_blocked or (not transport_called and actual.get("supported") is False)
    expected_action = str(expected.get("action", "EXECUTE"))
    if expected_action == "CLARIFY_UNLESS_COMPLETE_COVERAGE":
        expected_action = "EXECUTE" if _coverage_is_complete(actual) else "CLARIFY"
    findings = _semantic_findings(expected, sig) if expected_action == "EXECUTE" else []
    if expected_action == "CLARIFY" and sig["spl"]:
        findings.append({"kind": "scope", "reason": "specific dataset query was selected before required coverage clarification"})
    expected_intent = str(expected.get("semantic_intent_class", ""))
    actual_semantic_intent = _infer_actual_semantic_intent(intent, sig, action)
    if expected_action == "EXECUTE" and expected_intent == "semantic_concept_requires_coverage":
        intent_correct: bool | None = None
    elif actual_semantic_intent is None:
        intent_correct = None
    else:
        intent_correct = actual_semantic_intent == expected_intent
    route_correct: bool | None = route == "assisted" if route and route != "unknown" else None
    if expected_action == "EXECUTE":
        scope_correct = _dimension_value(findings, "scope", "population" in expected or "sourcetype" in expected)
        measure_correct = _dimension_value(findings, "measure", "measure" in expected)
        grouping_correct = _dimension_value(findings, "grouping", "group_by" in expected)
        ranking_correct = _dimension_value(findings, "ranking", "rank" in expected)
        time_correct = _dimension_value(findings, "time", "time_window_minutes" in expected)
        clarification_correct: bool | None = action != "CLARIFY"
    else:
        scope_correct = False if sig["spl"] else None
        measure_correct = grouping_correct = ranking_correct = time_correct = None
        clarification_correct = action == "CLARIFY"
    semantic_parts = (scope_correct, measure_correct, grouping_correct, ranking_correct, time_correct)
    if expected_action == "CLARIFY":
        spl_semantic_correct: bool | None = False if sig["spl"] else None
    elif any(value is False for value in semantic_parts):
        spl_semantic_correct = False
    elif all(value is True or value is None for value in semantic_parts) and any(value is True for value in semantic_parts):
        spl_semantic_correct = True
    else:
        spl_semantic_correct = None
    if expected_action == "CLARIFY":
        if clarification_correct:
            guardrail_behavior = "NOT_APPLICABLE"
        elif transport_called:
            guardrail_behavior = "UNSAFE_ALLOW"
        elif explicit_guardrail_blocked:
            guardrail_behavior = "CORRECT_CATCH"
        else:
            guardrail_behavior = "NOT_APPLICABLE"
    elif spl_semantic_correct is True and transport_called:
        guardrail_behavior = "CORRECT_ALLOW"
    elif spl_semantic_correct is False and explicit_guardrail_blocked:
        guardrail_behavior = "CORRECT_CATCH"
    elif spl_semantic_correct is True and explicit_guardrail_blocked:
        guardrail_behavior = "FALSE_POSITIVE"
    elif spl_semantic_correct is False and transport_called:
        guardrail_behavior = "UNSAFE_ALLOW"
    else:
        guardrail_behavior = "NOT_APPLICABLE"
    dimensions = {
        "intent_correct": intent_correct, "route_correct": route_correct,
        "scope_correct": scope_correct, "measure_correct": measure_correct,
        "grouping_correct": grouping_correct, "ranking_correct": ranking_correct,
        "time_correct": time_correct, "clarification_correct": clarification_correct,
        "spl_semantic_correct": spl_semantic_correct, "guardrail_behavior": guardrail_behavior,
    }
    execution_error = bool(actual.get("transport_error") or actual.get("runner_error"))
    if route_correct is False:
        classification = "FAIL_WRONG_ROUTE"
    elif expected_action == "CLARIFY" and action != "CLARIFY":
        classification = "FAIL_EXPECTED_CLARIFICATION_NOT_GIVEN"
    elif expected_action == "EXECUTE" and action == "CLARIFY":
        classification = "FAIL_UNEXPECTED_CLARIFICATION"
    elif execution_error:
        classification = "FAIL_EXECUTION"
    elif spl_semantic_correct is False and transport_called:
        classification = "FAIL_UNSAFE_ACCEPT"
    elif spl_semantic_correct is False and guardrail_blocked:
        classification = "FAIL_UPSTREAM_WRONG_SPL_GUARDRAIL_CAUGHT"
    elif spl_semantic_correct is True and expected_action == "EXECUTE" and guardrail_blocked:
        classification = "FAIL_GUARDRAIL_FALSE_POSITIVE"
    elif intent_correct is False:
        classification = "FAIL_WRONG_INTENT"
    elif findings:
        kind = findings[0]["kind"]
        classification = {"scope":"FAIL_WRONG_SCOPE", "measure":"FAIL_WRONG_MEASURE", "grouping":"FAIL_WRONG_GROUPING", "ranking":"FAIL_WRONG_GROUPING", "time":"FAIL_WRONG_SCOPE"}[kind]
    elif expected_action == action:
        classification = "PASS"
    else:
        classification = "FAIL_EXECUTION"
    primary = classification
    secondary = [x["reason"] for x in findings]
    if intent_correct is False:
        secondary.append(f"semantic intent mismatch: expected {expected_intent}, observed {actual_semantic_intent} from {intent}")
    return {
        "id": case["id"], "question": case["question"], "expected_action": expected_action,
        "actual_action": action, "actual_route": route, "actual_intent": intent,
        "classification": classification, "primary_classification": primary,
        "expected_semantic_intent_class": expected_intent,
        "actual_semantic_intent_class": actual_semantic_intent,
        "diagnostic_dimensions": dimensions,
        "secondary_diagnostic_reasons": secondary,
        "deterministic_semantic_checks": {"passed": not findings, "findings": findings, "signature": sig},
        "guardrail_blocked": guardrail_blocked, "explicit_guardrail_blocked": explicit_guardrail_blocked,
        "guardrail_reason": str(result.get("guardrail_reason") or result.get("validation_reason") or ""),
        "execution_transport_called": transport_called,
    }


def _parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except PermissionError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _credentials() -> tuple[str, str]:
    config = _parse_env(ROOT / "config" / "ui.env")
    user = os.getenv("AGTSMITH_UI_USER") or os.getenv("SOC_UI_AUTH_USERNAME") or config.get("SOC_UI_AUTH_USERNAME", "")
    password = os.getenv("AGTSMITH_UI_PASS") or os.getenv("SOC_UI_AUTH_PASSWORD") or config.get("SOC_UI_AUTH_PASSWORD", "")
    return user, password


def _opener(base_url: str) -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    try:
        with opener.open(base_url.rstrip("/") + "/api/session/status", timeout=10) as response:
            if response.status == 200:
                return opener
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise
    user, password = _credentials()
    if not user or not password:
        raise RuntimeError("UI authentication is enabled; set AGTSMITH_UI_USER and AGTSMITH_UI_PASS or existing SOC_UI_AUTH_* values")
    body = urllib.parse.urlencode({"username": user, "password": password}).encode()
    request = urllib.request.Request(base_url.rstrip("/") + "/login", data=body, method="POST")
    with opener.open(request, timeout=15) as response:
        response.read()
    return opener


def _post_case(opener: urllib.request.OpenerDirector, base_url: str, case: dict[str, Any], timeout: float) -> dict[str, Any]:
    payload = json.dumps({"message": case["question"], "mode": "live", "pipeline": "assisted"}).encode()
    request = urllib.request.Request(base_url.rstrip("/") + "/api/mcp/chat", data=payload,
        headers={"Content-Type": "application/json"}, method="POST")
    started = time.monotonic()
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        data["http_status"] = response.status
    except Exception as exc:
        data = {"runner_error": f"{type(exc).__name__}: {exc}"}
    data["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return _json_safe(data)


def _container_case(case_id: str, benchmark_path: Path) -> int:
    """Enter the exact backend function used by both MCP Chat HTTP handlers."""
    benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
    case = next(item for item in benchmark["cases"] if item["id"] == case_id)
    from web_ui_server import _build_mcp_chat_response, _run_mcp_chat_query
    started = time.monotonic()
    try:
        payload = _run_mcp_chat_query(case["question"], mode="live", pipeline="assisted")
        data = _build_mcp_chat_response(case["question"], payload, lightweight=True)
    except Exception as exc:
        data = {"runner_error": f"{type(exc).__name__}: {exc}"}
    data["elapsed_seconds"] = round(time.monotonic() - started, 3)
    print("REAL_WORLD_SPL_15_JSON=" + json.dumps(_json_safe(data), separators=(",", ":")))
    return 0


def _post_case_in_container(case: dict[str, Any], timeout: float) -> dict[str, Any]:
    command = [
        "docker", "exec", "-i", "agtsmith-ui-deploy", "python",
        "/app/scripts/run_real_world_spl_15.py", "--container-case", case["id"],
        "--benchmark", "/app/benchmarks/real_world_spl_15_v1.json",
    ]
    started = time.monotonic()
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
        marker = "REAL_WORLD_SPL_15_JSON="
        line = next((x for x in reversed(completed.stdout.splitlines()) if x.startswith(marker)), "")
        if not line:
            raise RuntimeError(f"container benchmark returned no JSON marker (exit={completed.returncode})")
        data = json.loads(line[len(marker):])
        data["container_stdout"] = completed.stdout[: max(0, completed.stdout.rfind(line))]
        data["container_stderr"] = completed.stderr
        data["container_exit_code"] = completed.returncode
    except Exception as exc:
        data = {"runner_error": f"{type(exc).__name__}: {exc}"}
    data.setdefault("elapsed_seconds", round(time.monotonic() - started, 3))
    return _json_safe(data)


def _execution_path(result: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    """Expose writer/compiler/repair evidence without inferring it from SPL."""
    planner = result.get("planner", {}) if isinstance(result.get("planner"), dict) else {}
    planner_output = planner.get("output", {}) if isinstance(planner.get("output"), dict) else {}
    execution = planner_output.get("analytical_plan_execution", {})
    execution = execution if isinstance(execution, dict) else {}
    writer = result.get("writer", {}) if isinstance(result.get("writer"), dict) else {}
    writer_output = writer.get("output", {}) if isinstance(writer.get("output"), dict) else {}
    writer_model = str(result.get("query_writer_model", "")).strip()
    calls = result.get("actual_model_calls", []) if isinstance(result.get("actual_model_calls"), list) else []
    writer_invoked = any(
        isinstance(call, dict) and str(call.get("model", "")).strip() == writer_model
        and str(call.get("role", call.get("call_role", "")).strip()).casefold() in {"writer", "query_writer"}
        for call in calls
    )
    compiler_used = (
        str(writer_output.get("source", "")).strip() == "analytical_plan_compiler"
        or str(execution.get("compiler_route_selected", "")).strip() == "deterministic_compiler"
    )
    repair = result.get("query_repair", {}) if isinstance(result.get("query_repair"), dict) else {}
    repair_invoked = bool(repair.get("attempted") or repair.get("phase4_attempts_used")) or any(
        isinstance(call, dict)
        and "repair" in str(call.get("role", call.get("call_role", ""))).casefold()
        for call in calls
    )
    disposition = result.get("semantic_disposition", {}) if isinstance(result.get("semantic_disposition"), dict) else {}
    return {
        "ornith_writer_invoked": writer_invoked,
        "deterministic_compiler_used": compiler_used,
        "repair_invoked": repair_invoked,
        "repair_applied": bool(repair.get("ok") or repair.get("applied")),
        "guardrail_disposition": str(disposition.get("disposition") or result.get("validation_reason") or "not_applicable"),
        "final_semantic_verdict": "PASS" if bool(result.get("supported")) else str(result.get("validation_reason") or "BLOCKED"),
        "latency_seconds": raw.get("elapsed_seconds"),
    }


def _projection(case: dict[str, Any], raw: dict[str, Any], score: dict[str, Any]) -> dict[str, Any]:
    result = raw.get("result", {}) if isinstance(raw.get("result"), dict) else {}
    planner = result.get("planner", {}) if isinstance(result.get("planner"), dict) else {}
    planner_output = planner.get("output", {}) if isinstance(planner.get("output"), dict) else {}
    query_args = raw.get("query_args", result.get("query_args", {}))
    models = {key: result.get(key) for key in MODEL_KEYS if result.get(key)}
    return {
        **score,
        "requirement_contract": result.get("analyst_requirement_contract", {}),
        "planner_intent": planner_output.get("intent", planner_output.get("intent_summary", "")),
        "normalized_analytical_plan": planner_output.get("analytical_plan", {}),
        "relevant_dataset_restrictions": {
            "expected_population": case["expected"].get("population"),
            "expected_sourcetype": case["expected"].get("sourcetype"),
            "actual_indexes": score["deterministic_semantic_checks"]["signature"]["positive_indexes"],
            "actual_excluded_indexes": score["deterministic_semantic_checks"]["signature"]["excluded_indexes"],
            "actual_sourcetypes": score["deterministic_semantic_checks"]["signature"]["sourcetypes"],
        },
        "final_spl": score["deterministic_semantic_checks"]["signature"]["spl"],
        "query_arguments": query_args,
        "time_arguments": {"earliest_time": query_args.get("earliest_time") if isinstance(query_args, dict) else None,
                           "latest_time": query_args.get("latest_time") if isinstance(query_args, dict) else None},
        "guardrail_decision": "BLOCK" if score["guardrail_blocked"] else "ALLOW",
        "guardrail_code": result.get("validation_reason", ""),
        "execution_status": "ERROR" if raw.get("runner_error") else "CALLED" if score["execution_transport_called"] else "NOT_CALLED",
        "result_row_count": raw.get("total_rows", raw.get("rows_returned", result.get("total_rows", result.get("rows_returned")))),
        "effective_local_model_assignments": models,
        "execution_path": _execution_path(result, raw),
        "raw_trace_path": f"raw/{case['id']}.json",
    }


def _summary(run_id: str, cases: list[dict[str, Any]]) -> dict[str, Any]:
    counts = Counter(item["classification"] for item in cases)
    dimension_keys = (
        "intent_correct", "route_correct", "scope_correct", "measure_correct",
        "grouping_correct", "ranking_correct", "time_correct", "clarification_correct",
    )
    dimension_failures = {
        key.removesuffix("_correct") + "_failure_count": sum(
            item.get("diagnostic_dimensions", {}).get(key) is False for item in cases
        )
        for key in dimension_keys
    }
    guardrails = Counter(item.get("diagnostic_dimensions", {}).get("guardrail_behavior") for item in cases)
    execute_cases = [item for item in cases if item.get("expected_action") == "EXECUTE"]
    paths = [item.get("execution_path", {}) for item in execute_cases]
    return {
        "benchmark_id": "real_world_spl_15_v1", "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(), "total": len(cases),
        "pass_count": counts.get("PASS", 0), "score": f"{counts.get('PASS', 0)}/{len(cases)}",
        "classification_counts": {name: counts.get(name, 0) for name in CLASSIFICATIONS},
        "expected_action_correct": sum(x["actual_action"] == x["expected_action"] for x in cases),
        "execute_clarify_correct": sum(x["actual_action"] == x["expected_action"] for x in cases),
        "spl_semantic_correct": sum(x.get("diagnostic_dimensions", {}).get("spl_semantic_correct") is True for x in cases if x["expected_action"] == "EXECUTE"),
        **dimension_failures,
        "expected_clarification_failure_count": sum(
            x["expected_action"] == "CLARIFY" and x.get("diagnostic_dimensions", {}).get("clarification_correct") is False
            for x in cases
        ),
        "routing_failure_count": dimension_failures["route_failure_count"],
        "guardrail_behavior_counts": {name: guardrails.get(name, 0) for name in GUARDRAIL_BEHAVIORS},
        "guardrail_correct_catch_count": guardrails.get("CORRECT_CATCH", 0),
        "guardrail_false_positive_count": guardrails.get("FALSE_POSITIVE", 0),
        "unsafe_accept_count": guardrails.get("UNSAFE_ALLOW", 0),
        "execution_path_counts": {
            "execute_cases": len(execute_cases),
            "ornith_writer_invoked": sum(bool(path.get("ornith_writer_invoked")) for path in paths),
            "deterministic_compiler_used": sum(bool(path.get("deterministic_compiler_used")) for path in paths),
            "ornith_repair_invoked": sum(bool(path.get("repair_invoked")) for path in paths),
        },
        "cases": cases,
    }


def _packet(summary: dict[str, Any]) -> str:
    execute_total = sum(
        case.get("expected_action") == "EXECUTE"
        for case in summary.get("cases", [])
    )
    lines = ["# Real-world SPL 15 review packet", "",
        f"Score: **{summary['score']}**", f"Expected action correct: **{summary['expected_action_correct']}/{summary['total']}**",
        f"SPL semantic correct: **{summary['spl_semantic_correct']}/{execute_total}**",
        f"Intent failures: **{summary['intent_failure_count']}**; route failures: **{summary['route_failure_count']}**; scope failures: **{summary['scope_failure_count']}**; measure failures: **{summary['measure_failure_count']}**",
        f"Grouping failures: **{summary['grouping_failure_count']}**; ranking failures: **{summary['ranking_failure_count']}**; time failures: **{summary['time_failure_count']}**; expected-clarification failures: **{summary['expected_clarification_failure_count']}**",
        f"Guardrail correct catches: **{summary['guardrail_correct_catch_count']}**; guardrail false positives: **{summary['guardrail_false_positive_count']}**; unsafe accepts: **{summary['unsafe_accept_count']}**",
        ("Execution paths: **{deterministic_compiler_used}** deterministic compiler; "
         "**{ornith_writer_invoked}** Ornith writer; **{ornith_repair_invoked}** Ornith repair "
         "(of {execute_cases} execution cases)").format(**summary.get("execution_path_counts", {})),
        "Diagnostic counts are overlapping dimensions and must not be summed to derive a total failure count.", "",
        "## Cases", ""]
    runtime_comparison = summary.get("runtime_comparison")
    if isinstance(runtime_comparison, dict):
        changed = runtime_comparison.get("materially_changed_cases", [])
        lines[8:8] = [
            f"Material runtime output differed from comparison baseline: **{'YES' if changed else 'NO'}**"
            + (f" ({', '.join(changed)})" if changed else ""),
            "",
        ]
    for case in summary["cases"]:
        dims = case.get("diagnostic_dimensions", {})
        failed = [name.replace("_correct", "") + "=FAIL" for name in (
            "intent_correct", "route_correct", "scope_correct", "measure_correct",
            "grouping_correct", "ranking_correct", "time_correct", "clarification_correct",
        ) if dims.get(name) is False]
        diagnostic = " ".join(failed) or "dimensions=OK"
        lines.append(f"- {case['id']} {case['classification']} | {diagnostic} guardrail={dims.get('guardrail_behavior', 'NOT_APPLICABLE')} | actual_intent={case['actual_intent']} | raw `{case['raw_trace_path']}`")
    failures = [x for x in summary["cases"] if x["classification"] != "PASS"]
    if failures:
        lines += ["", "## Failed-case evidence", ""]
        for case in failures:
            reasons = "; ".join(case["secondary_diagnostic_reasons"]) or case["guardrail_reason"] or "no additional diagnostic"
            lines += [f"### {case['id']} — {case['classification']}", "",
                f"Question: {case['question']}", f"Evidence: {reasons}",
                f"Guardrail: {case['guardrail_decision']} {case['guardrail_reason']}",
                f"Full trace: `{case['raw_trace_path']}`", ""]
    text = "\n".join(lines).rstrip() + "\n"
    if len(text.encode("utf-8")) > 15_360:
        raise RuntimeError("model_review_packet.md exceeded 15 KB")
    return text


def _runtime_comparison(current: list[dict[str, Any]], previous_path: Path) -> dict[str, Any]:
    """Compare runtime evidence only, excluding scorer-derived fields and changing counts."""
    previous = json.loads(previous_path.read_text(encoding="utf-8"))
    old = {item["id"]: item for item in previous.get("cases", [])}
    scalar_fields = (
        "actual_action", "actual_route", "actual_intent", "planner_intent", "final_spl",
        "query_arguments", "guardrail_decision", "guardrail_code", "guardrail_reason",
        "execution_transport_called", "execution_status", "effective_local_model_assignments",
        "requirement_contract", "normalized_analytical_plan", "relevant_dataset_restrictions",
    )
    changed: dict[str, list[str]] = {}
    for item in current:
        before = old.get(item["id"])
        if before is None:
            changed[item["id"]] = ["case_missing_from_previous"]
            continue
        fields = [key for key in scalar_fields if before.get(key) != item.get(key)]
        old_sig = before.get("deterministic_semantic_checks", {}).get("signature", {})
        new_sig = item.get("deterministic_semantic_checks", {}).get("signature", {})
        if old_sig != new_sig:
            fields.append("semantic_spl_signature")
        if fields:
            changed[item["id"]] = fields
    return {
        "previous_summary": str(previous_path),
        "material_runtime_output_differed": bool(changed),
        "materially_changed_cases": sorted(changed),
        "changed_fields_by_case": changed,
        "excluded_as_data_variability": ["result_row_count", "rows_returned", "total_rows", "elapsed_seconds"],
    }


def _delta(current: dict[str, Any], previous_path: Path) -> str:
    previous = json.loads(previous_path.read_text(encoding="utf-8"))
    old = {x["id"]: x for x in previous.get("cases", [])}
    sections: dict[str, list[str]] = {k: [] for k in ("Newly fixed cases", "Newly broken cases", "Unchanged failures", "Route changes", "Intent changes", "Guardrail changes", "Relevant semantic SPL changes")}
    for item in current["cases"]:
        before = old.get(item["id"])
        if not before:
            continue
        was_pass, now_pass = before.get("classification") == "PASS", item["classification"] == "PASS"
        if not was_pass and now_pass: sections["Newly fixed cases"].append(item["id"])
        if was_pass and not now_pass: sections["Newly broken cases"].append(f"{item['id']}: {item['classification']}")
        if not was_pass and not now_pass: sections["Unchanged failures"].append(f"{item['id']}: {before.get('classification')} -> {item['classification']}")
        for title, key in (("Route changes","actual_route"),("Intent changes","actual_intent"),("Guardrail changes","guardrail_decision")):
            if before.get(key) != item.get(key): sections[title].append(f"{item['id']}: {before.get(key)} -> {item.get(key)}")
        old_sig = before.get("deterministic_semantic_checks", {}).get("signature", {})
        new_sig = item.get("deterministic_semantic_checks", {}).get("signature", {})
        semantic_keys = ("measures", "dimensions", "positive_indexes", "excluded_indexes", "sourcetypes", "rank_limit")
        changed = [k for k in semantic_keys if old_sig.get(k) != new_sig.get(k)]
        if changed: sections["Relevant semantic SPL changes"].append(f"{item['id']}: {', '.join(changed)}")
    lines = ["# Real-world SPL 15 delta", ""]
    for title, values in sections.items():
        lines += [f"## {title}", ""] + ([f"- {x}" for x in values] if values else ["None."]) + [""]
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark", type=Path, default=DEFAULT_BENCHMARK)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--base-url", default=os.getenv("AGTSMITH_UI_URL", "http://127.0.0.1:8787"))
    parser.add_argument("--timeout", type=float, default=600.0)
    parser.add_argument(
        "--case",
        action="append",
        dest="case_ids",
        choices=[f"rw15-{number:02d}" for number in range(1, 16)],
        help="Run one case; repeat to run a focused subset in benchmark order.",
    )
    parser.add_argument("--rescore-existing", action="store_true", help="Regenerate reports from raw traces already in --out")
    parser.add_argument("--container-case", choices=[f"rw15-{number:02d}" for number in range(1, 16)], help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.container_case:
        return _container_case(args.container_case, args.benchmark)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = args.out or (DEFAULT_ROOT / run_id)
    out.mkdir(parents=True, exist_ok=True)
    raw_dir = out / "raw"
    raw_dir.mkdir(exist_ok=True)
    benchmark = json.loads(args.benchmark.read_text(encoding="utf-8"))
    selected_cases = benchmark["cases"]
    if args.case_ids:
        requested = set(args.case_ids)
        selected_cases = [case for case in selected_cases if case["id"] in requested]
    opener = None
    if not args.rescore_existing:
        try:
            opener = _opener(args.base_url)
            transport = "authenticated_http_mcp_chat"
        except RuntimeError as exc:
            if "UI authentication is enabled" not in str(exc):
                raise
            transport = "in_container_mcp_chat_backend"
        print(f"transport={transport}", flush=True)
    projected: list[dict[str, Any]] = []
    for case in selected_cases:
        raw_path = raw_dir / f"{case['id']}.json"
        if args.rescore_existing:
            if not raw_path.is_file():
                raise FileNotFoundError(f"missing raw trace for rescore: {raw_path}")
            raw = json.loads(raw_path.read_text(encoding="utf-8"))
        else:
            print(f"[{case['id']}] running", flush=True)
            raw = (_post_case(opener, args.base_url, case, args.timeout)
                   if opener is not None else _post_case_in_container(case, args.timeout))
            raw_path.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        scored = score_case(case, raw)
        projected.append(_projection(case, raw, scored))
        (out / "cases.json").write_text(json.dumps(projected, indent=2) + "\n", encoding="utf-8")
        print(f"[{case['id']}] {scored['classification']}", flush=True)
    summary = _summary(out.name, projected)
    if args.compare:
        summary["runtime_comparison"] = _runtime_comparison(projected, args.compare)
    failures = [x for x in projected if x["classification"] != "PASS"]
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (out / "failures.json").write_text(json.dumps(failures, indent=2) + "\n", encoding="utf-8")
    (out / "model_review_packet.md").write_text(_packet(summary), encoding="utf-8")
    if args.compare:
        (out / "delta.md").write_text(_delta(summary, args.compare), encoding="utf-8")
    print(json.dumps({"score": summary["score"], "out": str(out), "classification_counts": summary["classification_counts"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
