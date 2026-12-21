#!/usr/bin/env python3
"""Run three fresh public intent-fidelity probes on the existing deployment.

All model overrides are process-local. Output contains structured plans and
field names, never event previews, credentials, retrieved documents or prompts.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

COHORT = (
    {"id": "whole_index", "question": "Count all events in index _internal in the last 20 minutes.", "scope": {"index": "_internal"}, "count_kind": "events"},
    {"id": "explicit_sourcetype", "question": "Count events in index _internal with sourcetype splunkd in the last 20 minutes.", "scope": {"index": "_internal", "sourcetype": "splunkd"}, "count_kind": "events"},
    {"id": "present_field", "question": "Count non-null host values in index _internal in the last 20 minutes.", "scope": {"index": "_internal"}, "count_kind": "field", "field": "host"},
)
ORIGINAL_CASE = {"id": "original_question", "question": "Count Splunk internal events in the last 15 minutes.", "scope": {"index": "_internal"}, "count_kind": "events"}


class ProbeWallLimit(BaseException):
    """Stop diagnostic work even when runtime retry handlers catch Exception."""

PLAN_KEYS = {"intent", "source", "selected_tool", "tool_args", "analytical_plan", "analytical_plan_status", "scope_provenance", "query", "earliest_time", "latest_time", "row_limit", "analyst_requirement_contract"}
META_KEYS = {"source", "status", "passed", "blocked", "reason", "reason_codes", "failures", "hard_failures", "skipped", "trigger_reason", "field_count", "trusted_fields", "indexes", "sourcetypes", "sourcetype", "roles", "bindings", "semantic_bindings", "scope", "provenance", "primary_path", "overlays", "mode", "decisions", "queries_used", "total_queries", "remaining_queries", "max_queries", "used_queries", "selection_reason", "validation_decision", "repair_attempted", "repair_succeeded"}
OMIT_KEYS = {"_raw", "raw", "raw_preview", "raw_result", "raw_sample", "sample_rows", "sample_values", "observed_values", "examples", "preview", "rows", "results", "events", "content", "prompt", "system_prompt", "user_payload", "rag_context", "summary"}


def scrub(value):
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items() if k not in OMIT_KEYS and not any(s in k.lower() for s in ("password", "token", "authorization", "secret"))}
    if isinstance(value, list):
        return [scrub(item) for item in value[:100]]
    return value


def selected(value, keys):
    return scrub({k: v for k, v in value.items() if k in keys}) if isinstance(value, dict) else {}


def container_case(case_id):
    sys.path[:0] = ["/app", "/app/scripts"]
    import runtime_config as cfg
    report = {"case": next(dict(c) for c in (*COHORT, ORIGINAL_CASE) if c["id"] == case_id), "limits": {"wall_seconds": 180, "model_calls": 4, "mcp_calls": 8, "mcp_request_seconds": 20, "model_request_seconds": 40}, "stages": [], "model_responses": []}
    report["deployed_assignments"] = {k: cfg.get_model_assignment(k, v) for k, v in cfg.DEFAULT_MODEL_ASSIGNMENTS.items()}
    os.environ["AGTSMITH_MODEL_PROFILE"] = "BALANCED"
    for key in cfg.DEFAULT_MODEL_ASSIGNMENTS:
        os.environ[key] = "granite4:3b"
    os.environ.update(AGTSMITH_MCP_REQUEST_TIMEOUT_SEC="20", AGTSMITH_OLLAMA_REQUEST_TIMEOUT_SEC="40", OLLAMA_KEEP_ALIVE="0", AGTSMITH_RUNTIME_ROUTING_MODE="prefer")
    report["effective_assignments"] = {k: cfg.get_model_assignment(k, v) for k, v in cfg.DEFAULT_MODEL_ASSIGNMENTS.items()}
    import langgraph_multi_model_soc as graph
    import minimal_question_to_answer as engine
    import ollama_client
    import spl_query_repair
    from scripts.inference_tasks import TASK_TRACKER
    report["trace_version"] = 3
    original_model = ollama_client.call_ollama_json
    original_mcp = engine._run_mcp_tool
    original_task_begin = TASK_TRACKER.begin
    counters = {"model_calls": 0, "structured_model_calls": 0, "mcp_calls": 0, "mcp_budget_rejections": 0}

    def bounded_task_begin(*args, **kwargs):
        # Shared attribution runs before every structured or summary request.
        # Enforce the same budget for direct repair and summary clients too.
        if counters["model_calls"] >= 4:
            raise RuntimeError("diagnostic_model_budget_exhausted")
        counters["model_calls"] += 1
        return original_task_begin(*args, **kwargs)

    def traced_model(*args, **kwargs):
        counters["structured_model_calls"] += 1
        result = original_model(*args, **kwargs)
        report["model_responses"].append({"role": kwargs.get("call_role"), "model": kwargs.get("model"), "proposal": selected(result, PLAN_KEYS), "usage": result.get("_ollama_usage", {}), "packet": selected(result.get("_prompt_context", {}), {"packet_hash", "total_chars", "budget_chars", "within_budget"})})
        return result

    def traced_mcp(*args, **kwargs):
        if counters["mcp_calls"] >= 8:
            counters["mcp_budget_rejections"] += 1
            raise RuntimeError("diagnostic_mcp_budget_exhausted")
        counters["mcp_calls"] += 1
        kwargs["timeout_seconds"] = min(float(kwargs.get("timeout_seconds") or 20), 20)
        kwargs["max_attempts"] = 1
        return original_mcp(*args, **kwargs)

    # Repair imports the shared client directly, outside the graph helper.
    # Capture both paths; the task tracker also covers direct summary calls.
    ollama_client.call_ollama_json = traced_model
    graph.call_ollama_json = traced_model
    spl_query_repair.call_ollama_json = traced_model
    TASK_TRACKER.begin = bounded_task_begin
    engine._run_mcp_tool = traced_mcp
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(ProbeWallLimit("diagnostic_wall_timeout")))
    signal.alarm(180)
    started = time.monotonic()
    try:
        question = report["case"]["question"]
        report["question_sha256"] = hashlib.sha256(question.encode()).hexdigest()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for update in graph.build_graph().stream({"question": question, "session_id": ""}, stream_mode="updates"):
                for node, delta in update.items():
                    if not isinstance(delta, dict):
                        continue
                    stage = {"node": node, "elapsed_seconds": round(time.monotonic() - started, 3)}
                    for key in ("analyst_requirement_contract", "raw_planner_proposal", "intent_fidelity_trace"):
                        if key in delta:
                            stage[key] = scrub(delta[key])
                    for key in ("planner_output", "writer_output", "final_plan"):
                        if key in delta:
                            stage[key] = selected(delta[key], PLAN_KEYS)
                    for key in ("field_bind_output", "field_discovery_output", "field_strategy_output", "field_policy_output", "semantic_coverage_output", "query_budget_output", "runtime_routing_output", "post_execution_output", "query_repair", "requirement_validation_output"):
                        if key in delta:
                            stage[key] = selected(delta[key], META_KEYS)
                    for key in ("validation_ok", "validation_reason", "supported", "guardrail_reason"):
                        if key in delta:
                            stage[key] = delta[key]
                    data = delta.get('splunk_data')
                    structured = data.get('structured') if isinstance(data, dict) else None
                    if isinstance(structured, dict):
                        values = []
                        for row in (structured.get('results') or [])[:1]:
                            if isinstance(row, dict):
                                values.append({k: v for k, v in row.items()
                                    if k in {'events', 'count', 'host_count'}
                                    and (isinstance(v, (int, float)) or
                                         isinstance(v, str) and v.replace('.', '', 1).isdigit())})
                        stage['execution_result'] = {'total_rows': structured.get('total_rows'),
                            'aggregate_values': values}
                    if "output" in delta:
                        stage["final"] = selected(delta["output"], {"supported", "validation_reason", "guardrail_reason", "generated_spl", "rows_returned", "total_rows", "selected_tool", "query_args", "intent", "query_budget", "runtime_routing", "analyst_requirement_contract", "analyst_requirement_validation", "semantic_coverage", "query_repair"})
                    report["stages"].append(stage)
    except (Exception, ProbeWallLimit) as exc:
        report["error_type"] = type(exc).__name__
    finally:
        signal.alarm(0)
        report.update(counters)
        report["actual_model_tasks"] = [{k: v for k, v in task.items() if k in
            {"role", "model", "duration_ms", "success", "metrics"}}
            for task in TASK_TRACKER.snapshot()["recent"]]
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--container", action="store_true")
    parser.add_argument("--case", choices=[c["id"] for c in (*COHORT, ORIGINAL_CASE)])
    args = parser.parse_args()
    if args.container:
        container_case(args.case)
        return
    if args.out is None:
        parser.error("--out is required")
    args.out.mkdir(parents=True, exist_ok=True)
    selected_cohort = tuple(c for c in (*COHORT, ORIGINAL_CASE) if c["id"] == args.case) if args.case else COHORT
    (args.out / "cohort.json").write_text(json.dumps(selected_cohort, indent=2) + "\n")
    source = Path(__file__).read_text()
    for case in selected_cohort:
        command = ["docker", "exec", "-i", "agtsmith-ui-deploy", "python", "-", "--container", "--case", case["id"]]
        result = subprocess.run(command, input=source, text=True, capture_output=True, timeout=200)
        (args.out / (case["id"] + ".json")).write_text(result.stdout)
        print(json.dumps({"case": case["id"], "exit_code": result.returncode, "stderr_chars": len(result.stderr)}), flush=True)


if __name__ == "__main__":
    main()
