#!/usr/bin/env python3
"""Offline-safe Phase 6 routing benchmark.

The default mode evaluates deterministic routing only. It never opens Splunk,
calls Ollama, or reads protected eval21 data. Live graph measurements remain an
explicit operator action through the existing topology harness.
"""

from __future__ import annotations

import argparse
import json
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from phase6_benchmark_target import controller_declaration, inspect_inference_target
from spl_runtime_routing import mark_repair_path, post_execution_routing, pre_execution_routing

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES = ROOT / "benchmarks" / "phase6_runtime_cases.json"


@contextmanager
def _mode(mode: str):
    old = os.environ.get("AGTSMITH_RUNTIME_ROUTING_MODE")
    os.environ["AGTSMITH_RUNTIME_ROUTING_MODE"] = mode
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("AGTSMITH_RUNTIME_ROUTING_MODE", None)
        else:
            os.environ["AGTSMITH_RUNTIME_ROUTING_MODE"] = old


def _state(case: dict[str, Any]) -> dict[str, Any]:
    selected = {"validation_decision": "approved"}
    if case.get("zero_status"):
        selected["zero_classification"] = {"status": case["zero_status"]}
    plan = {
        "source": case["source"],
        "selected_tool": "splunk_run_query",
        "intent": case["id"],
        "tool_args": {"query": 'index="fixture" | stats count as result_count'},
        "deterministic_capability": {"families": case.get("families", [])},
    }
    return {
        "validation_ok": True,
        "final_plan": plan,
        "field_discovery_output": {"skipped": not bool(case.get("discovery"))},
        "semantic_coverage_output": {"passed": True},
        "semantic_candidate_output": {
            "version": "2.0",
            "blocked": False,
            "selected_candidate": selected,
        },
        "post_execution_output": {"live_evidence": {"rejected": False}},
    }


def evaluate(
    cases_path: Path,
    *,
    target_ollama_endpoint: str = "",
) -> dict[str, Any]:
    payload = json.loads(cases_path.read_text(encoding="utf-8"))
    if payload.get("protected_eval21_generation_input") is not False:
        raise ValueError("protected_fixture_forbidden")
    rows: list[dict[str, Any]] = []
    for case in payload.get("cases", []):
        if not isinstance(case, dict):
            continue
        variants: dict[str, Any] = {}
        for mode in ("observe", "prefer"):
            with _mode(mode):
                state = _state(case)
                pre = pre_execution_routing(state, state["final_plan"], review_profile=str(case["profile"]))
                state["runtime_routing_output"] = pre
                post = post_execution_routing(state, review_profile=str(case["profile"]))
                if case.get("repair"):
                    post = mark_repair_path(post)
            decisions = post.get("decisions", {}) or {}
            variants[mode] = {
                "path": post.get("primary_path"),
                "overlays": list(post.get("overlays", []) or []),
                "writer_required": bool((decisions.get("writer", {}) or {}).get("required")),
                "spl_validate_required": bool((decisions.get("spl_validate", {}) or {}).get("required")),
                "security_review_required": bool((decisions.get("security_review", {}) or {}).get("required")),
                "evidence_review_required": bool((decisions.get("evidence_review", {}) or {}).get("required")),
                "summary_mode": str((decisions.get("summary", {}) or {}).get("summary_mode", "")),
            }
        passed = (
            variants["prefer"]["path"] == case.get("expected_path")
            and variants["prefer"]["summary_mode"] == case.get("expected_prefer_summary")
            and set(variants["prefer"]["overlays"])
            == set(case.get("expected_prefer_overlays", []) or [])
        )
        rows.append({"id": case.get("id"), "passed": passed, "variants": variants})
    requested_target = str(target_ollama_endpoint or "").strip()
    target = inspect_inference_target(
        requested_target,
        target_requested=bool(requested_target),
    )
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "protected_eval21_accessed": False,
        "controller": controller_declaration(),
        "inference_target": target,
        "splunk_calls": 0,
        "model_calls": 0,
        "case_count": len(rows),
        "passed_count": sum(1 for row in rows if row["passed"]),
        "cases": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--target-ollama-endpoint",
        default="",
        help=(
            "Explicit inference target for promotion declaration. This is never "
            "silently replaced by localhost if unavailable."
        ),
    )
    args = parser.parse_args()
    report = evaluate(args.cases, target_ollama_endpoint=args.target_ollama_endpoint)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    if report["passed_count"] != report["case_count"]:
        return 2
    qualification = ((report.get("inference_target", {}) or {}).get("qualification", {}) or {}).get("status", "")
    if args.target_ollama_endpoint and qualification != "TARGET_HARDWARE_READY":
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
