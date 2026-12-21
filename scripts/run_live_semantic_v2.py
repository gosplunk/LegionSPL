#!/usr/bin/env python3
"""Run 25 seeded semantic-v2 questions through the deployed streaming API."""

from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from demo_rehearsal import (
    _authenticate,
    _core_result,
    _opener,
    _operator_credentials,
    _parse_sse,
)
from runtime_config import PROJECT_ROOT


LIVE_CASE_IDS = (
    "apache_weird_activity",
    "apache_sensitive_files",
    "apache_500_errors",
    "password_guessing_casual",
    "windows_failed_logons_casual",
    "linux_success_source",
    "aad_could_not_sign_in",
    "splunk_failed_auth_casual",
    "windows_success_origin",
    "firewall_denies_ssh",
    "network_rdp_sources",
    "vpc_reject_https",
    "blocked_destination_ports",
    "allowed_asa_sources",
    "directional_ip_connection",
    "powershell_where_ran",
    "windows_cmd_launched",
    "windows_4688_count",
    "osquery_programs_casual",
    "sysmon_network_words",
    "windows_domains_looked_up",
    "cloudtrail_fail_with_code",
    "cloudtrail_success_sources",
    "o365_count_by_user",
    "busiest_indexes_casual",
)


def _load_cases() -> list[dict[str, Any]]:
    path = (
        PROJECT_ROOT
        / "benchmarks"
        / "natural_language_semantic_fuzz_v1.json"
    )
    rows = json.loads(path.read_text(encoding="utf-8"))["cases"]
    by_id = {str(item["id"]): item for item in rows}
    return [by_id[item_id] for item_id in LIVE_CASE_IDS]


def _run(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    case: dict[str, Any],
    timeout: float,
) -> dict[str, Any]:
    started = time.monotonic()
    request_payload = json.dumps(
        {
            "question": case["question"],
            "session_id": f"semantic-v2-live-{case['id']}",
            "max_steps": 3,
            "write_artifact": False,
            "pipeline": "multi_model",
            "mode": "live",
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/ask/stream",
        data=request_payload,
        headers={"Content-Type": "application/json", "Accept": "text/event-stream"},
        method="POST",
    )
    complete: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    stages: list[dict[str, Any]] = []
    try:
        with opener.open(request, timeout=timeout) as response:
            stages, complete, error = _parse_sse(response)
    except urllib.error.HTTPError as exc:
        error = {
            "code": f"HTTP_{exc.code}",
            "message": "The deployed API rejected the request.",
        }
    except Exception as exc:
        error = {
            "code": "TIMEOUT" if isinstance(exc, TimeoutError) else "API_ERROR",
            "message": f"{type(exc).__name__}:{exc}",
        }
    core = _core_result(complete)
    query_args = (
        core.get("query_args", {})
        if isinstance(core.get("query_args"), dict)
        else {}
    )
    query = str(
        query_args.get("query")
        or (complete or {}).get("generated_spl")
        or ""
    ).strip()
    disposition_payload = (
        core.get("semantic_disposition", {})
        if isinstance(core.get("semantic_disposition"), dict)
        else {}
    )
    disposition = str(
        disposition_payload.get(
            "disposition",
            "execute" if core.get("supported") is not False else "unknown",
        )
    )
    validation = (
        core.get("final_adjudication", {})
        if isinstance(core.get("final_adjudication"), dict)
        else {}
    )
    semantic_candidates = (
        core.get("semantic_candidates", {})
        if isinstance(core.get("semantic_candidates"), dict)
        else {}
    )
    rollout_metrics = (
        semantic_candidates.get("rollout_metrics", {})
        if isinstance(semantic_candidates.get("rollout_metrics"), dict)
        else {}
    )
    preserved_constraints = {
        "earliest": query_args.get("earliest_time") == case.get("earliest"),
        "latest": query_args.get("latest_time") == case.get("latest"),
        "query_fragments": all(
            str(fragment) in query
            for fragment in case.get("query_contains", [])
        ),
    }
    actual_intent = str(core.get("intent", ""))
    passed = bool(
        error is None
        and complete
        and core.get("supported") is not False
        and str(core.get("selected_tool", "")) == "splunk_run_query"
        and query
        and disposition == "execute"
        and validation.get("validation_ok", True)
        and actual_intent == str(case.get("intent", ""))
        and all(preserved_constraints.values())
    )
    return {
        "id": case["id"],
        "question": case["question"],
        "expected_intent": case["intent"],
        "actual_intent": actual_intent,
        "spl_written": bool(query),
        "spl": query,
        "disposition": disposition,
        "rollout_metrics": rollout_metrics,
        "preserved_constraints": preserved_constraints,
        "live_execution_occurred": bool(
            core.get("supported") is not False
            and str(core.get("selected_tool", "")) == "splunk_run_query"
        ),
        "rows_returned": core.get("rows_returned"),
        "stage_count": len(stages),
        "latency_ms": int((time.monotonic() - started) * 1000),
        "error": error or {},
        "passed": passed,
    }


def _report_payload(
    results: list[dict[str, Any]],
    base_url: str,
) -> dict[str, Any]:
    return {
        "schema_version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "deployed_api": base_url,
        "summary": {
            "total": len(results),
            "passed": sum(bool(item["passed"]) for item in results),
            "spl_written": sum(bool(item["spl_written"]) for item in results),
            "executed": sum(
                bool(item["live_execution_occurred"]) for item in results
            ),
            "hard_blocks": sum(
                item["disposition"] == "hard_block" for item in results
            ),
            "clarifications": sum(
                item["disposition"] == "clarification_required"
                for item in results
            ),
            "repair_attempted": sum(
                bool((item.get("rollout_metrics", {}) or {}).get("repair_attempted"))
                for item in results
            ),
            "repair_success": sum(
                bool((item.get("rollout_metrics", {}) or {}).get("repair_success"))
                for item in results
            ),
            "false_blocks": sum(
                bool((item.get("rollout_metrics", {}) or {}).get("false_block"))
                for item in results
            ),
            "unsafe_blocks": sum(
                bool((item.get("rollout_metrics", {}) or {}).get("unsafe_block"))
                for item in results
            ),
        },
        "results": results,
    }


def _write_report(
    output: Path,
    results: list[dict[str, Any]],
    base_url: str,
) -> dict[str, Any]:
    payload = _report_payload(results, base_url)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(output)
    return payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8787",
    )
    parser.add_argument("--timeout", type=float, default=240.0)
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Keep completed case results from an existing output file.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT
        / "artifacts"
        / "semantic_recovery"
        / "semantic_v2_live_25.json",
    )
    args = parser.parse_args()
    opener = _opener()
    username, password = _operator_credentials()
    _authenticate(opener, args.base_url, username, password, args.timeout)
    prior_results: list[dict[str, Any]] = []
    if args.resume and args.output.exists():
        prior = json.loads(args.output.read_text(encoding="utf-8"))
        if isinstance(prior.get("results"), list):
            prior_results = [
                item for item in prior["results"] if isinstance(item, dict)
            ]
    by_id = {
        str(item.get("id", "")): item
        for item in prior_results
        if str(item.get("id", ""))
    }
    cases = _load_cases()
    for ordinal, case in enumerate(cases, start=1):
        case_id = str(case["id"])
        if case_id in by_id:
            continue
        result = _run(opener, args.base_url, case, args.timeout)
        by_id[case_id] = result
        ordered = [
            by_id[str(item["id"])]
            for item in cases
            if str(item["id"]) in by_id
        ]
        _write_report(args.output, ordered, args.base_url)
        print(
            json.dumps(
                {
                    "case": ordinal,
                    "id": case_id,
                    "passed": result["passed"],
                    "spl_written": result["spl_written"],
                    "executed": result["live_execution_occurred"],
                    "disposition": result["disposition"],
                },
                sort_keys=True,
            ),
            flush=True,
        )
    results = [by_id[str(case["id"])] for case in cases]
    payload = _write_report(args.output, results, args.base_url)
    print(json.dumps(payload["summary"], sort_keys=True))
    return 0 if payload["summary"]["passed"] == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
