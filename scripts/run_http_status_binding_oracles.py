#!/usr/bin/env python3
"""Public synthetic oracles for the HTTP-status semantic-binding vertical slice."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import argparse
import json
from pathlib import Path
from typing import Any

from analyst_requirements import build_analyst_requirement_contract
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES = PROJECT_ROOT / "benchmarks/http_status_binding_oracles.json"


def _plan(contract: dict[str, Any], index: str, sourcetype: str) -> dict[str, Any]:
    return {
        "version": "1.1",
        "datasets": [{"index": index, "sourcetype": sourcetype, "filters": contract["predicates"]}],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"function": "count", "name": "request_count"}],
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["request_count"],
            "unresolved_requirements": [],
        },
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def evaluate_case(case: dict[str, Any]) -> dict[str, Any]:
    clear_field_verification_cache()
    question = str(case["question"])
    contract = build_analyst_requirement_contract(question).to_dict()
    findings: list[str] = []
    if "expected_predicates" in case:
        expected_predicates = list(case["expected_predicates"])
        actual_predicates = [
            {
                "semantic_role": item["semantic_role"],
                "operator": item["operator"],
                "value": item["value"],
            }
            for item in contract.get("predicates", [])
            if item.get("semantic_role") in {"http_method", "http_status", "src_ip", "user"}
        ]
        normalize = lambda items: sorted(
            items,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
        )
        if normalize(actual_predicates) != normalize(expected_predicates):
            findings.append(
                f"predicates expected={expected_predicates!r} actual={actual_predicates!r}"
            )
    if "expected_status" not in case:
        return {
            "id": str(case["id"]),
            "passed": not findings,
            "findings": findings,
            "binding_status": None,
            "binding_kind": None,
            "reason_codes": [],
        }

    index = str(case["index"])
    sourcetype = str(case["sourcetype"])

    def fields(*_args: Any) -> set[str]:
        return {str(item) for item in case.get("fields", [])}

    def evidence(request: dict[str, Any]) -> dict[str, Any]:
        if bool(case.get("extraction_only")) and not str(request.get("prelude", "")).strip():
            return {"sampled_events": 0, "populated_events": 0, "recognized_events": 0, "recognized_distinct": 0, "observed_values": []}
        return dict(case.get("evidence", {}))

    strategy = resolve_field_strategy(
        question,
        {
            "intent": str(case["intent"]),
            "canonical_template_query": str(case.get("canonical_query", "")),
            "analytical_plan": _plan(contract, index, sourcetype),
        },
        field_bind_output={
            "intent": str(case["intent"]),
            "index_expr": f"index={index}",
            "sourcetype": sourcetype,
            "role_mappings": dict(case.get("role_mappings", {})),
        },
        profile={},
        verifier=fields,
        semantic_value_verifier=complete_semantic_probe_verifier(evidence),
        analyst_requirement_contract=contract,
    )
    binding = (strategy.get("roles", {}) or {}).get("status", {})
    if binding.get("binding_status") != case.get("expected_status"):
        findings.append(
            f"binding_status expected={case.get('expected_status')} actual={binding.get('binding_status')}"
        )
    expected_kind = str(case.get("expected_kind", ""))
    if expected_kind and binding.get("binding_kind") != expected_kind:
        findings.append(
            f"binding_kind expected={expected_kind} actual={binding.get('binding_kind')}"
        )
    return {
        "id": str(case["id"]),
        "passed": not findings,
        "findings": findings,
        "binding_status": binding.get("binding_status"),
        "binding_kind": binding.get("binding_kind"),
        "reason_codes": binding.get("reason_codes", []),
    }


def run(cases_path: Path) -> dict[str, Any]:
    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    results = [evaluate_case(case) for case in cases if isinstance(case, dict)]
    return {
        "benchmark": "http_status_binding_oracles",
        "cases": len(results),
        "passed": sum(1 for item in results if item["passed"]),
        "failed": sum(1 for item in results if not item["passed"]),
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = run(args.cases)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"HTTP status binding oracles: {report['passed']}/{report['cases']} passed")
        for item in report["results"]:
            if not item["passed"]:
                print(f"FAIL {item['id']}: {'; '.join(item['findings'])}")
    return 0 if not report["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
