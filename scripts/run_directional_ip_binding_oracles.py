#!/usr/bin/env python3
"""Public synthetic directional-IP semantic-binding oracles."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import argparse
import json
from pathlib import Path
from typing import Any

from analyst_requirements import build_analyst_requirement_contract
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES = PROJECT_ROOT / "benchmarks/directional_ip_binding_oracles.json"


def _plan(contract: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": "1.1",
        "datasets": [{"index": case["index"], "sourcetype": case["sourcetype"], "filters": contract["predicates"]}],
        "normalizations": [],
        "analysis": {"dimensions": [], "measures": [{"function": "count", "name": "event_count"}], "pre_aggregation_predicates": [], "post_aggregation_predicates": [], "time_bin": None, "ratios": [], "intersections": [], "ranking": [], "output_fields": ["event_count"], "unresolved_requirements": []},
        "execution": {"earliest": "-7d", "latest": "now", "row_limit": 100, "materialization": "bounded"},
    }


def evaluate_case(case: dict[str, Any]) -> dict[str, Any]:
    clear_field_verification_cache()
    contract = build_analyst_requirement_contract(str(case["question"])).to_dict()
    if case["expected_status"] == "not_required":
        return {"id": case["id"], "passed": not contract["predicates"], "findings": [] if not contract["predicates"] else ["directional predicate unexpectedly captured"]}

    fields = {str(item) for item in case.get("fields", [])}
    strategy = resolve_field_strategy(
        str(case["question"]),
        {"intent": str(case["intent"]), "analytical_plan": _plan(contract, case)},
        field_bind_output={"intent": str(case["intent"]), "index_expr": f"index={case['index']}", "sourcetype": str(case["sourcetype"]), "role_mappings": dict(case.get("role_mappings", {}))},
        profile={},
        verifier=lambda *_args: fields,
        semantic_value_verifier=complete_semantic_probe_verifier(lambda _request: dict(case["evidence"])),
        analyst_requirement_contract=contract,
    )
    binding = (strategy.get("roles", {}) or {}).get(str(case["role"]), {})
    passed = binding.get("binding_status") == case["expected_status"]
    return {"id": case["id"], "passed": passed, "findings": [] if passed else [f"binding_status expected={case['expected_status']} actual={binding.get('binding_status')}"]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    results = [evaluate_case(case) for case in json.loads(args.cases.read_text(encoding="utf-8"))]
    report = {"benchmark": "directional_ip_binding_oracles", "cases": len(results), "passed": sum(item["passed"] for item in results), "failed": sum(not item["passed"] for item in results), "results": results}
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else f"Directional IP binding oracles: {report['passed']}/{report['cases']} passed")
    if not args.json:
        for item in results:
            if not item["passed"]:
                print(f"FAIL {item['id']}: {'; '.join(item['findings'])}")
    return 0 if not report["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
