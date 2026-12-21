#!/usr/bin/env python3
"""Public synthetic oracles for grouping-clause boundaries."""

from __future__ import annotations

import json
from pathlib import Path

from analyst_requirements import build_analyst_requirement_contract


ROOT = Path(__file__).resolve().parent.parent


def _predicate_signature(contract) -> list[list[object]]:
    return [
        [predicate.semantic_role, predicate.operator, predicate.value]
        for predicate in contract.predicates
    ]


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "grouping_clause_boundary_v1_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, object, object]] = []
    for case in cases:
        contract = build_analyst_requirement_contract(str(case["question"]))
        actual = {
            "dimensions": list(contract.dimensions),
            "predicates": _predicate_signature(contract),
        }
        expected = {
            "dimensions": case["dimensions"],
            "predicates": case["predicates"],
        }
        if "time_source" in case:
            actual["time_source"] = contract.time.source
            expected["time_source"] = case["time_source"]
        results.append((str(case["id"]), actual == expected, actual, expected))

    passed = sum(item[1] for item in results)
    print(f"Grouping clause boundary V1 oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok:
            print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
