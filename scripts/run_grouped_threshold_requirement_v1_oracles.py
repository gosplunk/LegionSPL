#!/usr/bin/env python3
"""Public synthetic oracles for grouped event-count thresholds."""

from __future__ import annotations

import json
from pathlib import Path

from analyst_requirements import build_analyst_requirement_contract


ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "grouped_threshold_requirement_v1_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, object, object]] = []
    for case in cases:
        contract = build_analyst_requirement_contract(str(case["question"]))
        actual = {
            "measures": [[item.function, item.name, item.field] for item in contract.measures],
            "dimensions": list(contract.dimensions),
            "thresholds": [dict(item) for item in contract.thresholds],
            "predicates": [
                [item.semantic_role, item.operator, item.value]
                for item in contract.predicates
            ],
        }
        expected = {
            "measures": case["measures"],
            "dimensions": case["dimensions"],
            "thresholds": case["thresholds"],
            "predicates": case["predicates"],
        }
        results.append((str(case["id"]), actual == expected, actual, expected))
    passed = sum(item[1] for item in results)
    print(f"Grouped Threshold Requirement V1 oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok:
            print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
