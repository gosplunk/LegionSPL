#!/usr/bin/env python3
"""Public synthetic requirement oracles for user-literal clause boundaries."""

from __future__ import annotations

import json
from pathlib import Path

from analyst_requirements import build_analyst_requirement_contract


ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "user_literal_boundary_v1_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, list[list[object]], list[object]]] = []
    for case in cases:
        actual = [
            [item.semantic_role, item.operator, item.value]
            for item in build_analyst_requirement_contract(str(case["question"])).predicates
            if item.semantic_role == "user"
        ]
        expected = list(case["predicates"])
        results.append((str(case["id"]), actual == expected, actual, expected))

    passed = sum(item[1] for item in results)
    print(f"User literal boundary V1 oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok:
            print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
