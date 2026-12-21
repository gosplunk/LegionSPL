#!/usr/bin/env python3
"""Public synthetic requirement oracles for analyst-owned time-series intervals."""

from __future__ import annotations

import json
from pathlib import Path

from analyst_requirements import build_analyst_requirement_contract


ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "time_series_interval_authority_v1_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, dict[str, object], dict[str, object]]] = []
    for case in cases:
        contract = build_analyst_requirement_contract(str(case["question"]))
        actual = {
            "time_bin": contract.time.time_bin,
            "earliest": contract.time.earliest,
            "latest": contract.time.latest,
            "unsupported_time": next(
                (
                    item.value
                    for item in contract.required_literals
                    if item.kind == "unsupported_time_expression"
                ),
                "",
            ),
        }
        expected = {
            "time_bin": str(case.get("time_bin", "")),
            "earliest": str(case.get("earliest", contract.time.earliest)),
            "latest": str(case.get("latest", contract.time.latest)),
            "unsupported_time": str(case.get("unsupported_time", "")),
        }
        results.append((str(case["id"]), actual == expected, actual, expected))

    passed = sum(item[1] for item in results)
    print(f"Time-series interval authority V1 oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok:
            print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
