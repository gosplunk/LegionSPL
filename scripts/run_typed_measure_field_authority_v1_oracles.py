#!/usr/bin/env python3
"""Public synthetic oracles for typed sum/avg measure-field authority."""

from __future__ import annotations

import json
from pathlib import Path

from analyst_requirements import build_analyst_requirement_contract


ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "typed_measure_field_authority_v1_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, tuple[str, str], tuple[str, str]]] = []
    for case in cases:
        measures = build_analyst_requirement_contract(str(case["question"])).measures
        actual = (measures[0].function, measures[0].field) if measures else ("", "")
        expected = (str(case["function"]), str(case["field"]))
        results.append((str(case["id"]), actual == expected, actual, expected))

    passed = sum(item[1] for item in results)
    print(f"Typed measure-field authority V1 oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok:
            print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
