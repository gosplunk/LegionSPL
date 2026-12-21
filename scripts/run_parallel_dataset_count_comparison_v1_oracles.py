#!/usr/bin/env python3
"""Public synthetic oracles for unresolved parallel dataset count comparison."""

from __future__ import annotations

import json
from pathlib import Path

from analyst_requirements import (
    MULTI_DATASET_SCOPE_UNRESOLVED,
    _unsupported_requirement_failures,
    build_analyst_requirement_contract,
)


ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "parallel_dataset_count_comparison_v1_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, object]] = []
    for case in cases:
        contract = build_analyst_requirement_contract(str(case["question"]))
        expected = bool(case["expect_comparison"])
        if expected:
            intent = contract.multi_dataset_intents[0] if len(contract.multi_dataset_intents) == 1 else None
            passed = bool(
                intent is not None
                and intent.kind == "parallel_aggregate_comparison"
                and intent.branch_count == 2
                and intent.branch_identity_status == "unresolved"
                and intent.branch_measures == ("count", "count")
                and intent.semantic_role == ""
                and intent.derived_operation == "none"
                and intent.output_mode == "paired_counts"
                and intent.reason == MULTI_DATASET_SCOPE_UNRESOLVED
                and [item.function for item in contract.measures] == ["count"]
                and not contract.required_outputs
                and not contract.predicates
                and _unsupported_requirement_failures(contract)
                == [MULTI_DATASET_SCOPE_UNRESOLVED]
            )
        else:
            passed = bool(
                not any(
                    item.kind == "parallel_aggregate_comparison"
                    for item in contract.multi_dataset_intents
                )
            )
        results.append((str(case["id"]), passed, contract.to_dict()))

    passed_count = sum(item[1] for item in results)
    print(f"Parallel Dataset Count Comparison V1 oracles: {passed_count}/{len(results)} passed")
    for case_id, passed, actual in results:
        if not passed:
            print(f"FAIL {case_id}: actual={actual}")
    return 0 if passed_count == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
