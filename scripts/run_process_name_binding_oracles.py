#!/usr/bin/env python3
"""Public synthetic oracle corpus for canonical process-name binding."""

from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier

import json
from pathlib import Path
from unittest.mock import patch

from analyst_requirements import build_analyst_requirement_contract
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy


ROOT = Path(__file__).resolve().parent.parent


def _block(mapping: dict | None) -> dict:
    return {
        "description": "Public synthetic process-name oracle.",
        "use_cases": ["endpoint_process_activity"],
        "field_aliases": {},
        "semantic_mappings": {"process_name": mapping} if mapping else {},
        "confidence": "high",
        "sources": ["synthetic_public_oracle"],
    }


def _plan(case: dict, value: str) -> dict:
    return {
        "version": "1.1",
        "datasets": [
            {
                "index": case["index"],
                "sourcetype": case["sourcetype"],
                "filters": [
                    {
                        "semantic_role": "process_name",
                        "operator": "eq",
                        "value": value,
                    }
                ],
            }
        ],
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [{"function": "count", "name": "process_count"}],
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": ["process_count"],
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": "-7d",
            "latest": "now",
            "row_limit": 100,
            "materialization": "bounded",
        },
    }


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "process_name_binding_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, str, str]] = []
    for case in cases:
        clear_field_verification_cache()
        contract = build_analyst_requirement_contract(case["question"]).to_dict()
        value = str(contract["predicates"][0]["value"])
        mapping = case.get("mapping") if isinstance(case.get("mapping"), dict) else None
        values = list(case.get("values", []))
        populated = int(case.get("populated", 20))
        recognized = int(case.get("recognized", populated))
        with patch.dict(
            KNOWN_SOURCETYPE_SEMANTICS,
            {case["sourcetype"]: _block(mapping)},
            clear=False,
        ):
            strategy = resolve_field_strategy(
                case["question"],
                {
                    "intent": "endpoint_process_activity",
                    "analytical_plan": _plan(case, value),
                },
                field_bind_output={
                    "intent": "endpoint_process_activity",
                    "index_expr": f"index={case['index']}",
                    "sourcetype": case["sourcetype"],
                    "candidate_domains": [
                        {"index": case["index"], "sourcetype": case["sourcetype"]}
                    ],
                    "role_mappings": {"process_name": [case["field"]]},
                },
                profile={},
                verifier=lambda *_args, field=case["field"]: {field, "_raw"},
                semantic_value_verifier=complete_semantic_probe_verifier(lambda _request, values=values, populated=populated, recognized=recognized, case=case: {
                    "sampled_events": 20,
                    "populated_events": populated,
                    "recognized_events": recognized,
                    "recognized_distinct": len(values),
                    "required_literal_hits": int(case.get("required_literal_hits", 0)),
                    "observed_values": values,
                }),
                analyst_requirement_contract=contract,
            )
        actual = (
            strategy.get("roles", {})
            .get("process_name", {})
            .get("binding_status", "unresolved")
        )
        expected = str(case["expected"])
        results.append((case["id"], actual == expected, actual, expected))

    passed = sum(item[1] for item in results)
    print(f"Process name binding oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok:
            print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
