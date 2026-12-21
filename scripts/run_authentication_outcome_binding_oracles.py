#!/usr/bin/env python3
"""Public synthetic oracle corpus for authentication-outcome binding."""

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
        "description": "Public synthetic authentication-outcome oracle.",
        "use_cases": ["identity_auth_activity"],
        "field_aliases": {},
        "semantic_mappings": {"authentication_outcome": mapping} if mapping else {},
        "confidence": "high",
        "sources": ["synthetic_public_oracle"],
    }


def main() -> int:
    cases = json.loads(
        (ROOT / "benchmarks" / "authentication_outcome_binding_oracles.json").read_text(
            encoding="utf-8"
        )
    )
    results: list[tuple[str, bool, str, str]] = []
    for case in cases:
        clear_field_verification_cache()
        contract = build_analyst_requirement_contract(case["question"]).to_dict()
        outcome = contract["predicates"][0]["value"]
        plan = {
            "version": "1.1",
            "datasets": [
                {
                    "index": case["index"],
                    "sourcetype": case["sourcetype"],
                    "filters": [
                        {
                            "semantic_role": "authentication_outcome",
                            "operator": "eq",
                            "value": outcome,
                        }
                    ],
                }
            ],
            "normalizations": [],
            "analysis": {
                "dimensions": [],
                "measures": [{"function": "count", "name": "authentication_count"}],
                "pre_aggregation_predicates": [],
                "post_aggregation_predicates": [],
                "time_bin": None,
                "ratios": [],
                "intersections": [],
                "ranking": [],
                "output_fields": ["authentication_count"],
                "unresolved_requirements": [],
            },
            "execution": {
                "earliest": "-7d",
                "latest": "now",
                "row_limit": 100,
                "materialization": "bounded",
            },
        }
        values = list(case.get("values", []))
        populated = int(case.get("populated", 20))
        recognized = int(case.get("recognized", populated))
        mapping = case.get("mapping") if isinstance(case.get("mapping"), dict) else None
        registry_override = {case["sourcetype"]: _block(mapping)} if mapping is not None or case["sourcetype"].startswith("synthetic:") else {}
        with patch.dict(KNOWN_SOURCETYPE_SEMANTICS, registry_override, clear=False):
            strategy = resolve_field_strategy(
                case["question"],
                {"intent": "failed_login_activity", "analytical_plan": plan},
                field_bind_output={
                    "intent": "failed_login_activity",
                    "index_expr": f"index={case['index']}",
                    "sourcetype": case["sourcetype"],
                    "candidate_domains": [
                        {"index": case["index"], "sourcetype": case["sourcetype"]}
                    ],
                },
                profile={},
                verifier=lambda *_args, field=case["field"]: {field, "_raw"},
                semantic_value_verifier=complete_semantic_probe_verifier(lambda _request, values=values, populated=populated, recognized=recognized, case=case: {
                    "sampled_events": 20,
                    "populated_events": populated,
                    "recognized_events": recognized,
                    "recognized_distinct": len(values),
                    "required_literal_hits": int(case.get("required_literal_hits", 1)),
                    "observed_values": values,
                }),
                analyst_requirement_contract=contract,
            )
        actual = (
            strategy.get("roles", {})
            .get("authentication_outcome", {})
            .get("binding_status", "unresolved")
        )
        expected = str(case["expected"])
        results.append((case["id"], actual == expected, actual, expected))

    passed = sum(item[1] for item in results)
    print(f"Authentication outcome binding oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok:
            print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
