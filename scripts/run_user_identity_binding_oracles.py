#!/usr/bin/env python3
"""Public synthetic oracle corpus for canonical user semantic binding."""
from __future__ import annotations

from fixture_semantic_probe import complete_semantic_probe_verifier
import json
from pathlib import Path
from analyst_requirements import build_analyst_requirement_contract
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy

ROOT = Path(__file__).resolve().parent.parent

def main() -> int:
    cases = json.loads((ROOT / "benchmarks/user_identity_binding_oracles.json").read_text())
    results = []
    for case in cases:
        clear_field_verification_cache()
        contract = build_analyst_requirement_contract(case["question"]).to_dict()
        value = contract["predicates"][0]["value"]
        plan = {"version":"1.1","datasets":[{"index":case["index"],"sourcetype":case["sourcetype"],"filters":[{"semantic_role":"user","operator":"eq","value":value}]}],"normalizations":[],"analysis":{"dimensions":[],"measures":[{"function":"count","name":"event_count"}],"pre_aggregation_predicates":[],"post_aggregation_predicates":[],"time_bin":None,"ratios":[],"intersections":[],"ranking":[],"output_fields":["event_count"],"unresolved_requirements":[]},"execution":{"earliest":"-7d","latest":"now","row_limit":100,"materialization":"bounded"}}
        values = list(case.get("values", [])); populated = int(case.get("populated", 100))
        strategy = resolve_field_strategy(case["question"], {"intent":case["intent"],"analytical_plan":plan}, field_bind_output={"intent":case["intent"],"index_expr":f"index={case['index']}","sourcetype":case["sourcetype"],"role_mappings":{"user":[case["field"]]}}, profile={}, verifier=lambda *_args, field=case["field"]: {field}, semantic_value_verifier=complete_semantic_probe_verifier(lambda _request, values=values, populated=populated: {"sampled_events":100,"populated_events":populated,"recognized_events":populated,"recognized_distinct":len(values),"observed_values":values}), analyst_requirement_contract=contract)
        actual = strategy.get("roles", {}).get("user", {}).get("binding_status")
        results.append((case["id"], actual == case["expected"], actual, case["expected"]))
    passed = sum(item[1] for item in results)
    print(f"User identity binding oracles: {passed}/{len(results)} passed")
    for case_id, ok, actual, expected in results:
        if not ok: print(f"FAIL {case_id}: expected={expected} actual={actual}")
    return 0 if passed == len(results) else 1

if __name__ == "__main__": raise SystemExit(main())
