#!/usr/bin/env python3
"""Offline Phase 5 context-packet experiment runner.

This runner never calls a model and never opens protected holdout/eval21 data.
It gives prompt/RAG variants a reproducible context-efficiency baseline while
the authoritative scenario evaluator remains the correctness gate.
"""

from __future__ import annotations

import argparse
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from spl_prompt_packets import make_prompt_packet
from spl_rag_context import build_role_rag_context, build_spl_rag_context
from spl_writer_prompt import (
    build_query_planner_system_prompt,
    build_writer_system_prompt,
    build_writer_user_payload,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCENARIO_DIR = PROJECT_ROOT / "benchmarks" / "scenario_splits" / "generated"
ALLOWED_SPLITS = frozenset({"train", "dev"})


def _load_scenarios(split: str) -> list[dict[str, Any]]:
    if split not in ALLOWED_SPLITS:
        raise ValueError("protected_split_forbidden")
    path = SCENARIO_DIR / f"{split}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    if str(payload.get("split", "")) != split or payload.get("protected_eval21_generation_input") is not False:
        raise ValueError("scenario_provenance_invalid")
    rows = payload.get("scenarios", [])
    return [row for row in rows if isinstance(row, dict)]


def _percentile(values: list[int], percentile: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * percentile)))
    return ordered[index]


def evaluate_context_variant(
    *, split: str, variant: str, max_cases: int = 0
) -> dict[str, Any]:
    if variant not in {"full", "compact"}:
        raise ValueError("unknown_variant")
    scenarios = _load_scenarios(split)
    if max_cases > 0:
        scenarios = scenarios[:max_cases]
    rows: list[dict[str, Any]] = []
    for scenario in scenarios:
        question = str(scenario.get("question", ""))
        family = str(scenario.get("family", ""))
        plan = scenario.get("reference_plan", {}) if isinstance(scenario.get("reference_plan"), dict) else {}
        contract = scenario.get("analyst_requirement_contract", {})
        if variant == "compact":
            planner_context = build_role_rag_context(question, intent=family, role="planner", max_chars=1800)
            writer_context = build_role_rag_context(question, intent=family, role="writer", max_chars=1400)
            writer_system = build_writer_system_prompt(intent=family, max_few_shots=1, compact=True)
            writer_payload = build_writer_user_payload(
                question=question,
                planner_output={"intent": family, "analytical_plan": plan},
                rag_context=writer_context,
                analyst_requirement_contract=contract,
                compact=True,
            )
        else:
            planner_context = build_spl_rag_context(question, intent=family, max_chars=5000)
            writer_context = planner_context
            writer_system = build_writer_system_prompt(intent=family, max_few_shots=2)
            writer_payload = build_writer_user_payload(
                question=question,
                planner_output={"intent": family, "analytical_plan": plan},
                rag_context=writer_context,
                analyst_requirement_contract=contract,
            )
        planner_packet = make_prompt_packet(
            "planner",
            build_query_planner_system_prompt(),
            {
                "question": question,
                "analyst_requirement_contract": contract,
                "context": planner_context,
            },
            optional_keys=("context",),
        )
        writer_packet = make_prompt_packet(
            "writer",
            writer_system,
            writer_payload,
            optional_keys=("rag_context", "specialized_context"),
        )
        rows.append(
            {
                "scenario_id": str(scenario.get("id", "")),
                "family": family,
                "planner_chars": planner_packet.manifest["total_chars"],
                "writer_chars": writer_packet.manifest["total_chars"],
                "planner_within_budget": planner_packet.manifest["within_budget"],
                "writer_within_budget": writer_packet.manifest["within_budget"],
                "packet_hashes": [
                    planner_packet.manifest["packet_hash"],
                    writer_packet.manifest["packet_hash"],
                ],
            }
        )
    totals = [int(row["planner_chars"]) + int(row["writer_chars"]) for row in rows]
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "split": split,
        "variant": variant,
        "protected_eval21_accessed": False,
        "model_calls": 0,
        "scenario_count": len(rows),
        "metrics": {
            "median_total_chars": int(statistics.median(totals)) if totals else 0,
            "p95_total_chars": _percentile(totals, 0.95),
            "max_total_chars": max(totals, default=0),
            "budget_failures": sum(
                1
                for row in rows
                if not row["planner_within_budget"] or not row["writer_within_budget"]
            ),
        },
        "cases": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=sorted(ALLOWED_SPLITS), default="train")
    parser.add_argument("--variant", choices=("full", "compact"), default="compact")
    parser.add_argument("--max-cases", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate_context_variant(
        split=args.split,
        variant=args.variant,
        max_cases=max(0, args.max_cases),
    )
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
