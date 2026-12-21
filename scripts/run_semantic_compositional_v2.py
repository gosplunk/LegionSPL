#!/usr/bin/env python3
"""Run static semantic-v2 corpora and emit a per-question SPL report."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from analyst_requirements import (
    build_analyst_requirement_contract,
    evaluate_candidate_requirements,
)
from minimal_question_to_answer import map_question_to_template, template_to_query_args
from runtime_config import PROJECT_ROOT
from holdout_firewall import protected_evaluation_access_enabled


CORPORA = {
    "public": PROJECT_ROOT / "benchmarks" / "natural_language_semantic_fuzz_v1.json",
    "holdout": PROJECT_ROOT / "benchmarks" / "natural_language_semantic_holdout_v1.json",
}


def _evaluate(split: str, case: dict[str, Any]) -> dict[str, Any]:
    question = str(case.get("question", "")).strip()
    try:
        contract = build_analyst_requirement_contract(question)
        template = map_question_to_template(question)
        args = template_to_query_args(
            template,
            question,
            analyst_requirement_contract=contract.to_dict(),
        )
        query = str(args.get("query", "")).strip()
        report = evaluate_candidate_requirements(
            contract,
            args,
            field_strategy={},
        )
        preserved = {
            "time": (
                str(args.get("earliest_time", "")) == str(case.get("earliest", ""))
                and str(args.get("latest_time", "")) == str(case.get("latest", ""))
            ),
            "query_fragments": all(
                str(fragment) in query
                for fragment in case.get("query_contains", [])
            ),
            "intent": template.intent == str(case.get("intent", "")),
        }
        disposition = str(
            (report.get("semantic_disposition", {}) or {}).get(
                "disposition", "unknown"
            )
        )
        passed = bool(
            query
            and report.get("passed")
            and all(preserved.values())
            and disposition == str(case.get("expected_disposition", "execute"))
        )
        return {
            "id": case.get("id"),
            "split": split,
            "question": question,
            "typed_interpretation": case.get("typed_interpretation", {}),
            "intent_expected": case.get("intent"),
            "intent_actual": template.intent,
            "spl_written": bool(query),
            "spl": query,
            "disposition": disposition,
            "preserved_constraints": preserved,
            "live_execution_occurred": False,
            "failures": list(report.get("failures", [])),
            "passed": passed,
        }
    except Exception as exc:
        return {
            "id": case.get("id"),
            "split": split,
            "question": question,
            "typed_interpretation": case.get("typed_interpretation", {}),
            "intent_expected": case.get("intent"),
            "intent_actual": "",
            "spl_written": False,
            "spl": "",
            "disposition": "hard_block",
            "preserved_constraints": {
                "time": False,
                "query_fragments": False,
                "intent": False,
            },
            "live_execution_occurred": False,
            "failures": [f"{type(exc).__name__}:{exc}"],
            "passed": False,
        }


def run(splits: list[str]) -> dict[str, Any]:
    if "holdout" in splits and not protected_evaluation_access_enabled():
        raise PermissionError(
            "Protected semantic evaluation requires AGTSMITH_PROTECTED_EVAL_ACCESS=1"
        )
    results: list[dict[str, Any]] = []
    for split in splits:
        payload = json.loads(CORPORA[split].read_text(encoding="utf-8"))
        results.extend(_evaluate(split, case) for case in payload["cases"])
    benign = [item for item in results if item["disposition"] != "hard_block"]
    return {
        "schema_version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total": len(results),
            "passed": sum(bool(item["passed"]) for item in results),
            "spl_written": sum(bool(item["spl_written"]) for item in results),
            "hard_blocks": sum(
                item["disposition"] == "hard_block" for item in results
            ),
            "clarifications": sum(
                item["disposition"] == "clarification_required"
                for item in results
            ),
            "benign_success_rate": (
                round(
                    100.0
                    * sum(bool(item["passed"]) for item in benign)
                    / len(benign),
                    2,
                )
                if benign
                else 0.0
            ),
        },
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--split",
        choices=("public", "holdout", "all"),
        default="public",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT
        / "artifacts"
        / "semantic_recovery"
        / "semantic_compositional_v2_report.json",
    )
    args = parser.parse_args()
    splits = ["public", "holdout"] if args.split == "all" else [args.split]
    report = run(splits)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report["summary"], sort_keys=True))
    return 0 if report["summary"]["passed"] == report["summary"]["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
