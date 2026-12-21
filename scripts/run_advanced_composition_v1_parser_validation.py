#!/usr/bin/env python3
"""Parse all Advanced Composition V1 references with the real Splunk parse-only API."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
from typing import Any, Callable

from advanced_composition_v1 import (
    OUTPUT_DIR,
    canonical_json,
    load_generated_cases,
    sha256_file,
    validate_surface,
)
from spl_candidate_validation import validate_spl_with_parser


def compact_parser_result(case: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    """Keep diagnostics useful while excluding auth material and server message text."""
    return {
        "case_id": case["id"],
        "split": case["split"],
        "family": case["family"],
        "passed": bool(raw.get("passed")),
        "available": bool(raw.get("available")),
        "status": str(raw.get("status", "SPL_PARSE_UNAVAILABLE")),
        "reason_code": str(raw.get("reason_code", "SPL_PARSE_UNAVAILABLE")),
        "http_status": raw.get("http_status"),
        "commands": [str(item) for item in raw.get("commands", [])],
    }


def run_parser_validation(
    corpus_dir: Path = OUTPUT_DIR,
    *,
    parser_runner: Callable[[str], dict[str, Any]] = validate_spl_with_parser,
) -> dict[str, Any]:
    cases = load_generated_cases(corpus_dir)
    local_validation = validate_surface(cases)
    if not local_validation["passed"]:
        raise ValueError(f"generated corpus failed local validation: {local_validation['errors']}")

    rows = [compact_parser_result(case, parser_runner(case["reference"]["query"])) for case in cases]
    status_counts = Counter(row["status"] for row in rows)
    reason_counts = Counter(row["reason_code"] for row in rows)
    split_counts: dict[str, dict[str, int]] = {}
    for split in ("dev", "confirmation"):
        subset = [row for row in rows if row["split"] == split]
        split_counts[split] = {
            "total": len(subset),
            "passed": sum(1 for row in subset if row["passed"]),
            "failed": sum(1 for row in subset if not row["passed"]),
        }
    family_counts = {
        family: {
            "total": len(subset := [row for row in rows if row["family"] == family]),
            "passed": sum(1 for row in subset if row["passed"]),
        }
        for family in sorted({row["family"] for row in rows})
    }

    results_path = corpus_dir / "parser_results.jsonl"
    results_path.write_text("".join(canonical_json(row) + "\n" for row in rows), encoding="utf-8")
    summary = {
        "version": "advanced-composition-v1-splunk-parser-validation.1",
        "validation_mode": "REAL_SPLUNK_PARSE_ONLY",
        "execution_performed": False,
        "credential_material_logged": False,
        "config_source": "existing_runtime_config",
        "total": len(rows),
        "passed": sum(1 for row in rows if row["passed"]),
        "failed": sum(1 for row in rows if not row["passed"] and row["available"]),
        "unavailable": sum(1 for row in rows if not row["available"]),
        "all_passed": all(row["passed"] for row in rows),
        "status_counts": dict(sorted(status_counts.items())),
        "reason_counts": dict(sorted(reason_counts.items())),
        "split_counts": split_counts,
        "family_counts": family_counts,
        "parser_results_sha256": sha256_file(results_path),
    }
    summary_path = corpus_dir / "parser_validation.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    parser_hashes = {
        "parser_results.jsonl": sha256_file(results_path),
        "parser_validation.json": sha256_file(summary_path),
    }
    (corpus_dir / "PARSER_SHA256SUMS").write_text(
        "".join(f"{digest}  {name}\n" for name, digest in sorted(parser_hashes.items())),
        encoding="utf-8",
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, default=OUTPUT_DIR)
    parser.add_argument("--require-all", action="store_true")
    args = parser.parse_args()
    summary = run_parser_validation(args.corpus_dir)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["all_passed"] or not args.require_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
