#!/usr/bin/env python3
"""Build the public, non-protected, evaluation-only Advanced Composition V1 corpus."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from advanced_composition_v1 import OUTPUT_DIR, build_surface


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR)
    args = parser.parse_args()
    result = build_surface(args.output_dir)
    summary = {
        "output_dir": result["output_dir"],
        "manifest_sha256": result["manifest_sha256"],
        "sha256sums_sha256": result["sha256sums_sha256"],
        "case_count": result["validation"]["case_count"],
        "split_counts": result["validation"]["split_counts"],
        "family_counts": result["validation"]["family_counts"],
        "workspace_mode_counts": result["validation"]["workspace_mode_counts"],
        "stage_count_distribution": result["validation"]["stage_count_distribution"],
        "contamination_status": result["contamination"]["status"],
        "contamination_collision_count": result["contamination"]["collision_count"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
