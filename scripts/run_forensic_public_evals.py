#!/usr/bin/env python3
"""Reproduce public forensic evaluations without opening protected datasets."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    commands = {
        "public_adversarial_raw": ["run_public_adversarial_spl_challenge.py", "--mode", "offline", "--adjudication", "raw", "--strict", "--json-out", str(out / "public_adversarial_raw.json")],
        "public_adversarial_adjudicated": ["run_public_adversarial_spl_challenge.py", "--mode", "offline", "--adjudication", "3", "--strict", "--json-out", str(out / "public_adversarial_adjudicated.json")],
        "public_semantic": ["run_semantic_compositional_v2.py", "--split", "public", "--output", str(out / "public_semantic.json")],
        "generated_train": ["run_generated_scenario_eval.py", "--split", "train", "--execution", "static", "--mode", "observe", "--out-root", str(out / "generated_train")],
        "generated_dev": ["run_generated_scenario_eval.py", "--split", "dev", "--execution", "static", "--mode", "observe", "--out-root", str(out / "generated_dev")],
        "multi_layout": ["run_multi_layout_matrix.py", "--out", str(out / "multi_layout.json")],
        "phase5_full": ["run_phase5_prompt_rag_eval.py", "--split", "dev", "--variant", "full", "--output", str(out / "phase5_full.json")],
        "phase5_compact": ["run_phase5_prompt_rag_eval.py", "--split", "dev", "--variant", "compact", "--output", str(out / "phase5_compact.json")],
        "phase6_routing": ["run_phase6_runtime_eval.py", "--output", str(out / "phase6_routing.json")],
    }
    env = {**os.environ, "PYTHONPATH": ".:scripts", "AGTSMITH_PUBLIC_VALIDATION_TRAP": "1"}
    env.pop("AGTSMITH_PROTECTED_EVAL_ACCESS", None)

    def run(item: tuple[str, list[str]]) -> tuple[str, dict]:
        name, arguments = item
        command = [sys.executable, "scripts/forensic_eval_python.py", "scripts/" + arguments[0], *arguments[1:]]
        start = time.monotonic()
        with (out / f"{name}.log").open("w") as log:
            try:
                result = subprocess.run(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=600, check=False)
                code = result.returncode
            except subprocess.TimeoutExpired:
                code = 124
        return name, {"command": command, "exit_code": code, "elapsed_seconds": round(time.monotonic() - start, 3)}

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = dict(pool.map(run, commands.items()))
    (out / "evaluation_commands.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))
    # Strict challenge failures are evidence, not a harness crash. Keep their
    # nonzero exit codes visible in both this process and the saved manifest.
    return int(any(row["exit_code"] != 0 for row in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
