"""Public development validation must not access protected evaluation paths."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from public_validation_guard import (  # noqa: E402
    ProtectedEvaluationAccessError,
    protected_access_trap,
)
from holdout_firewall import filter_holdout_records  # noqa: E402


class PublicValidationBoundaryTests(unittest.TestCase):
    def test_trap_rejects_synthetic_protected_file_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sentinel_dir = root / "protected"
            sentinel_dir.mkdir()
            sentinel = sentinel_dir / "sentinel.json"
            sentinel.write_text('{"synthetic": true}', encoding="utf-8")
            with protected_access_trap(
                root=root,
                protected_files=(sentinel,),
                traversal_roots=(sentinel_dir,),
            ):
                with self.assertRaises(ProtectedEvaluationAccessError):
                    sentinel.read_text(encoding="utf-8")
                with self.assertRaises(ProtectedEvaluationAccessError):
                    list(sentinel_dir.iterdir())

    def test_public_reconciliation_target_excludes_protected_integrity_suite(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        start = makefile.index("generated-scenario-reconciliation-tests:")
        end = makefile.index("\n\nprotected-generated-scenario-integrity-tests:", start)
        recipe = makefile[start:end]
        self.assertIn("test_public_validation_boundary", recipe)
        self.assertIn("test_generated_scenario_eval", recipe)
        self.assertNotIn("test_generate_profile_scenarios", recipe)
        self.assertNotIn("holdout", recipe.casefold())
        self.assertNotIn("eval21", recipe.casefold())

    def test_public_train_dev_runner_passes_with_real_protected_paths_trapped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            environment = dict(os.environ)
            environment["AGTSMITH_PUBLIC_VALIDATION_TRAP"] = "1"
            environment["PYTHONPATH"] = ".:scripts"
            completed = subprocess.run(
                [
                    sys.executable,
                    "scripts/run_generated_scenario_eval.py",
                    "--split",
                    "train",
                    "--execution",
                    "static",
                    "--mode",
                    "observe",
                    "--out-root",
                    temporary,
                ],
                cwd=ROOT,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        summary = json.loads(completed.stdout)
        self.assertEqual(summary["split"], "train")
        self.assertEqual(summary["case_count"], 210)
        self.assertTrue(summary["gate_passed"])

    def test_public_firewall_uses_declared_provenance_without_opening_protected_data(self) -> None:
        prior = os.environ.pop("AGTSMITH_PROTECTED_EVAL_ACCESS", None)
        try:
            with protected_access_trap(root=ROOT):
                allowed, rejected = filter_holdout_records(
                    [
                        {"id": "public-record", "split": "train"},
                        {"id": "blocked-record", "source_split": "holdout"},
                    ]
                )
        finally:
            if prior is not None:
                os.environ["AGTSMITH_PROTECTED_EVAL_ACCESS"] = prior
        self.assertEqual([item["id"] for item in allowed], ["public-record"])
        self.assertEqual(rejected[0]["reasons"], ["declared_protected_split"])
