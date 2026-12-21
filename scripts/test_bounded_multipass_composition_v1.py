#!/usr/bin/env python3
from __future__ import annotations

import ast
import json
from pathlib import Path
import unittest

import run_bounded_multipass_composition_v1 as m


class BoundedMultipassCompositionV1Tests(unittest.TestCase):
    def test_model_centric_no_compiler_or_forbidden_component(self):
        source = m.SCRIPT.read_text()
        tree = ast.parse(source)
        definitions = [
            node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        self.assertFalse(any("realization_to_spl" in name.lower() for name in definitions))
        self.assertFalse(any("programsketch" in name.lower() for name in definitions))
        self.assertFalse(any("automatic_retriev" in name.lower() for name in definitions))
        self.assertFalse(any("reviewer" in name.lower() for name in definitions))

    def test_schema_is_non_executable(self):
        schema = m.schema()
        proof = schema["non_compilability"]
        self.assertFalse(proof["final_spl_emitted"])
        self.assertFalse(proof["deterministic_compiler_exists"])
        self.assertTrue(proof["writer_remains_responsible"])
        self.assertNotIn("query", schema["properties"])

    def test_validator_rejects_spl_emission(self):
        self.assertTrue(m.forbidden_response({"query": "search * | stats count"}))
        self.assertTrue(m.forbidden_response({"note": "| stats count"}))
        self.assertFalse(m.forbidden_response({
            "candidate_spl_primitive_or_command_family": "stats",
            "reason_code": "CHANGE_GRAIN",
        }))

    def test_frozen_inputs(self):
        self.assertEqual(m.source_hashes(), {
            "canonical_d0": m.EXPECTED["canonical_d0"],
            "fcm_d2": m.EXPECTED["fcm_d2"],
            "oracle_mapping": m.EXPECTED["oracle_mapping"],
            "contracts": m.EXPECTED["contracts"],
            "operations": m.EXPECTED["operations"],
            "interactions": m.EXPECTED["interactions"],
            "micro": m.EXPECTED["micro"],
            "dev": m.EXPECTED["dev"],
            "writer_prompt": m.EXPECTED["writer_prompt"],
        })

    def test_preregistered_gates_and_authority(self):
        if not m.PREREG.exists():
            self.skipTest("preregistration not created")
        prereg = json.loads(m.PREREG.read_text())
        self.assertEqual(prereg["mp1_gate"]["strict_min"], 5)
        self.assertEqual(prereg["mp1_gate"]["mean_gain_over_fcm_d2_min"], 4.0)
        self.assertEqual(prereg["r1_repair_gate"]["conversion_rate_min"], .30)
        self.assertEqual(prereg["call_budget"]["semantic_retries"], 0)
        self.assertEqual(prereg["authority_order"], [
            "ANALYST_REQUIREMENT_CONTRACT", "WORKSPACE_TRUTH",
            "MODEL_GENERATED_COMPOSITION_REALIZATION",
            "GENERIC_FACTORIZED_GUIDANCE",
        ])

    def test_exact_r1_calls_and_no_spl(self):
        if not m.R1.exists():
            self.skipTest("R1 not run")
        artifact = json.loads(m.R1.read_text())
        self.assertEqual(len(artifact["calls"]), 48)
        self.assertEqual(len(artifact["rows"]), 48)
        for row in artifact["rows"]:
            self.assertFalse(m.forbidden_response(row["raw"]), row["case_id"])

    def test_confirmation_and_public_gates(self):
        if not m.CONDITIONAL.exists():
            self.skipTest("conditional result not created")
        conditional = json.loads(m.CONDITIONAL.read_text())
        self.assertEqual(conditional["confirmation_reads"], 0)
        self.assertIn(conditional["confirmation"], {
            "BLOCKED_PENDING_AUTOMATIC_RETRIEVAL",
            "NOT_ELIGIBLE_MP1_GATE_FAILED",
        })
        if json.loads(m.MP1_SUMMARY.read_text())["gate"]["decision"] == "FAIL":
            self.assertFalse(m.PUBLIC48.exists())

    def test_mp2_conditional_artifact_boundary(self):
        if not m.CONDITIONAL.exists():
            self.skipTest("conditional result not created")
        conditional = json.loads(m.CONDITIONAL.read_text())
        if conditional["mp2"] != "EXECUTED":
            self.assertFalse(m.MP2_C2.exists())
            self.assertFalse(m.MP2_D2.exists())
            self.assertFalse(m.MP2_SUMMARY.exists())

    def test_report_exactly_75_and_manifest_chain(self):
        if not m.REPORT.exists():
            self.skipTest("not finalized")
        report = json.loads(m.REPORT.read_text())
        self.assertEqual(report["section_count"], 75)
        self.assertEqual([row["section"] for row in report["sections"]], list(range(1, 76)))
        self.assertEqual(m.verify()["status"], "PASS")
        if m.REPORT_R1.exists():
            corrected = json.loads(m.REPORT_R1.read_text())
            self.assertEqual(corrected["section_count"], 75)
            self.assertEqual(
                [row["section"] for row in corrected["sections"]], list(range(1, 76))
            )
            self.assertEqual(m.verify_r1()["status"], "PASS")
            notice = json.loads(m.CORRECTION_R1.read_text())
            self.assertEqual(notice["model_calls_added"], 0)
            section_42 = corrected["sections"][41]["data"]
            self.assertEqual(section_42["statically_provable"], 0)
        if m.REPORT_R2.exists():
            corrected = json.loads(m.REPORT_R2.read_text())
            self.assertEqual(corrected["section_count"], 75)
            self.assertEqual(m.verify_r2()["status"], "PASS")
            self.assertEqual(corrected["sections"][44]["data"]["workspace invention"], 3)
        if m.REPORT_R3.exists():
            corrected = json.loads(m.REPORT_R3.read_text())
            self.assertEqual(corrected["section_count"], 75)
            self.assertEqual(m.verify_r3()["status"], "PASS")
            parser = json.loads(m.REAL_PARSER.read_text())
            self.assertEqual(parser["calls"], 48)
            self.assertEqual(parser["available"], 48)
            self.assertEqual(parser["status"], "PASS" if parser["passed"] == 48 else "FAIL")
            self.assertEqual(parser["normal_searches"], 0)


if __name__ == "__main__":
    unittest.main()
