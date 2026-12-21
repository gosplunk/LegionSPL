from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import unittest

import run_bounded_candidate_diversity_v1 as d

class CandidateDiversityV1Tests(unittest.TestCase):
    def test_model_call_surface_has_no_forbidden_components(self):
        tree=ast.parse(d.SCRIPT.read_text())
        names={n.name.lower() for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))}
        for token in ("selector","repair","reviewer","planner","best_of_n"):
            self.assertFalse(any(token in name for name in names),token)
        self.assertNotIn("spl_program_sketch",d.SCRIPT.read_text().lower())

    def test_frozen_source_hashes(self):
        self.assertEqual(d.verify_sources(),{k:d.EXPECTED[k] for k in d.SOURCE_PATHS})
        self.assertEqual(d.EXPECTED["writer_prompt"],"4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1")

    def test_preregistered_sampling(self):
        if not d.PREREG.exists(): self.skipTest("not preregistered")
        cfg=d.read_json(d.CONFIG);pre=d.read_json(d.PREREG)
        self.assertEqual(cfg["candidate_order"],[0,1,2,3])
        self.assertEqual([cfg["sampled_candidates"][str(i)]["seed"] for i in (1,2,3)],[1701,1702,1703])
        self.assertTrue(all(cfg["sampled_candidates"][str(i)]["temperature"]==.2 for i in (1,2,3)))
        self.assertEqual(pre["call_budget"]["new_total"],144)
        self.assertTrue(pre["freeze_before_gold_scoring"])

    def test_candidate0_referenced_not_regenerated(self):
        if not d.PREREG.exists(): self.skipTest("not preregistered")
        self.assertFalse((d.OUT/"candidate_0.json").exists())
        self.assertEqual(d.sha_file(d.CANDIDATE0),d.EXPECTED["candidate0"])
        self.assertEqual(d.read_json(d.CONFIG)["candidate0"]["new_model_calls"],0)

    def test_candidates_exact_calls_and_input_identity(self):
        if not d.FREEZE.exists(): self.skipTest("generation incomplete")
        pre=d.rows_by_case(d.read_json(d.PREREG)["candidate0_identity_rows"])
        for i in (1,2,3):
            row=d.read_json(d.CANDIDATES[i])
            self.assertEqual(len(row["rows"]),48);self.assertEqual(len(row["calls"]),48)
            self.assertFalse(row["evaluation_gold_loaded"]);self.assertEqual(row["repairs"],0)
            self.assertFalse(row["reviewers"]);self.assertFalse(row["selector"])
            self.assertEqual({x["call"]["serving_profile"]["seed"] for x in row["rows"]},{d.SEEDS[i]})
            self.assertEqual({x["call"]["serving_profile"]["temperature"] for x in row["rows"]},{.2})
            for x in row["rows"]:
                self.assertEqual(x["call"]["user_payload_sha256"],pre[x["case_id"]]["user_payload_sha256"])
                self.assertEqual(x["input_identity"],"MATCHES_CANDIDATE_0")

    def test_freeze_precedes_evaluation(self):
        if not d.FREEZE.exists(): self.skipTest("generation incomplete")
        freeze=d.read_json(d.FREEZE)
        self.assertEqual(freeze["status"],"ALL_FOUR_CANDIDATES_FROZEN_BEFORE_SCORING")
        self.assertFalse(freeze["evaluation_gold_loaded"]);self.assertFalse(freeze["success_analysis_performed"])
        self.assertEqual(freeze["new_model_calls"],144)

    def test_protected_and_confirmation_zero(self):
        if not d.PREFLIGHT.exists(): self.skipTest("not preregistered")
        self.assertEqual(d.read_json(d.PREFLIGHT)["protected_content_reads"],0)
        self.assertEqual(d.read_json(d.PREFLIGHT)["confirmation_content_reads"],0)
        if d.POSTFLIGHT.exists():
            post=d.read_json(d.POSTFLIGHT);self.assertEqual(post["protected_content_reads"],0);self.assertEqual(post["confirmation_content_reads"],0)

    def test_analysis_call_and_parser_audits(self):
        if not d.CALL_AUDIT.exists(): self.skipTest("analysis incomplete")
        audit=d.read_json(d.CALL_AUDIT)
        self.assertEqual(audit["new_total"],144);self.assertEqual(audit["candidate0_new_calls"],0)
        self.assertEqual(audit["repairs"],0);self.assertEqual(audit["reviewers"],0);self.assertEqual(audit["selectors"],0)
        parser=d.read_json(d.PARSER_AUDIT);self.assertEqual(parser["real_parse_only_calls"],192);self.assertEqual(parser["normal_searches"],0)

    def test_exact_report_and_manifest_chain(self):
        if not d.REPORT.exists(): self.skipTest("not finalized")
        report=d.read_json(d.REPORT);self.assertEqual(report["section_count"],68)
        self.assertEqual([r["section"] for r in report["sections"]],list(range(1,69)))
        result=d.verify();self.assertEqual(result["status"],"PASS",result)
        digest=d.read_json(d.REPORT_DIGEST)
        self.assertEqual(digest["report_sha256"],d.sha_file(d.REPORT));self.assertEqual(digest["manifest_sha256"],d.sha_file(d.MANIFEST))

if __name__=="__main__": unittest.main()
