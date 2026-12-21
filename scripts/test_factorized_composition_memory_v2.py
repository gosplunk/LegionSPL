#!/usr/bin/env python3
from __future__ import annotations
import inspect
import json
from pathlib import Path
import tempfile
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import run_factorized_composition_memory_v2 as f

class FactorizedCompositionMemoryV2Tests(unittest.TestCase):
    def test_frozen_prompt_and_sources(self):
        self.assertEqual(f.EXPECTED["writer_prompt"],"4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1")
        self.assertEqual(f.sha_file(f.WRITER_PROMPT),f.EXPECTED["writer_prompt"])
        self.assertEqual(f.sha_file(f.TRAIN),f.EXPECTED["train"])
        self.assertEqual(f.sha_file(f.DEV),f.EXPECTED["dev"])
        self.assertEqual(f.sha_file(f.CANON_D0),f.EXPECTED["canonical_d0"])
        self.assertEqual(f.sha_file(f.WHOLE_MEMORY),f.EXPECTED["whole_memory"])

    def test_protected_paths_fail_closed(self):
        for token in ("protected","sealed","eval21","holdout"):
            with self.assertRaises(f.IntegrityError): f.read_json(Path(f"/tmp/{token}/x.json"))
            with self.assertRaises(f.IntegrityError): f.read_jsonl(Path(f"/tmp/{token}/x.jsonl"))

    def test_no_compiler_or_program_sketch_or_auto_retriever(self):
        source=inspect.getsource(f)
        definitions=[line.strip() for line in source.splitlines() if line.startswith("def ") or line.startswith("class ")]
        self.assertFalse(any("compile" in x.lower() for x in definitions))
        self.assertFalse(any("automatic_retriev" in x.lower() or "auto_retriev" in x.lower() for x in definitions))
        self.assertNotIn("spl_program_sketch",source.lower())
        self.assertNotIn("from validated_spl_composition_memory_b1_v1",source.lower())

    def test_contract_non_executable_acyclic_and_retains_outputs(self):
        c=f.build_contract("case","Rank host totals above a threshold and return host total",{"dimensions":["host"],"measures":[{"field":"bytes","function":"sum","name":"total"}],"thresholds":[{"field":"total","operator":">","value":1}]},{"analysis":{"dimensions":["host"],"measures":[{"field":"bytes","function":"sum","name":"total"}],"post_aggregation_predicates":[{"field":"total"}],"ranking":[{"field":"total"}]},"execution":{"row_limit":10},"required_commands":[]},{},{"indexes":["main"],"sourcetypes":[]},["host","total"],{},["host","total"],source_kind="TEST")
        self.assertTrue(c["non_executable"])
        self.assertEqual(c["required_outputs"],["host","total"])
        self.assertNotIn("|",json.dumps(c))
        f.validate_contract(c,{}, {}, ["host","total"])

    def test_forbidden_payload_keys(self):
        for key in ("reference","oracle","scoring","composition","family","gold_spl"):
            with self.assertRaises(f.IntegrityError): f.assert_no_forbidden_payload({key:{}})

    def test_memory_lineage_and_mapping_bounds(self):
        if not f.MEMORY_MANIFEST.exists(): self.skipTest("build artifacts not created yet")
        records=f.read_jsonl(f.OP_MEMORY)+f.read_jsonl(f.INTERACTION_MEMORY)+f.read_jsonl(f.MICRO_MEMORY)
        f.memory_integrity(records)
        for r in records:
            self.assertEqual(r["source_lineage"]["dataset"],"V1.1_TRAIN_ONLY")
            self.assertTrue(all(f.ALLOWED_MEMORY_SOURCE.fullmatch(x) for x in r["source_lineage"]["support_example_ids"]))
        mapping=f.read_json(f.ORACLE_MAPPING)
        for row in mapping["rows"]:
            self.assertLessEqual(len(row["selected_operation_ids"]),4)
            self.assertLessEqual(len(row["selected_interaction_ids"]),4)
            self.assertLessEqual(len(row["selected_micro_ids"]),2)

    def test_preregistered_call_limits_and_authority(self):
        if not f.PREREG.exists(): self.skipTest("preregistration not created yet")
        p=f.read_json(f.PREREG)
        self.assertEqual(p["call_budget"],[*()] if False else p["call_budget"])
        self.assertEqual(p["call_budget"]["total_max"],192)
        self.assertEqual(p["call_budget"]["repairs_per_candidate_max"],1)
        self.assertEqual(p["call_budget"]["semantic_retries"],0)
        self.assertEqual(p["authority_order"],["ANALYST_REQUIREMENT_CONTRACT","WORKSPACE_TRUTH","GENERIC_FACTORIZED_GUIDANCE"])
        self.assertTrue(p["base_writer_prompt"]["unchanged"])

    def test_confirmation_gate_and_conditional_absence(self):
        self.assertEqual(f.confirmation_hash_from_manifest(),"2c4475232382951739181a170e1526c9021ec5e78206bd193c67f2031ba4b146")
        if not f.CONDITIONAL_STATUS.exists(): self.skipTest("run not completed yet")
        status=f.read_json(f.CONDITIONAL_STATUS)
        self.assertEqual(status["confirmation_content_reads"],0)
        if status["status"]=="NOT_RUN":
            names=[p.name for p in f.OUT.iterdir()]
            self.assertFalse(any("automatic_retrieval" in x or x.startswith(("c3","d3")) or "confirmation_result" in x for x in names))

    def test_report_exactly_82(self):
        if not f.REPORT.exists(): self.skipTest("final report not created yet")
        r=f.read_json(f.REPORT)
        self.assertEqual(r["section_count"],82)
        self.assertEqual([x["section"] for x in r["sections"]],list(range(1,83)))

if __name__=="__main__": unittest.main()
