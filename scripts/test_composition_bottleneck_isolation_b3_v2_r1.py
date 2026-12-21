#!/usr/bin/env python3
"""Focused safety and canonical-hybrid methodology tests for B3 V2."""
from __future__ import annotations

import ast
import hashlib
import inspect
import json
import sys
from pathlib import Path
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_composition_bottleneck_isolation_b3_v2_r1 as mod


class DeterministicFakeEmbeddingProvider:
    def embed(self, texts: list[str]) -> np.ndarray:
        rows = []
        for text in texts:
            raw = hashlib.sha256(text.encode("utf-8")).digest()
            row = np.asarray([1.0 + raw[i] for i in range(16)], dtype=np.float32)
            row /= np.linalg.norm(row)
            rows.append(row)
        return np.vstack(rows)


class CompositionBottleneckIsolationV2R1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.public = mod.load_public_dev_cases()
        cls.packets, cls.knowledge = mod.build_base_packets(cls.public)
        cls.memory = mod.read_jsonl(mod.MEMORY_PATH)
        cls.definition, cls.audit, cls.mapping = mod.corrected_coverage(cls.public, cls.packets, cls.memory)

    def test_exact_frozen_identities_and_v1_immutability(self) -> None:
        inputs = mod.verify_inputs()
        self.assertEqual(inputs["git_head"], mod.EXPECTED["git_head"])
        self.assertEqual(mod.sha256_file(mod.V1_SCRIPT_PATH), mod.EXPECTED["v1_script"])
        self.assertEqual(mod.sha256_file(mod.V1_TEST_PATH), mod.EXPECTED["v1_test"])
        self.assertEqual(mod.sha256_file(mod.V1_MANIFEST_PATH), mod.EXPECTED["v1_manifest"])
        self.assertEqual(mod.V1_CORRECTION_STATUS, "PASS_WITH_LIMITATIONS_NONCANONICAL_BM25_ONLY")
        self.assertEqual(mod.sha256_file(mod.PRIOR_V2_ATTEMPT_MANIFEST_PATH), mod.EXPECTED["prior_v2_attempt_manifest"])
        self.assertEqual(mod.read_json(mod.PRIOR_V2_ATTEMPT_MANIFEST_PATH)["ornith_calls"], 0)

    def test_embedding_identity_is_frozen_established_component(self) -> None:
        manifest = mod.read_json(mod.WI_MANIFEST_PATH)
        identity = manifest["common_provenance"]["embedding_model"]
        self.assertEqual(mod.EMBED_MODEL, "nomic-embed-text:latest")
        self.assertEqual(identity["resolved_model"], mod.EMBED_MODEL)
        self.assertEqual(identity["digest"], mod.EMBED_DIGEST)
        self.assertEqual(identity["details"]["embedding_length"], mod.EMBED_DIMENSION)
        self.assertEqual(identity["details"]["parameter_size"], "137M")

    def test_v2_source_forbids_bm25_only_and_lossy_projection(self) -> None:
        source = mod.SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn("def lexical_retrieve", source)
        self.assertNotIn("def knowledge_entry_projection", source)
        self.assertNotIn("BM25Okapi(", source)
        self.assertIn("WriterKnowledgeRetriever", source)
        self.assertIn("OllamaEmbeddingProvider", source)
        self.assertIn("render_reference_data", source)
        self.assertIn("context_projection\": \"NONE_FULL_ORIGINAL_ENTRY_CONTENT", source)

    def test_hybrid_retriever_activates_vector_bm25_rrf_and_metadata(self) -> None:
        entries = mod.load_jsonl([mod.SKILL_PATH]) + mod.load_jsonl([mod.PATTERN_PATH]) + mod.load_jsonl([mod.WORKSPACE_PATH])
        retriever = mod.WriterKnowledgeRetriever(entries, DeterministicFakeEmbeddingProvider())
        query = self.packets[0]["retrieval_query"]
        workspace = next(row for row in entries if row["collection"] == "workspace" and row.get("compatible_scopes"))
        index, sourcetype = workspace["compatible_scopes"][0].split("|", 1)
        rows, meta = retriever.retrieve(
            query, collections={"workspace"}, top_k=5,
            scope={"indexes": [index], "sourcetypes": [sourcetype]}, required_tags=set(workspace.get("tags", [])),
        )
        self.assertEqual(meta["fusion_version"], "rrf_v1_k60_metadata_exact")
        self.assertEqual(len(rows), 5)
        for row in rows:
            self.assertIn("vector_rank", row)
            self.assertIn("vector_score", row)
            self.assertIn("lexical_rank", row)
            self.assertIn("lexical_score", row)
            self.assertIn("metadata_compatibility", row)
            self.assertIn("fused_score", row)
        self.assertTrue(any(row["metadata_compatibility"] > 0 for row in rows))

    def test_full_original_entry_content_is_rendered(self) -> None:
        entries = mod.load_jsonl([mod.SKILL_PATH]) + mod.load_jsonl([mod.PATTERN_PATH])
        retriever = mod.WriterKnowledgeRetriever(entries, DeterministicFakeEmbeddingProvider())
        rows, _ = retriever.retrieve(self.packets[0]["retrieval_query"], collections={"spl_skill"}, top_k=1)
        rendered, _ = mod.render_reference_data({"spl_skill_cards": rows}, max_chars=12_000)
        expected = next(row for row in entries if row["id"] == rows[0]["id"])
        actual = rendered["collections"]["spl_skill_cards"][0]["content"]
        self.assertEqual(actual, expected)
        self.assertEqual(mod.sha256_json(actual), mod.sha256_json(expected))

    def test_base_packets_and_queries_are_production_safe(self) -> None:
        self.assertEqual(len(self.packets), 48)
        for packet in self.packets:
            self.assertNotIn("retrieved_reference_data", packet["payload"])
            self.assertFalse(mod.contains_forbidden_payload_key(packet["payload"]))
            query = json.loads(packet["retrieval_query"])
            self.assertEqual(set(query), {
                "request", "analyst_requirement_contract", "approved_analytical_plan",
                "verified_field_bindings", "environment_scope", "required_outputs",
            })
            self.assertFalse(mod.contains_forbidden_payload_key(query))

    def test_embedding_audit_is_separate_from_ornith_calls(self) -> None:
        source = inspect.getsource(mod.prepare_hybrid_retrieval)
        self.assertIn('"ornith_writer_or_repair_calls": 0', source)
        self.assertIn('"classification": "ESTABLISHED_RETRIEVAL_EMBEDDING_NOT_WRITER_REPAIR"', source)
        self.assertIn('"transport_path": "/api/embed"', source)
        audit_source = inspect.getsource(mod.call_audit)
        self.assertIn('"embedding":', audit_source)
        self.assertIn('"embedding": 0', audit_source)

    def test_corrected_coverage_mapping_is_deterministic_and_non_gold(self) -> None:
        definition2, audit2, mapping2 = mod.corrected_coverage(self.public, self.packets, self.memory)
        self.assertEqual(mod.sha256_json(self.definition), mod.sha256_json(definition2))
        self.assertEqual(mod.sha256_json(self.audit), mod.sha256_json(audit2))
        self.assertEqual(mod.sha256_json(self.mapping), mod.sha256_json(mapping2))
        self.assertFalse(self.mapping["contains_gold_spl"])
        self.assertFalse(self.mapping["contains_expected_commands"])
        serialized = mod.canonical_bytes(self.mapping["rows"]).lower()
        for forbidden in (b"gold_spl", b"expected_answer_commands", b"reference_validation_query"):
            self.assertNotIn(forbidden, serialized)

    def test_preregistered_oracle_gate_is_unchanged(self) -> None:
        self.assertEqual(mod.ORACLE_APPLICATION_GATE["covered_subset_strict_acceptance_improvement_minimum"], 3)
        self.assertEqual(mod.ORACLE_APPLICATION_GATE["covered_subset_mean_bounded_advanced_score_improvement_minimum"], 5.0)
        self.assertEqual(mod.ORACLE_APPLICATION_GATE["unsupported_invention_increase_maximum"], 0)
        self.assertEqual(mod.ORACLE_APPLICATION_GATE["output_correctness_regression_maximum_cases"], 1)

    def test_path_guard_blocks_protected_and_confirmation_content(self) -> None:
        for token in mod.FORBIDDEN_PATH_TOKENS:
            with self.assertRaises(mod.IsolationIntegrityError):
                mod._assert_allowed_path(ROOT / token / "case.json")
        manifest = mod.read_json(mod.ADVANCED_MANIFEST_PATH)
        self.assertEqual(manifest["artifact_sha256"]["confirmation.jsonl"], mod.EXPECTED["advanced_confirmation"])
        source = mod.SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn('read_jsonl(ADVANCED_MANIFEST_PATH.parent / "confirmation.jsonl")', source)

    def test_no_training_reviewer_sketch_compiler_or_semantic_retry(self) -> None:
        source = mod.SCRIPT_PATH.read_text(encoding="utf-8").casefold()
        for forbidden in ("optimizer.step(", "trainer.train(", "peft", "best_of_n"):
            self.assertNotIn(forbidden, source)
        self.assertNotIn("compiler_output", source)
        self.assertIn('"semantic_retries": 0', source)

    def test_b3_remains_conditional_and_absent_before_gate(self) -> None:
        self.assertFalse(any("b3_structural" in path.name for path in mod.OUT_DIR.glob("*")))
        source = inspect.getsource(mod.run_experiment)
        self.assertIn('"code_implemented": False', source)
        self.assertIn('"metadata_or_index_created": False', source)

    def test_report_contract_has_exact_66_sections(self) -> None:
        tree = ast.parse(inspect.getsource(mod.build_report_sections))
        assignment = next(node for node in ast.walk(tree) if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "items" for t in node.targets))
        self.assertIsInstance(assignment.value, ast.List)
        self.assertEqual(len(assignment.value.elts), 66)

    def test_frozen_retrieval_artifact_if_present(self) -> None:
        if not mod.RETRIEVAL_FREEZE_PATH.exists():
            self.skipTest("hybrid retrieval not frozen yet")
        freeze = mod.read_json(mod.RETRIEVAL_FREEZE_PATH)
        summary = freeze["retrieval_summary"]
        self.assertTrue(summary["faiss_vector_active"])
        self.assertTrue(summary["bm25_active"])
        self.assertTrue(summary["rrf_active"])
        self.assertTrue(summary["metadata_compatibility_active"])
        self.assertTrue(summary["all_full_original_entry_contents"])
        self.assertFalse(summary["lossy_projection_used"])
        self.assertEqual(freeze["embedding_call_audit"]["requests"], 2)
        self.assertEqual(freeze["embedding_call_audit"]["texts"], 141)
        self.assertEqual(len(freeze["packet_hashes"]), 48)


if __name__ == "__main__":
    unittest.main(verbosity=2)
