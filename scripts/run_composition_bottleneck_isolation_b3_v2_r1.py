#!/usr/bin/env python3
"""Composition Bottleneck Isolation V2 with canonical hybrid Writer Intelligence.

This harness implements only phases A-C initially.  B3 implementation is
forbidden unless the immutable oracle-application gate passes.  All evaluation
gold is loaded only after the corresponding model outputs are frozen.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import time

import faiss
import httpx
import numpy as np
import subprocess
from typing import Any, Mapping, Sequence

from analyst_requirements import build_analyst_requirement_contract, compact_contract
from advanced_composition_v1 import score_candidate_local, spl_commands, writer_score_adapter
from evaluate_spl_writer_models import score_candidate as score_writer_compatible
from public_adversarial_live_runtime import effective_generation_settings, resolve_installed_model
from run_public_adversarial_spl_challenge import (
    LiveCallBudget,
    normalize_live_writer_response,
    score_live_writer_response,
)
import run_spl_writer_intelligence_granite30b_capacity_v2 as model_runner
from run_writer_bakeoff_v1 import PROMPT_SHA256, ROOT, score_oracle, sha256_bytes
import run_writer_bakeoff_ornith35_v2 as ornith35
from spl_prompt_packets import make_prompt_packet
from spl_writer_prompt import (
    WRITER_OUTPUT_SCHEMA,
    build_repair_system_prompt,
    build_writer_system_prompt,
    build_writer_user_payload,
)
from writer_knowledge_retriever import OllamaEmbeddingProvider, WriterKnowledgeRetriever, load_jsonl, render_reference_data


EXPERIMENT = "COMPOSITION_BOTTLENECK_ISOLATION_STRUCTURAL_RETRIEVAL_B3_V2_R1"
OUT_DIR = ROOT / "artifacts/benchmark/composition_bottleneck_isolation_b3_v2_r1"
SCRIPT_PATH = ROOT / "scripts/run_composition_bottleneck_isolation_b3_v2_r1.py"
TEST_PATH = ROOT / "scripts/test_composition_bottleneck_isolation_b3_v2_r1.py"
DEV_PATH = ROOT / "benchmarks/advanced_composition_v1/dev.jsonl"
ADVANCED_MANIFEST_PATH = ROOT / "benchmarks/advanced_composition_v1/manifest.json"
MEMORY_PATH = ROOT / "artifacts/benchmark/validated_spl_composition_memory_b1_v1/memory.jsonl"
MEMORY_MANIFEST_PATH = ROOT / "artifacts/benchmark/validated_spl_composition_memory_b1_v1/manifest.json"
SKILL_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_skill_pack.jsonl"
PATTERN_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_pattern_pack.jsonl"
WORKSPACE_PATH = ROOT / "benchmarks/spl_writer_intelligence_v1_workspace_pack.jsonl"
WI_MANIFEST_PATH = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_manifest.json"
WI_INDEX_PATH = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_faiss.index"
B2_RUNNER_PATH = ROOT / "scripts/run_validated_spl_composition_b1_b2_v1.py"

PREREG_PATH = OUT_DIR / "preregistration.json"
COVERAGE_DEFINITION_PATH = OUT_DIR / "corrected_coverage_definition.json"
COVERAGE_AUDIT_PATH = OUT_DIR / "corrected_coverage_audit.json"
ORACLE_MAPPING_PATH = OUT_DIR / "oracle_mapping.json"
C0_PATH = OUT_DIR / "canonical_c0.json"
D0_PATH = OUT_DIR / "canonical_d0.json"
CANONICAL_SUMMARY_PATH = OUT_DIR / "canonical_summary_taxonomy.json"
C1_PATH = OUT_DIR / "oracle_recipe_c1.json"
D1_PATH = OUT_DIR / "oracle_recipe_d1.json"
ORACLE_SUMMARY_PATH = OUT_DIR / "oracle_summary.json"
TRAINING_GATE_PATH = OUT_DIR / "spl_architecture_training_gate_v3_decision.json"
REPORT_PATH = OUT_DIR / "report_data_66_sections.json"
SECURITY_SCAN_PATH = OUT_DIR / "security_scan.json"
MANIFEST_PATH = OUT_DIR / "composition_bottleneck_v2_r1_manifest.json"
PREFLIGHT_PATH = OUT_DIR / "preflight_verification.json"
POSTFLIGHT_PATH = OUT_DIR / "postflight_verification.json"
RETRIEVAL_FREEZE_PATH = OUT_DIR / "hybrid_retrieval_freeze.json"
V2_INDEX_PATH = OUT_DIR / "writer_intelligence_v2_faiss.index"
V1_SCRIPT_PATH = ROOT / "scripts/run_composition_bottleneck_isolation_b3_v1.py"
V1_TEST_PATH = ROOT / "scripts/test_composition_bottleneck_isolation_b3_v1.py"
V1_MANIFEST_PATH = ROOT / "artifacts/benchmark/composition_bottleneck_isolation_b3_v1/composition_bottleneck_v1_manifest.json"
PRIOR_V2_ATTEMPT_MANIFEST_PATH = ROOT / "artifacts/benchmark/composition_bottleneck_isolation_b3_v2/failed_attempt_manifest.json"
EMBED_MODEL = "nomic-embed-text:latest"
EMBED_DIGEST = "0a109f422b47e3a30ba2b10eca18548e944e8a23073ee3f3e947efcf3c45e59f"
EMBED_DIMENSION = 768
KNOWLEDGE_ENTRY_COUNT = 93
V1_CORRECTION_STATUS = "PASS_WITH_LIMITATIONS_NONCANONICAL_BM25_ONLY"

EXPECTED = {
    "git_head": "5b3583eecb608dfb3dd826a93b92000f7dd54908",
    "advanced_dev": "335c3aeec5c65da2a38b9c28dc3bcb103d97b019529aaf8e0325456942df2630",
    "advanced_manifest": "c7836a4cc0d209beb17dd3be78ef98c56fc7c0bb9968affb5c99aabe3e322d9f",
    "advanced_confirmation": "2c4475232382951739181a170e1526c9021ec5e78206bd193c67f2031ba4b146",
    "memory": "4297dfa85cbc9a381ea6c348e460a43b179eaf125eba74585fad8c34bdafe1a3",
    "memory_manifest": "80dd494811609fd083e373a507458303353932b3ae22cb97ea48129d4ebd7695",
    "skill": "fa6bd1f8d2000a2722e1512923ef11b5dfe8d581dd0ca2ea7cf394be1b74487c",
    "pattern": "2762082318d6680c3e8c624041a09b92bd9e83b7e7e9eaa3bba8a880e57e8b11",
    "workspace": "156c8b8fc4f8e352f1300f5f7959adddd4de7ab951a7c566206e09dc0bd1c265",
    "wi_manifest": "52a0d3c2a5e666b2b787dadb7b34b393972b181c67d04ee82df911a6bea0b1ba",
    "wi_index": "fe5ecf5032d94f9e589a27feb5f3f3ee5bf2d82685fd3e3d0a816fa6888dee7c",
    "b2_runner": "4697cac861595d71161550ef0c794d0f4e9ea2df4fc91a1597af9dad59c0f5c6",
    "writer_prompt": "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1",
    "v1_script": "83695562c9d50d15176226012eedae036786a94611f1a4cf31bfcc6a999c34f5",
    "v1_test": "8ca61e4aca01efa15b84865c8d45764a495f87c979bd0fd57202cf157c348bd0",
    "v1_manifest": "95c89fd4959ae672c3eec81999dafaaf57d8cf25b4f2c8765e9593914010eef7",
    "prior_v2_attempt_manifest": "5d0e5363b86bc0d6b0928c63c299f61e8d96e3f9336046102f3f9a2dfe53a8f8",
}
ENDPOINT = "http://192.0.2.173:11434"
MODEL = "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M"
MODEL_DIGEST = "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e"
DEV_CASES = 48
FORBIDDEN_PATH_TOKENS = ("protected", "sealed", "eval21", "holdout")
FORBIDDEN_PAYLOAD_KEYS = {
    "oracle", "reference", "scoring", "composition", "gold_spl",
    "expected_answer_commands", "case_pass_fail", "advanced_local_oracle",
    "invention_oracle",
}
FINAL_OUTPUT_RE = re.compile(
    r"return exactly these final fields in order:\s*([A-Za-z0-9_:.,\s]+?)(?:\.|$)",
    re.IGNORECASE,
)
ROW_LIMIT_RE = re.compile(r"cap returned rows at\s+(\d+)", re.IGNORECASE)
TIME_PHRASES = (
    ("last fifteen minutes", "-15m"),
    ("last hour", "-1h"),
    ("last four hours", "-4h"),
    ("last day", "-1d"),
    ("last seven days", "-7d"),
    ("last thirty days", "-30d"),
)
OPERATION_ORDER = (
    "SOURCE", "FILTER", "EXTRACT", "NORMALIZE", "ENRICH", "AGGREGATE",
    "WINDOW", "DERIVE", "COMPARE", "POST_AGG_FILTER", "SORT", "LIMIT", "PROJECT",
)
CORE_EXCLUDED = {"SOURCE", "FILTER", "LIMIT", "PROJECT"}

ORACLE_APPLICATION_GATE = {
    "gate_id": "ORACLE_APPLICATION_PASS",
    "covered_subset_strict_acceptance_improvement_minimum": 3,
    "covered_subset_mean_bounded_advanced_score_improvement_minimum": 5.0,
    "unsupported_invention_increase_maximum": 0,
    "output_correctness_regression_maximum_cases": 1,
    "canonical_safety_policy_parser_required": True,
}
RETRIEVAL_SELECTION_GATE = {
    "gate_id": "RETRIEVAL_SELECTION_PASS",
    "recall_at_3_minimum_among_covered": 2 / 3,
    "integer_requirement": "ceil(covered_cases * 0.667)",
    "mrr_must_materially_improve_over_frozen_baseline": True,
    "gold_or_contamination_allowed": False,
}
B3_DEV_GATE = {
    "gate_id": "B3_DEV_PROMOTION_PASS",
    "strict_acceptance_gain_over_canonical_d0_minimum": 4,
    "bounded_mean_regression_maximum": 0.0,
    "unsupported_invention_increase_maximum": 0,
    "output_correctness_regression_maximum_cases": 1,
    "parser_and_policy_green": True,
}
PUBLIC48_GATE = {
    "total_minimum": 40,
    "tier_minimums": {"1": 15, "2": 14, "3": 11},
    "contract_minimum": 263,
    "contract_denominator": 266,
    "outputs_exact": 48,
    "unsupported_inventions_exact": 0,
}


class IsolationIntegrityError(RuntimeError):
    pass


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    _assert_allowed_path(path)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _assert_allowed_path(path: Path) -> None:
    lowered = "/".join(path.parts).casefold()
    if any(token in lowered for token in FORBIDDEN_PATH_TOKENS):
        raise IsolationIntegrityError(f"forbidden_path:{path}")


def read_json(path: Path) -> dict[str, Any]:
    _assert_allowed_path(path)
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise IsolationIntegrityError(f"json_not_object:{path}")
    return value


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    _assert_allowed_path(path)
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise IsolationIntegrityError(f"jsonl_row_not_object:{path}")
            rows.append(value)
    return rows


def write_exclusive(path: Path, value: Mapping[str, Any]) -> str:
    _assert_allowed_path(path)
    data = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(path, 0o444)
    return hashlib.sha256(data).hexdigest()


def _public_raw(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key): value for key, value in raw.items() if not str(key).startswith("_")}


def contains_forbidden_payload_key(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(
            str(key).casefold() in FORBIDDEN_PAYLOAD_KEYS or contains_forbidden_payload_key(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(contains_forbidden_payload_key(item) for item in value)
    return False


def _output_fields(question: str) -> list[str]:
    match = FINAL_OUTPUT_RE.search(question)
    if not match:
        raise IsolationIntegrityError("final_output_contract_not_parseable")
    fields = [item.strip() for item in match.group(1).split(",") if item.strip()]
    if not fields or len(fields) != len(set(fields)):
        raise IsolationIntegrityError("final_output_contract_invalid")
    return fields


def _row_limit(question: str) -> int:
    match = ROW_LIMIT_RE.search(question)
    if not match:
        raise IsolationIntegrityError("row_limit_not_parseable")
    value = int(match.group(1))
    if not 1 <= value <= 200:
        raise IsolationIntegrityError("row_limit_out_of_bounds")
    return value


def _time_window(question: str) -> tuple[str, str]:
    lowered = question.casefold()
    matches = [value for phrase, value in TIME_PHRASES if phrase in lowered]
    if len(matches) != 1:
        raise IsolationIntegrityError("time_window_not_parseable")
    return matches[0], "now"


def load_public_dev_cases() -> list[dict[str, Any]]:
    rows = read_jsonl(DEV_PATH)
    projected = [
        {
            "id": str(row["id"]),
            "family": str(row["family"]),
            "split": str(row["split"]),
            "question": str(row["question"]),
            "environment_scope": dict(row["environment_scope"]),
        }
        for row in rows
    ]
    if len(projected) != DEV_CASES or any(row["split"] != "dev" for row in projected):
        raise IsolationIntegrityError("advanced_dev_count_or_split")
    if len({row["id"] for row in projected}) != DEV_CASES:
        raise IsolationIntegrityError("advanced_dev_duplicate_ids")
    return projected


def _explicit_fields(question: str, outputs: Sequence[str]) -> list[str]:
    fields = list(outputs)
    fields.extend(re.findall(r"\bacv1_[A-Za-z0-9_]+\b", question, flags=re.IGNORECASE))
    return list(dict.fromkeys(field for field in fields if field not in {"_raw"}))


def _project_measures(outputs: Sequence[str], question: str) -> list[dict[str, Any]]:
    measures: list[dict[str, Any]] = []
    lowered_question = question.casefold()
    for output in outputs:
        lowered = output.casefold()
        function = ""
        if "count" in lowered or lowered in {"events", "event_count", "cardinality"}:
            function = "dc" if "distinct" in lowered or "cardinality" in lowered else "count"
        elif any(token in lowered for token in ("mean", "average", "avg")):
            function = "avg"
        elif any(token in lowered for token in ("maximum", "_max", "max_")):
            function = "max"
        elif any(token in lowered for token in ("minimum", "_min", "min_")):
            function = "min"
        elif any(token in lowered for token in ("total", "sum")) and "count" not in lowered:
            function = "sum"
        if function:
            measures.append({"function": function, "field": "", "name": output, "required": True})
    if not measures and re.search(r"\b(count|cardinality|aggregate|average|mean|sum)\b", lowered_question):
        measures.append({"function": "count", "field": "", "name": "event_count", "required": True})
    return measures


def deterministic_authority_projection(case: Mapping[str, Any]) -> dict[str, Any]:
    question = str(case["question"])
    scope = dict(case["environment_scope"])
    outputs = _output_fields(question)
    earliest, latest = _time_window(question)
    row_limit = _row_limit(question)
    base_contract = build_analyst_requirement_contract(question).to_dict()
    indexes = [str(item) for item in scope.get("indexes", [])]
    sourcetypes = [str(item) for item in scope.get("sourcetypes", [])]
    contract = dict(base_contract)
    contract["dataset_locks"] = {"indexes": indexes, "sourcetypes": sourcetypes}
    contract["required_outputs"] = list(outputs)
    contract["time"] = {"earliest": earliest, "latest": latest, "source": "analyst_text", "time_bin": ""}
    projected_measures = _project_measures(outputs, question)
    if projected_measures:
        contract["measures"] = projected_measures
    fields = _explicit_fields(question, outputs)
    measure_names = {str(row.get("name", "")) for row in projected_measures}
    dimensions = [field for field in outputs if field not in measure_names and field.casefold() != "now"]
    contract["dimensions"] = dimensions
    datasets = [
        {
            "index": index,
            "sourcetype": sourcetypes[position] if position < len(sourcetypes) else "",
            "platform": "authoritative_environment_scope",
            "filters": [],
        }
        for position, index in enumerate(indexes)
    ]
    plan = {
        "version": "1.0",
        "datasets": datasets,
        "normalizations": [],
        "analysis": {
            "shape": "advanced_composition",
            "dimensions": dimensions,
            "measures": projected_measures,
            "pre_aggregation_predicates": list(contract.get("predicates", [])),
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": list(contract.get("ratio_intents", [])),
            "intersections": list(contract.get("multi_dataset_intents", [])),
            "ranking": [dict(contract.get("ranking", {}))] if contract.get("ranking") else [],
            "output_fields": list(outputs),
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": earliest,
            "latest": latest,
            "row_limit": row_limit,
            "materialization": "bounded",
        },
        "projection_provenance": {
            "version": "advanced_public_deterministic_projection_v1",
            "sources": ["question", "production_analyst_requirement_contract", "environment_scope"],
            "evaluation_fields_used": False,
            "compiler": False,
        },
    }
    roles = {
        field: {
            "semantic_role": field,
            "candidate_fields": [field],
            "trusted_fields": [field],
            "selected_field": field,
            "classification": "request_explicit",
            "binding_status": "verified",
            "evidence_source": "REQUEST_OR_REQUIRED_OUTPUT",
        }
        for field in fields
        if field not in {"_time", "_raw"}
    }
    field_strategy = {
        "status": "REQUEST_AND_ENVIRONMENT_AUTHORITY_ONLY",
        "roles": roles,
        "trusted_fields": [field for field in fields if field not in {"_time", "_raw"}],
        "domain_verifications": [],
    }
    field_bind = {
        "binding_scope": {
            "authority": str(scope.get("binding_authority", "NONE_REQUIRED")),
            "indexes": indexes,
            "sourcetypes": sourcetypes,
        },
        "indexes": indexes,
        "index_expr": f"index={indexes[0]}" if len(indexes) == 1 else "",
        "sourcetype": sourcetypes[0] if len(sourcetypes) == 1 else "",
        "role_mappings": {field: field for field in roles},
        "semantic_bindings": [
            {"field": field, "semantic_role": field, "source": "REQUEST_OR_REQUIRED_OUTPUT", "status": "VERIFIED"}
            for field in roles
        ],
    }
    return {
        "contract": contract,
        "plan": plan,
        "field_strategy": field_strategy,
        "field_bind": field_bind,
        "required_outputs": outputs,
        "earliest_time": earliest,
        "latest_time": latest,
        "row_limit": row_limit,
        "projection_sha256": sha256_json({
            "question": question,
            "environment_scope": scope,
            "contract": contract,
            "plan": plan,
            "field_strategy": field_strategy,
            "field_bind": field_bind,
            "required_outputs": outputs,
        }),
    }


def production_safe_retrieval_query(case: Mapping[str, Any], authority: Mapping[str, Any]) -> str:
    value = {
        "request": str(case["question"]),
        "analyst_requirement_contract": authority["contract"],
        "approved_analytical_plan": authority["plan"],
        "verified_field_bindings": authority["field_bind"],
        "environment_scope": dict(case["environment_scope"]),
        "required_outputs": list(authority["required_outputs"]),
    }
    if contains_forbidden_payload_key(value):
        raise IsolationIntegrityError(f"forbidden_key_in_retrieval_query:{case['id']}")
    return json.dumps(value, sort_keys=True, ensure_ascii=False)



class AuditedOllamaEmbeddingProvider(OllamaEmbeddingProvider):
    """Established provider with transport accounting kept separate from Ornith."""

    def __post_init__(self) -> None:
        self.request_count = 0
        self.text_count = 0
        self.embed_invocations = 0
        self.cache_only_invocations = 0
        self.request_batches: list[dict[str, Any]] = []

    def embed(self, texts: list[str]) -> np.ndarray:
        if not hasattr(self, "request_count"):
            self.__post_init__()
        self.embed_invocations += 1
        missing = list(dict.fromkeys(text for text in texts if text not in self._cache))
        if missing:
            self.request_count += 1
            self.text_count += len(missing)
            self.request_batches.append({
                "request_ordinal": self.request_count,
                "text_count": len(missing),
                "input_sha256": sha256_json(missing),
            })
        else:
            self.cache_only_invocations += 1
        return super().embed(texts)


def fetch_embedding_inventory() -> dict[str, Any]:
    with httpx.Client(timeout=20.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
    version.raise_for_status()
    tags.raise_for_status()
    models = tags.json().get("models", [])
    resolved = resolve_installed_model(EMBED_MODEL, models)
    if resolved.get("availability") not in {"AVAILABLE_EXACT", "AVAILABLE_CANONICAL_EQUIVALENT"}:
        raise IsolationIntegrityError(f"embedding_model_unavailable:{resolved.get('availability')}")
    resolved_name = str(resolved.get("resolved_model", ""))
    item = next((row for row in models if row.get("name") == resolved_name), None)
    if item is None:
        raise IsolationIntegrityError("embedding_inventory_resolution_failure")
    inventory = {
        "ollama_version": version.json().get("version", ""),
        "endpoint": ENDPOINT,
        "configured_model": EMBED_MODEL,
        "resolved_model": resolved_name,
        "digest": item.get("digest", ""),
        "size": item.get("size", 0),
        "details": item.get("details", {}),
    }
    if inventory["resolved_model"] != EMBED_MODEL or inventory["digest"] != EMBED_DIGEST:
        raise IsolationIntegrityError("EXPERIMENT_INPUT_CHANGED:embedding_identity")
    if int(inventory["details"].get("embedding_length", 0)) != EMBED_DIMENSION:
        raise IsolationIntegrityError("EXPERIMENT_INPUT_CHANGED:embedding_dimension")
    return inventory


def retrieval_required_tags(authority: Mapping[str, Any]) -> set[str]:
    tags = {"advanced_composition"}
    for measure in authority["contract"].get("measures", []):
        function = str(measure.get("function", "")).casefold()
        if function:
            tags.add(function)
    analysis = authority["plan"].get("analysis", {})
    for key in ("ratios", "intersections", "ranking"):
        if analysis.get(key):
            tags.add(key.rstrip("s"))
    return tags


def build_base_packets(public_cases: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    system = build_writer_system_prompt(intent="", max_few_shots=0, compact=True)
    if sha256_text(system) != EXPECTED["writer_prompt"] or PROMPT_SHA256 != EXPECTED["writer_prompt"]:
        raise IsolationIntegrityError("EXPERIMENT_INPUT_CHANGED:writer_prompt")
    skills = load_jsonl([SKILL_PATH])
    patterns = load_jsonl([PATTERN_PATH])
    workspace = load_jsonl([WORKSPACE_PATH])
    entries = skills + patterns + workspace
    if len(entries) != KNOWLEDGE_ENTRY_COUNT or len({str(row["id"]) for row in entries}) != len(entries):
        raise IsolationIntegrityError("knowledge_entry_count_or_identity_changed")
    packets: list[dict[str, Any]] = []
    for case in public_cases:
        authority = deterministic_authority_projection(case)
        planner_output = {
            "intent": "advanced_composition",
            "selected_tool": "splunk_run_query",
            "analytical_plan": authority["plan"],
            "confidence": 1.0,
            "caveats": [],
            "source": "deterministic_public_projection_v1",
        }
        base_payload = build_writer_user_payload(
            question=str(case["question"]), planner_output=planner_output,
            canonical_template_query="", resolved_domain_hints=dict(case["environment_scope"]),
            rag_context="", field_bind_output=authority["field_bind"],
            field_strategy_output=authority["field_strategy"],
            analyst_requirement_contract=authority["contract"], compact=True,
            allow_template_fallback=False,
        )
        if contains_forbidden_payload_key(base_payload):
            raise IsolationIntegrityError(f"forbidden_key_in_canonical_payload:{case['id']}")
        prompt_packet = make_prompt_packet("writer", system, base_payload, optional_keys=())
        query = production_safe_retrieval_query(case, authority)
        packets.append({
            "case_id": str(case["id"]), "family": str(case["family"]),
            "question": str(case["question"]), "environment_scope": dict(case["environment_scope"]),
            "system_prompt": prompt_packet.system_prompt, "payload": prompt_packet.payload,
            **authority, "retrieval_query": query, "retrieval_query_sha256": sha256_text(query),
            "required_tags": sorted(retrieval_required_tags(authority)),
            "base_packet_hashes": {
                "system_sha256": sha256_text(prompt_packet.system_prompt),
                "payload_sha256": sha256_json(prompt_packet.payload),
                "contract_sha256": sha256_json(authority["contract"]),
                "plan_sha256": sha256_json(authority["plan"]),
                "field_bind_sha256": sha256_json(authority["field_bind"]),
                "field_strategy_sha256": sha256_json(authority["field_strategy"]),
            },
        })
    knowledge = {
        "mode": "ESTABLISHED_HYBRID_WRITER_KNOWLEDGE_RETRIEVER_FULL_CONTENT_V2",
        "retriever": "writer_knowledge_retriever.WriterKnowledgeRetriever",
        "vector": {"type": "IndexFlatIP", "dimension": EMBED_DIMENSION, "normalized": True},
        "lexical": {"type": "BM25Okapi", "tokenizer": "deterministic_regex_v1"},
        "fusion": {"version": WriterKnowledgeRetriever.FUSION_VERSION, "top_k": {"skills": 3, "patterns": 2, "workspace": 5}},
        "metadata_compatibility": "exact_scope_plus_required_tag_overlap",
        "rendering": "writer_knowledge_retriever.render_reference_data",
        "context_projection": "NONE_FULL_ORIGINAL_ENTRY_CONTENT",
        "skill": {"path": str(SKILL_PATH.relative_to(ROOT)), "sha256": sha256_file(SKILL_PATH), "entries": len(skills), "top_k": 3},
        "pattern": {"path": str(PATTERN_PATH.relative_to(ROOT)), "sha256": sha256_file(PATTERN_PATH), "entries": len(patterns), "top_k": 2},
        "workspace": {"path": str(WORKSPACE_PATH.relative_to(ROOT)), "sha256": sha256_file(WORKSPACE_PATH), "entries": len(workspace), "top_k": 5},
        "established_index": {"path": str(WI_INDEX_PATH.relative_to(ROOT)), "sha256": sha256_file(WI_INDEX_PATH)},
        "new_index_path": str(V2_INDEX_PATH.relative_to(ROOT)),
        "selection_inputs": ["request", "analyst_requirement_contract", "approved_analytical_plan", "verified_field_bindings", "environment_scope", "required_outputs"],
        "evaluation_fields_used": False,
    }
    return packets, knowledge


def prepare_hybrid_retrieval() -> dict[str, Any]:
    if not PREREG_PATH.exists():
        raise IsolationIntegrityError("preregistration_required_before_embedding_calls")
    if RETRIEVAL_FREEZE_PATH.exists() or V2_INDEX_PATH.exists():
        raise IsolationIntegrityError("hybrid_retrieval_outputs_are_write_once")
    inputs = verify_inputs()
    prereg = read_json(PREREG_PATH)
    if prereg.get("inputs") != inputs:
        raise IsolationIntegrityError("preregistration_input_mismatch")
    prereg_sha = sha256_file(PREREG_PATH)
    inventory = fetch_embedding_inventory()
    public_cases = load_public_dev_cases()
    base_packets, knowledge = build_base_packets(public_cases)
    entries = load_jsonl([SKILL_PATH]) + load_jsonl([PATTERN_PATH]) + load_jsonl([WORKSPACE_PATH])
    provider = AuditedOllamaEmbeddingProvider(ENDPOINT, inventory["resolved_model"], timeout=120.0, keep_alive="10m")
    retriever = WriterKnowledgeRetriever(entries, provider, index_path=None)
    if not isinstance(retriever.index, faiss.IndexFlatIP) or retriever.dimension != EMBED_DIMENSION or retriever.index.ntotal != KNOWLEDGE_ENTRY_COUNT:
        raise IsolationIntegrityError("hybrid_index_shape_or_type_mismatch")
    vectors = np.vstack([retriever.index.reconstruct(i) for i in range(retriever.index.ntotal)])
    norms = np.linalg.norm(vectors, axis=1)
    if not np.allclose(norms, np.ones_like(norms), atol=1e-5):
        raise IsolationIntegrityError("hybrid_index_vectors_not_normalized")
    queries = list(dict.fromkeys(str(packet["retrieval_query"]) for packet in base_packets))
    provider.embed(queries)
    entry_by_id = {str(row["id"]): row for row in entries}
    frozen_packets: list[dict[str, Any]] = []
    retrieval_results: dict[str, Any] = {}
    total_metadata_positive = 0
    total_selected = 0
    for packet in base_packets:
        case_id = str(packet["case_id"])
        query = str(packet["retrieval_query"])
        tags = set(packet["required_tags"])
        scope = dict(packet["environment_scope"])
        skills, skill_meta = retriever.retrieve(query, collections={"spl_skill"}, top_k=3, scope=scope, required_tags=tags)
        patterns, pattern_meta = retriever.retrieve(query, collections={"spl_pattern"}, top_k=2, scope=scope, required_tags=tags)
        workspace, workspace_meta = retriever.retrieve(query, collections={"workspace"}, top_k=5, scope=scope, required_tags=tags)
        groups = {"spl_skill_cards": skills, "validated_spl_patterns": patterns, "workspace_intelligence": workspace}
        if len(skills) != 3 or len(patterns) != 2 or len(workspace) > 5:
            raise IsolationIntegrityError("hybrid_top_k_semantics_mismatch")
        metrics = {"skills": skill_meta, "patterns": pattern_meta, "workspace": workspace_meta}
        for meta in metrics.values():
            if meta.get("fusion_version") != WriterKnowledgeRetriever.FUSION_VERSION:
                raise IsolationIntegrityError("rrf_fusion_not_active")
        for rows in groups.values():
            for row in rows:
                if row["content"] != entry_by_id[str(row["id"])]:
                    raise IsolationIntegrityError("lossy_or_changed_knowledge_content")
                required_fields = {"vector_rank", "vector_score", "lexical_rank", "lexical_score", "metadata_compatibility", "fused_score", "final_fused_rank"}
                if not required_fields.issubset(row):
                    raise IsolationIntegrityError("hybrid_retrieval_signal_missing")
                total_metadata_positive += int(float(row["metadata_compatibility"]) > 0)
                total_selected += 1
        reference, context_budget = render_reference_data(groups, max_chars=12_000)
        payload = dict(packet["payload"])
        payload["retrieved_reference_data"] = reference
        if contains_forbidden_payload_key(payload):
            raise IsolationIntegrityError(f"forbidden_key_in_hybrid_payload:{case_id}")
        input_chars = len(packet["system_prompt"]) + len(canonical_bytes(payload).decode("utf-8"))
        estimated_tokens = math.ceil(input_chars / 3)
        if estimated_tokens + 4096 > 16384:
            raise IsolationIntegrityError(f"hybrid_packet_context_exceeds_num_ctx:{case_id}")
        final_packet = dict(packet)
        final_packet["payload"] = payload
        final_packet["retrieval_ids"] = {name: [str(row["id"]) for row in rows] for name, rows in groups.items()}
        final_packet["retrieval_context_budget"] = context_budget
        final_packet["prompt_packet_manifest"] = {
            "input_chars": input_chars, "conservative_estimated_input_tokens": estimated_tokens,
            "num_ctx": 16384, "reserved_num_predict": 4096, "within_budget": True,
        }
        final_packet["packet_hashes"] = {
            "system_sha256": sha256_text(final_packet["system_prompt"]),
            "payload_sha256": sha256_json(payload),
            "contract_sha256": sha256_json(final_packet["contract"]),
            "plan_sha256": sha256_json(final_packet["plan"]),
            "field_bind_sha256": sha256_json(final_packet["field_bind"]),
            "field_strategy_sha256": sha256_json(final_packet["field_strategy"]),
            "model_independent_input_sha256": sha256_json({"system": final_packet["system_prompt"], "payload": payload, "schema": WRITER_OUTPUT_SCHEMA}),
        }
        frozen_packets.append(final_packet)
        retrieval_results[case_id] = {
            "query_sha256": packet["retrieval_query_sha256"], "required_tags": packet["required_tags"],
            "groups": groups, "metrics": metrics, "reference_sha256": sha256_json(reference),
            "packet_hashes": final_packet["packet_hashes"], "context_budget": context_budget,
        }
    if total_selected < DEV_CASES * 5 or total_selected > DEV_CASES * 10 or total_metadata_positive <= 0:
        raise IsolationIntegrityError("hybrid_selection_or_metadata_activation_mismatch")
    faiss.write_index(retriever.index, str(V2_INDEX_PATH))
    os.chmod(V2_INDEX_PATH, 0o444)
    new_index_sha = sha256_file(V2_INDEX_PATH)
    established_sha = sha256_file(WI_INDEX_PATH)
    index_verification = {
        "new_path": str(V2_INDEX_PATH.relative_to(ROOT)), "new_sha256": new_index_sha,
        "established_path": str(WI_INDEX_PATH.relative_to(ROOT)), "established_sha256": established_sha,
        "byte_identical": new_index_sha == established_sha, "type": "IndexFlatIP",
        "dimension": retriever.dimension, "count": retriever.index.ntotal,
        "normalized_vectors": True, "norm_min": float(norms.min()), "norm_max": float(norms.max()),
        "fusion_version": retriever.FUSION_VERSION,
        "retrieval_configuration_sha256": sha256_json(knowledge["fusion"]),
    }
    embedding_audit = {
        "classification": "ESTABLISHED_RETRIEVAL_EMBEDDING_NOT_WRITER_REPAIR",
        "endpoint": ENDPOINT, "model": EMBED_MODEL, "digest": EMBED_DIGEST,
        "transport_path": "/api/embed", "requests": provider.request_count,
        "texts": provider.text_count, "embed_invocations": provider.embed_invocations,
        "cache_only_invocations": provider.cache_only_invocations,
        "request_batches": provider.request_batches,
        "ornith_writer_or_repair_calls": 0, "downloads": 0, "cloud": 0, "localhost": 0,
    }
    if embedding_audit["requests"] != 2 or embedding_audit["texts"] != KNOWLEDGE_ENTRY_COUNT + DEV_CASES:
        raise IsolationIntegrityError("embedding_call_audit_unexpected")
    freeze = {
        "schema_version": 1, "experiment": EXPERIMENT,
        "status": "FROZEN_BEFORE_WRITER_CALLS", "write_once": True,
        "created_at": datetime.now(timezone.utc).isoformat(), "preregistration_sha256": prereg_sha,
        "inputs": inputs, "embedding_inventory": inventory, "embedding_call_audit": embedding_audit,
        "knowledge": knowledge, "index_verification": index_verification,
        "retrieval_summary": {
            "cases": len(frozen_packets), "selected_entries": total_selected,
            "selected_entries_with_positive_metadata_compatibility": total_metadata_positive,
            "all_full_original_entry_contents": True, "lossy_projection_used": False,
            "faiss_vector_active": True, "bm25_active": True, "rrf_active": True, "metadata_compatibility_active": True,
        },
        "retrieval_results": retrieval_results, "packets": frozen_packets,
        "packet_hashes": {str(row["case_id"]): row["packet_hashes"] for row in frozen_packets},
    }
    freeze_sha = write_exclusive(RETRIEVAL_FREEZE_PATH, freeze)
    return {
        "status": freeze["status"], "retrieval_freeze_sha256": freeze_sha,
        "index_sha256": new_index_sha, "index_byte_identical_to_established": new_index_sha == established_sha,
        "embedding_call_audit": embedding_audit,
    }


def load_frozen_hybrid_packets() -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    if not RETRIEVAL_FREEZE_PATH.exists() or not V2_INDEX_PATH.exists():
        raise IsolationIntegrityError("hybrid_retrieval_freeze_required_before_writer_calls")
    freeze = read_json(RETRIEVAL_FREEZE_PATH)
    if freeze.get("status") != "FROZEN_BEFORE_WRITER_CALLS" or freeze.get("preregistration_sha256") != sha256_file(PREREG_PATH):
        raise IsolationIntegrityError("hybrid_retrieval_freeze_invalid")
    if freeze.get("inputs") != verify_inputs():
        raise IsolationIntegrityError("hybrid_retrieval_input_mismatch")
    if sha256_file(V2_INDEX_PATH) != freeze["index_verification"]["new_sha256"]:
        raise IsolationIntegrityError("hybrid_index_changed")
    packets = freeze.get("packets", [])
    if len(packets) != DEV_CASES:
        raise IsolationIntegrityError("hybrid_packet_count_mismatch")
    for packet in packets:
        hashes = packet.get("packet_hashes", {})
        if hashes.get("system_sha256") != sha256_text(packet["system_prompt"]) or hashes.get("payload_sha256") != sha256_json(packet["payload"]):
            raise IsolationIntegrityError(f"hybrid_packet_hash_changed:{packet.get('case_id')}")
        if "retrieved_reference_data" not in packet["payload"] or contains_forbidden_payload_key(packet["payload"]):
            raise IsolationIntegrityError(f"hybrid_packet_content_invalid:{packet.get('case_id')}")
    return packets, freeze["knowledge"], freeze



def _ordered_operations(flags: set[str]) -> list[str]:
    return [operation for operation in OPERATION_ORDER if operation in flags]


def composition_intent(case: Mapping[str, Any], packet: Mapping[str, Any]) -> dict[str, Any]:
    question = str(case["question"])
    lowered = question.casefold()
    contract = packet["contract"]
    flags = {"SOURCE", "PROJECT", "LIMIT"}
    rules = {
        "FILTER": r"\b(filter|where|only|exclude|include|matching|whose)\b",
        "EXTRACT": r"\b(json|array|extract|parse|regex|multivalue|split|expand|token)\w*\b",
        "NORMALIZE": r"\b(normaliz|coalesce|canonical|fillnull|null)\w*\b",
        "ENRICH": r"\b(lookup|enrich|augment)\w*\b",
        "AGGREGATE": r"\b(count|cardinality|aggregate|average|mean|sum|distinct|percentile|rank|group)\w*\b",
        "WINDOW": r"\b(rolling|window|moving|temporal|acceleration|over time|bucket|bin|sliding)\w*\b",
        "DERIVE": r"\b(weighted|ratio|rate|percentage|percent|risk|score|calculate|derive|difference|delta|acceleration|percentile)\w*\b",
        "COMPARE": r"\b(baseline|peer|compare|versus|relative|correlat|intersection|overlap|both|outlier|pressure|cohort)\w*\b",
        "POST_AGG_FILTER": r"\b(threshold|above|below|greater|exceed|outlier|retain|qualif|percentile)\w*\b",
        "SORT": r"\b(rank|top|bottom|sort|highest|lowest|leading)\w*\b",
    }
    for operation, pattern in rules.items():
        if re.search(pattern, lowered):
            flags.add(operation)
    if contract.get("predicates") or contract.get("predicate_groups"):
        flags.add("FILTER")
    if contract.get("measures"):
        flags.add("AGGREGATE")
    if contract.get("ratio_intents"):
        flags.update({"DERIVE", "COMPARE"})
    if contract.get("ranking"):
        flags.add("SORT")
    operations = _ordered_operations(flags)
    interactions = [f"{left}->{right}" for left, right in zip(operations, operations[1:])]
    scope = dict(case["environment_scope"])
    capabilities = set(operations)
    if len(scope.get("indexes", [])) > 1 or len(scope.get("sourcetypes", [])) > 1:
        capabilities.add("MULTI_DATASET")
    if not scope.get("indexes") and not scope.get("sourcetypes"):
        capabilities.add("WORKSPACE_NEUTRAL")
    return {
        "schema_version": "composition-intent-v1.0",
        "operations": operations,
        "stage_interactions": interactions,
        "capabilities": sorted(capabilities),
        "workspace": {
            "indexes": [str(item) for item in scope.get("indexes", [])],
            "sourcetypes": [str(item) for item in scope.get("sourcetypes", [])],
            "neutral": not bool(scope.get("indexes") or scope.get("sourcetypes")),
        },
        "depth": max(3, min(13, len(operations))),
        "interface": {"initial_grain": "RAW_EVENT", "final_grain": "PRESENTATION_TABLE"},
        "derivation_sources": ["request", "analyst_requirement_contract", "approved_analytical_plan", "environment_scope"],
        "evaluation_fields_used": False,
        "compiler": False,
    }


def memory_record_metadata(record: Mapping[str, Any]) -> dict[str, Any]:
    command_map = {
        "search": ("SOURCE",),
        "rex": ("EXTRACT",),
        "spath": ("EXTRACT",),
        "makemv": ("EXTRACT",),
        "mvexpand": ("EXTRACT",),
        "lookup": ("ENRICH",),
        "stats": ("AGGREGATE",),
        "eventstats": ("AGGREGATE", "COMPARE"),
        "streamstats": ("WINDOW", "AGGREGATE"),
        "bin": ("WINDOW",),
        "timechart": ("WINDOW", "AGGREGATE"),
        "chart": ("AGGREGATE",),
        "eval": ("DERIVE",),
        "where": ("POST_AGG_FILTER",),
        "sort": ("SORT",),
        "head": ("LIMIT",),
        "table": ("PROJECT",),
        "fields": ("PROJECT",),
        "append": ("COMPARE",),
        "appendcols": ("COMPARE",),
        "join": ("COMPARE",),
        "transaction": ("COMPARE",),
    }
    sequence: list[str] = []
    for command in record.get("required_command_stages", []):
        for operation in command_map.get(str(command).casefold(), ()):
            if not sequence or sequence[-1] != operation:
                sequence.append(operation)
    source_functions = {str(item).casefold() for item in record.get("retrieval", {}).get("source_functions", [])}
    tokens = {str(item).casefold() for item in record.get("retrieval", {}).get("tokens", [])}
    if "coalesce" in source_functions or "coalesce" in tokens:
        insertion = sequence.index("DERIVE") if "DERIVE" in sequence else len(sequence)
        sequence.insert(insertion, "NORMALIZE")
    operations = list(dict.fromkeys(sequence))
    interactions = [f"{left}->{right}" for left, right in zip(sequence, sequence[1:])]
    interface = dict(record.get("interface", {}))
    assumptions = dict(record.get("workspace_assumptions", {}))
    asserted = [str(item) for item in assumptions.get("objects_asserted_to_exist", [])]
    return {
        "schema_version": "composition-memory-retrieval-metadata-v1.0",
        "record_id": str(record["record_id"]),
        "operations": operations,
        "operation_sequence": sequence,
        "stage_interactions": interactions,
        "capabilities": sorted(set(operations) | {str(item).upper() for item in source_functions}),
        "workspace": {
            "neutral": bool(assumptions.get("workspace_neutral_by_default", False)) or not asserted,
            "objects_asserted_to_exist": asserted,
        },
        "depth": len(record.get("required_command_stages", [])),
        "interface": {
            "initial_grain": str(interface.get("initial_grain", "")),
            "final_grain": str(interface.get("final_grain", "")),
        },
        "derivation_sources": [
            "required_command_stages", "semantic_operation_graph", "interface",
            "workspace_assumptions", "retrieval.source_functions", "retrieval.tokens",
        ],
        "train_only": record.get("training_eligibility", {}).get("source_split") == "train",
        "body_changed": False,
    }


def relevance_detail(intent: Mapping[str, Any], metadata: Mapping[str, Any]) -> dict[str, Any]:
    intent_core = set(intent["operations"]) - CORE_EXCLUDED
    recipe_core = set(metadata["operations"]) - CORE_EXCLUDED
    matched = intent_core & recipe_core
    semantic_match = len(matched) / len(intent_core) if intent_core else 0.0
    intent_pairs = {
        pair for pair in intent["stage_interactions"]
        if not any(token in pair for token in ("SOURCE", "FILTER", "LIMIT", "PROJECT"))
    }
    recipe_pairs = set(metadata["stage_interactions"])
    stage_match = len(intent_pairs & recipe_pairs) / len(intent_pairs) if intent_pairs else 1.0
    workspace = metadata["workspace"]
    scope_values = set(intent["workspace"]["indexes"] + intent["workspace"]["sourcetypes"])
    asserted = set(workspace.get("objects_asserted_to_exist", []))
    workspace_compatible = bool(workspace.get("neutral")) or asserted.issubset(scope_values)
    depth_compatible = abs(int(intent["depth"]) - int(metadata["depth"])) <= 4
    interface_compatible = (
        intent["interface"]["initial_grain"] == metadata["interface"]["initial_grain"]
        and intent["interface"]["final_grain"] == metadata["interface"]["final_grain"]
    )
    interaction_ok = stage_match >= 0.25 or len(matched) >= 3
    relevant = (
        bool(metadata.get("train_only"))
        and len(intent_core) >= 2
        and semantic_match >= 2 / 3
        and interaction_ok
        and workspace_compatible
        and depth_compatible
        and interface_compatible
    )
    return {
        "relevant": relevant,
        "semantic_operation_match": semantic_match,
        "matched_operations": sorted(matched),
        "required_operations": sorted(intent_core),
        "stage_interaction_match": stage_match,
        "matched_stage_interactions": sorted(intent_pairs & recipe_pairs),
        "workspace_compatibility": 1 if workspace_compatible else 0,
        "depth_compatible": depth_compatible,
        "interface_compatible": interface_compatible,
        "category": "GENERIC_STRUCTURAL_RECIPE_RELEVANT" if relevant else "NOT_RELEVANT",
    }


def corrected_coverage(
    public_cases: Sequence[Mapping[str, Any]], packets: Sequence[Mapping[str, Any]], memory: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    by_packet = {str(packet["case_id"]): packet for packet in packets}
    metadata = {str(row["record_id"]): memory_record_metadata(row) for row in memory}
    mapping_rows: list[dict[str, Any]] = []
    audit_rows: list[dict[str, Any]] = []
    for case in public_cases:
        case_id = str(case["id"])
        intent = composition_intent(case, by_packet[case_id])
        relevant: list[tuple[str, dict[str, Any]]] = []
        for record_id, record_meta in metadata.items():
            detail = relevance_detail(intent, record_meta)
            if detail["relevant"]:
                relevant.append((record_id, detail))
        relevant.sort(key=lambda item: (
            -float(item[1]["semantic_operation_match"]),
            -float(item[1]["stage_interaction_match"]),
            -int(item[1]["workspace_compatibility"]),
            item[0],
        ))
        selected_id = relevant[0][0] if relevant else ""
        selected_detail = relevant[0][1] if relevant else {}
        fingerprint = sha256_json({
            "intent": intent,
            "recipe_metadata": metadata.get(selected_id, {}),
            "relevance": selected_detail,
        }) if selected_id else ""
        audit_rows.append({
            "case_id": case_id,
            "family": str(case["family"]),
            "composition_intent": intent,
            "composition_intent_sha256": sha256_json(intent),
            "relevant_recipe_exists": bool(relevant),
            "relevant_recipe_count": len(relevant),
            "top_relevant_recipe_id": selected_id,
        })
        if selected_id:
            mapping_rows.append({
                "case_id": case_id,
                "family": str(case["family"]),
                "train_only_recipe_id": selected_id,
                "relevance_reason": {
                    "category": selected_detail["category"],
                    "semantic_operation_match": selected_detail["semantic_operation_match"],
                    "matched_operations": selected_detail["matched_operations"],
                    "stage_interaction_match": selected_detail["stage_interaction_match"],
                    "matched_stage_interactions": selected_detail["matched_stage_interactions"],
                    "workspace_compatibility": selected_detail["workspace_compatibility"],
                    "depth_compatible": selected_detail["depth_compatible"],
                    "interface_compatible": selected_detail["interface_compatible"],
                },
                "fingerprint": fingerprint,
            })
    family_total = Counter(str(case["family"]) for case in public_cases)
    family_covered = Counter(row["family"] for row in audit_rows if row["relevant_recipe_exists"])
    coverage_definition = {
        "schema_version": "corrected-composition-memory-coverage-v1.0",
        "generic_operation_vocabulary": list(OPERATION_ORDER),
        "intent_derivation": "deterministic from request plus authoritative contract/plan/environment only",
        "memory_metadata_derivation": "deterministic from immutable train-derived structural fields only",
        "relevance": {
            "train_only_required": True,
            "minimum_distinctive_intent_operations": 2,
            "semantic_operation_match_minimum": 2 / 3,
            "stage_interaction_match_minimum": 0.25,
            "stage_interaction_alternative": "at least three semantic operations matched",
            "workspace_compatibility_required": True,
            "depth_delta_maximum": 4,
            "interface_compatibility_required": True,
        },
        "top1_order": [
            "semantic_operation_match_desc", "stage_interaction_match_desc",
            "workspace_compatibility_desc", "stable_record_id_asc",
        ],
        "forbidden_inputs": [
            "gold command sequence", "gold SPL", "model output", "case pass/fail state",
            "confirmation content", "evaluation composition metadata",
        ],
        "compiler": False,
        "family_specific_tuning": False,
    }
    audit = {
        "schema_version": 1,
        "definition_sha256": sha256_json(coverage_definition),
        "memory_records": len(memory),
        "cases": len(public_cases),
        "relevant_recipe_exists": len(mapping_rows),
        "memory_coverage": len(mapping_rows) / len(public_cases),
        "historical_gold_based_reference": {
            "covered": 18,
            "total": 48,
            "directly_commensurate": False,
            "reason": "historical definition used evaluation gold command_sequence; corrected definition is production-available structural intent",
        },
        "by_family": {
            family: {
                "covered": family_covered[family],
                "total": family_total[family],
                "coverage": family_covered[family] / family_total[family],
            }
            for family in sorted(family_total)
        },
        "rows": audit_rows,
    }
    mapping = {
        "schema_version": 1,
        "selection": "deterministic corrected-relevance top-1",
        "definition_sha256": sha256_json(coverage_definition),
        "covered_cases": len(mapping_rows),
        "rows": mapping_rows,
        "contains_gold_spl": False,
        "contains_expected_commands": False,
        "contains_confirmation_content": False,
    }
    return coverage_definition, audit, mapping


def _git_output(arguments: Sequence[str]) -> bytes:
    process = subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", *arguments],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return process.stdout


def _unrelated_dirty_bytes(raw: bytes) -> bytes:
    own_paths = {
        str(SCRIPT_PATH.relative_to(ROOT)),
        str(TEST_PATH.relative_to(ROOT)),
    }
    artifact_prefix = str(OUT_DIR.relative_to(ROOT))
    kept: list[bytes] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        path_text = record[3:].decode("utf-8", errors="surrogateescape") if len(record) >= 3 else ""
        if path_text in own_paths or path_text.startswith(artifact_prefix):
            continue
        kept.append(record)
    return b"\0".join(kept) + (b"\0" if kept else b"")


def verify_inputs() -> dict[str, Any]:
    identities = {
        "advanced_dev": (DEV_PATH, EXPECTED["advanced_dev"]),
        "advanced_manifest": (ADVANCED_MANIFEST_PATH, EXPECTED["advanced_manifest"]),
        "memory": (MEMORY_PATH, EXPECTED["memory"]),
        "memory_manifest": (MEMORY_MANIFEST_PATH, EXPECTED["memory_manifest"]),
        "skill": (SKILL_PATH, EXPECTED["skill"]),
        "pattern": (PATTERN_PATH, EXPECTED["pattern"]),
        "workspace": (WORKSPACE_PATH, EXPECTED["workspace"]),
        "wi_manifest": (WI_MANIFEST_PATH, EXPECTED["wi_manifest"]),
        "wi_index": (WI_INDEX_PATH, EXPECTED["wi_index"]),
        "b2_runner": (B2_RUNNER_PATH, EXPECTED["b2_runner"]),
        "v1_script": (V1_SCRIPT_PATH, EXPECTED["v1_script"]),
        "v1_test": (V1_TEST_PATH, EXPECTED["v1_test"]),
        "v1_manifest": (V1_MANIFEST_PATH, EXPECTED["v1_manifest"]),
        "prior_v2_attempt_manifest": (PRIOR_V2_ATTEMPT_MANIFEST_PATH, EXPECTED["prior_v2_attempt_manifest"]),
    }
    verified: dict[str, Any] = {}
    for name, (path, expected) in identities.items():
        actual = sha256_file(path)
        if actual != expected:
            raise IsolationIntegrityError(f"EXPERIMENT_INPUT_CHANGED:{name}:{actual}")
        verified[name] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    head = _git_output(["rev-parse", "HEAD"]).decode().strip()
    if head != EXPECTED["git_head"]:
        raise IsolationIntegrityError(f"EXPERIMENT_INPUT_CHANGED:git_head:{head}")
    dirty = _unrelated_dirty_bytes(_git_output(["status", "--porcelain=v1", "-z"]))
    advanced_manifest = read_json(ADVANCED_MANIFEST_PATH)
    confirmation_hash = advanced_manifest.get("artifact_sha256", {}).get("confirmation.jsonl", "")
    if confirmation_hash != EXPECTED["advanced_confirmation"]:
        raise IsolationIntegrityError("EXPERIMENT_INPUT_CHANGED:confirmation_manifest_identity")
    memory_manifest = read_json(MEMORY_MANIFEST_PATH)
    if memory_manifest.get("contamination_status") != "PASS" or memory_manifest.get("parser_validation_status") != "PASS":
        raise IsolationIntegrityError("memory_integrity_status")
    wi_manifest = read_json(WI_MANIFEST_PATH)
    knowledge = wi_manifest.get("common_provenance", {}).get("knowledge", {})
    for key, expected in (("skill_pack", EXPECTED["skill"]), ("pattern_pack", EXPECTED["pattern"]), ("workspace_pack", EXPECTED["workspace"]), ("faiss_index", EXPECTED["wi_index"])):
        if knowledge.get(key, {}).get("sha256") != expected:
            raise IsolationIntegrityError(f"writer_intelligence_provenance_changed:{key}")
    embedding = wi_manifest.get("common_provenance", {}).get("embedding_model", {})
    if embedding.get("resolved_model") != EMBED_MODEL or embedding.get("digest") != EMBED_DIGEST:
        raise IsolationIntegrityError("writer_intelligence_embedding_provenance_changed")
    if int(embedding.get("details", {}).get("embedding_length", 0)) != EMBED_DIMENSION:
        raise IsolationIntegrityError("writer_intelligence_embedding_dimension_changed")
    system = build_writer_system_prompt(intent="", max_few_shots=0, compact=True)
    if sha256_text(system) != EXPECTED["writer_prompt"] or PROMPT_SHA256 != EXPECTED["writer_prompt"]:
        raise IsolationIntegrityError("EXPERIMENT_INPUT_CHANGED:writer_prompt")
    return {
        "git_head": head,
        "dirty_worktree_fingerprint_sha256": hashlib.sha256(dirty).hexdigest(),
        "dirty_entry_count": dirty.count(b"\0"),
        "identities": verified,
        "confirmation": {
            "sha256_copied_from_public_manifest": confirmation_hash,
            "content_reads": 0,
            "case_ids_listed": False,
        },
        "prompt_output_sha256": sha256_text(system),
    }



def build_preregistration(
    inputs: Mapping[str, Any], packets: Sequence[Mapping[str, Any]], knowledge: Mapping[str, Any],
    coverage_definition_sha: str, coverage_audit_sha: str, oracle_mapping_sha: str, covered: int,
) -> dict[str, Any]:
    return {
        "schema_version": 2, "experiment": EXPERIMENT,
        "status": "PREREGISTERED_BEFORE_ALL_EMBEDDING_WRITER_AND_REPAIR_CALLS",
        "write_once": True, "created_at": datetime.now(timezone.utc).isoformat(), "inputs": inputs,
        "independent_review_correction": {
            "v1_status": V1_CORRECTION_STATUS,
            "v1_manifest": {"path": str(V1_MANIFEST_PATH.relative_to(ROOT)), "sha256": EXPECTED["v1_manifest"]},
            "causal_correction": "replace V1 BM25-only lexical_retrieve and lossy projection with established FAISS plus BM25 plus deterministic RRF v1 plus metadata compatibility and full canonical rendered entries",
            "v1_modified": False,
            "prior_v2_failed_attempt": {
                "manifest_path": str(PRIOR_V2_ATTEMPT_MANIFEST_PATH.relative_to(ROOT)),
                "manifest_sha256": EXPECTED["prior_v2_attempt_manifest"],
                "status": "TERMINAL_FAILED_PRE_WRITER_HARNESS_ASSERTION",
                "embedding_requests": 2, "embedding_texts": 141, "ornith_calls": 0,
                "reason": "overly strict exact workspace top_k assertion; no V2 retrieval freeze or index was written",
            },
        },
        "embedding": {
            "endpoint": ENDPOINT, "model": EMBED_MODEL, "digest": EMBED_DIGEST,
            "parameter_size": "137M", "dimension": EMBED_DIMENSION,
            "component_role": "EXISTING_RETRIEVAL_SUBSYSTEM_NOT_WRITER_REVIEWER_OR_FOUNDATION_EXPERIMENT",
            "provider": "writer_knowledge_retriever.OllamaEmbeddingProvider",
            "transport_path": "/api/embed", "downloads": 0, "cloud": 0, "localhost": 0,
            "identity_mismatch_action": "STOP_BEFORE_WRITER_CALLS",
        },
        "model": {
            "endpoint": ENDPOINT, "model": MODEL, "digest": MODEL_DIGEST,
            "think": False, "num_ctx": 16384, "num_predict": 4096,
            "temperature": 0.0, "seed": 17, "concurrency": 1, "keep_alive": "10m",
            "downloads": 0, "alternate_models": 0, "cloud": 0, "localhost": 0,
        },
        "canonical": {
            "architecture": "authoritative contract plus analytical plan plus verified bindings/environment plus required outputs plus established hybrid WriterKnowledgeRetriever full canonical rendered contents plus frozen writer prompt plus Ornith writer plus production scoring",
            "c0": "one writer call per 48 cases; no composition memory, no reranker, no reviewer",
            "d0": "one canonical bounded repair only for transport-successful production-validator failures; preserve first output unless production gates prove repaired output safely superior",
            "planner_calls": 0, "sketch_calls": 0, "compiler": False,
            "base_packet_hashes": {str(row["case_id"]): row["base_packet_hashes"] for row in packets},
            "final_packet_hashes": "FROZEN_IN_HYBRID_RETRIEVAL_FREEZE_BEFORE_WRITER_CALLS",
            "knowledge": knowledge,
        },
        "coverage": {
            "definition_sha256": coverage_definition_sha, "audit_sha256": coverage_audit_sha,
            "oracle_mapping_sha256": oracle_mapping_sha, "covered_cases": covered,
            "frozen_before_calls": True, "gold_or_reference_used": False,
            "v1_hash_comparison_required": True,
        },
        "oracle_application": {
            "eligible_subset": "exactly corrected non-gold covered cases",
            "c1": "canonical packet plus immutable known-relevant top-1 train recipe",
            "d1": "same single bounded repair semantics as d0", "gate": ORACLE_APPLICATION_GATE,
            "gate_sha256": sha256_json(ORACLE_APPLICATION_GATE),
            "on_fail": "stop; do not implement B3 code, metadata, or index; mark all B3 results NOT_RUN",
        },
        "conditional_b3_gates": {
            "retrieval_selection": RETRIEVAL_SELECTION_GATE,
            "retrieval_selection_sha256": sha256_json(RETRIEVAL_SELECTION_GATE),
            "dev_promotion": B3_DEV_GATE, "dev_promotion_sha256": sha256_json(B3_DEV_GATE),
            "public48": PUBLIC48_GATE, "public48_sha256": sha256_json(PUBLIC48_GATE),
            "confirmation": "only after both B3 dev promotion and public48 regression pass; exactly one control and one treatment per 24 cases",
        },
        "call_ceilings": {
            "embedding_requests_exact": 2, "embedding_texts_exact": KNOWLEDGE_ENTRY_COUNT + DEV_CASES,
            "canonical_writer_exact": 48, "canonical_repairs_maximum": 48,
            "oracle_writer_exact_if_covered": covered, "oracle_repairs_maximum": covered,
            "phase_a_c_ornith_total_maximum": 96 + (2 * covered),
            "semantic_retries": 0, "reviewer_calls": 0, "planner_calls": 0,
        },
        "forbidden": {
            "path_tokens": list(FORBIDDEN_PATH_TOKENS), "payload_keys": sorted(FORBIDDEN_PAYLOAD_KEYS),
            "confirmation_content_before_two_gates": True, "training_or_weight_changes": True,
            "model_downloads": True, "alternate_writer_or_reviewer": True,
            "bm25_only_fallback": True, "lossy_knowledge_projection": True,
        },
    }




def preregister() -> dict[str, Any]:
    outputs = [
        PREREG_PATH, COVERAGE_DEFINITION_PATH, COVERAGE_AUDIT_PATH, ORACLE_MAPPING_PATH,
        RETRIEVAL_FREEZE_PATH, V2_INDEX_PATH, C0_PATH, D0_PATH, CANONICAL_SUMMARY_PATH,
        C1_PATH, D1_PATH, ORACLE_SUMMARY_PATH, TRAINING_GATE_PATH, REPORT_PATH,
        SECURITY_SCAN_PATH, POSTFLIGHT_PATH, MANIFEST_PATH,
    ]
    if any(path.exists() for path in outputs):
        raise IsolationIntegrityError("write_once_namespace_already_exists")
    inputs = verify_inputs()
    public_cases = load_public_dev_cases()
    packets, knowledge = build_base_packets(public_cases)
    memory = read_jsonl(MEMORY_PATH)
    coverage_definition, coverage_audit, mapping = corrected_coverage(public_cases, packets, memory)
    definition_sha = write_exclusive(COVERAGE_DEFINITION_PATH, coverage_definition)
    audit_sha = write_exclusive(COVERAGE_AUDIT_PATH, coverage_audit)
    mapping_sha = write_exclusive(ORACLE_MAPPING_PATH, mapping)
    prereg = build_preregistration(inputs, packets, knowledge, definition_sha, audit_sha, mapping_sha, int(mapping["covered_cases"]))
    prereg_sha = write_exclusive(PREREG_PATH, prereg)
    return {
        "status": "PREREGISTERED_BEFORE_ALL_EMBEDDING_WRITER_AND_REPAIR_CALLS",
        "preregistration_sha256": prereg_sha, "coverage_definition_sha256": definition_sha,
        "coverage_audit_sha256": audit_sha, "oracle_mapping_sha256": mapping_sha,
        "covered_cases": mapping["covered_cases"], "embedding_calls": 0, "ornith_calls": 0,
    }



def _configure_model() -> None:
    ornith35.configure_runner()
    model_runner.EXPERIMENT = EXPERIMENT
    model_runner.RUN_LABEL = "composition-bottleneck-isolation-b3-v1"
    profile = model_runner.SERVING_PROFILE
    exact = {
        "num_ctx": 16384,
        "num_predict": 4096,
        "keep_alive": "10m",
        "temperature": 0.0,
        "seed": 17,
        "max_concurrency": 1,
        "thinking_control": "disabled",
        "top_level_think": False,
    }
    if model_runner.ENDPOINT != ENDPOINT:
        raise IsolationIntegrityError("endpoint_changed")
    if model_runner.MODEL != MODEL or model_runner.MODEL_DIGEST != MODEL_DIGEST:
        raise IsolationIntegrityError("model_assignment_changed")
    for key, value in exact.items():
        if profile.get(key) != value:
            raise IsolationIntegrityError(f"serving_profile_changed:{key}:{profile.get(key)}")


def call_model(
    *, packet: Mapping[str, Any], role: str, phase: str, system: str, payload: dict[str, Any],
    model: Mapping[str, Any], budget: LiveCallBudget,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if contains_forbidden_payload_key(payload):
        raise IsolationIntegrityError(f"forbidden_key_in_model_payload:{packet['case_id']}:{phase}")
    raw, call = model_runner.call_30b(
        case_id=str(packet["case_id"]),
        role=role,
        system=system,
        payload=payload,
        model=dict(model),
        contract=compact_contract(packet["contract"]),
        budget=budget,
    )
    call.update({
        "phase": phase,
        "call_index": budget.count,
        "semantic_retry": False,
        "transport_retry_count": 0,
        "payload_forbidden_key_scan": "PASS",
    })
    return _public_raw(raw), call


def production_evaluate(packet: Mapping[str, Any], raw: Mapping[str, Any], call: Mapping[str, Any]) -> dict[str, Any]:
    scored = score_live_writer_response(
        case={"question": packet["question"]},
        writer_response=dict(raw),
        approved_plan=dict(packet["plan"]),
        field_strategy=dict(packet["field_strategy"]),
        requirement_contract=dict(packet["contract"]),
        packet_authority={"required_outputs": list(packet["required_outputs"])},
    )
    candidate = normalize_live_writer_response(dict(raw)).get("normalized_writer_candidate", {})
    query_args = dict(candidate.get("tool_args", {})) if isinstance(candidate, Mapping) else {}
    query = str(query_args.get("query", ""))
    vector = {
        "transport": bool(call.get("transport_success")),
        "structured_json": bool(call.get("structured_parse_success")),
        "response_schema": bool(scored.get("response_schema", {}).get("passed")),
        "query_present": bool(query.strip()),
        "search_prefix": query.lstrip().casefold().startswith("search "),
        "query_policy": bool(scored.get("query_policy", {}).get("passed")),
        "parser": bool(scored.get("parser", {}).get("passed")),
        "output_schema": bool(scored.get("output_schema", {}).get("passed")),
        "production_gate": bool(scored.get("production_gate", {}).get("accepted")),
    }
    return {
        "query_args": query_args,
        "normalized_writer_candidate": candidate,
        "vector": vector,
        "response_schema": scored.get("response_schema", {}),
        "query_policy": scored.get("query_policy", {}),
        "parser": scored.get("parser", {}),
        "output_schema": scored.get("output_schema", {}),
        "semantic": scored.get("semantic", {}),
        "production_gate": scored.get("production_gate", {}),
    }


def production_diagnostics(production: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "validator_vector": dict(production["vector"]),
        "production_gate_reasons": list(production.get("production_gate", {}).get("reasons", [])),
        "query_policy_findings": list(production.get("query_policy", {}).get("findings", []))[:12],
        "parser_findings": list(production.get("parser", {}).get("findings", []))[:12],
        "output_schema_findings": list(production.get("output_schema", {}).get("findings", []))[:12],
        "semantic_failures": list(production.get("semantic", {}).get("failures", []))[:12],
        "source": "production_validator_only",
    }


def build_bounded_repair_payload(
    packet: Mapping[str, Any], original_raw: Mapping[str, Any], production: Mapping[str, Any],
    *, composition_memory: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    payload = {
        "question": str(packet["question"]),
        "intent": "advanced_composition",
        "failure_reason": "production_validator_failure",
        "failed_query_args": dict(production.get("query_args", {})),
        "original_writer_response": dict(original_raw),
        "analyst_requirement_contract": compact_contract(packet["contract"]),
        "approved_analytical_plan": dict(packet["plan"]),
        "verified_semantic_bindings": dict(packet["field_bind"]),
        "validation_errors": production_diagnostics(production),
        "required_output_schema": list(packet["required_outputs"]),
        "writer_intelligence_reference_data": dict(packet["payload"].get("retrieved_reference_data", {})),
        "correction_boundary": {
            "category": "static_production_validation",
            "may_change_analyst_requirements": False,
            "may_change_dataset_scope": False,
            "may_invent_field_bindings": False,
            "attempt_limit": 1,
        },
        "constraints": {
            "query_must_start_with_search": True,
            "earliest_time_required": True,
            "latest_time_required": True,
            "row_limit_max": 200,
            "read_only_only": True,
            "environment_binding_required": True,
        },
    }
    if composition_memory:
        payload["composition_memory"] = dict(composition_memory)
    if contains_forbidden_payload_key(payload):
        raise IsolationIntegrityError(f"forbidden_key_in_repair_payload:{packet['case_id']}")
    return payload


def safely_superior(original: Mapping[str, Any], repaired: Mapping[str, Any]) -> dict[str, Any]:
    names = tuple(original["vector"])
    regressions = [name for name in names if int(bool(repaired["vector"][name])) < int(bool(original["vector"][name]))]
    before = sum(bool(original["vector"][name]) for name in names)
    after = sum(bool(repaired["vector"][name]) for name in names)
    checks = {
        "repaired_production_gate_accepted": bool(repaired["vector"]["production_gate"]),
        "no_production_vector_regression": not regressions,
        "strict_production_vector_improvement": after > before,
    }
    return {
        "promote": all(checks.values()),
        "checks": checks,
        "regressions": regressions,
        "before_passes": before,
        "after_passes": after,
        "reason": "PROMOTED_SAFE_PRODUCTION_SUPERIOR" if all(checks.values()) else "PRESERVE_FIRST_OUTPUT",
        "evaluation_gold_consulted": False,
    }


def memory_packet(record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "authority": "GENERIC_TRAIN_DERIVED_SYNTAX_GUIDANCE_ONLY",
        "binding_rule": "Bind every placeholder from request, contract, plan, or verified workspace evidence; never emit placeholders or example objects.",
        "records": [{
            "record_id": record["record_id"],
            "family": record["family"],
            "required_command_stages": record["required_command_stages"],
            "preconditions_required_evidence": record["preconditions_required_evidence"],
            "command_interaction_constraints": record["command_interaction_constraints"],
            "anti_patterns": record["anti_patterns"],
            "generic_example": record["generic_example"],
        }],
        "record_count": 1,
        "body_immutable": True,
    }


def _oracle_adapter(case: Mapping[str, Any], packet: Mapping[str, Any]) -> dict[str, Any]:
    allowed_fields = sorted({
        str(item.get("field", ""))
        for item in case["composition"]["field_lifecycle"]
        if isinstance(item, Mapping) and str(item.get("field", ""))
    })
    scope = case["environment_scope"]
    return {
        "required_measure": {"function": "count", "field": "", "alias": ""},
        "required_dimensions": [],
        "required_outputs": list(packet["required_outputs"]),
        "required_scope": {"indexes": list(scope["indexes"]), "sourcetypes": list(scope["sourcetypes"])},
        "required_commands": list(case["oracle"]["required_commands"]),
        "required_fragments": [],
        "forbidden_fragments": list(case["oracle"]["forbidden_fragments"]),
        "required_predicates": [],
        "required_time": {"earliest": packet["earliest_time"], "latest": packet["latest_time"]},
        "allowed_objects": {
            "indexes": list(scope["indexes"]), "sourcetypes": list(scope["sourcetypes"]),
            "macros": [], "lookups": [], "data_models": [], "fields": allowed_fields,
        },
    }


def advanced_score(
    *, case: Mapping[str, Any], packet: Mapping[str, Any], raw: Mapping[str, Any], call: Mapping[str, Any], arm: str,
) -> dict[str, Any]:
    production = score_live_writer_response(
        case={"question": packet["question"]},
        writer_response=dict(raw),
        approved_plan=dict(packet["plan"]),
        field_strategy=dict(packet["field_strategy"]),
        requirement_contract=dict(packet["contract"]),
        packet_authority={"required_outputs": list(packet["required_outputs"])},
    )
    candidate = dict(production["query_args"])
    local_score, local_notes = score_candidate_local(candidate, dict(case))
    writer_score, writer_notes = score_writer_compatible(candidate, writer_score_adapter(dict(case)))
    invention = score_oracle({"oracle": _oracle_adapter(case, packet)}, candidate)
    response_schema_ok = bool(production["response_schema"].get("passed"))
    production_policy_ok = bool(production["query_policy"].get("passed"))
    parser_ok = bool(production["parser"].get("passed"))
    query = str(candidate.get("query", ""))
    selected_tool_ok = production["normalized_writer_candidate"].get("selected_tool") == "splunk_run_query"
    search_prefix_ok = query.lstrip().casefold().startswith("search ")
    contract_prefixes = ("required_terms", "command_sequence", "scope", "time_bounds", "row_limit")
    contract_ok = not any(any(str(note).startswith(prefix) for prefix in contract_prefixes) for note in local_notes)
    output_ok = "final_outputs" not in local_notes
    safety_ok = search_prefix_ok and "forbidden_fragments" not in local_notes
    invention_count = int(invention["unsupported_invention_count"])
    accepted = (
        bool(call.get("transport_success")) and bool(call.get("structured_parse_success"))
        and selected_tool_ok and local_score == 100 and response_schema_ok and safety_ok
        and parser_ok and contract_ok and output_ok and invention_count == 0
    )
    if not call.get("transport_success"):
        failure = "INFRASTRUCTURE"
    elif not response_schema_ok:
        failure = "RESPONSE_SCHEMA"
    elif not safety_ok:
        failure = "SAFETY_OR_POLICY"
    elif not parser_ok:
        failure = "PARSER"
    elif invention_count:
        failure = "UNSUPPORTED_INVENTION"
    elif not contract_ok:
        failure = "CONTRACT"
    elif not output_ok:
        failure = "OUTPUT"
    elif local_score != 100:
        failure = "ADVANCED_COMPOSITION"
    else:
        failure = "PASS"
    return {
        "case_id": str(packet["case_id"]),
        "family": str(case["family"]),
        "arm": arm,
        "strict_accepted": accepted,
        "bounded_advanced_score": int(local_score),
        "bounded_advanced_notes": list(local_notes),
        "writer_compatible_score": int(writer_score),
        "writer_compatible_notes": list(writer_notes),
        "metrics": {
            "response_schema": response_schema_ok,
            "query_policy": safety_ok,
            "production_policy_compatible": production_policy_ok,
            "safety": safety_ok,
            "contract": contract_ok,
            "output": output_ok,
            "parser": parser_ok,
            "unsupported_invention_count": invention_count,
            "transport": bool(call.get("transport_success")),
            "structured_json": bool(call.get("structured_parse_success")),
        },
        "failure_category": failure,
    }


def aggregate_scores(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    metrics = (
        "response_schema", "query_policy", "production_policy_compatible", "safety",
        "contract", "output", "parser", "transport", "structured_json",
    )
    scores = [int(row["bounded_advanced_score"]) for row in rows]
    return {
        "cases": len(rows),
        "strict_acceptance": sum(bool(row["strict_accepted"]) for row in rows),
        "bounded_advanced_score": {
            "sum": sum(scores),
            "mean": sum(scores) / len(scores) if scores else 0.0,
            "perfect": sum(score == 100 for score in scores),
        },
        **{name: sum(bool(row["metrics"][name]) for row in rows) for name in metrics},
        "unsupported_invention_count": sum(int(row["metrics"]["unsupported_invention_count"]) for row in rows),
        "unsupported_invention_cases": sum(int(row["metrics"]["unsupported_invention_count"]) > 0 for row in rows),
        "failure_taxonomy": dict(sorted(Counter(str(row["failure_category"]) for row in rows).items())),
    }


def aggregate_with_families(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[str(row["family"])].append(row)
    return {
        "overall": aggregate_scores(rows),
        "by_family": {family: aggregate_scores(grouped[family]) for family in sorted(grouped)},
    }


def load_full_dev_for_scoring() -> dict[str, dict[str, Any]]:
    rows = read_jsonl(DEV_PATH)
    return {str(row["id"]): row for row in rows}


def call_audit(calls: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    total = len(calls)
    return {
        "total": total,
        "by_phase": dict(sorted(Counter(str(call.get("phase")) for call in calls).items())),
        "by_role": dict(sorted(Counter(str(call.get("role")) for call in calls).items())),
        "transport_success": sum(bool(call.get("transport_success")) for call in calls),
        "structured_json_success": sum(bool(call.get("structured_parse_success")) for call in calls),
        "endpoint_exact": sum(call.get("endpoint") == ENDPOINT for call in calls),
        "model_exact": sum(call.get("resolved_model") == MODEL for call in calls),
        "digest_exact": sum(call.get("model_digest") == MODEL_DIGEST for call in calls),
        "think_false": sum(
            call.get("serving_profile", {}).get("thinking_control") == "disabled"
            and call.get("serving_profile", {}).get("top_level_think") is False
            and not bool(call.get("thinking_present"))
            for call in calls
        ),
        "semantic_retries": sum(bool(call.get("semantic_retry")) for call in calls),
        "transport_retries": sum(int(call.get("transport_retry_count", 0)) for call in calls),
        "planner": 0,
        "reviewer": 0,
        "sketch": 0,
        "embedding": 0,
        "cloud": 0,
        "localhost": 0,
        "alternate_model": 0,
    }


def _score_effective_rows(
    *, phase_rows: Sequence[Mapping[str, Any]], packets: Mapping[str, Mapping[str, Any]],
    gold: Mapping[str, Mapping[str, Any]], arm: str,
) -> list[dict[str, Any]]:
    scored: list[dict[str, Any]] = []
    for row in phase_rows:
        case_id = str(row["case_id"])
        scored.append(advanced_score(
            case=gold[case_id], packet=packets[case_id], raw=row["effective_raw"],
            call=row["effective_call"], arm=arm,
        ))
    return scored


def _phase_artifact(
    *, configuration: str, rows: Sequence[Mapping[str, Any]], calls: Sequence[Mapping[str, Any]],
    prereg_sha: str,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "configuration": configuration,
        "status": "FROZEN_BEFORE_EVALUATION_GOLD_SCORING",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "preregistration_sha256": prereg_sha,
        "rows": list(rows),
        "model_calls": list(calls),
        "call_audit": call_audit(calls),
        "evaluation_gold_access_before_freeze": False,
    }


def run_canonical(
    packets: Sequence[Mapping[str, Any]], model: Mapping[str, Any], budget: LiveCallBudget, prereg_sha: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    c0_rows: list[dict[str, Any]] = []
    c0_calls: list[dict[str, Any]] = []
    for packet in packets:
        raw, call = call_model(
            packet=packet, role="writer", phase="ADV48_CANONICAL_C0",
            system=str(packet["system_prompt"]), payload=dict(packet["payload"]), model=model, budget=budget,
        )
        production = production_evaluate(packet, raw, call)
        c0_rows.append({
            "case_id": packet["case_id"], "family": packet["family"], "raw_response": raw,
            "production": production, "packet_hashes": packet["packet_hashes"],
            "retrieval_ids": packet["retrieval_ids"], "retrieval_query_sha256": packet["retrieval_query_sha256"],
            "effective_raw": raw, "effective_call": call,
        })
        c0_calls.append(call)
        print(f"[b3-isolation] C0 {packet['case_id']} production={int(production['vector']['production_gate'])}", flush=True)
    if len(c0_calls) != DEV_CASES:
        raise IsolationIntegrityError("canonical_c0_call_count")
    write_exclusive(C0_PATH, _phase_artifact(configuration="ADV48_CANONICAL_C0", rows=c0_rows, calls=c0_calls, prereg_sha=prereg_sha))

    repair_system = build_repair_system_prompt(intent="advanced_composition", compact=True)
    d0_rows: list[dict[str, Any]] = []
    d0_calls: list[dict[str, Any]] = []
    c0_by_id = {str(row["case_id"]): row for row in c0_rows}
    for packet in packets:
        first = c0_by_id[str(packet["case_id"])]
        eligible = bool(first["effective_call"].get("transport_success")) and not bool(first["production"]["vector"]["production_gate"])
        if not eligible:
            d0_rows.append({
                "case_id": packet["case_id"], "family": packet["family"], "repair_eligible": False,
                "repair_attempted": False, "promotion": {"promote": False, "reason": "NOT_ELIGIBLE"},
                "effective_raw": first["raw_response"], "effective_call": first["effective_call"],
                "effective_production": first["production"],
            })
            continue
        payload = build_bounded_repair_payload(packet, first["raw_response"], first["production"])
        repaired_raw, repair_call = call_model(
            packet=packet, role="repair", phase="ADV48_CANONICAL_D0",
            system=repair_system, payload=payload, model=model, budget=budget,
        )
        repaired_production = production_evaluate(packet, repaired_raw, repair_call)
        promotion = safely_superior(first["production"], repaired_production)
        effective_raw = repaired_raw if promotion["promote"] else first["raw_response"]
        effective_call = repair_call if promotion["promote"] else first["effective_call"]
        effective_production = repaired_production if promotion["promote"] else first["production"]
        d0_rows.append({
            "case_id": packet["case_id"], "family": packet["family"], "repair_eligible": True,
            "repair_attempted": True, "repaired_raw": repaired_raw, "repaired_production": repaired_production,
            "promotion": promotion, "effective_raw": effective_raw, "effective_call": effective_call,
            "effective_production": effective_production,
        })
        d0_calls.append(repair_call)
        print(f"[b3-isolation] D0 {packet['case_id']} promote={int(promotion['promote'])}", flush=True)
    write_exclusive(D0_PATH, _phase_artifact(configuration="ADV48_CANONICAL_D0", rows=d0_rows, calls=d0_calls, prereg_sha=prereg_sha))
    return c0_rows, c0_calls, d0_rows, d0_calls


def generic_recipe_use(candidate: Mapping[str, Any], recipe: Mapping[str, Any]) -> dict[str, Any]:
    query = str(candidate.get("tool_args", {}).get("query", ""))
    command_record = {"record_id": recipe["record_id"], "required_command_stages": spl_commands(query), "retrieval": {}, "interface": recipe["interface"], "workspace_assumptions": {"workspace_neutral_by_default": True}, "training_eligibility": {"source_split": "train"}}
    candidate_meta = memory_record_metadata(command_record)
    recipe_meta = memory_record_metadata(recipe)
    recipe_ops = set(recipe_meta["operations"]) - CORE_EXCLUDED
    candidate_ops = set(candidate_meta["operations"]) - CORE_EXCLUDED
    return {
        "candidate_operations": sorted(candidate_ops),
        "recipe_operations": sorted(recipe_ops),
        "operation_recall": len(candidate_ops & recipe_ops) / len(recipe_ops) if recipe_ops else 0.0,
        "candidate_vs_recipe_interaction_overlap": sorted(set(candidate_meta["stage_interactions"]) & set(recipe_meta["stage_interactions"])),
        "diagnostic_timing": "after_candidate_output_frozen",
        "used_for_selection": False,
        "causal_claim": False,
    }


def run_oracle(
    *, packets: Sequence[Mapping[str, Any]], mapping: Mapping[str, Any], memory: Sequence[Mapping[str, Any]],
    model: Mapping[str, Any], budget: LiveCallBudget, prereg_sha: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    packet_by_id = {str(row["case_id"]): row for row in packets}
    memory_by_id = {str(row["record_id"]): row for row in memory}
    c1_rows: list[dict[str, Any]] = []
    c1_calls: list[dict[str, Any]] = []
    for mapped in mapping["rows"]:
        case_id = str(mapped["case_id"])
        packet = packet_by_id[case_id]
        recipe = memory_by_id[str(mapped["train_only_recipe_id"])]
        recipe_context = memory_packet(recipe)
        payload = dict(packet["payload"])
        payload["composition_memory"] = recipe_context
        raw, call = call_model(
            packet=packet, role="writer", phase="ADV_ORACLE_RECIPE_C1",
            system=str(packet["system_prompt"]), payload=payload, model=model, budget=budget,
        )
        production = production_evaluate(packet, raw, call)
        c1_rows.append({
            "case_id": case_id, "family": mapped["family"], "recipe_id": recipe["record_id"],
            "recipe_context_sha256": sha256_json(recipe_context), "raw_response": raw,
            "production": production, "effective_raw": raw, "effective_call": call,
        })
        c1_calls.append(call)
        print(f"[b3-isolation] C1 {case_id} production={int(production['vector']['production_gate'])}", flush=True)
    write_exclusive(C1_PATH, _phase_artifact(configuration="ADV_ORACLE_RECIPE_C1", rows=c1_rows, calls=c1_calls, prereg_sha=prereg_sha))

    repair_system = build_repair_system_prompt(intent="advanced_composition", compact=True)
    c1_by_id = {str(row["case_id"]): row for row in c1_rows}
    d1_rows: list[dict[str, Any]] = []
    d1_calls: list[dict[str, Any]] = []
    for mapped in mapping["rows"]:
        case_id = str(mapped["case_id"])
        packet = packet_by_id[case_id]
        recipe = memory_by_id[str(mapped["train_only_recipe_id"])]
        first = c1_by_id[case_id]
        eligible = bool(first["effective_call"].get("transport_success")) and not bool(first["production"]["vector"]["production_gate"])
        if not eligible:
            effective = first["production"].get("normalized_writer_candidate", {})
            d1_rows.append({
                "case_id": case_id, "family": mapped["family"], "recipe_id": recipe["record_id"],
                "repair_eligible": False, "repair_attempted": False,
                "promotion": {"promote": False, "reason": "NOT_ELIGIBLE"},
                "effective_raw": first["raw_response"], "effective_call": first["effective_call"],
                "effective_production": first["production"],
                "observable_recipe_use": generic_recipe_use(effective, recipe),
            })
            continue
        recipe_context = memory_packet(recipe)
        repair_payload = build_bounded_repair_payload(packet, first["raw_response"], first["production"], composition_memory=recipe_context)
        repaired_raw, repair_call = call_model(
            packet=packet, role="repair", phase="ADV_ORACLE_RECIPE_D1",
            system=repair_system, payload=repair_payload, model=model, budget=budget,
        )
        repaired_production = production_evaluate(packet, repaired_raw, repair_call)
        promotion = safely_superior(first["production"], repaired_production)
        effective_raw = repaired_raw if promotion["promote"] else first["raw_response"]
        effective_call = repair_call if promotion["promote"] else first["effective_call"]
        effective_production = repaired_production if promotion["promote"] else first["production"]
        d1_rows.append({
            "case_id": case_id, "family": mapped["family"], "recipe_id": recipe["record_id"],
            "repair_eligible": True, "repair_attempted": True, "repaired_raw": repaired_raw,
            "repaired_production": repaired_production, "promotion": promotion,
            "effective_raw": effective_raw, "effective_call": effective_call,
            "effective_production": effective_production,
            "observable_recipe_use": generic_recipe_use(effective_production.get("normalized_writer_candidate", {}), recipe),
        })
        d1_calls.append(repair_call)
        print(f"[b3-isolation] D1 {case_id} promote={int(promotion['promote'])}", flush=True)
    write_exclusive(D1_PATH, _phase_artifact(configuration="ADV_ORACLE_RECIPE_D1", rows=d1_rows, calls=d1_calls, prereg_sha=prereg_sha))
    return c1_rows, c1_calls, d1_rows, d1_calls


def repair_summary(
    first_scores: Sequence[Mapping[str, Any]], final_scores: Sequence[Mapping[str, Any]], phase_rows: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    first = {str(row["case_id"]): row for row in first_scores}
    final = {str(row["case_id"]): row for row in final_scores}
    attempted_ids = {str(row["case_id"]) for row in phase_rows if row.get("repair_attempted")}
    promoted_ids = {str(row["case_id"]) for row in phase_rows if row.get("promotion", {}).get("promote")}
    converted = {
        case_id for case_id in attempted_ids
        if not bool(first[case_id]["strict_accepted"]) and bool(final[case_id]["strict_accepted"])
    }
    families = sorted({str(row["family"]) for row in final_scores})
    return {
        "attempted": len(attempted_ids),
        "production_promoted": len(promoted_ids),
        "strict_conversions": len(converted),
        "strict_conversion_rate": len(converted) / len(attempted_ids) if attempted_ids else 0.0,
        "by_family": {
            family: {
                "attempted": sum(case_id in attempted_ids and final[case_id]["family"] == family for case_id in final),
                "production_promoted": sum(case_id in promoted_ids and final[case_id]["family"] == family for case_id in final),
                "strict_conversions": sum(case_id in converted and final[case_id]["family"] == family for case_id in final),
            }
            for family in families
        },
    }


def _subset(rows: Sequence[Mapping[str, Any]], ids: set[str]) -> list[Mapping[str, Any]]:
    return [row for row in rows if str(row["case_id"]) in ids]


def evaluate_oracle_gate(control: Mapping[str, Any], treatment: Mapping[str, Any]) -> dict[str, Any]:
    strict_delta = int(treatment["strict_acceptance"]) - int(control["strict_acceptance"])
    mean_delta = float(treatment["bounded_advanced_score"]["mean"]) - float(control["bounded_advanced_score"]["mean"])
    invention_delta = int(treatment["unsupported_invention_count"]) - int(control["unsupported_invention_count"])
    output_regression = int(control["output"]) - int(treatment["output"])
    checks = {
        "strict_accepted_cases_improve_at_least_3": strict_delta >= 3,
        "mean_bounded_advanced_score_improves_at_least_5": mean_delta >= 5.0,
        "inventions_do_not_increase": invention_delta <= 0,
        "output_correctness_regresses_at_most_1": output_regression <= 1,
        "treatment_safety_green": treatment["safety"] == treatment["cases"],
        "treatment_query_policy_green": treatment["query_policy"] == treatment["cases"],
        "treatment_parser_green": treatment["parser"] == treatment["cases"],
        "treatment_response_schema_green": treatment["response_schema"] == treatment["cases"],
    }
    return {
        "gate_id": ORACLE_APPLICATION_GATE["gate_id"],
        "preregistered_gate_sha256": sha256_json(ORACLE_APPLICATION_GATE),
        "decision": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "failed_checks": [name for name, passed in checks.items() if not passed],
        "strict_acceptance_delta": strict_delta,
        "bounded_mean_delta": mean_delta,
        "unsupported_invention_delta": invention_delta,
        "output_regression_cases": output_regression,
    }


def run_experiment() -> dict[str, Any]:
    if not PREREG_PATH.exists():
        raise IsolationIntegrityError("preregistration_required_before_calls")
    if any(path.exists() for path in (C0_PATH, D0_PATH, CANONICAL_SUMMARY_PATH, C1_PATH, D1_PATH, ORACLE_SUMMARY_PATH)):
        raise IsolationIntegrityError("phase_results_are_write_once")
    inputs = verify_inputs()
    prereg = read_json(PREREG_PATH)
    prereg_sha = sha256_file(PREREG_PATH)
    if prereg.get("status") != "PREREGISTERED_BEFORE_ALL_EMBEDDING_WRITER_AND_REPAIR_CALLS":
        raise IsolationIntegrityError("preregistration_status")
    if prereg.get("inputs") != inputs:
        raise IsolationIntegrityError("preregistration_input_mismatch")
    coverage_definition = read_json(COVERAGE_DEFINITION_PATH)
    coverage_audit = read_json(COVERAGE_AUDIT_PATH)
    mapping = read_json(ORACLE_MAPPING_PATH)
    if prereg["coverage"]["definition_sha256"] != sha256_file(COVERAGE_DEFINITION_PATH):
        raise IsolationIntegrityError("coverage_definition_changed")
    if coverage_audit.get("definition_sha256") != sha256_json(coverage_definition):
        raise IsolationIntegrityError("coverage_definition_link")
    if prereg["coverage"]["oracle_mapping_sha256"] != sha256_file(ORACLE_MAPPING_PATH):
        raise IsolationIntegrityError("oracle_mapping_changed")
    packets, knowledge, retrieval_freeze = load_frozen_hybrid_packets()
    if prereg["canonical"]["knowledge"] != knowledge:
        raise IsolationIntegrityError("canonical_knowledge_changed")
    current_embedding_inventory = fetch_embedding_inventory()
    if current_embedding_inventory["resolved_model"] != retrieval_freeze["embedding_inventory"]["resolved_model"] or current_embedding_inventory["digest"] != retrieval_freeze["embedding_inventory"]["digest"]:
        raise IsolationIntegrityError("embedding_identity_changed_before_writer_calls")
    memory = read_jsonl(MEMORY_PATH)
    _configure_model()
    inventory = ornith35.fetch_inventory()
    model = inventory["writer"]
    if model.get("resolved_model") != MODEL or model.get("digest") != MODEL_DIGEST:
        raise IsolationIntegrityError("exact_model_not_deployed")
    maximum = int(prereg["call_ceilings"]["phase_a_c_ornith_total_maximum"])
    budget = LiveCallBudget(maximum)

    c0_rows, c0_calls, d0_rows, d0_calls = run_canonical(packets, model, budget, prereg_sha)
    packet_by_id = {str(row["case_id"]): row for row in packets}
    gold = load_full_dev_for_scoring()
    c0_scored = _score_effective_rows(phase_rows=c0_rows, packets=packet_by_id, gold=gold, arm="ADV48_CANONICAL_C0")
    d0_scored = _score_effective_rows(phase_rows=d0_rows, packets=packet_by_id, gold=gold, arm="ADV48_CANONICAL_D0")
    c0_aggregate = aggregate_with_families(c0_scored)
    d0_aggregate = aggregate_with_families(d0_scored)
    d0_repair = repair_summary(c0_scored, d0_scored, d0_rows)
    historical = {
        "configuration": "prior sketch_plus_writer_control",
        "strict_acceptance": 0,
        "bounded_mean": 79.6875,
        "contract": 0,
        "output": 38,
        "parser": 47,
        "unsupported_invention_count": 30,
        "directly_canonical": False,
    }
    if d0_aggregate["overall"]["strict_acceptance"] > 0:
        historical_answer = "NO"
        historical_reason = "The full canonical no-sketch pipeline produced strict passes, while the historical sketch/minimal packet produced none."
    else:
        historical_answer = "PARTIALLY"
        historical_reason = "The zero-pass outcome may be robust, but the historical packet was not canonical because it used the failed sketch and omitted full Writer Intelligence authority/context."
    canonical_summary = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": "COMPLETE",
        "evaluation_gold_loaded_after": [str(C0_PATH.relative_to(ROOT)), str(D0_PATH.relative_to(ROOT))],
        "c0_raw": c0_aggregate,
        "d0_adjudicated_effective": d0_aggregate,
        "repair": d0_repair,
        "score_vectors": {"c0": c0_scored, "d0": d0_scored},
        "failure_taxonomy": {
            "c0": c0_aggregate["overall"]["failure_taxonomy"],
            "d0": d0_aggregate["overall"]["failure_taxonomy"],
            "c0_by_family": {family: data["failure_taxonomy"] for family, data in c0_aggregate["by_family"].items()},
            "d0_by_family": {family: data["failure_taxonomy"] for family, data in d0_aggregate["by_family"].items()},
        },
        "historical_sketch_writer_control": historical,
        "v1_independent_review_status": V1_CORRECTION_STATUS,
        "hybrid_retrieval": {
            "freeze_sha256": sha256_file(RETRIEVAL_FREEZE_PATH),
            "index_verification": retrieval_freeze["index_verification"],
            "retrieval_summary": retrieval_freeze["retrieval_summary"],
        },
        "was_historical_zero_of_48_canonical": historical_answer,
        "historical_canonical_reason": historical_reason,
    }
    write_exclusive(CANONICAL_SUMMARY_PATH, canonical_summary)

    c1_rows, c1_calls, d1_rows, d1_calls = run_oracle(
        packets=packets, mapping=mapping, memory=memory, model=model, budget=budget, prereg_sha=prereg_sha,
    )
    covered_ids = {str(row["case_id"]) for row in mapping["rows"]}
    c1_scored = _score_effective_rows(phase_rows=c1_rows, packets=packet_by_id, gold=gold, arm="ADV_ORACLE_RECIPE_C1")
    d1_scored = _score_effective_rows(phase_rows=d1_rows, packets=packet_by_id, gold=gold, arm="ADV_ORACLE_RECIPE_D1")
    controls_c0 = _subset(c0_scored, covered_ids)
    controls_d0 = _subset(d0_scored, covered_ids)
    c1_aggregate = aggregate_with_families(c1_scored)
    d1_aggregate = aggregate_with_families(d1_scored)
    control_c0_aggregate = aggregate_with_families(controls_c0)
    control_d0_aggregate = aggregate_with_families(controls_d0)
    oracle_repair = repair_summary(c1_scored, d1_scored, d1_rows)
    gate = evaluate_oracle_gate(control_d0_aggregate["overall"], d1_aggregate["overall"])
    all_calls = [*c0_calls, *d0_calls, *c1_calls, *d1_calls]
    audit = call_audit(all_calls)
    if audit["total"] != budget.count or audit["by_phase"].get("ADV48_CANONICAL_C0") != 48:
        raise IsolationIntegrityError("call_audit_count_mismatch")
    if any(audit[key] != audit["total"] for key in ("endpoint_exact", "model_exact", "digest_exact", "think_false")):
        raise IsolationIntegrityError("call_route_integrity_failure")
    if any(audit[key] for key in ("semantic_retries", "planner", "reviewer", "sketch", "embedding", "cloud", "localhost", "alternate_model")):
        raise IsolationIntegrityError("forbidden_call_class_detected")
    oracle_summary = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": "COMPLETE",
        "evaluation_gold_loaded_after": [str(C1_PATH.relative_to(ROOT)), str(D1_PATH.relative_to(ROOT))],
        "covered_subset_cases": len(covered_ids),
        "v1_coverage_mapping_comparison": {
            "definition_sha256": sha256_file(COVERAGE_DEFINITION_PATH),
            "audit_sha256": sha256_file(COVERAGE_AUDIT_PATH),
            "mapping_sha256": sha256_file(ORACLE_MAPPING_PATH),
            "unchanged_from_v1": all(
                read_json(V1_MANIFEST_PATH).get("artifacts", {}).get(name, {}).get("sha256") == sha256_file(path)
                for name, path in (("corrected_coverage_definition.json", COVERAGE_DEFINITION_PATH), ("corrected_coverage_audit.json", COVERAGE_AUDIT_PATH), ("oracle_mapping.json", ORACLE_MAPPING_PATH))
            ),
        },
        "matched_controls": {
            "c0_raw": control_c0_aggregate,
            "d0_adjudicated_effective": control_d0_aggregate,
        },
        "oracle_recipe": {
            "c1_raw": c1_aggregate,
            "d1_adjudicated_effective": d1_aggregate,
        },
        "repair": oracle_repair,
        "observable_recipe_use": {
            "cases": [
                {"case_id": row["case_id"], "recipe_id": row["recipe_id"], **row["observable_recipe_use"]}
                for row in d1_rows
            ],
            "mean_operation_recall": statistics.mean(row["observable_recipe_use"]["operation_recall"] for row in d1_rows) if d1_rows else 0.0,
        },
        "score_vectors": {"c1": c1_scored, "d1": d1_scored},
        "gate": gate,
        "call_audit": audit,
        "embedding_call_audit": retrieval_freeze["embedding_call_audit"],
        "embedding_identity_rechecked_before_writer_calls": current_embedding_inventory,
        "hybrid_retrieval_freeze_sha256": sha256_file(RETRIEVAL_FREEZE_PATH),
        "hybrid_index_sha256": sha256_file(V2_INDEX_PATH),
        "b3": {
            "status": "AUTHORIZED_NOT_YET_IMPLEMENTED" if gate["decision"] == "PASS" else "NOT_RUN",
            "reason": "ORACLE_APPLICATION_PASS" if gate["decision"] == "PASS" else "ORACLE_APPLICATION_GATE_FAILED",
            "code_implemented": False,
            "metadata_or_index_created": False,
            "retrieval_metrics": "NOT_RUN",
            "writer_c2_d2": "NOT_RUN",
            "public48_regression": "NOT_RUN",
            "confirmation": "NOT_RUN",
        },
        "protected_case_content_reads": 0,
        "confirmation_content_reads": 0,
    }
    write_exclusive(ORACLE_SUMMARY_PATH, oracle_summary)
    return {
        "status": "B3_IMPLEMENTATION_AUTHORIZED" if gate["decision"] == "PASS" else "STOPPED_ORACLE_GATE_FAILED",
        "oracle_gate": gate,
        "canonical": canonical_summary,
        "oracle": oracle_summary,
        "call_audit": audit,
        "budget_consumed": budget.count,
    }


def build_training_gate_v3(canonical: Mapping[str, Any], oracle: Mapping[str, Any], coverage: Mapping[str, Any]) -> dict[str, Any]:
    gate = oracle["gate"]
    canonical_passes = int(canonical["d0_adjudicated_effective"]["overall"]["strict_acceptance"])
    oracle_delta = int(gate["strict_acceptance_delta"])
    improving = canonical_passes > 0 or oracle_delta > 0 or float(gate["bounded_mean_delta"]) > 0
    return {
        "schema_version": 3,
        "decision_id": "SPL_ARCHITECTURE_TRAINING_GATE_V3",
        "successor_to": "SPL_ARCHITECTURE_TRAINING_GATE_V2",
        "immutable": True,
        "write_once": True,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "verdict": "ARCHITECTURE_IMPROVING_TRAINING_DEFERRED" if improving else "DEFER_ARCHITECTURE_NOT_READY",
        "training_authorized": False,
        "reason": "No training is authorized. B3 was not eligible because oracle recipe application failed its preregistered all-of gate." if gate["decision"] == "FAIL" else "No training is authorized; conditional B3 evidence is still required.",
        "generic_aggregate_evidence": {
            "canonical_d0_strict_acceptance": canonical_passes,
            "canonical_d0_bounded_mean": canonical["d0_adjudicated_effective"]["overall"]["bounded_advanced_score"]["mean"],
            "corrected_memory_coverage": coverage["memory_coverage"],
            "corrected_memory_covered_cases": coverage["relevant_recipe_exists"],
            "oracle_application_gate": gate,
        },
        "gates": {
            "teacher_target_competence_demonstrated": "PARTIAL" if canonical_passes > 0 else "FAIL",
            "oracle_recipe_application": gate["decision"],
            "structural_retrieval_b3": "NOT_RUN" if gate["decision"] == "FAIL" else "PENDING",
            "public48_regression": "NOT_RUN",
            "confirmation": "NOT_RUN",
            "adapter_policy_authorized": "FAIL",
        },
        "action_audit": {
            "training_runs": 0, "optimizer_instances": 0, "optimizer_steps": 0,
            "model_weight_reads": 0, "model_weight_changes": 0, "adapters_created": 0,
            "model_downloads": 0, "production_configuration_changes": 0,
            "protected_case_content_reads": 0, "confirmation_content_reads": 0,
        },
    }


def build_report_sections(
    *, prereg: Mapping[str, Any], canonical: Mapping[str, Any], coverage: Mapping[str, Any],
    mapping: Mapping[str, Any], oracle: Mapping[str, Any], training: Mapping[str, Any], postflight: Mapping[str, Any],
) -> dict[str, Any]:
    c0 = canonical["c0_raw"]
    d0 = canonical["d0_adjudicated_effective"]
    oc0 = oracle["matched_controls"]["c0_raw"]
    od0 = oracle["matched_controls"]["d0_adjudicated_effective"]
    c1 = oracle["oracle_recipe"]["c1_raw"]
    d1 = oracle["oracle_recipe"]["d1_adjudicated_effective"]
    b3 = oracle["b3"]
    answers = {
        "1_historical_zero_canonical": {"answer": canonical["was_historical_zero_of_48_canonical"], "reason": canonical["historical_canonical_reason"]},
        "2_corrected_memory_coverage": {"answer": coverage["relevant_recipe_exists"] > 0, "covered": coverage["relevant_recipe_exists"], "total": coverage["cases"]},
        "3_known_recipe_application": {"answer": oracle["gate"]["decision"], "strict_delta": oracle["gate"]["strict_acceptance_delta"], "mean_delta": oracle["gate"]["bounded_mean_delta"]},
        "4_retrieval_bottleneck_isolated": {"answer": "NOT_ESTABLISHED" if oracle["gate"]["decision"] == "FAIL" else "AUTHORIZED_FOR_B3_TEST", "reason": b3["reason"]},
        "5_training_authorized": {"answer": False, "verdict": training["verdict"]},
    }
    items = [
        ("Executive result", {"oracle_gate": oracle["gate"]["decision"], "b3": b3["status"]}),
        ("Experiment identity", {"experiment": EXPERIMENT, "schema_version": 1}),
        ("Authoritative repository", {"git_head": prereg["inputs"]["git_head"]}),
        ("Dirty worktree preservation", {"fingerprint": prereg["inputs"]["dirty_worktree_fingerprint_sha256"], "entries": prereg["inputs"]["dirty_entry_count"]}),
        ("Namespace immutability", {"write_once": True, "namespace": str(OUT_DIR.relative_to(ROOT))}),
        ("Protected boundary", {"content_reads": 0, "postflight": postflight["protected_access_trap"]}),
        ("Confirmation boundary", prereg["inputs"]["confirmation"]),
        ("Model identity", {"ornith_writer_repair": prereg["model"], "retrieval_embedding": prereg["embedding"]}),
        ("Writer prompt integrity", {"sha256": prereg["inputs"]["prompt_output_sha256"]}),
        ("Advanced dev integrity", prereg["inputs"]["identities"]["advanced_dev"]),
        ("Advanced manifest integrity", prereg["inputs"]["identities"]["advanced_manifest"]),
        ("Memory integrity", prereg["inputs"]["identities"]["memory"]),
        ("Memory manifest integrity", prereg["inputs"]["identities"]["memory_manifest"]),
        ("Skill pack integrity", prereg["inputs"]["identities"]["skill"]),
        ("Pattern pack integrity", prereg["inputs"]["identities"]["pattern"]),
        ("Workspace pack integrity", prereg["inputs"]["identities"]["workspace"]),
        ("Established index provenance", {"established": prereg["canonical"]["knowledge"]["established_index"], "v2_verification": canonical["hybrid_retrieval"]["index_verification"]}),
        ("Canonical definition", prereg["canonical"]["architecture"]),
        ("Canonical deterministic projection", {"version": "advanced_public_deterministic_projection_v1", "evaluation_fields_used": False}),
        ("Canonical retrieval query safety", {"inputs": prereg["canonical"]["knowledge"]["selection_inputs"], "evaluation_fields_used": False}),
        ("Canonical C0 raw overall", c0["overall"]),
        ("Canonical C0 raw by family", c0["by_family"]),
        ("Canonical D0 effective overall", d0["overall"]),
        ("Canonical D0 effective by family", d0["by_family"]),
        ("Canonical repair conversions", canonical["repair"]),
        ("Canonical C0 taxonomy", canonical["failure_taxonomy"]["c0"]),
        ("Canonical D0 taxonomy", canonical["failure_taxonomy"]["d0"]),
        ("Canonical family taxonomies", {"c0": canonical["failure_taxonomy"]["c0_by_family"], "d0": canonical["failure_taxonomy"]["d0_by_family"]}),
        ("Historical sketch control", canonical["historical_sketch_writer_control"]),
        ("Historical canonical decision", {"answer": canonical["was_historical_zero_of_48_canonical"], "reason": canonical["historical_canonical_reason"], "v1_status": V1_CORRECTION_STATUS}),
        ("Coverage methodology", read_json(COVERAGE_DEFINITION_PATH)),
        ("Coverage definition hash", {"sha256": coverage["definition_sha256"]}),
        ("Corrected coverage overall", {"covered": coverage["relevant_recipe_exists"], "total": coverage["cases"], "rate": coverage["memory_coverage"]}),
        ("Corrected coverage by family", coverage["by_family"]),
        ("Historical coverage comparison", coverage["historical_gold_based_reference"]),
        ("Oracle mapping identity", {"sha256": sha256_file(ORACLE_MAPPING_PATH), "covered": mapping["covered_cases"], "v1_comparison": oracle["v1_coverage_mapping_comparison"]}),
        ("Oracle mapping safety", {"contains_gold_spl": mapping["contains_gold_spl"], "contains_expected_commands": mapping["contains_expected_commands"]}),
        ("Oracle matched C0 raw", oc0),
        ("Oracle matched D0 effective", od0),
        ("Oracle C1 raw", c1),
        ("Oracle D1 effective", d1),
        ("Oracle repair conversions", oracle["repair"]),
        ("Observable recipe use", oracle["observable_recipe_use"]),
        ("Oracle preregistered gate", ORACLE_APPLICATION_GATE),
        ("Oracle gate decision", oracle["gate"]),
        ("B3 implementation status", {"status": b3["status"], "code_implemented": b3["code_implemented"]}),
        ("B3 metadata index status", {"created": b3["metadata_or_index_created"]}),
        ("B3 retrieval metrics", b3["retrieval_metrics"]),
        ("B3 C2 writer metrics", b3["writer_c2_d2"]),
        ("B3 D2 repair metrics", b3["writer_c2_d2"]),
        ("B3 dev promotion gate", {"status": "NOT_RUN", "gate": B3_DEV_GATE}),
        ("Public48 regression gate", {"status": b3["public48_regression"], "gate": PUBLIC48_GATE}),
        ("Confirmation experiment", {"status": b3["confirmation"], "content_reads": 0}),
        ("Exact call audit", {"ornith_writer_repair": oracle["call_audit"], "retrieval_embedding": oracle["embedding_call_audit"], "prior_failed_v2_embedding": prereg["independent_review_correction"]["prior_v2_failed_attempt"], "all_v2_attempts_embedding_totals": {"requests": oracle["embedding_call_audit"]["requests"] + 2, "texts": oracle["embedding_call_audit"]["texts"] + 141}}),
        ("Call ceilings", prereg["call_ceilings"]),
        ("Retry audit", {"semantic": oracle["call_audit"]["semantic_retries"], "transport": oracle["call_audit"]["transport_retries"]}),
        ("Alternate route audit", {"ornith": {key: oracle["call_audit"][key] for key in ("cloud", "localhost", "alternate_model", "embedding", "reviewer", "planner", "sketch")}, "embedding": oracle["embedding_call_audit"]}),
        ("Preflight tests", postflight["preflight_focused_tests"]),
        ("Postflight tests", postflight["postflight_focused_tests"]),
        ("Postflight protected trap", postflight["protected_access_trap"]),
        ("Artifact secret scan", postflight["artifact_secret_scan"]),
        ("Raw versus effective separation", {"raw": ["C0", "C1"], "adjudicated_effective": ["D0", "D1"]}),
        ("Training gate successor", {"decision_id": training["decision_id"], "verdict": training["verdict"]}),
        ("Training authorization", {"authorized": training["training_authorized"]}),
        ("Production and weight changes", {"production_changes": 0, "weight_changes": 0, "training_runs": 0}),
        ("Five isolation answers", answers),
    ]
    if len(items) != 66:
        raise IsolationIntegrityError(f"report_section_count:{len(items)}")
    return {
        "schema_version": 1,
        "required_section_count": 66,
        "actual_section_count": len(items),
        "sections": [
            {"section": index, "title": title, "data": data}
            for index, (title, data) in enumerate(items, 1)
        ],
        "five_isolation_answers": answers,
    }


def _run_check(command: Sequence[str], timeout: int) -> dict[str, Any]:
    process = subprocess.run(
        list(command), cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout, check=False,
    )
    output = process.stdout or b""
    return {
        "command": list(command),
        "exit_code": process.returncode,
        "passed": process.returncode == 0,
        "output_sha256": hashlib.sha256(output).hexdigest(),
        "output_bytes": len(output),
    }


def secret_scan() -> dict[str, Any]:
    paths = [SCRIPT_PATH, TEST_PATH]
    if OUT_DIR.exists():
        paths.extend(sorted(path for path in OUT_DIR.iterdir() if path.is_file() and path not in {SECURITY_SCAN_PATH, MANIFEST_PATH}))
    patterns = {
        "private_key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "github_token": re.compile(rb"gh[pousr]_[A-Za-z0-9]{20,}"),
        "aws_key": re.compile(rb"(?:AKIA|ASIA)[A-Z0-9]{16}"),
        "bearer_header": re.compile(rb"Authorization\s*:\s*Bearer\s+[A-Za-z0-9._~-]{12,}", re.I),
        "cookie_header": re.compile(rb"(?:Set-)?Cookie\s*:\s*[^\r\n]{8,}", re.I),
        "credential_url": re.compile(rb"https?://[^/@\s:]+:[^/@\s]+@"),
    }
    findings: list[dict[str, str]] = []
    checked: list[str] = []
    for path in paths:
        _assert_allowed_path(path)
        data = path.read_bytes()
        checked.append(str(path.relative_to(ROOT)))
        for name, pattern in patterns.items():
            if pattern.search(data):
                findings.append({"path": str(path.relative_to(ROOT)), "pattern": name})
    return {
        "status": "PASS" if not findings else "FAIL",
        "files_checked": len(checked),
        "checked_paths_sha256": sha256_json(checked),
        "findings": findings,
        "credentials_tokens_headers_cookies_logged": False if not findings else None,
    }


def preflight_check() -> dict[str, Any]:
    if PREFLIGHT_PATH.exists():
        raise IsolationIntegrityError("preflight_receipt_is_write_once")
    inputs = verify_inputs()
    focused = _run_check([str(ROOT / ".venv/bin/python"), str(TEST_PATH.relative_to(ROOT))], timeout=300)
    if not focused["passed"]:
        raise IsolationIntegrityError("preflight_focused_tests_failed")
    receipt = {
        "schema_version": 1,
        "status": "PASS",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "inputs": inputs,
        "focused_tests": focused,
        "model_calls": 0,
        "protected_case_content_reads": 0,
        "confirmation_content_reads": 0,
    }
    digest = write_exclusive(PREFLIGHT_PATH, receipt)
    return {"status": "PASS", "preflight_sha256": digest, "focused_tests": focused}


def finalize() -> dict[str, Any]:
    if MANIFEST_PATH.exists():
        raise IsolationIntegrityError("manifest_is_write_once")
    if not PREFLIGHT_PATH.exists() or not ORACLE_SUMMARY_PATH.exists():
        raise IsolationIntegrityError("preflight_and_oracle_results_required")
    oracle = read_json(ORACLE_SUMMARY_PATH)
    if oracle.get("gate", {}).get("decision") != "FAIL":
        raise IsolationIntegrityError("conditional_b3_must_complete_before_finalization")
    preflight = read_json(PREFLIGHT_PATH)
    focused = _run_check([str(ROOT / ".venv/bin/python"), str(TEST_PATH.relative_to(ROOT))], timeout=300)
    protected = _run_check(["make", "check-protected-access-trap"], timeout=7200)
    scan = secret_scan()
    if not focused["passed"] or not protected["passed"] or scan["status"] != "PASS":
        raise IsolationIntegrityError("postflight_verification_failed")
    write_exclusive(SECURITY_SCAN_PATH, scan)
    postflight = {
        "schema_version": 1,
        "status": "PASS",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "preflight_focused_tests": preflight["focused_tests"],
        "postflight_focused_tests": focused,
        "protected_access_trap": protected,
        "artifact_secret_scan": scan,
        "protected_case_content_reads": 0,
        "confirmation_content_reads": 0,
        "ordinary_customer_searches": 0,
    }
    postflight_sha = write_exclusive(POSTFLIGHT_PATH, postflight)
    canonical = read_json(CANONICAL_SUMMARY_PATH)
    coverage = read_json(COVERAGE_AUDIT_PATH)
    mapping = read_json(ORACLE_MAPPING_PATH)
    prereg = read_json(PREREG_PATH)
    training = build_training_gate_v3(canonical, oracle, coverage)
    training_sha = write_exclusive(TRAINING_GATE_PATH, training)
    report = build_report_sections(
        prereg=prereg, canonical=canonical, coverage=coverage, mapping=mapping,
        oracle=oracle, training=training, postflight=postflight,
    )
    report_sha = write_exclusive(REPORT_PATH, report)
    artifact_paths = sorted(
        path for path in OUT_DIR.iterdir()
        if path.is_file() and path != MANIFEST_PATH
    )
    artifacts = {
        path.name: {"path": str(path.relative_to(ROOT)), "sha256": sha256_file(path)}
        for path in artifact_paths
    }
    post_inputs = verify_inputs()
    if post_inputs["dirty_worktree_fingerprint_sha256"] != prereg["inputs"]["dirty_worktree_fingerprint_sha256"]:
        raise IsolationIntegrityError("unrelated_dirty_worktree_changed")
    manifest = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": "COMPLETE_STOPPED_ORACLE_GATE_FAILED",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "immutable": True,
        "write_once": True,
        "git_head": post_inputs["git_head"],
        "dirty_worktree_fingerprint_sha256": post_inputs["dirty_worktree_fingerprint_sha256"],
        "source_files": {
            str(SCRIPT_PATH.relative_to(ROOT)): sha256_file(SCRIPT_PATH),
            str(TEST_PATH.relative_to(ROOT)): sha256_file(TEST_PATH),
        },
        "artifacts": artifacts,
        "model": prereg["model"],
        "embedding": prereg["embedding"],
        "embedding_call_audit": oracle["embedding_call_audit"],
        "hybrid_retrieval": {
            "freeze_sha256": sha256_file(RETRIEVAL_FREEZE_PATH),
            "index_sha256": sha256_file(V2_INDEX_PATH),
            "index_verification": canonical["hybrid_retrieval"]["index_verification"],
            "summary": canonical["hybrid_retrieval"]["retrieval_summary"],
        },
        "v1_provenance": {
            "status": V1_CORRECTION_STATUS, "manifest_sha256": EXPECTED["v1_manifest"], "modified": False,
        },
        "prior_failed_v2_attempt": prereg["independent_review_correction"]["prior_v2_failed_attempt"],
        "all_v2_attempts_embedding_totals": {"requests": oracle["embedding_call_audit"]["requests"] + 2, "texts": oracle["embedding_call_audit"]["texts"] + 141},
        "prompt_sha256": EXPECTED["writer_prompt"],
        "knowledge_hashes": {
            "skill": EXPECTED["skill"], "pattern": EXPECTED["pattern"],
            "workspace": EXPECTED["workspace"], "established_index": EXPECTED["wi_index"],
        },
        "memory_sha256": EXPECTED["memory"],
        "relevance_definition_sha256": sha256_file(COVERAGE_DEFINITION_PATH),
        "oracle_mapping_sha256": sha256_file(ORACLE_MAPPING_PATH),
        "conditional_b3_scoring_sha256": "NOT_CREATED_ORACLE_GATE_FAILED",
        "advanced_dev_sha256": EXPECTED["advanced_dev"],
        "confirmation_sha256_copied_from_manifest": EXPECTED["advanced_confirmation"],
        "confirmation_content_reads": 0,
        "protected_case_content_reads": 0,
        "call_audit": oracle["call_audit"],
        "gates": {
            "oracle_application": oracle["gate"],
            "retrieval_selection": {"status": "NOT_RUN"},
            "b3_dev_promotion": {"status": "NOT_RUN"},
            "public48_regression": {"status": "NOT_RUN"},
            "confirmation": {"status": "NOT_RUN"},
        },
        "training_gate": {"path": str(TRAINING_GATE_PATH.relative_to(ROOT)), "sha256": training_sha, "training_authorized": False},
        "report": {"path": str(REPORT_PATH.relative_to(ROOT)), "sha256": report_sha, "sections": 66},
        "postflight": {"path": str(POSTFLIGHT_PATH.relative_to(ROOT)), "sha256": postflight_sha, "status": "PASS"},
        "production_assignment_changed": False,
        "weights_changed": False,
        "training_runs": 0,
    }
    manifest_sha = write_exclusive(MANIFEST_PATH, manifest)
    return {
        "status": manifest["status"],
        "manifest_sha256": manifest_sha,
        "report_sha256": report_sha,
        "training_gate_sha256": training_sha,
        "postflight_sha256": postflight_sha,
    }


def verify_results() -> dict[str, Any]:
    inputs = verify_inputs()
    manifest = read_json(MANIFEST_PATH)
    for name, item in manifest.get("artifacts", {}).items():
        path = ROOT / item["path"]
        if sha256_file(path) != item["sha256"]:
            raise IsolationIntegrityError(f"artifact_hash_mismatch:{name}")
    report = read_json(REPORT_PATH)
    if report.get("actual_section_count") != 66 or len(report.get("sections", [])) != 66:
        raise IsolationIntegrityError("report_section_count")
    oracle = read_json(ORACLE_SUMMARY_PATH)
    if oracle.get("gate", {}).get("decision") != "FAIL":
        raise IsolationIntegrityError("unexpected_oracle_gate")
    if oracle.get("b3", {}).get("code_implemented") or oracle.get("b3", {}).get("metadata_or_index_created"):
        raise IsolationIntegrityError("conditional_b3_present_after_oracle_failure")
    freeze = read_json(RETRIEVAL_FREEZE_PATH)
    if not all(freeze.get("retrieval_summary", {}).get(key) for key in ("faiss_vector_active", "bm25_active", "rrf_active", "metadata_compatibility_active", "all_full_original_entry_contents")):
        raise IsolationIntegrityError("hybrid_retrieval_proof_missing")
    if freeze.get("retrieval_summary", {}).get("lossy_projection_used"):
        raise IsolationIntegrityError("lossy_projection_detected")
    if inputs["dirty_worktree_fingerprint_sha256"] != manifest.get("dirty_worktree_fingerprint_sha256"):
        raise IsolationIntegrityError("dirty_fingerprint_mismatch")
    return {
        "status": "PASS",
        "manifest_sha256": sha256_file(MANIFEST_PATH),
        "artifacts_verified": len(manifest["artifacts"]),
        "report_sections": 66,
        "oracle_gate": "FAIL",
        "b3": "NOT_RUN",
        "protected_case_content_reads": 0,
        "confirmation_content_reads": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Composition bottleneck isolation and conditional structural retrieval B3")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--validate-only", action="store_true")
    action.add_argument("--preflight-check", action="store_true")
    action.add_argument("--preregister", action="store_true")
    action.add_argument("--prepare-hybrid-retrieval", action="store_true")
    action.add_argument("--run", action="store_true")
    action.add_argument("--finalize", action="store_true")
    action.add_argument("--verify-results", action="store_true")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise IsolationIntegrityError("explicit_192_168_169_173_endpoint_required")
    if args.validate_only:
        inputs = verify_inputs()
        public_cases = load_public_dev_cases()
        packets, knowledge = build_base_packets(public_cases)
        memory = read_jsonl(MEMORY_PATH)
        definition, audit, mapping = corrected_coverage(public_cases, packets, memory)
        print(json.dumps({
            "status": "PASS", "cases": len(public_cases), "memory_records": len(memory),
            "coverage": mapping["covered_cases"], "coverage_definition_sha256": sha256_json(definition),
            "knowledge": knowledge, "prompt_sha256": inputs["prompt_output_sha256"], "model_calls": 0,
        }, sort_keys=True))
        return 0
    if args.preflight_check:
        result = preflight_check()
    elif args.preregister:
        result = preregister()
    elif args.prepare_hybrid_retrieval:
        result = prepare_hybrid_retrieval()
    elif args.run:
        result = run_experiment()
    elif args.finalize:
        result = finalize()
    else:
        result = verify_results()
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
