#!/usr/bin/env python3
"""Immutable Ornith 1.5 9B Q4_K_M baseline on public ADV48 development."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import getpass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import socket
import statistics
import subprocess
from typing import Any, Mapping, Sequence

import httpx

import run_composition_bottleneck_isolation_b3_v2_r1 as canonical
from run_public_adversarial_spl_challenge import LiveCallBudget
import run_spl_writer_intelligence_granite30b_capacity_v2 as model_runner
import run_writer_bakeoff_ornith9_q4_v1 as ornith9
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment
from spl_candidate_validation import validate_spl_with_parser
from spl_writer_prompt import build_repair_system_prompt, build_writer_system_prompt


ROOT = Path(__file__).resolve().parents[1]
EXPERIMENT = "ORNITH9B_ADV48_BASELINE_V1"
OUT = ROOT / "artifacts/benchmark/ornith9b_adv48_baseline_v1"
SCRIPT = ROOT / "scripts/run_ornith9b_adv48_baseline_v1.py"
ENVIRONMENT = OUT / "environment.json"
MODEL_IDENTITY = OUT / "model_identity.json"
INPUT_FREEZE = OUT / "input_freeze.json"
C0 = OUT / "adv48_ornith9b_c0.json"
D0 = OUT / "adv48_ornith9b_d0.json"
FAMILY = OUT / "family_summary.json"
TAXONOMY = OUT / "failure_taxonomy.json"
PARSER = OUT / "parser_validation.json"
RESOURCE = OUT / "resource_metrics.json"
COMPARISON = OUT / "comparison_9b_vs_35b.json"
PRESENTATION = OUT / "presentation_summary.json"
SECURITY = OUT / "security_scan.json"
MANIFEST = OUT / "ornith9b_adv48_baseline_v1_manifest.json"

ENDPOINT = "http://192.0.2.173:11434"
MODEL = "hf.co/ornith-ai/Ornith-1.5-9B-GGUF:Q4_K_M"
MODEL_DIGEST = "580b55f1a756c5c133c1164373e658676113187de07908c5dd3acaca5cfefdd1"
WRITER_PROMPT = "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1"
DEV_CASES = 48

CANONICAL_DIR = ROOT / "artifacts/benchmark/composition_bottleneck_isolation_b3_v2_r1"
PACKET_FREEZE = CANONICAL_DIR / "hybrid_retrieval_freeze.json"
CANONICAL_35_SUMMARY = CANONICAL_DIR / "canonical_summary_taxonomy.json"
CANONICAL_35_MANIFEST = CANONICAL_DIR / "composition_bottleneck_v2_r1_manifest.json"
HISTORICAL_9B_MANIFEST = ROOT / "artifacts/benchmark/writer_bakeoff_ornith9_q4_v1/ornith9_q4_v1_manifest.json"
HISTORICAL_9B_RESULT = ROOT / "artifacts/benchmark/writer_bakeoff_ornith9_q4_v1/ornith9_q4_v1_c_workspace_tf.json"
HISTORICAL_35_RESULT = ROOT / "artifacts/benchmark/writer_bakeoff_ornith_v1/writer_bakeoff_ornith35_v2_c_workspace_rag.json"
HISTORICAL_35_MANIFEST = ROOT / "artifacts/benchmark/writer_bakeoff_ornith_v1/writer_bakeoff_ornith35_v2_manifest.json"
ADV_DEV = ROOT / "benchmarks/advanced_composition_v1/dev.jsonl"
ADV_MANIFEST = ROOT / "benchmarks/advanced_composition_v1/manifest.json"
SKILL = ROOT / "benchmarks/spl_writer_intelligence_v1_skill_pack.jsonl"
PATTERN = ROOT / "benchmarks/spl_writer_intelligence_v1_pattern_pack.jsonl"
WORKSPACE = ROOT / "benchmarks/spl_writer_intelligence_v1_workspace_pack.jsonl"
WI_MANIFEST = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_manifest.json"
WI_INDEX = ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_faiss.index"
V11_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json"
HUMANEVAL_SUITE = ROOT / "artifacts/spl_native_sft_feasibility_v1/generic_coding_preservation_suite.json"

EXPECTED = {
    "git_head": "5b3583eecb608dfb3dd826a93b92000f7dd54908",
    "canonical_runner": "71fcd3a343c983783b4aaab6f36df566032100d5f95f6b206dc58eb8515fd819",
    "model_runner": "39f94dc4357392c0322f5d2e9731edbf19162e22253013fc9a10daf35e398d6f",
    "ornith9_runner": "dd450534a756ae0629e94212b38e5c1659f23e2fbec941ba7d094287c0df13f1",
    "packet_freeze": "2c9213580f8522c52915d4ed5880085bef31c3b97bcecc51081c3bba5a978f1a",
    "canonical_35_summary": "d564392a44d15bdf59afa18ec72c00b5a857f3f28b42443f394537e9371a1c57",
    "canonical_35_manifest": "3aa4cff9d01d76a866f4624760a8047e4396cacc0593ebbbffe11afa48edaa3e",
    "historical_9b_manifest": "3556608713b94a89bf106cc2d6105c90b3538645107cffcfb2d818cef36e4d22",
    "advanced_dev": "335c3aeec5c65da2a38b9c28dc3bcb103d97b019529aaf8e0325456942df2630",
    "advanced_manifest": "c7836a4cc0d209beb17dd3be78ef98c56fc7c0bb9968affb5c99aabe3e322d9f",
    "advanced_confirmation_manifest_only": "2c4475232382951739181a170e1526c9021ec5e78206bd193c67f2031ba4b146",
    "skill": "fa6bd1f8d2000a2722e1512923ef11b5dfe8d581dd0ca2ea7cf394be1b74487c",
    "pattern": "2762082318d6680c3e8c624041a09b92bd9e83b7e7e9eaa3bba8a880e57e8b11",
    "workspace": "156c8b8fc4f8e352f1300f5f7959adddd4de7ab951a7c566206e09dc0bd1c265",
    "wi_manifest": "52a0d3c2a5e666b2b787dadb7b34b393972b181c67d04ee82df911a6bea0b1ba",
    "wi_index": "fe5ecf5032d94f9e589a27feb5f3f3ee5bf2d82685fd3e3d0a816fa6888dee7c",
}
INPUTS = {
    "canonical_runner": ROOT / "scripts/run_composition_bottleneck_isolation_b3_v2_r1.py",
    "model_runner": ROOT / "scripts/run_spl_writer_intelligence_granite30b_capacity_v2.py",
    "ornith9_runner": ROOT / "scripts/run_writer_bakeoff_ornith9_q4_v1.py",
    "packet_freeze": PACKET_FREEZE,
    "canonical_35_summary": CANONICAL_35_SUMMARY,
    "canonical_35_manifest": CANONICAL_35_MANIFEST,
    "historical_9b_manifest": HISTORICAL_9B_MANIFEST,
    "advanced_dev": ADV_DEV,
    "advanced_manifest": ADV_MANIFEST,
    "skill": SKILL,
    "pattern": PATTERN,
    "workspace": WORKSPACE,
    "wi_manifest": WI_MANIFEST,
    "wi_index": WI_INDEX,
}
PROFILE = {
    "profile": "ORNITH9B_ADV48_CANONICAL_THINKING_DISABLED",
    "num_ctx": 16_384,
    "num_predict": 4_096,
    "keep_alive": "10m",
    "timeout_seconds": 600,
    "temperature": 0.0,
    "seed": 17,
    "max_concurrency": 1,
    "transport_circuit_breaker": 2,
    "unusable_response_circuit_breaker": 2,
    "thinking_control": "disabled",
    "top_level_think": False,
}
OUTPUT_PATHS = (
    ENVIRONMENT, MODEL_IDENTITY, INPUT_FREEZE, C0, D0, FAMILY, TAXONOMY,
    PARSER, RESOURCE, COMPARISON, PRESENTATION, SECURITY, MANIFEST,
)


class BaselineIntegrityError(RuntimeError):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha_json(value: Any) -> str:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise BaselineIntegrityError(f"json_not_object:{path}")
    return value


def write_once(path: Path, value: Mapping[str, Any]) -> str:
    data = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False).encode() + b"\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(path, 0o444)
    return hashlib.sha256(data).hexdigest()


def git_output(*args: str) -> bytes:
    result = subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", *args],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return result.stdout


def dirty_fingerprint() -> dict[str, Any]:
    own = str(SCRIPT.relative_to(ROOT))
    prefix = str(OUT.relative_to(ROOT))
    kept = []
    for record in git_output("status", "--porcelain=v1", "-z").split(b"\0"):
        if not record:
            continue
        path = record[3:].decode("utf-8", errors="surrogateescape")
        if path == own or path.startswith(prefix):
            continue
        kept.append(record)
    raw = b"\0".join(kept) + (b"\0" if kept else b"")
    return {"sha256": hashlib.sha256(raw).hexdigest(), "entry_count": len(kept)}


def command_evidence(command: Sequence[str], *, timeout: float = 900.0) -> dict[str, Any]:
    result = subprocess.run(
        list(command),
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    return {
        "command": list(command),
        "exit_code": result.returncode,
        "passed": result.returncode == 0,
        "output_bytes": len(result.stdout),
        "output_sha256": hashlib.sha256(result.stdout).hexdigest(),
    }


def verify_inputs() -> dict[str, Any]:
    head = git_output("rev-parse", "HEAD").decode().strip()
    if head != EXPECTED["git_head"]:
        raise BaselineIntegrityError(f"EXPERIMENT_INPUT_CHANGED:git_head:{head}")
    records = {}
    for name, path in INPUTS.items():
        actual = sha_file(path)
        if actual != EXPECTED[name]:
            raise BaselineIntegrityError(f"EXPERIMENT_INPUT_CHANGED:{name}:{actual}")
        records[name] = {"path": str(path.relative_to(ROOT)), "sha256": actual}
    manifest = read_json(ADV_MANIFEST)
    confirmation = manifest.get("artifact_sha256", {}).get("confirmation.jsonl", "")
    if confirmation != EXPECTED["advanced_confirmation_manifest_only"]:
        raise BaselineIntegrityError("EXPERIMENT_INPUT_CHANGED:confirmation_manifest_identity")
    system = build_writer_system_prompt(intent="", max_few_shots=0, compact=True)
    actual_prompt = hashlib.sha256(system.encode()).hexdigest()
    if actual_prompt != WRITER_PROMPT:
        raise BaselineIntegrityError("WRITER_PROMPT_IDENTITY_CHANGED")
    freeze = read_json(PACKET_FREEZE)
    packets = freeze.get("packets", [])
    if freeze.get("status") != "FROZEN_BEFORE_WRITER_CALLS" or len(packets) != DEV_CASES:
        raise BaselineIntegrityError("canonical_packet_freeze_invalid")
    forbidden = ("composition_memory", "spl_program_sketch", "factorized_composition", "r1_composition", "candidate_index")
    serialized = json.dumps(packets, sort_keys=True).casefold()
    if any(token in serialized for token in forbidden):
        raise BaselineIntegrityError("forbidden_architecture_in_canonical_packets")
    return {
        "git_head": head,
        "dirty_worktree": dirty_fingerprint(),
        "files": records,
        "writer_prompt_sha256": actual_prompt,
        "confirmation": {
            "status": "UNTOUCHED",
            "content_reads": 0,
            "model_calls": 0,
            "sha256_copied_from_public_manifest": confirmation,
        },
        "packet_count": len(packets),
        "packet_hashes_sha256": sha_json(freeze.get("packet_hashes", {})),
    }


def fetch_model_identity() -> dict[str, Any]:
    with httpx.Client(timeout=60.0, trust_env=False) as client:
        version = client.get(f"{ENDPOINT}/api/version")
        tags = client.get(f"{ENDPOINT}/api/tags")
        show = client.post(f"{ENDPOINT}/api/show", json={"model": MODEL})
    version.raise_for_status()
    tags.raise_for_status()
    show.raise_for_status()
    exact = [row for row in tags.json().get("models", []) if row.get("name") == MODEL]
    if len(exact) != 1 or exact[0].get("digest") != MODEL_DIGEST:
        raise BaselineIntegrityError("MODEL_IDENTITY_MISMATCH")
    shown = show.json()
    quant = str(shown.get("details", {}).get("quantization_level", ""))
    if quant != "Q4_K_M":
        raise BaselineIntegrityError("MODEL_IDENTITY_MISMATCH")
    row = exact[0]
    info = shown.get("model_info", {})
    return {
        "schema_version": 1,
        "created_at": now(),
        "status": "VERIFIED_EXACT",
        "endpoint": ENDPOINT,
        "ollama_version": version.json().get("version", ""),
        "tag": MODEL,
        "digest": row.get("digest"),
        "quantization": quant,
        "size_bytes": row.get("size", 0),
        "details": shown.get("details", row.get("details", {})),
        "model_info": {
            key: value for key, value in info.items()
            if key.startswith("general.") or "context_length" in key
        },
        "q8_used": False,
        "cloud_used": False,
        "alternate_writer_used": False,
    }


def configure_model() -> None:
    model_runner.MODEL = MODEL
    model_runner.MODEL_DIGEST = MODEL_DIGEST
    model_runner.EXPERIMENT = EXPERIMENT
    model_runner.RUN_LABEL = "ornith9b-adv48-baseline-v1"
    model_runner.SERVING_PROFILE = dict(PROFILE)
    if model_runner.ENDPOINT != ENDPOINT:
        raise BaselineIntegrityError("endpoint_changed")


def preflight() -> dict[str, Any]:
    if OUT.exists():
        raise BaselineIntegrityError("write_once_namespace_already_exists")
    inputs = verify_inputs()
    identity = fetch_model_identity()
    host = socket.gethostname()
    user = getpass.getuser()
    branch = git_output("branch", "--show-current").decode().strip()
    if (host, user, ROOT, branch) != ("rpi5", "devbot", Path("/home/operator/agtsmith"), "main"):
        raise BaselineIntegrityError(
            f"EXECUTION_HOST_MISMATCH:{host}:{user}:{ROOT}:{branch}"
        )
    trap = command_evidence(["make", "check-protected-access-trap"])
    if not trap["passed"]:
        raise BaselineIntegrityError("protected_access_trap_preflight_failed")
    environment = {
        "schema_version": 1,
        "created_at": now(),
        "hostname": host,
        "user": user,
        "repository": str(ROOT),
        "branch": branch,
        "git_head": inputs["git_head"],
        "dirty_worktree": inputs["dirty_worktree"],
        "inference_host": ENDPOINT,
        "declared_hardware": "ONE RTX 3090 24GB",
        "protected_access_trap_preflight": trap,
        "production_assignment_before": get_model_assignment(
            "OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER
        ),
    }
    freeze = read_json(PACKET_FREEZE)
    input_freeze = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "created_at": now(),
        "status": "FROZEN_BEFORE_ALL_WRITER_AND_REPAIR_CALLS",
        "runner_source_sha256": sha_file(SCRIPT),
        "inputs": inputs,
        "serving_profile": PROFILE,
        "architecture": {
            "canonical_no_sketch": True,
            "spl_program_sketch": False,
            "whole_query_composition_memory": False,
            "factorized_composition_memory": False,
            "composition_contract_additions": False,
            "r1_composition_realization": False,
            "candidate_search": False,
            "reviewer": False,
            "new_retrieval": False,
            "new_prompt": False,
        },
        "canonical_packet_source": {
            "path": str(PACKET_FREEZE.relative_to(ROOT)),
            "sha256": EXPECTED["packet_freeze"],
            "packet_count": len(freeze["packets"]),
            "knowledge": freeze["knowledge"],
            "retrieval_summary": freeze["retrieval_summary"],
            "new_embedding_calls": 0,
        },
        "call_budget": {
            "first_attempt_exact": 48,
            "repair_maximum": 48,
            "semantic_retries": 0,
            "reviewer": 0,
            "planner": 0,
            "candidate_search": 0,
            "alternate_model": 0,
            "q8": 0,
        },
        "evaluation_gold_access_before_generation_freeze": False,
        "protected_case_content_reads": 0,
        "confirmation_content_reads": 0,
        "training_runs": 0,
        "optimizer_steps": 0,
        "adapter_parameters": 0,
        "model_weight_changes": "none",
    }
    hashes = {
        "environment.json": write_once(ENVIRONMENT, environment),
        "model_identity.json": write_once(MODEL_IDENTITY, identity),
        "input_freeze.json": write_once(INPUT_FREEZE, input_freeze),
    }
    return {"status": "PASS", "artifacts": hashes, "model_calls": 0}


def call_model(
    *, packet: Mapping[str, Any], role: str, phase: str, system: str,
    payload: dict[str, Any], model: Mapping[str, Any], budget: LiveCallBudget,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if canonical.contains_forbidden_payload_key(payload):
        raise BaselineIntegrityError(f"forbidden_key_in_model_payload:{packet['case_id']}:{phase}")
    raw, call = model_runner.call_30b(
        case_id=str(packet["case_id"]),
        role=role,
        system=system,
        payload=payload,
        model=dict(model),
        contract=canonical.compact_contract(packet["contract"]),
        budget=budget,
    )
    call.update({
        "phase": phase,
        "call_index": budget.count,
        "semantic_retry": False,
        "transport_retry_count": 0,
        "payload_forbidden_key_scan": "PASS",
    })
    return canonical._public_raw(raw), call


def phase_artifact(
    configuration: str,
    rows: Sequence[Mapping[str, Any]],
    calls: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "configuration": configuration,
        "status": "FROZEN_BEFORE_EVALUATION_GOLD_SCORING",
        "created_at": now(),
        "input_freeze_sha256": sha_file(INPUT_FREEZE),
        "rows": list(rows),
        "model_calls": list(calls),
        "evaluation_gold_access_before_freeze": False,
    }


def run_generation() -> dict[str, Any]:
    if not all(path.exists() for path in (ENVIRONMENT, MODEL_IDENTITY, INPUT_FREEZE)):
        raise BaselineIntegrityError("preflight_required")
    if C0.exists() or D0.exists():
        raise BaselineIntegrityError("generation_artifacts_are_write_once")
    input_freeze = read_json(INPUT_FREEZE)
    if sha_file(SCRIPT) != input_freeze["runner_source_sha256"]:
        raise BaselineIntegrityError("runner_changed_after_preflight")
    frozen_inputs = input_freeze["inputs"]
    current = verify_inputs()
    if frozen_inputs != current:
        raise BaselineIntegrityError("preflight_inputs_changed")
    identity = fetch_model_identity()
    configure_model()
    freeze = read_json(PACKET_FREEZE)
    packets = freeze["packets"]
    model = {
        "resolved_model": identity["tag"],
        "digest": identity["digest"],
    }
    budget = LiveCallBudget(96)
    c0_rows: list[dict[str, Any]] = []
    c0_calls: list[dict[str, Any]] = []
    for packet in packets:
        raw, call = call_model(
            packet=packet,
            role="writer",
            phase="ADV48_ORNITH9B_C0",
            system=str(packet["system_prompt"]),
            payload=dict(packet["payload"]),
            model=model,
            budget=budget,
        )
        production = canonical.production_evaluate(packet, raw, call)
        c0_rows.append({
            "case_id": packet["case_id"],
            "family": packet["family"],
            "raw_response": raw,
            "production": production,
            "packet_hashes": packet["packet_hashes"],
            "retrieval_ids": packet["retrieval_ids"],
            "retrieval_query_sha256": packet["retrieval_query_sha256"],
            "effective_raw": raw,
            "effective_call": call,
        })
        c0_calls.append(call)
        print(
            f"[ornith9b-adv48] C0 {packet['case_id']} "
            f"production={int(production['vector']['production_gate'])}",
            flush=True,
        )
    if len(c0_calls) != DEV_CASES:
        raise BaselineIntegrityError("first_attempt_call_count")
    c0_sha = write_once(C0, phase_artifact("ADV48_ORNITH9B_C0", c0_rows, c0_calls))

    repair_system = build_repair_system_prompt(intent="advanced_composition", compact=True)
    d0_rows: list[dict[str, Any]] = []
    d0_calls: list[dict[str, Any]] = []
    by_id = {str(row["case_id"]): row for row in c0_rows}
    for packet in packets:
        first = by_id[str(packet["case_id"])]
        eligible = bool(first["effective_call"].get("transport_success")) and not bool(
            first["production"]["vector"]["production_gate"]
        )
        if not eligible:
            d0_rows.append({
                "case_id": packet["case_id"],
                "family": packet["family"],
                "repair_eligible": False,
                "repair_attempted": False,
                "promotion": {"promote": False, "reason": "NOT_ELIGIBLE"},
                "effective_raw": first["raw_response"],
                "effective_call": first["effective_call"],
                "effective_production": first["production"],
            })
            continue
        payload = canonical.build_bounded_repair_payload(
            packet, first["raw_response"], first["production"]
        )
        repaired_raw, repair_call = call_model(
            packet=packet,
            role="repair",
            phase="ADV48_ORNITH9B_D0",
            system=repair_system,
            payload=payload,
            model=model,
            budget=budget,
        )
        repaired_production = canonical.production_evaluate(packet, repaired_raw, repair_call)
        promotion = canonical.safely_superior(first["production"], repaired_production)
        use_repair = bool(promotion["promote"])
        d0_rows.append({
            "case_id": packet["case_id"],
            "family": packet["family"],
            "repair_eligible": True,
            "repair_attempted": True,
            "repaired_raw": repaired_raw,
            "repaired_call": repair_call,
            "repaired_production": repaired_production,
            "promotion": promotion,
            "effective_raw": repaired_raw if use_repair else first["raw_response"],
            "effective_call": repair_call if use_repair else first["effective_call"],
            "effective_production": repaired_production if use_repair else first["production"],
        })
        d0_calls.append(repair_call)
        print(
            f"[ornith9b-adv48] D0 {packet['case_id']} promote={int(use_repair)}",
            flush=True,
        )
    d0_sha = write_once(D0, phase_artifact("ADV48_ORNITH9B_D0", d0_rows, d0_calls))
    return {
        "status": "GENERATION_FROZEN",
        "c0_sha256": c0_sha,
        "d0_sha256": d0_sha,
        "first_attempts": len(c0_calls),
        "repairs": len(d0_calls),
        "total_model_calls": budget.count,
    }


def compact_parser(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "status": raw.get("status"),
        "passed": bool(raw.get("passed")),
        "available": bool(raw.get("available")),
        "reason_code": raw.get("reason_code"),
        "http_status": raw.get("http_status"),
        "commands": list(raw.get("commands", [])),
        "duration_ms": raw.get("duration_ms", 0),
        "auth_kind": raw.get("auth_kind", ""),
    }


def query_from_production(production: Mapping[str, Any]) -> str:
    return str(production.get("query_args", {}).get("query", ""))


def real_parser_validation(
    c0_rows: Sequence[Mapping[str, Any]],
    d0_rows: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], dict[tuple[str, str], dict[str, Any]]]:
    rows = []
    lookup = {}
    for first in c0_rows:
        case_id = str(first["case_id"])
        result = compact_parser(validate_spl_with_parser(query_from_production(first["production"])))
        record = {"case_id": case_id, "candidate": "C0", **result}
        rows.append(record)
        lookup[(case_id, "C0")] = record
    for repair in d0_rows:
        if not repair.get("repair_attempted"):
            continue
        case_id = str(repair["case_id"])
        result = compact_parser(
            validate_spl_with_parser(query_from_production(repair["repaired_production"]))
        )
        record = {"case_id": case_id, "candidate": "REPAIR", **result}
        rows.append(record)
        lookup[(case_id, "REPAIR")] = record
    counts = Counter(str(row["reason_code"]) for row in rows)
    summary = {
        "attempted": len(rows),
        "passed": sum(bool(row["passed"]) for row in rows),
        "c0_attempted": len(c0_rows),
        "c0_passed": sum(bool(lookup[(str(row["case_id"]), "C0")]["passed"]) for row in c0_rows),
        "repair_attempted": sum(bool(row.get("repair_attempted")) for row in d0_rows),
        "repair_passed": sum(
            bool(lookup[(str(row["case_id"]), "REPAIR")]["passed"])
            for row in d0_rows if row.get("repair_attempted")
        ),
        "environment_dependency": sum(
            not bool(row["available"]) for row in rows
        ),
        "syntax_rejected": counts.get("SPL_PARSE_SYNTAX_REJECTED", 0),
        "operational_failure": sum(
            not bool(row["passed"])
            and row["reason_code"] not in {"SPL_PARSE_SYNTAX_REJECTED", "SPL_PARSE_QUERY_MISSING"}
            for row in rows
        ),
        "normal_searches": 0,
        "event_retrieval": 0,
        "customer_data_ingestion": 0,
        "credentials_persisted": False,
    }
    return {
        "schema_version": 1,
        "created_at": now(),
        "status": "REAL_SPLUNK_PARSE_ONLY_POST_GENERATION_FREEZE",
        "endpoint_path": "/services/search/v2/parser",
        "parse_only": True,
        "enable_lookups": False,
        "reload_macros": False,
        "summary": summary,
        "rows": rows,
    }, lookup


def apply_real_parser(score: dict[str, Any], parser: Mapping[str, Any]) -> None:
    score["metrics"]["canonical_structural_parser"] = bool(score["metrics"]["parser"])
    score["metrics"]["parser"] = bool(parser.get("passed"))
    score["real_splunk_parser"] = dict(parser)
    if not parser.get("passed"):
        score["strict_accepted"] = False
        if score["failure_category"] == "PASS":
            score["failure_category"] = "PARSER"


def stats(values: Sequence[float]) -> dict[str, Any]:
    ordered = sorted(values)
    if not ordered:
        return {"count": 0, "sum": 0, "mean": 0, "median": 0, "p95": 0, "min": 0, "max": 0}
    return {
        "count": len(ordered),
        "sum": sum(ordered),
        "mean": statistics.mean(ordered),
        "median": statistics.median(ordered),
        "p95": ordered[math.ceil(0.95 * len(ordered)) - 1],
        "min": ordered[0],
        "max": ordered[-1],
    }


def performance(calls: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    valid = [call for call in calls if call.get("transport_success")]
    latencies = [float(call.get("latency_ms", 0)) for call in valid]
    prompts = [float(call.get("usage", {}).get("prompt_eval_count", 0) or 0) for call in valid]
    generated = [float(call.get("usage", {}).get("eval_count", 0) or 0) for call in valid]
    speeds = []
    total_seconds = 0.0
    for call in valid:
        usage = call.get("usage", {})
        seconds = float(usage.get("eval_duration_ms", 0) or 0) / 1000.0
        total_seconds += seconds
        if seconds:
            speeds.append(float(usage.get("eval_count", 0) or 0) / seconds)
    return {
        "transport_successes": len(valid),
        "latency_ms": stats(latencies),
        "prompt_tokens": stats(prompts),
        "generated_tokens": stats(generated),
        "generation_tokens_per_second": {
            "per_call": stats(speeds),
            "aggregate": sum(generated) / total_seconds if total_seconds else 0.0,
        },
    }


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
        "candidate_search": 0,
        "q8": 0,
        "cloud": 0,
        "localhost": 0,
        "alternate_model": 0,
    }


def failure_taxonomy(
    scores: Sequence[Mapping[str, Any]],
    gold: Mapping[str, Mapping[str, Any]],
    effective_rows: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    for score in scores:
        if score["strict_accepted"]:
            continue
        case_id = str(score["case_id"])
        case = gold[case_id]
        query = query_from_production(effective_rows[case_id]["effective_production"])
        seen = [item.casefold() for item in canonical.spl_commands(query)]
        required = [str(item).casefold() for item in case.get("oracle", {}).get("required_commands", [])]
        missing = [item for item in required if item not in seen]
        notes = " ".join(str(item) for item in score.get("bounded_advanced_notes", [])).casefold()
        categories = set()
        if missing or "required_terms" in notes:
            categories.add("required operation omitted")
        if "command_sequence" in notes:
            categories.update(("command/operation realization", "dependency"))
        if any(item in missing for item in ("mvexpand", "transaction", "streamstats", "eventstats")):
            categories.add("row behavior")
        if any(item in missing for item in ("mvexpand", "dedup")) or "cardinal" in notes:
            categories.add("cardinality")
        if any(item in missing for item in ("eventstats", "streamstats")) or "granular" in notes:
            categories.add("granularity")
        if "eval" in missing or any(token in notes for token in ("derived", "ratio", "formula")):
            categories.add("derived metric")
        if "post_aggregation" in notes or "post-aggregation" in notes:
            categories.add("post-aggregation filter")
        if "field" in notes and any(token in notes for token in ("lost", "missing", "liveness")):
            categories.add("field liveness")
        if not score["metrics"].get("output"):
            categories.add("projection")
        if int(score["metrics"].get("unsupported_invention_count", 0)):
            categories.add("workspace invention")
        if not score["metrics"].get("parser"):
            categories.add("parser failure")
        if not categories:
            categories.add("other")
        counts.update(categories)
    ordered = (
        "required operation omitted", "command/operation realization", "dependency",
        "field liveness", "row behavior", "cardinality", "granularity",
        "derived metric", "post-aggregation filter", "projection",
        "workspace invention", "parser failure", "other",
    )
    return {
        "schema_version": 1,
        "created_at": now(),
        "status": "PUBLIC_DEVELOPMENT_POST_FREEZE_AGGREGATE_ONLY",
        "unsolved_cases": sum(not bool(row["strict_accepted"]) for row in scores),
        "aggregate_counts": {name: int(counts[name]) for name in ordered},
        "case_level_failure_evidence_persisted": False,
        "category_overlap_allowed": True,
        "unsupported_claims": {
            "field liveness": "reported only when deterministic score notes support it"
        },
    }


def classify(nine: Mapping[str, Any], thirty_five: Mapping[str, Any]) -> str:
    strict_delta = int(nine["strict_acceptance"]) - int(thirty_five["strict_acceptance"])
    bounded_delta = float(nine["bounded_advanced_score"]["mean"]) - float(
        thirty_five["bounded_advanced_score"]["mean"]
    )
    parser_drop = int(thirty_five["parser"]) - int(nine["parser"])
    output_drop = int(thirty_five["output"]) - int(nine["output"])
    invention_increase = int(nine["unsupported_invention_count"]) - int(
        thirty_five["unsupported_invention_count"]
    )
    safety_ok = parser_drop <= 2 and output_drop <= 2 and invention_increase <= 3
    if strict_delta >= 3 or (bounded_delta > 5 and safety_ok):
        return "9B_SURPRISINGLY_STRONG"
    if bounded_delta < -5 or parser_drop > 2 or output_drop > 2 or invention_increase > 3:
        return "9B_MATERIALLY_WEAKER"
    return "9B_NEAR_PARITY"


def scan_artifacts(paths: Sequence[Path]) -> dict[str, Any]:
    forbidden_key_names = {"authorization", "cookie", "set-cookie", "splunk_lab_bearer_token"}
    text_patterns = {
        "bearer_token": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE),
        "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "aws_access_key": re.compile(r"\b(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{12,}\b"),
    }
    findings = []

    def walk(value: Any, path: str) -> None:
        if isinstance(value, Mapping):
            for key, item in value.items():
                if str(key).casefold() in forbidden_key_names:
                    findings.append({"kind": "forbidden_key", "path": path, "key": str(key)})
                walk(item, f"{path}.{key}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, f"{path}[{index}]")
        elif isinstance(value, str):
            for name, pattern in text_patterns.items():
                if pattern.search(value):
                    findings.append({"kind": name, "path": path})

    for path in paths:
        walk(read_json(path), path.name)
    return {
        "schema_version": 1,
        "created_at": now(),
        "status": "PASS" if not findings else "FAIL",
        "files_scanned": [path.name for path in paths],
        "findings": findings,
        "credentials_persisted": bool(findings),
        "certificate_material_detected": any(row["kind"] == "private_key" for row in findings),
        "purpose": "Prevent persistence of credentials, authorization material, cookies, keys, or tokens.",
    }


def finalize() -> dict[str, Any]:
    if not all(path.exists() for path in (C0, D0)):
        raise BaselineIntegrityError("generation_freeze_required")
    if any(path.exists() for path in (FAMILY, TAXONOMY, PARSER, RESOURCE, COMPARISON, PRESENTATION, SECURITY, MANIFEST)):
        raise BaselineIntegrityError("final_artifacts_are_write_once")
    input_freeze = read_json(INPUT_FREEZE)
    if sha_file(SCRIPT) != input_freeze["runner_source_sha256"]:
        raise BaselineIntegrityError("runner_changed_after_preflight")
    frozen_inputs = input_freeze["inputs"]
    current_inputs = verify_inputs()
    if current_inputs != frozen_inputs:
        raise BaselineIntegrityError("inputs_changed_before_scoring")
    c0 = read_json(C0)
    d0 = read_json(D0)
    c0_rows = c0["rows"]
    d0_rows = d0["rows"]
    if len(c0_rows) != DEV_CASES or len(d0_rows) != DEV_CASES:
        raise BaselineIntegrityError("generation_case_count")

    parser_artifact, parser_lookup = real_parser_validation(c0_rows, d0_rows)
    parser_sha = write_once(PARSER, parser_artifact)

    # Public ADV48 evaluation truth is first loaded only after both generations are immutable.
    gold = canonical.load_full_dev_for_scoring()
    packet_by_id = {
        str(row["case_id"]): row for row in read_json(PACKET_FREEZE)["packets"]
    }
    c0_scores = []
    d0_scores = []
    d0_by_id = {str(row["case_id"]): row for row in d0_rows}
    for row in c0_rows:
        case_id = str(row["case_id"])
        score = canonical.advanced_score(
            case=gold[case_id],
            packet=packet_by_id[case_id],
            raw=row["effective_raw"],
            call=row["effective_call"],
            arm="ADV48_ORNITH9B_C0",
        )
        apply_real_parser(score, parser_lookup[(case_id, "C0")])
        c0_scores.append(score)
    for row in d0_rows:
        case_id = str(row["case_id"])
        score = canonical.advanced_score(
            case=gold[case_id],
            packet=packet_by_id[case_id],
            raw=row["effective_raw"],
            call=row["effective_call"],
            arm="ADV48_ORNITH9B_D0",
        )
        parser_key = "REPAIR" if row.get("promotion", {}).get("promote") else "C0"
        apply_real_parser(score, parser_lookup[(case_id, parser_key)])
        d0_scores.append(score)

    c0_aggregate = canonical.aggregate_with_families(c0_scores)
    d0_aggregate = canonical.aggregate_with_families(d0_scores)
    repair = canonical.repair_summary(c0_scores, d0_scores, d0_rows)
    repair["structurally_valid_real_parser"] = parser_artifact["summary"]["repair_passed"]

    family_payload = {
        "schema_version": 1,
        "created_at": now(),
        "families": {
            name: {
                "c0": c0_aggregate["by_family"][name],
                "d0": d0_aggregate["by_family"][name],
            }
            for name in sorted(c0_aggregate["by_family"])
        },
        "family_count": len(c0_aggregate["by_family"]),
        "cases_per_family": 4,
    }
    family_sha = write_once(FAMILY, family_payload)
    taxonomy_payload = failure_taxonomy(
        d0_scores, gold, {str(row["case_id"]): row for row in d0_rows}
    )
    taxonomy_sha = write_once(TAXONOMY, taxonomy_payload)

    configure_model()
    c0_calls = c0["model_calls"]
    repair_calls = d0["model_calls"]
    all_calls = [*c0_calls, *repair_calls]
    audit = call_audit(all_calls)
    if audit["by_phase"].get("ADV48_ORNITH9B_C0") != 48 or len(repair_calls) > 48:
        raise BaselineIntegrityError("model_call_budget_violation")
    if any(audit[key] != audit["total"] for key in ("endpoint_exact", "model_exact", "digest_exact", "think_false")):
        raise BaselineIntegrityError("model_route_or_profile_violation")
    if any(audit[key] for key in ("semantic_retries", "planner", "reviewer", "sketch", "embedding", "candidate_search", "q8", "cloud", "localhost", "alternate_model")):
        raise BaselineIntegrityError("forbidden_call_class")
    memory = model_runner.process_memory()
    size = int(memory.get("size", 0) or 0)
    size_vram = int(memory.get("size_vram", 0) or 0)
    resource_payload = {
        "schema_version": 1,
        "created_at": now(),
        "single_gpu": {
            "status": "PASS",
            "inference_host": ENDPOINT,
            "device_class": "ONE_RTX_3090_24GB_ESTABLISHED_HOST",
            "additional_full_size_model_used": False,
            "ollama_loaded_model_count_matching_target": int(memory.get("name") == MODEL),
        },
        "ollama_process": memory,
        "gpu_allocation_bytes": size_vram,
        "gpu_allocation_gib": size_vram / (1024 ** 3),
        "host_ram_attributable_bytes_if_reported": max(0, size - size_vram),
        "host_ram_attributable_gib_if_reported": max(0, size - size_vram) / (1024 ** 3),
        "configured_context_size": PROFILE["num_ctx"],
        "c0": performance(c0_calls),
        "repair": performance(repair_calls),
        "all_calls": performance(all_calls),
        "model_call_audit": audit,
    }
    resource_sha = write_once(RESOURCE, resource_payload)

    thirty_five = read_json(CANONICAL_35_SUMMARY)["d0_adjudicated_effective"]
    thirty_five_overall = thirty_five["overall"]
    nine_overall = d0_aggregate["overall"]
    classification = classify(nine_overall, thirty_five_overall)
    family_comparison = {
        name: {
            "9b": d0_aggregate["by_family"][name],
            "35b": thirty_five["by_family"][name],
            "strict_delta": (
                d0_aggregate["by_family"][name]["strict_acceptance"]
                - thirty_five["by_family"][name]["strict_acceptance"]
            ),
            "bounded_score_delta": (
                d0_aggregate["by_family"][name]["bounded_advanced_score"]["mean"]
                - thirty_five["by_family"][name]["bounded_advanced_score"]["mean"]
            ),
        }
        for name in sorted(d0_aggregate["by_family"])
    }
    comparison_payload = {
        "schema_version": 1,
        "created_at": now(),
        "classification": classification,
        "9b": nine_overall,
        "35b_frozen_reference": thirty_five_overall,
        "delta_9b_minus_35b": {
            "strict": nine_overall["strict_acceptance"] - thirty_five_overall["strict_acceptance"],
            "bounded_score": (
                nine_overall["bounded_advanced_score"]["mean"]
                - thirty_five_overall["bounded_advanced_score"]["mean"]
            ),
            "parser": nine_overall["parser"] - thirty_five_overall["parser"],
            "output": nine_overall["output"] - thirty_five_overall["output"],
            "inventions": (
                nine_overall["unsupported_invention_count"]
                - thirty_five_overall["unsupported_invention_count"]
            ),
        },
        "family_comparison": family_comparison,
        "runtime": {
            "9b_adv48_c0": resource_payload["c0"],
            "35b_adv48_c0_frozen": {
                "latency_median_ms": 5172.0,
                "latency_p95_ms": 6207.0,
                "per_call_generation_tokens_per_second_median": 137.78118539298106,
                "aggregate_generation_tokens_per_second": 137.20323072854626,
                "prompt_tokens_total": 216241,
                "generated_tokens_total": 22405,
            },
            "9b_vram_bytes": size_vram,
            "35b_vram_bytes_frozen": 21652947597,
        },
        "comparison_limitations": [
            "35B parser figure is its frozen canonical structural parser metric.",
            "9B strict scoring additionally requires current real Splunk parse-only success.",
        ],
    }
    comparison_sha = write_once(COMPARISON, comparison_payload)

    historical_9b = read_json(HISTORICAL_9B_RESULT)
    historical_35 = read_json(HISTORICAL_35_MANIFEST)
    six_gib_assessment = (
        "STRONGLY_ALIGNED"
        if size_vram and size_vram <= 6 * 1024 ** 3 and classification != "9B_MATERIALLY_WEAKER"
        else "ALIGNED_WITH_LIMITATIONS"
        if size_vram and size_vram <= 8 * 1024 ** 3
        else "NOT_ALIGNED"
    )
    q8_followup = "NO"
    implication = (
        "CONTINUE_9B_SPECIALIZATION_PATH"
        if classification in {"9B_NEAR_PARITY", "9B_SURPRISINGLY_STRONG"}
        else "RECONSIDER_35B_FIRST"
    )
    recommendation = (
        "PROBE_9B_BF16_LORA_ON_3090"
        if implication == "CONTINUE_9B_SPECIALIZATION_PATH"
        else "RECONSIDER_35B_SPECIALIZATION"
    )
    presentation_payload = {
        "schema_version": 1,
        "created_at": now(),
        "rows": [
            {
                "model": "Ornith 1.5 35B-A3B Q4_K_M",
                "profile": "16K, think=false, RTX 3090",
                "historical_public_writer": "40/48",
                "adv48_strict": f"{thirty_five_overall['strict_acceptance']}/48",
                "adv48_bounded_score": thirty_five_overall["bounded_advanced_score"]["mean"],
                "parser": f"{thirty_five_overall['parser']}/48",
                "outputs": f"{thirty_five_overall['output']}/48",
                "inventions": thirty_five_overall["unsupported_invention_count"],
                "vram_gib": 21652947597 / (1024 ** 3),
                "relative_inference_speed": "1.00x frozen ADV48 reference",
            },
            {
                "model": "Ornith 1.5 9B Q4_K_M",
                "profile": "16K, think=false, RTX 3090",
                "historical_public_writer": "38/48",
                "adv48_strict": f"{nine_overall['strict_acceptance']}/48",
                "adv48_bounded_score": nine_overall["bounded_advanced_score"]["mean"],
                "parser": f"{nine_overall['parser']}/48",
                "outputs": f"{nine_overall['output']}/48",
                "inventions": nine_overall["unsupported_invention_count"],
                "vram_gib": size_vram / (1024 ** 3),
                "relative_inference_speed": (
                    resource_payload["c0"]["generation_tokens_per_second"]["aggregate"]
                    / 137.20323072854626
                    if resource_payload["c0"]["generation_tokens_per_second"]["aggregate"] else 0
                ),
            },
        ],
        "classification": classification,
        "approximately_6gb_goal": six_gib_assessment,
    }
    presentation_sha = write_once(PRESENTATION, presentation_payload)

    postflight_trap = command_evidence(["make", "check-protected-access-trap"])
    if not postflight_trap["passed"]:
        raise BaselineIntegrityError("protected_access_trap_postflight_failed")
    focused = command_evidence([
        str(ROOT / ".venv/bin/python"),
        "-m",
        "unittest",
        "-v",
        "scripts.test_bounded_candidate_diversity_v1",
    ])
    if not focused["passed"]:
        raise BaselineIntegrityError("relevant_regression_failed")
    production_after = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    production_before = read_json(ENVIRONMENT)["production_assignment_before"]
    if production_before != production_after:
        raise BaselineIntegrityError("production_assignment_changed")
    final_dirty = dirty_fingerprint()
    if final_dirty != current_inputs["dirty_worktree"]:
        raise BaselineIntegrityError("unrelated_worktree_changed")

    scan_paths = [
        ENVIRONMENT, MODEL_IDENTITY, INPUT_FREEZE, C0, D0, FAMILY, TAXONOMY,
        PARSER, RESOURCE, COMPARISON, PRESENTATION,
    ]
    security_payload = scan_artifacts(scan_paths)
    security_payload.update({
        "protected_access_trap_postflight": postflight_trap,
        "focused_regression": focused,
        "protected_case_content_reads": 0,
        "confirmation_content_reads": 0,
        "production_assignment_changed": False,
        "unrelated_dirty_worktree_unchanged": True,
    })
    if security_payload["status"] != "PASS":
        raise BaselineIntegrityError("secret_scan_failed")
    security_sha = write_once(SECURITY, security_payload)

    artifact_hashes = {
        path.name: {"path": str(path.relative_to(ROOT)), "sha256": sha_file(path)}
        for path in OUTPUT_PATHS if path.exists() and path != MANIFEST
    }
    manifest_payload = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "created_at": now(),
        "status": "PASS",
        "immutable": True,
        "write_once": True,
        "artifacts": artifact_hashes,
        "source_files": {
            str(SCRIPT.relative_to(ROOT)): input_freeze["runner_source_sha256"],
        },
        "git_head": current_inputs["git_head"],
        "dirty_worktree": final_dirty,
        "model": {
            "tag": MODEL,
            "digest": MODEL_DIGEST,
            "quantization": "Q4_K_M",
            "serving_profile": PROFILE,
        },
        "prompt_sha256": WRITER_PROMPT,
        "knowledge_hashes": {
            "skill": EXPECTED["skill"],
            "pattern": EXPECTED["pattern"],
            "workspace": EXPECTED["workspace"],
            "faiss": EXPECTED["wi_index"],
        },
        "advanced_dev_sha256": EXPECTED["advanced_dev"],
        "confirmation_manifest_sha256_without_content_read": EXPECTED["advanced_confirmation_manifest_only"],
        "parser_configuration_identity": sha_json({
            "module": "spl_candidate_validation.validate_spl_with_parser",
            "path": "/services/search/v2/parser",
            "parse_only": True,
            "enable_lookups": False,
            "reload_macros": False,
        }),
        "c0": c0_aggregate,
        "d0": d0_aggregate,
        "repair": repair,
        "classification": classification,
        "approximately_6gb_goal": six_gib_assessment,
        "q8_follow_up_needed": q8_followup,
        "step0_status": {
            "public_writer_48": {
                "status": "FROZEN",
                "score": "38/48",
                "artifact": str(HISTORICAL_9B_RESULT.relative_to(ROOT)),
                "sha256": sha_file(HISTORICAL_9B_RESULT),
                "aggregate": historical_9b["aggregate"],
            },
            "v1_1_dev": {
                "status": "V1_1_DEV_STEP0_MISSING_EXACT_9B_MODEL",
                "corpus_manifest": str(V11_MANIFEST.relative_to(ROOT)),
                "corpus_manifest_sha256": sha_file(V11_MANIFEST),
            },
            "humaneval": {
                "status": "HUMANEVAL_STEP0_MISSING",
                "suite_frozen": True,
                "suite_path": str(HUMANEVAL_SUITE.relative_to(ROOT)),
                "suite_sha256": sha_file(HUMANEVAL_SUITE),
            },
            "public_deterministic_regressions": {
                "status": "PASS",
                "preflight": read_json(ENVIRONMENT)["protected_access_trap_preflight"],
                "postflight": postflight_trap,
                "focused": focused,
            },
        },
        "model_call_audit": audit,
        "parser_call_audit": parser_artifact["summary"],
        "protected_case_content_reads": 0,
        "confirmation_content_reads": 0,
        "production_changes": "none",
        "training_runs": 0,
        "optimizer_steps": 0,
        "adapter_parameters": 0,
        "model_weight_changes": "none",
        "q8_runs": 0,
        "specialization_target_implication": implication,
        "next_recommendation": recommendation,
        "historical_35b_public_writer": historical_35["aggregate"]["d"],
        "manifest_self_hash": "EXTERNAL_SHA256_OF_THIS_FILE",
    }
    manifest_sha = write_once(MANIFEST, manifest_payload)
    return {
        "status": "PASS",
        "manifest_sha256": manifest_sha,
        "classification": classification,
        "c0": c0_aggregate["overall"],
        "d0": d0_aggregate["overall"],
        "repairs": repair,
        "approximately_6gb_goal": six_gib_assessment,
        "q8_follow_up_needed": q8_followup,
        "specialization_target_implication": implication,
        "next_recommendation": recommendation,
        "artifact_hashes": {
            **artifact_hashes,
            MANIFEST.name: {
                "path": str(MANIFEST.relative_to(ROOT)),
                "sha256": manifest_sha,
            },
        },
        "component_hashes": {
            "parser_validation": parser_sha,
            "family_summary": family_sha,
            "failure_taxonomy": taxonomy_sha,
            "resource_metrics": resource_sha,
            "comparison": comparison_sha,
            "presentation": presentation_sha,
            "security_scan": security_sha,
        },
    }


def verify_final() -> dict[str, Any]:
    manifest = read_json(MANIFEST)
    bad = []
    for name, record in manifest["artifacts"].items():
        path = ROOT / record["path"]
        if not path.exists() or sha_file(path) != record["sha256"]:
            bad.append(name)
    audit = manifest["model_call_audit"]
    checks = {
        "manifest_status": manifest.get("status") == "PASS",
        "artifact_hashes": not bad,
        "first_attempts_exact": audit["by_phase"].get("ADV48_ORNITH9B_C0") == 48,
        "repairs_bounded": audit["by_phase"].get("ADV48_ORNITH9B_D0", 0) <= 48,
        "route_exact": all(audit[key] == audit["total"] for key in ("endpoint_exact", "model_exact", "digest_exact", "think_false")),
        "protected_zero": manifest.get("protected_case_content_reads") == 0,
        "confirmation_zero": manifest.get("confirmation_content_reads") == 0,
        "no_training": manifest.get("training_runs") == 0 and manifest.get("optimizer_steps") == 0,
        "no_weights": manifest.get("model_weight_changes") == "none",
        "no_q8": manifest.get("q8_runs") == 0,
        "production_unchanged": manifest.get("production_changes") == "none",
    }
    return {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "bad_artifacts": bad,
        "manifest_sha256": sha_file(MANIFEST),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("preflight", "run", "finalize", "verify"))
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise BaselineIntegrityError("explicit_3090_endpoint_required")
    result = {
        "preflight": preflight,
        "run": run_generation,
        "finalize": finalize,
        "verify": verify_final,
    }[args.action]()
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("status") == "PASS" or result.get("status") == "GENERATION_FROZEN" else 1


if __name__ == "__main__":
    raise SystemExit(main())
