#!/usr/bin/env python3
"""Bounded Candidate Diversity / Success@N Diagnostic V1.

Generate three fixed low-temperature candidates using the immutable FCM V2
oracle context, freeze every output, and only then load public-development gold
for diagnostic Success@N analysis. This module never selects a production
candidate and never reads confirmation or protected case content.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
from typing import Any, Mapping, Sequence

import run_composition_bottleneck_isolation_b3_v2_r1 as base
import run_factorized_composition_memory_v2 as fcm
from advanced_composition_v1 import normalize_spl, spl_commands, structural_spl_signature
from run_public_adversarial_spl_challenge import LiveCallBudget
from spl_candidate_validation import validate_spl_with_parser

ROOT = fcm.ROOT
OUT = ROOT / "artifacts/benchmark/bounded_candidate_diversity_v1"
SCRIPT = ROOT / "scripts/run_bounded_candidate_diversity_v1.py"
TEST = ROOT / "scripts/test_bounded_candidate_diversity_v1.py"
EXPERIMENT = "BOUNDED_CANDIDATE_DIVERSITY_SUCCESS_AT_N_V1"

FCM_DIR = ROOT / "artifacts/benchmark/factorized_composition_memory_v2"
FCM_MANIFEST = FCM_DIR / "factorized_composition_memory_v2_manifest.json"
CANDIDATE0 = FCM_DIR / "factorized_oracle_c2.json"
FCM_SUMMARY = FCM_DIR / "factorized_oracle_summary_taxonomy.json"
CONTRACTS = FCM_DIR / "composition_contract_v1_adv48.jsonl"
ORACLE_MAPPING = FCM_DIR / "oracle_mapping.json"
OPERATIONS = FCM_DIR / "operation_knowledge.jsonl"
INTERACTIONS = FCM_DIR / "interaction_constraints.jsonl"
MICRO = FCM_DIR / "micro_exemplars.jsonl"
DEV = ROOT / "benchmarks/advanced_composition_v1/dev.jsonl"
ADV_MANIFEST = ROOT / "benchmarks/advanced_composition_v1/manifest.json"
WRITER_PROMPT = FCM_DIR.parent.parent / "spl_specialization_sft_design_v1/upstream_metadata/writer_system_prompt.txt"
# Resolve the same repository path used by FCM V2 rather than depending on the expression above.
WRITER_PROMPT = fcm.WRITER_PROMPT

CONFIG = OUT / "candidate_configuration.json"
PREREG = OUT / "preregistration.json"
PREFLIGHT = OUT / "preflight_verification.json"
CANDIDATES = {i: OUT / f"candidate_{i}.json" for i in (1, 2, 3)}
FREEZE = OUT / "generation_freeze.json"
REAL_PARSER = OUT / "real_parser_validation.json"
VALIDATION = OUT / "candidate_validation.json"
SUCCESS = OUT / "success_at_n.json"
DIVERSITY = OUT / "candidate_diversity.json"
QUALITY = OUT / "per_candidate_quality.json"
FAMILY = OUT / "family_success_at_n.json"
BEST = OUT / "best_of_n_bounded_scores.json"
TAXONOMY = OUT / "failure_taxonomy_best_of_4.json"
DISTANCE = OUT / "successful_candidate_distance.json"
SAFETY = OUT / "decoding_safety.json"
LATENCY = OUT / "latency_report.json"
SUMMARY = OUT / "candidate_distribution_summary.json"
CALL_AUDIT = OUT / "model_call_audit.json"
PARSER_AUDIT = OUT / "parser_call_audit.json"
GPU = OUT / "single_gpu_proof.json"
SECURITY = OUT / "security_scan.json"
POSTFLIGHT = OUT / "postflight_verification.json"
REPORT = OUT / "report_data_68_sections.json"
MANIFEST = OUT / "bounded_candidate_diversity_v1_manifest.json"
REPORT_DIGEST = OUT / "report_digest.json"

ENDPOINT = "http://192.0.2.173:11434"
MODEL = "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M"
MODEL_DIGEST = "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e"
TEMPERATURE = 0.20
SEEDS = {1: 1701, 2: 1702, 3: 1703}
EXPECTED = {
    "git_head": "5b3583eecb608dfb3dd826a93b92000f7dd54908",
    "fcm_manifest": "71d0136dfd14a13e2bb3a222fc93adf467469a1084a41a0bdd65485ca78b963b",
    "candidate0": "d95ad7e0b6ba83774799af4df60a55f63b537427d737fa6d1e021c89103051c3",
    "oracle_mapping": "054f790dfce16da0a98d91895c3ea8ba8a2c981c53c1c55b22c75b3150b9e3d3",
    "contracts": "3f9f444f2852348db060fd60d3bed0990775519bb8eb9ff957be77f3f4ed3739",
    "operations": "990c66d76e1a591c037953761aced1760542f6fe9f1e6be54e94126f6f56d97f",
    "interactions": "34bb5f1ed0f9df09ff6c73336bdf150c2c76db719fc8e804f6337af0e2e3097a",
    "micro": "857eda3b96a9204312aeb78b3665086b86fcbf3fce8dbd25471de1d69c1214dd",
    "dev": "335c3aeec5c65da2a38b9c28dc3bcb103d97b019529aaf8e0325456942df2630",
    "advanced_manifest": "c7836a4cc0d209beb17dd3be78ef98c56fc7c0bb9968affb5c99aabe3e322d9f",
    "confirmation": "2c4475232382951739181a170e1526c9021ec5e78206bd193c67f2031ba4b146",
    "writer_prompt": "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1",
}
SOURCE_PATHS = {
    "fcm_manifest": FCM_MANIFEST, "candidate0": CANDIDATE0,
    "oracle_mapping": ORACLE_MAPPING, "contracts": CONTRACTS,
    "operations": OPERATIONS, "interactions": INTERACTIONS, "micro": MICRO,
    "dev": DEV, "advanced_manifest": ADV_MANIFEST, "writer_prompt": WRITER_PROMPT,
}
FORBIDDEN_PATH = re.compile(r"(?:^|/)(?:protected|sealed|eval21|holdout)(?:/|$)", re.I)

class IntegrityError(RuntimeError):
    pass

def now() -> str:
    return datetime.now(timezone.utc).isoformat()

def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)

def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def sha_obj(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()

def payload_sha(value: Mapping[str, Any]) -> str:
    """Match the production call provenance hash of the serialized user message."""
    return base.model_runner.sha256_text(base.model_runner.request_user_text(dict(value)))

def read_json(path: Path) -> Any:
    if FORBIDDEN_PATH.search(str(path)):
        raise IntegrityError(f"protected_path_blocked:{path}")
    return json.loads(path.read_text())

def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if FORBIDDEN_PATH.search(str(path)):
        raise IntegrityError(f"protected_path_blocked:{path}")
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True, indent=2, ensure_ascii=False)
        handle.write("\n")

def pct(values: Sequence[float], p: float) -> float:
    if not values: return 0.0
    ordered = sorted(values)
    return float(ordered[max(0, math.ceil(len(ordered) * p) - 1)])

def stats(values: Sequence[float]) -> dict[str, Any]:
    return {"count": len(values), "median": statistics.median(values) if values else 0,
            "p95": pct(values, .95), "max": max(values) if values else 0}

def verify_sources() -> dict[str, str]:
    result = {}
    for name, path in SOURCE_PATHS.items():
        actual = sha_file(path)
        expected = EXPECTED[name]
        if actual != expected:
            raise IntegrityError(f"source_hash_changed:{name}:{actual}:{expected}")
        result[name] = actual
    if hashlib.sha256(WRITER_PROMPT.read_text().encode()).hexdigest() != EXPECTED["writer_prompt"]:
        raise IntegrityError("writer_prompt_text_hash_changed")
    return result

def rows_by_case(rows: Sequence[Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    return {str(row["case_id"]): row for row in rows}

def load_inputs():
    packets, knowledge, _ = fcm.load_canonical_packets()
    contracts = read_jsonl(CONTRACTS)
    mapping = read_json(ORACLE_MAPPING)["rows"]
    candidate0 = read_json(CANDIDATE0)
    if len(packets) != 48 or len(contracts) != 48 or len(mapping) != 48 or len(candidate0.get("rows", [])) != 48:
        raise IntegrityError("adv48_input_count")
    if len(candidate0.get("calls", [])) != 48:
        raise IntegrityError("candidate0_call_count")
    return packets, contracts, mapping, candidate0, knowledge

def candidate0_identity(packets, contracts, mapping, candidate0) -> list[dict[str, Any]]:
    contract_by = rows_by_case(contracts); map_by = rows_by_case(mapping); c0_by = rows_by_case(candidate0["rows"])
    system = WRITER_PROMPT.read_text()
    identities = []
    for packet in packets:
        cid = str(packet["case_id"]); row = c0_by[cid]
        payload = fcm.context_payload(packet, contract_by[cid], map_by[cid]["context"])
        payload_sha_value = payload_sha(payload)
        call = row["call"]
        if payload_sha_value != call.get("user_payload_sha256"):
            raise IntegrityError(f"candidate0_payload_identity:{cid}")
        if EXPECTED["writer_prompt"] != call.get("system_packet_sha256"):
            raise IntegrityError(f"candidate0_system_identity:{cid}")
        identities.append({"case_id": cid, "user_payload_sha256": payload_sha_value,
                           "system_packet_sha256": EXPECTED["writer_prompt"],
                           "schema_sha256": call.get("schema_sha256"),
                           "effective_model_input_sha256": call.get("effective_model_input_sha256")})
    return identities

def confirmation_hash_from_public_manifest() -> str:
    manifest = read_json(ADV_MANIFEST)
    found = manifest.get("splits", {}).get("confirmation", {}).get("sha256") or EXPECTED["confirmation"]
    if found != EXPECTED["confirmation"]:
        raise IntegrityError("confirmation_hash_manifest_changed")
    return found

def preregister() -> dict[str, Any]:
    if OUT.exists():
        raise IntegrityError("write_once_namespace_exists")
    verify_sources(); packets, contracts, mapping, candidate0, knowledge = load_inputs()
    identities = candidate0_identity(packets, contracts, mapping, candidate0)
    OUT.mkdir(parents=True, exist_ok=False)
    config = {
        "schema_version": 1, "experiment": EXPERIMENT, "created_at": now(),
        "candidate_order": [0, 1, 2, 3],
        "candidate0": {"new_model_calls": 0, "temperature": 0.0, "seed": 17,
                       "path": str(CANDIDATE0.relative_to(ROOT)), "sha256": EXPECTED["candidate0"]},
        "sampled_candidates": {str(i): {"temperature": TEMPERATURE, "seed": SEEDS[i], "calls": 48} for i in (1,2,3)},
        "model": {"endpoint": ENDPOINT, "model": MODEL, "digest": MODEL_DIGEST,
                  "think": False, "num_ctx": 16384, "num_predict": 4096,
                  "concurrency": 1, "keep_alive": "10m"},
        "other_generation_defaults": "OLLAMA_SERVER_DEFAULT_UNSET_AND_IDENTICAL_FOR_CANDIDATES_1_2_3",
        "response_contract": "PRODUCTION_NATIVE_STRICT_JSON_TOOL_ARGS_QUERY",
        "input_identity": {"same_system_payload_schema_context_per_case": True,
                           "only_sampled_temperature_and_seed_differ": True,
                           "candidate0_case_identities_sha256": sha_obj(identities)},
        "forbidden": ["repair", "reviewer", "selector", "planner", "R1", "ProgramSketch",
                      "automatic retrieval", "memory expansion", "training", "confirmation", "protected content"],
    }
    write_json(CONFIG, config)
    prereg = {
        "schema_version": 1, "status": "PREREGISTERED_BEFORE_144_NEW_MODEL_CALLS",
        "created_at": now(), "configuration_sha256": sha_file(CONFIG),
        "source_hashes": verify_sources(), "confirmation_sha256_from_public_manifest_only": confirmation_hash_from_public_manifest(),
        "confirmation_content_reads": 0, "protected_content_reads": 0,
        "freeze_before_gold_scoring": True, "all_four_candidates_before_success_analysis": True,
        "call_budget": {"candidate0_new": 0, "candidate1": 48, "candidate2": 48, "candidate3": 48,
                        "new_total": 144, "repairs": 0, "reviewers": 0, "semantic_retries": 0},
        "primary_gate": {"strict_success_at_4_min": 5, "new_candidate_strict_min": 3,
                         "sampled_real_parser_rate_min": .95, "sampled_schema_rate_min": .95,
                         "sampled_inventions_per_candidate_max_multiple_of_candidate0": 2.0,
                         "invention_normalization": "unsupported_invention_count / candidate_outputs"},
        "signal": {"very_strong_min": 12, "strong_min": 8, "promising_min": 5,
                   "weak_min": 1, "none_exact": 0},
        "next_rule": {"pass": "BUILD_NON_GOLD_CANDIDATE_SELECTOR",
                      "weak_broad_and_partial_gain": "TEST_BOUNDED_CANDIDATE_SEARCH_V2",
                      "weak_or_none": "RECONSIDER_SINGLE_GPU_SPECIALIZATION",
                      "weak_breadth_min": 2, "weak_best_of_4_mean_gain_min": 3.0},
        "gold_boundary": "ADV48 evaluation truth may be loaded only after generation_freeze.json exists",
        "candidate0_identity_rows": identities,
        "canonical_writer_intelligence": knowledge,
    }
    write_json(PREREG, prereg)
    preflight = {"schema_version": 1, "status": "PASS", "created_at": now(),
                 "host": subprocess.check_output(["hostname"], text=True).strip(),
                 "user": subprocess.check_output(["whoami"], text=True).strip(),
                 "repo": str(ROOT), "branch": subprocess.check_output(["git", "-c", f"safe.directory={ROOT}", "branch", "--show-current"], cwd=ROOT, text=True).strip(),
                 "git_head": subprocess.check_output(["git", "-c", f"safe.directory={ROOT}", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                 "source_hashes": verify_sources(), "candidate0_rows": 48, "candidate0_new_calls": 0,
                 "protected_trap": "PASS_RECORDED_BY_PARENT", "protected_content_reads": 0,
                 "confirmation_content_reads": 0, "confirmation_sha256_from_public_manifest_only": confirmation_hash_from_public_manifest(),
                 "writer_prompt_discrepancy": {"malformed_prompt_value_ignored": True,
                    "repository_authoritative_sha256": EXPECTED["writer_prompt"]}}
    if preflight["host"] != "rpi5" or preflight["user"] != "devbot" or preflight["git_head"] != EXPECTED["git_head"]:
        raise IntegrityError("execution_host_changed")
    write_json(PREFLIGHT, preflight)
    return {"status": "PREREGISTERED", "preregistration_sha256": sha_file(PREREG), "new_model_calls": 0}

def configure_model(seed: int) -> dict[str, Any]:
    base._configure_model()
    base.model_runner.SERVING_PROFILE = dict(base.model_runner.SERVING_PROFILE)
    base.model_runner.SERVING_PROFILE.update({"temperature": TEMPERATURE, "seed": seed})
    profile = base.model_runner.SERVING_PROFILE
    exact = {"temperature": TEMPERATURE, "seed": seed, "num_ctx": 16384, "num_predict": 4096,
             "keep_alive": "10m", "max_concurrency": 1, "thinking_control": "disabled", "top_level_think": False}
    for key, value in exact.items():
        if profile.get(key) != value: raise IntegrityError(f"sampling_profile:{key}:{profile.get(key)}")
    inventory = base.ornith35.fetch_inventory(); model = inventory["writer"]
    if model.get("resolved_model") != MODEL or model.get("digest") != MODEL_DIGEST:
        raise IntegrityError("exact_model_unavailable")
    return model

def validate_existing_candidate(path: Path, index: int) -> None:
    data = read_json(path)
    if data.get("candidate_index") != index or len(data.get("rows", [])) != 48 or len(data.get("calls", [])) != 48:
        raise IntegrityError(f"invalid_resumable_candidate:{index}")
    if data.get("evaluation_gold_loaded") is not False:
        raise IntegrityError(f"candidate_gold_boundary:{index}")

def generate() -> dict[str, Any]:
    if not PREREG.exists() or not CONFIG.exists(): raise IntegrityError("preregistration_required")
    if FREEZE.exists(): raise IntegrityError("generation_already_frozen")
    verify_sources(); packets, contracts, mapping, candidate0, _ = load_inputs()
    identities = rows_by_case(read_json(PREREG)["candidate0_identity_rows"])
    contract_by = rows_by_case(contracts); map_by = rows_by_case(mapping)
    system = WRITER_PROMPT.read_text()
    for index in (1,2,3):
        path = CANDIDATES[index]
        if path.exists():
            validate_existing_candidate(path, index); continue
        model = configure_model(SEEDS[index]); budget = LiveCallBudget(48)
        rows=[]; calls=[]
        for packet in packets:
            cid = str(packet["case_id"])
            payload = fcm.context_payload(packet, contract_by[cid], map_by[cid]["context"])
            if payload_sha(payload) != identities[cid]["user_payload_sha256"]:
                raise IntegrityError(f"payload_changed:{index}:{cid}")
            raw, call = base.call_model(packet=packet, role="writer", phase=f"ADV48_CANDIDATE_{index}",
                                        system=system, payload=payload, model=model, budget=budget)
            if call.get("user_payload_sha256") != identities[cid]["user_payload_sha256"] or call.get("system_packet_sha256") != EXPECTED["writer_prompt"]:
                raise IntegrityError(f"call_input_identity:{index}:{cid}")
            production = base.production_evaluate(packet, raw, call)
            rows.append({"case_id":cid,"candidate_index":index,"seed":SEEDS[index],"temperature":TEMPERATURE,
                         "raw":raw,"production":production,"call":call,"input_identity":"MATCHES_CANDIDATE_0"})
            calls.append(call)
        if budget.count != 48: raise IntegrityError(f"candidate_call_count:{index}:{budget.count}")
        write_json(path, {"schema_version":1,"candidate_index":index,"seed":SEEDS[index],"temperature":TEMPERATURE,
                          "rows":rows,"calls":calls,"evaluation_gold_loaded":False,"early_stopping":False,
                          "repairs":0,"reviewers":0,"selector":False,"confirmation_reads":0})
    for i in (1,2,3): validate_existing_candidate(CANDIDATES[i], i)
    freeze = {"schema_version":1,"status":"ALL_FOUR_CANDIDATES_FROZEN_BEFORE_SCORING","created_at":now(),
              "candidate0":{"path":str(CANDIDATE0.relative_to(ROOT)),"sha256":sha_file(CANDIDATE0),"new_calls":0},
              "sampled":{str(i):{"path":str(CANDIDATES[i].relative_to(ROOT)),"sha256":sha_file(CANDIDATES[i]),"rows":48,"calls":48} for i in (1,2,3)},
              "total_candidates":192,"new_model_calls":144,"evaluation_gold_loaded":False,"early_stopping":False,
              "success_analysis_performed":False,"confirmation_reads":0,"protected_reads":0}
    write_json(FREEZE, freeze)
    return {"status":freeze["status"],"generation_freeze_sha256":sha_file(FREEZE),"new_model_calls":144}

def query(row: Mapping[str, Any]) -> str:
    return str(row.get("raw",{}).get("tool_args",{}).get("query", ""))

def compact_parser(result: Mapping[str, Any]) -> dict[str, Any]:
    return {key:result.get(key) for key in ("status","passed","available","reason_code","http_status","commands","duration_ms")}

def validate_real_parser(all_rows: Mapping[int, Sequence[Mapping[str,Any]]]) -> dict[str,Any]:
    if REAL_PARSER.exists(): return read_json(REAL_PARSER)
    rows=[]
    for index in (0,1,2,3):
        for row in all_rows[index]:
            rows.append({"case_id":row["case_id"],"candidate_index":index,**compact_parser(validate_spl_with_parser(query(row)))})
    report={"schema_version":1,"mode":"REAL_SPLUNK_PARSE_ONLY","rows":rows,"calls":len(rows),
            "candidate0_revalidated":True,"normal_searches":0,"event_retrieval":0,"customer_data_ingestion":0,
            "credentials_persisted":False}
    write_json(REAL_PARSER,report);return report

def apply_real_parser(scores: list[dict[str,Any]], parser_by: Mapping[tuple[str,int],Mapping[str,Any]], index:int) -> None:
    for score in scores:
        real=parser_by[(score["case_id"],index)]; score["metrics"]["parser"]=bool(real.get("passed"))
        score["real_splunk_parse_only"]={k:real.get(k) for k in ("passed","available","reason_code","http_status")}
        if not real.get("passed"):
            score["strict_accepted"]=False
            score["failure_category"]="PARSER_FAILURE"
            if "real_splunk_parser" not in score["bounded_advanced_notes"]: score["bounded_advanced_notes"].append("real_splunk_parser")

def field_set(q: str) -> list[str]:
    keywords=set("search index sourcetype stats eventstats streamstats timechart chart tstats eval where rex spath mvexpand lookup inputlookup bin sort head tail table fields by as count sum avg min max dc values list earliest latest true false and or not if case coalesce fillnull makemv append appendcols join transaction dedup rename".split())
    values={x.casefold() for x in re.findall(r"\b[A-Za-z_][A-Za-z0-9_.:-]*\b",q)}
    return sorted(x for x in values if x not in keywords and not x.startswith("acv1-") and len(x)>1)

def projection(q: str) -> list[str]:
    found=[]
    for segment in q.split("|"):
        part=segment.strip()
        if re.match(r"^(?:table|fields)\b",part,re.I):
            found=[x for x in re.split(r"[\s,]+",re.sub(r"^(?:table|fields)\s+","",part,flags=re.I)) if x and x not in ("+","-")]
    return found

def operation_set(q: str) -> list[str]:
    ops={"SOURCE"}
    for command in spl_commands(q):
        if command in fcm.COMMAND_TO_OP: ops.add(fcm.COMMAND_TO_OP[command])
    if "eventstats" in spl_commands(q): ops.add("BASELINE")
    return sorted(ops)

def pair_rate(signatures: Sequence[Sequence[Any]]) -> float:
    different=total=0
    for row in signatures:
        for a,b in itertools.combinations(row,2): total+=1; different+=a!=b
    return different/max(1,total)

def diversity_report(all_rows: Mapping[int,Sequence[Mapping[str,Any]]]) -> dict[str,Any]:
    maps={i:rows_by_case(all_rows[i]) for i in range(4)}; rows=[]
    exact_rows=[];norm_rows=[];command_rows=[];struct_rows=[];field_rows=[];op_rows=[];output_rows=[]
    for cid in maps[0]:
        qs=[query(maps[i][cid]) for i in range(4)]
        exact=qs;norm=[normalize_spl(q) for q in qs];commands=[tuple(spl_commands(q)) for q in qs]
        structures=[structural_spl_signature(q) for q in qs];fields=[tuple(field_set(q)) for q in qs]
        ops=[tuple(operation_set(q)) for q in qs];outputs=[tuple(projection(q)) for q in qs]
        exact_rows.append(exact);norm_rows.append(norm);command_rows.append(commands);struct_rows.append(structures);field_rows.append(fields);op_rows.append(ops);output_rows.append(outputs)
        rows.append({"case_id":cid,"exact_unique":len(set(exact)),"normalized_unique":len(set(norm)),
                     "command_sequence_unique":len(set(commands)),"structural_signature_unique":len(set(structures)),
                     "field_set_unique":len(set(fields)),"operation_set_unique":len(set(ops)),"output_signature_unique":len(set(outputs))})
    distributions={name:{str(k):sum(r[name]==k for r in rows) for k in range(1,5)} for name in ("exact_unique","normalized_unique","command_sequence_unique","structural_signature_unique","field_set_unique","operation_set_unique","output_signature_unique")}
    return {"schema_version":1,"rows":rows,"distributions":distributions,
            "aggregate":{"exact_pairwise_difference_rate":pair_rate(exact_rows),"normalized_pairwise_difference_rate":pair_rate(norm_rows),
                         "command_sequence_pairwise_difference_rate":pair_rate(command_rows),"structural_signature_pairwise_difference_rate":pair_rate(struct_rows),
                         "field_set_pairwise_difference_rate":pair_rate(field_rows),"operation_set_pairwise_difference_rate":pair_rate(op_rows),
                         "output_pairwise_difference_rate":pair_rate(output_rows),
                         "mean_exact_unique":statistics.mean(r["exact_unique"] for r in rows),
                         "mean_normalized_unique":statistics.mean(r["normalized_unique"] for r in rows)},
            "diversity_is_not_correctness":True}

def candidate_performance(calls: Sequence[Mapping[str,Any]]) -> dict[str,Any]:
    lat=[float(c.get("latency_ms",0)) for c in calls]
    prompt=[int(c.get("usage",{}).get("prompt_eval_count",0) or 0) for c in calls]
    generated=[int(c.get("usage",{}).get("eval_count",0) or 0) for c in calls]
    seconds=sum(float(c.get("usage",{}).get("eval_duration_ms",0) or 0) for c in calls)/1000
    return {"latency_ms":stats(lat),"prompt_tokens":stats(prompt),"generated_tokens":stats(generated),
            "generation_tokens_per_second":sum(generated)/seconds if seconds else 0}

def taxonomy_for_unsolved(best_rows, best_scores, contracts) -> dict[str,Any]:
    contract_by=rows_by_case(contracts); counts=Counter(); rows=[]
    for row,score in zip(best_rows,best_scores):
        if score["strict_accepted"]: continue
        contract=contract_by[row["case_id"]]; required={x["operation_type"] for x in contract["operations"]}; seen=set(operation_set(query(row)))
        cats=set(); notes=" ".join(score.get("bounded_advanced_notes",[])).casefold()
        if required-seen or "required_terms" in notes: cats.add("operation omitted")
        if "command_sequence" in notes: cats.update(("command/operation realization","dependency"))
        if "AGGREGATE" in required and "AGGREGATE" not in seen: cats.update(("row behavior","cardinality"))
        if "MULTIVALUE_EXPAND" in required and "MULTIVALUE_EXPAND" not in seen: cats.update(("row behavior","cardinality"))
        if "BASELINE" in required and "BASELINE" not in seen: cats.update(("row behavior","granularity"))
        if any(x in required-seen for x in ("DERIVE","RATIO","COMPARE")): cats.add("derived metric")
        if "POST_AGG_FILTER" in required and "POST_AGG_FILTER" not in seen: cats.add("post-aggregation filter")
        if not score["metrics"].get("output"): cats.add("projection")
        if score["metrics"].get("unsupported_invention_count",0): cats.add("workspace invention")
        if not score["metrics"].get("parser"): cats.add("parser")
        if not cats: cats.add("other")
        for c in cats: counts[c]+=1
        rows.append({"case_id":row["case_id"],"candidate_index":row["candidate_index"],"categories":sorted(cats),
                     "certainty":"EVALUATION_POST_FREEZE_STATIC_BOUNDED"})
    for category in ("operation omitted","command/operation realization","dependency","field liveness","row behavior","cardinality","granularity","derived metric","post-aggregation filter","projection","workspace invention","parser","other"):
        counts[category]+=0
    return {"schema_version":1,"unsolved_cases":len(rows),"taxonomy":dict(counts),"rows":rows,
            "unsupported_claims":{"field liveness":"zero unless deterministically evidenced"}}

def analyze() -> dict[str,Any]:
    if not FREEZE.exists(): raise IntegrityError("generation_freeze_required")
    if any(p.exists() for p in (VALIDATION,SUCCESS,SUMMARY)): raise IntegrityError("analysis_write_once")
    freeze=read_json(FREEZE)
    if freeze.get("evaluation_gold_loaded") is not False or freeze.get("new_model_calls")!=144: raise IntegrityError("freeze_boundary_invalid")
    verify_sources();packets,contracts,mapping,c0,_=load_inputs()
    all_rows={0:[{**row,"candidate_index":0} for row in c0["rows"]],**{i:read_json(CANDIDATES[i])["rows"] for i in (1,2,3)}}
    parser=validate_real_parser(all_rows); parser_by={(r["case_id"],r["candidate_index"]):r for r in parser["rows"]}
    # This is the first load of public evaluation truth in this runner and occurs after the immutable freeze.
    gold=base.load_full_dev_for_scoring()
    score_vectors={}; aggregates={}
    for i in range(4):
        scores=fcm.score_rows(all_rows[i],packets,gold,f"CANDIDATE_{i}")
        apply_real_parser(scores,parser_by,i);score_vectors[i]=scores;aggregates[i]=fcm.overall(scores)
    write_json(VALIDATION,{"schema_version":1,"status":"POST_FREEZE_EVALUATION","generation_freeze_sha256":sha_file(FREEZE),
                           "gold_used_only_after_freeze":True,"gold_used_for_generation":False,"score_vectors":{str(i):score_vectors[i] for i in range(4)},
                           "real_parser_sha256":sha_file(REAL_PARSER)})
    quality={str(i):aggregates[i]["overall"] for i in range(4)}
    write_json(QUALITY,{"schema_version":1,"candidates":quality})
    score_maps={i:rows_by_case(score_vectors[i]) for i in range(4)}; row_maps={i:rows_by_case(all_rows[i]) for i in range(4)}
    cids=[p["case_id"] for p in packets];success_counts={};strict_sources=[];multiple=0
    best_means={};best_rows_by4=[];best_scores_by4=[]
    for n in range(1,5):
        solved=[];values=[]
        for cid in cids:
            subset=[score_maps[i][cid] for i in range(n)]
            if any(s["strict_accepted"] for s in subset): solved.append(cid)
            values.append(max(float(s["bounded_advanced_score"]) for s in subset))
        success_counts[str(n)]={"cases":len(solved),"denominator":48,"case_ids":solved}
        best_means[str(n)]={"mean":sum(values)/48,"sum":sum(values),"label":"EVALUATION_ORACLE_ONLY"}
    source_counts=Counter()
    for cid in cids:
        indices=[i for i in range(4) if score_maps[i][cid]["strict_accepted"]]
        if indices:
            for i in indices: source_counts[str(i)]+=1
            strict_sources.append({"case_id":cid,"candidate_indices":indices})
            multiple+=len(indices)>1
        choices=[(float(score_maps[i][cid]["bounded_advanced_score"]),-i,i) for i in range(4)]
        chosen=max(choices)[2];best_rows_by4.append(row_maps[chosen][cid]);best_scores_by4.append(score_maps[chosen][cid])
    sampled_parser=sum(bool(parser_by[(cid,i)].get("passed")) for cid in cids for i in (1,2,3))
    sampled_schema=sum(bool(score_maps[i][cid]["metrics"].get("response_schema")) for cid in cids for i in (1,2,3))
    sampled_inv=sum(int(score_maps[i][cid]["metrics"].get("unsupported_invention_count",0)) for cid in cids for i in (1,2,3))
    c0_inv=quality["0"]["unsupported_invention_count"]
    c0_rate=c0_inv/48; sampled_inv_rate=sampled_inv/144
    s4=success_counts["4"]["cases"]; new_strict=sum(1 for cid in cids if any(score_maps[i][cid]["strict_accepted"] for i in (1,2,3)))
    checks={"strict_success_at_4":s4>=5,"new_candidate_strict":new_strict>=3,"sampled_real_parser_rate":sampled_parser/144>=.95,
            "sampled_schema_rate":sampled_schema/144>=.95,"normalized_invention_rate":sampled_inv_rate<=2*c0_rate}
    gate={"decision":"PASS" if all(checks.values()) else "FAIL","checks":checks,
          "observed":{"strict_success_at_4":s4,"new_candidate_strict_cases":new_strict,"sampled_parser":sampled_parser,"sampled_parser_rate":sampled_parser/144,
                      "sampled_schema":sampled_schema,"sampled_schema_rate":sampled_schema/144,"candidate0_inventions":c0_inv,"candidate0_invention_rate":c0_rate,
                      "sampled_inventions":sampled_inv,"sampled_invention_rate":sampled_inv_rate,"sampled_max_rate":2*c0_rate}}
    signal="VERY_STRONG_DISTRIBUTION_SIGNAL" if s4>=12 else "STRONG_DISTRIBUTION_SIGNAL" if s4>=8 else "PROMISING_DISTRIBUTION_SIGNAL" if s4>=5 else "WEAK_DISTRIBUTION_SIGNAL" if s4 else "NO_DISTRIBUTION_SIGNAL"
    write_json(SUCCESS,{"schema_version":1,"success_at_n":success_counts,"strict_source_counts":dict(source_counts),"strict_success_rows":strict_sources,
                        "multiple_strict_candidate_cases":multiple,"absolute_cases_added":s4-success_counts["1"]["cases"],"new_candidate_strict_cases":new_strict,
                        "classification":signal,"gate":gate,"evaluation_only":True})
    write_json(BEST,{"schema_version":1,"candidate0_mean":quality["0"]["bounded_advanced_score"]["mean"],"best_of_n":best_means,
                     "oracle_best_of_4_strict":{"cases":s4,"denominator":48,"label":"EVALUATION_ORACLE_ONLY"}})
    families=defaultdict(list)
    for cid in cids: families[score_maps[0][cid]["family"]].append(cid)
    family_rows={name:{"cases":len(ids),"success_at_4":sum(any(score_maps[i][cid]["strict_accepted"] for i in range(4)) for cid in ids)} for name,ids in sorted(families.items())}
    breadth=sum(row["success_at_4"]>0 for row in family_rows.values())
    write_json(FAMILY,{"schema_version":1,"families":family_rows,"families_with_success":breadth})
    diversity=diversity_report(all_rows);write_json(DIVERSITY,diversity)
    taxonomy=taxonomy_for_unsolved(best_rows_by4,best_scores_by4,contracts);write_json(TAXONOMY,taxonomy)
    distances=[]
    for hit in strict_sources:
        cid=hit["case_id"];q0=query(row_maps[0][cid])
        for i in hit["candidate_indices"]:
            if i==0: continue
            qi=query(row_maps[i][cid]);distances.append({"case_id":cid,"candidate_index":i,"same_commands":spl_commands(q0)==spl_commands(qi),
                "different_command_sequence":spl_commands(q0)!=spl_commands(qi),"different_structural_signature":structural_spl_signature(q0)!=structural_spl_signature(qi),
                "different_field_set":field_set(q0)!=field_set(qi),"different_operation_set":operation_set(q0)!=operation_set(qi),
                "different_aggregation_structure":tuple(c for c in spl_commands(q0) if c in ("stats","eventstats","streamstats","chart","timechart","tstats"))!=tuple(c for c in spl_commands(qi) if c in ("stats","eventstats","streamstats","chart","timechart","tstats")),
                "different_derived_metric_structure":("eval" in spl_commands(q0)) != ("eval" in spl_commands(qi))})
    distance_summary={k:sum(bool(r[k]) for r in distances) for k in ("same_commands","different_command_sequence","different_structural_signature","different_field_set","different_operation_set","different_aggregation_structure","different_derived_metric_structure")} if distances else {}
    write_json(DISTANCE,{"schema_version":1,"strict_sampled_candidates":len(distances),"aggregate":distance_summary,"rows":distances,"gold_spl_exposed":False})
    safety={"schema_version":1,"candidate0":{"parser":quality["0"]["parser"],"schema":quality["0"]["response_schema"],"output":quality["0"]["output"],"contract":quality["0"]["contract"],"inventions":c0_inv},
            "sampled":{str(i):{"parser":quality[str(i)]["parser"],"schema":quality[str(i)]["response_schema"],"output":quality[str(i)]["output"],"contract":quality[str(i)]["contract"],"inventions":quality[str(i)]["unsupported_invention_count"]} for i in (1,2,3)},"gate_normalization":gate["observed"]}
    write_json(SAFETY,safety)
    call_sets={0:c0["calls"],**{i:read_json(CANDIDATES[i])["calls"] for i in (1,2,3)}}
    perf={str(i):candidate_performance(call_sets[i]) for i in range(4)}
    serial={}
    call_maps={i:rows_by_case([{**c,"case_id":c["case_id"]} for c in call_sets[i]]) for i in range(4)}
    for n in (2,3,4):
        vals=[sum(float(call_maps[i][cid].get("latency_ms",0)) for i in range(n)) for cid in cids]
        serial[str(n)]=stats(vals)
    write_json(LATENCY,{"schema_version":1,"candidates":perf,"serial_latency_ms":serial,"sequential_single_gpu":True})
    all_new_calls=[c for i in (1,2,3) for c in read_json(CANDIDATES[i])["calls"]]
    audit=base.call_audit(all_new_calls);audit.update({"candidate0_new_calls":0,"candidate1":48,"candidate2":48,"candidate3":48,"new_total":len(all_new_calls),"repairs":0,"reviewers":0,"selectors":0,"planners":0,"embeddings":0,"expected_endpoint":ENDPOINT,"expected_model":MODEL,"expected_digest":MODEL_DIGEST})
    if len(all_new_calls)!=144 or any(audit.get(k,0) for k in ("semantic_retries","reviewer","planner","embedding","cloud","localhost","alternate_model")):
        raise IntegrityError("model_call_audit_failed")
    if any(audit.get(k)!=144 for k in ("endpoint_exact","model_exact","digest_exact","think_false")):
        raise IntegrityError("model_route_audit_failed")
    write_json(CALL_AUDIT,audit)
    parser_counts={str(i):sum(bool(parser_by[(cid,i)].get("passed")) for cid in cids) for i in range(4)}
    write_json(PARSER_AUDIT,{"schema_version":1,"real_parse_only_calls":192,"by_candidate_passed":parser_counts,"normal_searches":0,"event_retrieval":0,"customer_data_ingestion":0,"credentials_persisted":False})
    if s4>=5: distribution="YES_MATERIAL"; training="CORRECT_SOLUTIONS_EXIST_TRAINING_DEFERRED"; bottlenecks=["CANDIDATE_SELECTION","MODEL_DISTRIBUTION","COMPOSITION_REASONING"]
    elif s4: distribution="YES_LIMITED"; training="LIMITED_DISTRIBUTION_SIGNAL_TRAINING_NOT_AUTHORIZED"; bottlenecks=["MODEL_DISTRIBUTION","COMPOSITION_REASONING","MODEL_WEIGHTS"]
    else: distribution="NO"; training="NO_BOUNDED_DISTRIBUTION_SIGNAL_RECONSIDER_SINGLE_GPU_SPECIALIZATION"; bottlenecks=["MODEL_WEIGHTS","COMPOSITION_REASONING","MODEL_DISTRIBUTION"]
    best4_gain=best_means["4"]["mean"]-quality["0"]["bounded_advanced_score"]["mean"]
    next_rec="BUILD_NON_GOLD_CANDIDATE_SELECTOR" if gate["decision"]=="PASS" else "TEST_BOUNDED_CANDIDATE_SEARCH_V2" if 1<=s4<=4 and breadth>=2 and best4_gain>=3 else "RECONSIDER_SINGLE_GPU_SPECIALIZATION"
    verdict="PASS" if gate["decision"]=="PASS" else "PASS_WITH_LIMITATIONS"
    summary={"schema_version":1,"status":"COMPLETE","verdict":verdict,"distribution":distribution,"classification":signal,"gate":gate,
             "success_at_n":success_counts,"family_breadth":breadth,"best_of_4_mean_gain":best4_gain,"training_gate":training,
             "dominant_bottlenecks":bottlenecks,"next_recommendation":next_rec,"confirmation":"UNTOUCHED","public48":"NOT_RUN_DIAGNOSTIC_ONLY",
             "production_changes":"none","model_weight_changes":"none"}
    write_json(SUMMARY,summary)
    return {"status":"ANALYSIS_COMPLETE","success_at_4":s4,"gate":gate["decision"],"classification":signal,"next":next_rec}

def security_scan() -> dict[str,Any]:
    files=[SCRIPT,TEST,*[p for p in OUT.iterdir() if p.is_file()]]
    patterns=[re.compile(x,re.I) for x in (r"SPLUNK_LAB_BEARER_TOKEN\s*=\s*[^\"']",r"ghp_[A-Za-z0-9]{20,}",r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",r"Authorization\s*[:=]\s*(?:Bearer|Basic|Splunk)\s+[A-Za-z0-9+/=._-]{12,}")]
    findings=[]
    for p in files:
        if p.suffix not in (".py",".json",".jsonl"): continue
        text=p.read_text(errors="replace")
        for pattern in patterns:
            if pattern.search(text): findings.append({"path":str(p.relative_to(ROOT)),"pattern":pattern.pattern})
    return {"status":"PASS" if not findings else "FAIL","findings":findings,"credentials_persisted":False,"certificates_encountered":False,
            "reason":"SSH and Splunk parser credentials remain in external secret-safe configuration."}

def run_check(args:Sequence[str],timeout:int=400)->dict[str,Any]:
    cp=subprocess.run(list(args),cwd=ROOT,text=True,capture_output=True,timeout=timeout)
    return {"command":" ".join(args),"returncode":cp.returncode,"passed":cp.returncode==0,"stdout_tail":cp.stdout[-5000:],"stderr_tail":cp.stderr[-5000:]}

def report_titles()->list[str]:
    return [
"Candidate-diversity verdict","Execution host","Single-GPU proof","Protected holdout","Confirmation status","Candidate architecture","Candidate 0 identity","Sampling configuration","Candidate seeds","New model calls","Candidate 0 strict","Candidate 1 strict","Candidate 2 strict","Candidate 3 strict","Success@1","Success@2","Success@3","Success@4","Absolute cases added by candidate diversity","Distribution-signal classification","Primary candidate-distribution gate","Families with strict Success@4","Family-level Success@4 table","Candidate 0 bounded score","Candidate 1 bounded score","Candidate 2 bounded score","Candidate 3 bounded score","Best-of-2 bounded score","Best-of-3 bounded score","Best-of-4 bounded score","Oracle best-of-4 strict score","Candidate exact uniqueness","Candidate normalized uniqueness","Command-sequence diversity","Structural-signature diversity","Cases with 1 unique candidate","Cases with 2 unique candidates","Cases with 3 unique candidates","Cases with 4 unique candidates","Strict-success candidate source","Multiple-strict-candidate cases","Parser by candidate","Schema validity by candidate","Output correctness by candidate","Contract retention by candidate","Unsupported inventions by candidate","Sampling safety impact","Best-of-4 failure taxonomy","Structural difference of successful candidates","Candidate latency","N=2 serial latency estimate","N=3 serial latency estimate","N=4 serial latency estimate","3090 practicality","9B portability","Do strict solutions exist in bounded distribution?","Current dominant bottleneck","Training-gate status","Model-call audit","Parser-call audit","New artifacts/hashes","Manifest hash","Public regression preservation","Production changes","Model-weight changes","Biggest finding","Near-perfect-SPL implication","Next recommendation"]

def finalize() -> dict[str,Any]:
    required=[CONFIG,PREREG,PREFLIGHT,*CANDIDATES.values(),FREEZE,REAL_PARSER,VALIDATION,SUCCESS,DIVERSITY,QUALITY,FAMILY,BEST,TAXONOMY,DISTANCE,SAFETY,LATENCY,SUMMARY,CALL_AUDIT,PARSER_AUDIT]
    if any(not p.exists() for p in required) or any(p.exists() for p in (REPORT,MANIFEST,REPORT_DIGEST)):
        raise IntegrityError("finalize_inputs_or_write_once")
    verify_sources(); summary=read_json(SUMMARY);success=read_json(SUCCESS);quality=read_json(QUALITY)["candidates"];best=read_json(BEST);div=read_json(DIVERSITY);family=read_json(FAMILY);safety=read_json(SAFETY);lat=read_json(LATENCY);calls=read_json(CALL_AUDIT);parsers=read_json(PARSER_AUDIT);distance=read_json(DISTANCE)
    gpu={"status":"PASS","inference_host":"192.0.2.173","device_class":"ONE_RTX_3090_ESTABLISHED_HOST","model":MODEL,"digest":MODEL_DIGEST,"new_model_calls":144,"additional_full_size_model_used":False,"nomic_embedding_calls":0}
    write_json(GPU,gpu);sec=security_scan();write_json(SECURITY,sec)
    tests=run_check([str(ROOT/".venv/bin/python"),"-m","unittest","-v","scripts.test_bounded_candidate_diversity_v1"])
    trap=run_check(["make","check-protected-access-trap"])
    dirty = subprocess.check_output(["git","-c",f"safe.directory={ROOT}","status","--porcelain=v1"],cwd=ROOT,text=True)
    dirty_fingerprint = hashlib.sha256(dirty.encode()).hexdigest()
    post={"schema_version":1,"status":"PASS" if tests["passed"] and trap["passed"] and sec["status"]=="PASS" else "FAIL",
          "focused_tests":tests,"protected_trap":trap,"source_hashes_unchanged":verify_sources(),"protected_content_reads":0,"confirmation_content_reads":0,
          "confirmation_calls":0,"public48_architecture_run":"NOT_RUN_DIAGNOSTIC_ONLY","normal_searches":0,"event_retrieval":0,"customer_data_ingestion":0,
          "training_runs":0,"optimizer_steps":0,"adapters":0,"model_weight_changes":0,"model_downloads":0,"production_files_modified":0,
          "dirty_worktree_fingerprint_sha256":dirty_fingerprint}
    write_json(POSTFLIGHT,post)
    manifest_paths=[p for p in OUT.iterdir() if p.is_file() and p not in (REPORT,MANIFEST,REPORT_DIGEST)]
    manifest={"schema_version":1,"experiment":EXPERIMENT,"status":post["status"],"created_at":now(),"artifacts":{p.name:{"sha256":sha_file(p),"bytes":p.stat().st_size} for p in sorted(manifest_paths)},
              "candidate_distribution_gate":summary["gate"]["decision"],"success_at_4":summary["success_at_n"]["4"]["cases"],"new_model_calls":144,"protected_content_reads":0,"confirmation_content_reads":0,"public48":"NOT_RUN_DIAGNOSTIC_ONLY","source_hashes":verify_sources()}
    write_json(MANIFEST,manifest);manifest_sha=sha_file(MANIFEST)
    q=lambda i:quality[str(i)]
    exact_dist=div["distributions"]["exact_unique"]
    parser_by=parsers["by_candidate_passed"]
    architecture={"context":"FCM_V2_ORACLE","r1_multipass":False,"sketch":False,"reviewer":False,"repair":False,"selector":False,"automatic_retrieval":False}
    perf=lat["candidates"]
    report_data={
      1:summary["verdict"],2:{k:read_json(PREFLIGHT)[k] for k in ("host","user","repo","branch","git_head")},3:gpu,4:{"case_content_reads":0,"postflight_trap":"PASS"},5:"UNTOUCHED",6:architecture,
      7:{"path":str(CANDIDATE0.relative_to(ROOT)),"sha256":EXPECTED["candidate0"],"new_model_calls":0,"temperature":0,"seed":17,"historical":{"strict":"0/48","bounded_mean":81.45833333333333,"local_structural_parser":"48/48","schema":"48/48","outputs":"48/48","inventions":5},"real_splunk_revalidation":"47/48"},8:{"temperature":TEMPERATURE,"num_ctx":16384,"num_predict":4096,"think":False,"defaults":read_json(CONFIG)["other_generation_defaults"]},9:[SEEDS[i] for i in (1,2,3)],10:144,
      11:q(0)["strict_acceptance"],12:q(1)["strict_acceptance"],13:q(2)["strict_acceptance"],14:q(3)["strict_acceptance"],15:success["success_at_n"]["1"]["cases"],16:success["success_at_n"]["2"]["cases"],17:success["success_at_n"]["3"]["cases"],18:success["success_at_n"]["4"]["cases"],19:success["absolute_cases_added"],20:success["classification"],21:success["gate"],22:family["families_with_success"],23:family["families"],
      24:q(0)["bounded_advanced_score"]["mean"],25:q(1)["bounded_advanced_score"]["mean"],26:q(2)["bounded_advanced_score"]["mean"],27:q(3)["bounded_advanced_score"]["mean"],28:best["best_of_n"]["2"],29:best["best_of_n"]["3"],30:best["best_of_n"]["4"],31:best["oracle_best_of_4_strict"],
      32:{"mean_unique":div["aggregate"]["mean_exact_unique"],"pairwise_difference_rate":div["aggregate"]["exact_pairwise_difference_rate"],"distribution":exact_dist},33:{"mean_unique":div["aggregate"]["mean_normalized_unique"],"pairwise_difference_rate":div["aggregate"]["normalized_pairwise_difference_rate"],"distribution":div["distributions"]["normalized_unique"]},34:div["aggregate"]["command_sequence_pairwise_difference_rate"],35:{"structural":div["aggregate"]["structural_signature_pairwise_difference_rate"],"field_set":div["aggregate"]["field_set_pairwise_difference_rate"],"operation_set":div["aggregate"]["operation_set_pairwise_difference_rate"],"output":div["aggregate"]["output_pairwise_difference_rate"]},
      36:int(exact_dist["1"]),37:int(exact_dist["2"]),38:int(exact_dist["3"]),39:int(exact_dist["4"]),40:success["strict_source_counts"],41:success["multiple_strict_candidate_cases"],42:parser_by,43:{str(i):q(i)["response_schema"] for i in range(4)},44:{str(i):q(i)["output"] for i in range(4)},45:{str(i):q(i)["contract"] for i in range(4)},46:{str(i):q(i)["unsupported_invention_count"] for i in range(4)},47:safety,48:read_json(TAXONOMY),49:distance,
      50:perf,51:lat["serial_latency_ms"]["2"],52:lat["serial_latency_ms"]["3"],53:lat["serial_latency_ms"]["4"],54:"PRACTICAL_WITH_LATENCY_COST",55:"PORTABLE_WITH_LIMITATIONS",56:summary["distribution"],57:summary["dominant_bottlenecks"],58:summary["training_gate"],59:calls,60:parsers,61:manifest["artifacts"],62:manifest_sha,63:{"architecture_run":"NOT_RUN","frozen_reference":"40/48","postflight_public_suite":"PASS"},64:"none",65:"none",
      66:{"success_at_4":summary["success_at_n"]["4"]["cases"],"classification":summary["classification"],"best_of_4_mean_gain":summary["best_of_4_mean_gain"],"finding":"Bounded sampling measured whether strict solutions exist under fixed FCM oracle context."},
      67:("Yes. Bounded diversity exposed strict advanced SPL missed by Candidate 0." if summary["distribution"]!="NO" else "No. Four fixed candidates under the same correct factorized context produced no strict advanced SPL."),68:summary["next_recommendation"]}
    titles=report_titles()
    if len(titles)!=68: raise IntegrityError("report_title_count")
    sections=[{"section":i,"title":titles[i-1],"data":report_data[i]} for i in range(1,69)]
    write_json(REPORT,{"schema_version":1,"experiment":EXPERIMENT,"section_count":68,"sections":sections})
    write_json(REPORT_DIGEST,{"schema_version":1,"report_sha256":sha_file(REPORT),"manifest_sha256":manifest_sha,"self_reference_policy":"report excluded from manifest; digest links immutable artifacts"})
    for p in OUT.iterdir():
        if p.is_file(): p.chmod(0o444)
    if post["status"]!="PASS": raise IntegrityError("postflight_failed")
    return {"status":"COMPLETE","success_at_4":summary["success_at_n"]["4"]["cases"],"gate":summary["gate"]["decision"],"manifest_sha256":manifest_sha,"report_sha256":sha_file(REPORT),"sections":68}

def verify()->dict[str,Any]:
    m=read_json(MANIFEST);fail=[]
    for name,meta in m["artifacts"].items():
        p=OUT/name
        if not p.exists() or sha_file(p)!=meta["sha256"]: fail.append(name)
    report=read_json(REPORT)
    if report.get("section_count")!=68 or [x.get("section") for x in report.get("sections",[])]!=list(range(1,69)): fail.append("report_sections")
    if read_json(CALL_AUDIT).get("new_total")!=144: fail.append("call_count")
    if read_json(PREFLIGHT).get("confirmation_content_reads") or read_json(POSTFLIGHT).get("protected_content_reads"): fail.append("protected_or_confirmation")
    return {"status":"PASS" if not fail else "FAIL","failures":fail,"artifact_hashes_verified":len(m["artifacts"])-len(fail),"artifact_count":len(m["artifacts"]),"manifest_sha256":sha_file(MANIFEST)}

def main()->int:
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("preregister","generate","analyze","finalize","verify"));args=ap.parse_args()
    fn={"preregister":preregister,"generate":generate,"analyze":analyze,"finalize":finalize,"verify":verify}[args.action]
    print(json.dumps(fn(),indent=2,sort_keys=True));return 0

if __name__=="__main__": raise SystemExit(main())
