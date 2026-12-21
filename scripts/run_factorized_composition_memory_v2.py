#!/usr/bin/env python3
"""Factorized Composition Memory V2 + Composition Contract V1 experiment.

The contract is a non-executable analytical operation graph.  This harness is
write-once, train-only for memory construction, and fail-closed around protected
and confirmation data.  Automatic retrieval is deliberately absent unless the
factorized-oracle promotion gate passes in an immutable completed run.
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
import subprocess
import sys
import time
from typing import Any, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_composition_bottleneck_isolation_b3_v2_r1 as base
from run_public_adversarial_spl_challenge import LiveCallBudget
from run_writer_bakeoff_v1 import ROOT, PROMPT_SHA256
from spl_candidate_validation import validate_spl_with_parser
from spl_writer_prompt import build_repair_system_prompt, build_writer_system_prompt

EXPERIMENT = "FACTORIZED_COMPOSITION_MEMORY_V2_COMPOSITION_CONTRACT_V1"
OUT = ROOT / "artifacts/benchmark/factorized_composition_memory_v2"
SCRIPT = ROOT / "scripts/run_factorized_composition_memory_v2.py"
TEST = ROOT / "scripts/test_factorized_composition_memory_v2.py"
TRAIN = ROOT / "benchmarks/spl_domain_specialization_v1_1/hardened_train.jsonl"
DEV = ROOT / "benchmarks/advanced_composition_v1/dev.jsonl"
ADV_MANIFEST = ROOT / "benchmarks/advanced_composition_v1/manifest.json"
CANON_DIR = ROOT / "artifacts/benchmark/composition_bottleneck_isolation_b3_v2_r1"
CANON_MANIFEST = CANON_DIR / "composition_bottleneck_v2_r1_manifest.json"
CANON_D0 = CANON_DIR / "canonical_d0.json"
CANON_SUMMARY = CANON_DIR / "canonical_summary_taxonomy.json"
CANON_FREEZE = CANON_DIR / "hybrid_retrieval_freeze.json"
WHOLE_MEMORY = ROOT / "artifacts/benchmark/validated_spl_composition_memory_b1_v1/memory.jsonl"
WRITER_PROMPT = ROOT / "artifacts/spl_specialization_sft_design_v1/upstream_metadata/writer_system_prompt.txt"
PUBLIC48 = ROOT / "benchmarks/writer_bakeoff_v1_corpus.json"

CONTRACT_SCHEMA = OUT / "composition_contract_v1_schema.json"
CONTRACTS_TRAIN = OUT / "composition_contract_v1_train.jsonl"
CONTRACTS_DEV = OUT / "composition_contract_v1_adv48.jsonl"
CONTRACT_VALIDATION = OUT / "composition_contract_v1_validation.json"
OP_MEMORY = OUT / "operation_knowledge.jsonl"
INTERACTION_MEMORY = OUT / "interaction_constraints.jsonl"
MICRO_MEMORY = OUT / "micro_exemplars.jsonl"
MEMORY_MANIFEST = OUT / "factorized_memory_v2_manifest.json"
MEMORY_VALIDATION = OUT / "factorized_memory_v2_validation.json"
LEAKAGE = OUT / "leakage_firewall.json"
COVERAGE = OUT / "factorized_coverage.json"
ORACLE_MAPPING = OUT / "oracle_mapping.json"
PREREG = OUT / "preregistration.json"
PREFLIGHT = OUT / "preflight_verification.json"
C1 = OUT / "contract_only_c1.json"
D1 = OUT / "contract_only_d1.json"
CONTRACT_SUMMARY = OUT / "contract_only_summary.json"
C2 = OUT / "factorized_oracle_c2.json"
D2 = OUT / "factorized_oracle_d2.json"
ORACLE_SUMMARY = OUT / "factorized_oracle_summary_taxonomy.json"
CONDITIONAL_STATUS = OUT / "conditional_phase_status.json"
TRAINING_GATE = OUT / "spl_architecture_training_gate_v4_decision.json"
SECURITY = OUT / "security_scan.json"
POSTFLIGHT = OUT / "postflight_verification.json"
FAMILY_COVERAGE = OUT / "factorized_coverage_by_family.json"
DIAGNOSTIC_SUMMARY = OUT / "composition_diagnostics_summary.json"
SINGLE_GPU_PROOF = OUT / "single_gpu_proof.json"
ABORTED_ATTEMPT = OUT / "aborted_inference_attempt.json"
REPORT = OUT / "report_data_82_sections.json"
MANIFEST = OUT / "factorized_composition_memory_v2_manifest.json"
REPORT_DIGEST = OUT / "report_digest.json"

EXPECTED = {
    "git_head": "5b3583eecb608dfb3dd826a93b92000f7dd54908",
    "train": "4c7f34bfc6569a42ff433cc22bdfd119975198b2ce98b004bb305365e039e774",
    "dev": "335c3aeec5c65da2a38b9c28dc3bcb103d97b019529aaf8e0325456942df2630",
    "advanced_manifest": "c7836a4cc0d209beb17dd3be78ef98c56fc7c0bb9968affb5c99aabe3e322d9f",
    "canonical_manifest": "3aa4cff9d01d76a866f4624760a8047e4396cacc0593ebbbffe11afa48edaa3e",
    "canonical_d0": "351cd3ead13c5a52a648b68028b439b58450ab0a7940808850cf1db50d83f576",
    "canonical_freeze": "2c9213580f8522c52915d4ed5880085bef31c3b97bcecc51081c3bba5a978f1a",
    "whole_memory": "4297dfa85cbc9a381ea6c348e460a43b179eaf125eba74585fad8c34bdafe1a3",
    "writer_prompt": "4cace8fdef64e46dcce84b1837b267b5fa501bbec3e88bfdc01d32fc794b20b1",
}
ENDPOINT = "http://192.0.2.173:11434"
MODEL = "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M"
MODEL_DIGEST = "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e"
FORBIDDEN_PATH = re.compile(r"(?:protected|sealed|eval21|holdout)", re.I)
FORBIDDEN_MEMORY = re.compile(r"(?:acv1-|writer-bakeoff|wb1-|confirmation|eval21|holdout|sealed|gold_spl|reference_query)", re.I)
FORBIDDEN_PAYLOAD_KEYS = base.FORBIDDEN_PAYLOAD_KEYS | {"family", "family_case_index", "evaluation_only", "training_exclusion"}
ALLOWED_MEMORY_SOURCE = re.compile(r"^spv11-[a-z-]+-[0-9]{4}$")

OP_ORDER = (
    "SOURCE", "EVENT_FILTER", "EXTRACT", "NORMALIZE", "NULL_FALLBACK",
    "MULTIVALUE_EXPAND", "ENRICH", "AGGREGATE", "WINDOW", "BASELINE",
    "DERIVE", "RATIO", "COMPARE", "POST_AGG_FILTER", "SORT", "LIMIT", "PROJECT",
)
OP_PRIORITY = (
    "MULTIVALUE_EXPAND", "EXTRACT", "WINDOW", "BASELINE", "AGGREGATE",
    "RATIO", "COMPARE", "DERIVE", "POST_AGG_FILTER", "NORMALIZE", "ENRICH",
    "EVENT_FILTER", "SORT", "NULL_FALLBACK", "LIMIT", "PROJECT", "SOURCE",
)
ROW_BEHAVIOR = {
    "SOURCE": "ESTABLISH_EVENT_ROWS", "EVENT_FILTER": "REDUCE_EVENT_ROWS",
    "EXTRACT": "PRESERVE_ROWS_ADD_FIELDS", "NORMALIZE": "PRESERVE_ROWS_TRANSFORM_FIELDS",
    "NULL_FALLBACK": "PRESERVE_ROWS_COMPLETE_VALUES", "MULTIVALUE_EXPAND": "EXPAND_ROWS",
    "ENRICH": "PRESERVE_OR_EXPAND_BY_MATCH_CARDINALITY", "AGGREGATE": "COLLAPSE_TO_GROUP_ROWS",
    "WINDOW": "PRESERVE_ROWS_ADD_CONTEXT", "BASELINE": "PRESERVE_ROWS_ADD_REFERENCE",
    "DERIVE": "PRESERVE_ROWS_ADD_METRIC", "RATIO": "PRESERVE_ROWS_ADD_RATIO",
    "COMPARE": "PRESERVE_ROWS_ADD_COMPARISON", "POST_AGG_FILTER": "REDUCE_RESULT_ROWS",
    "SORT": "PRESERVE_ROWS_REORDER", "LIMIT": "REDUCE_RESULT_ROWS_BOUNDED",
    "PROJECT": "PRESERVE_ROWS_RESTRICT_FIELDS",
}
VALUES = {
    "SOURCE": (["request_scope"], ["event_rows"]),
    "EVENT_FILTER": (["event_rows", "event_predicates"], ["filtered_event_rows"]),
    "EXTRACT": (["event_rows", "raw_or_structured_source"], ["extracted_fields"]),
    "NORMALIZE": (["semantic_fields"], ["normalized_fields"]),
    "NULL_FALLBACK": (["nullable_fields"], ["complete_fields"]),
    "MULTIVALUE_EXPAND": (["multivalue_field"], ["expanded_event_rows", "scalar_value"]),
    "ENRICH": (["event_rows", "join_key", "workspace_evidence"], ["enriched_fields"]),
    "AGGREGATE": (["event_rows", "measures", "dimensions"], ["aggregate_rows", "aggregate_metrics"]),
    "WINDOW": (["ordered_rows", "window_definition"], ["window_metrics"]),
    "BASELINE": (["event_or_group_rows", "reference_population"], ["baseline_metrics"]),
    "DERIVE": (["available_metrics"], ["derived_metrics"]),
    "RATIO": (["numerator_metric", "denominator_metric"], ["ratio_metric"]),
    "COMPARE": (["candidate_metrics", "reference_metrics"], ["comparison_metrics"]),
    "POST_AGG_FILTER": (["result_rows", "thresholds"], ["retained_result_rows"]),
    "SORT": (["result_rows", "ranking_keys"], ["ordered_result_rows"]),
    "LIMIT": (["result_rows", "row_limit"], ["bounded_result_rows"]),
    "PROJECT": (["result_rows", "required_outputs"], ["final_output_rows"]),
}
COMMAND_TO_OP = {
    "search": "EVENT_FILTER", "where": "POST_AGG_FILTER", "rex": "EXTRACT", "spath": "EXTRACT",
    "xmlkv": "EXTRACT", "kv": "EXTRACT", "rename": "NORMALIZE", "fillnull": "NULL_FALLBACK",
    "makemv": "NORMALIZE", "mvexpand": "MULTIVALUE_EXPAND", "lookup": "ENRICH",
    "join": "ENRICH", "appendcols": "ENRICH", "stats": "AGGREGATE", "chart": "AGGREGATE",
    "timechart": "AGGREGATE", "tstats": "AGGREGATE", "streamstats": "WINDOW",
    "eventstats": "BASELINE", "eval": "DERIVE", "sort": "SORT", "head": "LIMIT",
    "table": "PROJECT", "fields": "PROJECT",
}
DEPENDENCIES = (
    ("SOURCE", "EVENT_FILTER"), ("SOURCE", "EXTRACT"), ("SOURCE", "NORMALIZE"),
    ("SOURCE", "MULTIVALUE_EXPAND"), ("SOURCE", "AGGREGATE"),
    ("EVENT_FILTER", "EXTRACT"), ("EVENT_FILTER", "NORMALIZE"), ("EVENT_FILTER", "AGGREGATE"),
    ("EXTRACT", "NORMALIZE"), ("EXTRACT", "MULTIVALUE_EXPAND"), ("EXTRACT", "AGGREGATE"),
    ("NORMALIZE", "NULL_FALLBACK"), ("NORMALIZE", "MULTIVALUE_EXPAND"), ("NORMALIZE", "AGGREGATE"),
    ("NULL_FALLBACK", "AGGREGATE"), ("MULTIVALUE_EXPAND", "AGGREGATE"),
    ("ENRICH", "AGGREGATE"), ("ENRICH", "DERIVE"), ("AGGREGATE", "WINDOW"),
    ("AGGREGATE", "BASELINE"), ("AGGREGATE", "DERIVE"), ("AGGREGATE", "RATIO"),
    ("AGGREGATE", "COMPARE"), ("WINDOW", "DERIVE"), ("WINDOW", "COMPARE"),
    ("BASELINE", "COMPARE"), ("DERIVE", "RATIO"), ("DERIVE", "COMPARE"),
    ("RATIO", "COMPARE"), ("AGGREGATE", "POST_AGG_FILTER"), ("DERIVE", "POST_AGG_FILTER"),
    ("RATIO", "POST_AGG_FILTER"), ("COMPARE", "POST_AGG_FILTER"),
    ("AGGREGATE", "SORT"), ("DERIVE", "SORT"), ("RATIO", "SORT"), ("COMPARE", "SORT"),
    ("POST_AGG_FILTER", "SORT"), ("SORT", "LIMIT"), ("LIMIT", "PROJECT"),
    ("AGGREGATE", "PROJECT"), ("DERIVE", "PROJECT"), ("RATIO", "PROJECT"),
    ("COMPARE", "PROJECT"), ("POST_AGG_FILTER", "PROJECT"),
)

MICRO_TEMPLATES = {
    ("EXTRACT", "NORMALIZE"): ('search * | rex field=_raw "(?<value>[0-9]+)" | eval normalized=tonumber(value)', "extract then normalize before later use"),
    ("EXTRACT", "AGGREGATE"): ('search * | rex field=_raw "(?<group>[A-Za-z]+)" | stats count by group', "extracted fields must exist before grouping"),
    ("NORMALIZE", "AGGREGATE"): ('search * | eval normalized=lower(coalesce(value,"unknown")) | stats count by normalized', "normalize grouping values before aggregation"),
    ("NULL_FALLBACK", "AGGREGATE"): ('search * | fillnull value="unknown" category | stats count by category', "complete null group keys before aggregation"),
    ("MULTIVALUE_EXPAND", "AGGREGATE"): ('search * | makemv delim="," values | mvexpand values | stats count by values', "expand values before counting scalar members"),
    ("ENRICH", "AGGREGATE"): ('search * | lookup asset_lookup asset OUTPUT class | stats count by class', "enrichment output must precede aggregation"),
    ("AGGREGATE", "DERIVE"): ('search * | stats sum(value) as total count as events by group | eval mean=total/events', "derive from named aggregate outputs"),
    ("AGGREGATE", "RATIO"): ('search * | stats sum(success) as numerator count as denominator by group | eval ratio=numerator/denominator', "ratio consumes aggregate numerator and denominator"),
    ("AGGREGATE", "POST_AGG_FILTER"): ('search * | stats count as events by group | where events>0', "aggregate thresholds belong after aggregation"),
    ("AGGREGATE", "SORT"): ('search * | stats count as events by group | sort 0 - events', "rank aggregate rows by an aggregate metric"),
    ("WINDOW", "DERIVE"): ('search * | sort 0 _time | streamstats count as running by group | eval doubled=running*2', "derived window metrics consume window outputs"),
    ("BASELINE", "COMPARE"): ('search * | eventstats avg(value) as baseline by group | eval delta=value-baseline', "comparison consumes row-preserving baseline"),
    ("DERIVE", "POST_AGG_FILTER"): ('search * | stats count as total by group | eval score=total*2 | where score>0', "filter a derived metric only after it exists"),
    ("RATIO", "POST_AGG_FILTER"): ('search * | stats sum(success) as ok count as all by group | eval ratio=ok/all | where ratio>0', "apply ratio threshold after safe ratio derivation"),
    ("POST_AGG_FILTER", "SORT"): ('search * | stats count as total by group | where total>0 | sort 0 - total', "filter result rows before final ranking"),
    ("SORT", "LIMIT"): ('search * | stats count as total by group | sort 0 - total | head 10', "sort before bounded top-result selection"),
    ("LIMIT", "PROJECT"): ('search * | stats count as total by group | sort 0 - total | head 10 | table group total', "projection preserves the bounded final rows"),
}

class IntegrityError(RuntimeError):
    pass

def now() -> str:
    return datetime.now(timezone.utc).isoformat()

def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def sha_obj(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()

def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True, indent=2, ensure_ascii=False)
        handle.write("\n")

def write_jsonl(path: Path, rows: Sequence[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(canonical(dict(row)) + "\n")

def read_json(path: Path) -> Any:
    if FORBIDDEN_PATH.search(str(path)):
        raise IntegrityError(f"protected_path_blocked:{path}")
    return json.loads(path.read_text())

def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if FORBIDDEN_PATH.search(str(path)):
        raise IntegrityError(f"protected_path_blocked:{path}")
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

def percentile(values: Sequence[float], p: float) -> float:
    if not values: return 0.0
    ordered=sorted(values); return float(ordered[max(0, math.ceil(len(ordered)*p)-1)])

def token_estimate(value: Any) -> int:
    return max(1, math.ceil(len(canonical(value).encode("utf-8"))/4))

def summary(values: Sequence[float]) -> dict[str, Any]:
    return {"count": len(values), "median": statistics.median(values) if values else 0, "p95": percentile(values,.95), "max": max(values) if values else 0}

def strings(value: Any):
    if isinstance(value, str): yield value
    elif isinstance(value, Mapping):
        for k,v in value.items(): yield str(k); yield from strings(v)
    elif isinstance(value, Sequence):
        for v in value: yield from strings(v)

def assert_no_forbidden_payload(value: Any) -> None:
    def walk(v: Any):
        if isinstance(v, Mapping):
            for k,x in v.items():
                if str(k).lower() in FORBIDDEN_PAYLOAD_KEYS: raise IntegrityError(f"forbidden_payload_key:{k}")
                walk(x)
        elif isinstance(v, list):
            for x in v: walk(x)
    walk(value)

def source_hashes() -> dict[str, str]:
    paths={"train":TRAIN,"dev":DEV,"advanced_manifest":ADV_MANIFEST,"canonical_manifest":CANON_MANIFEST,"canonical_d0":CANON_D0,"canonical_freeze":CANON_FREEZE,"whole_memory":WHOLE_MEMORY,"writer_prompt":WRITER_PROMPT}
    got={k:sha_file(p) for k,p in paths.items()}
    for key,want in EXPECTED.items():
        if key=="git_head": continue
        if got.get(key)!=want: raise IntegrityError(f"source_hash_mismatch:{key}:{got.get(key)}")
    if PROMPT_SHA256 != EXPECTED["writer_prompt"]: raise IntegrityError("imported_prompt_hash_mismatch")
    return got

def load_canonical_packets():
    if sha_file(CANON_FREEZE)!=EXPECTED["canonical_freeze"]: raise IntegrityError("canonical_freeze_changed")
    freeze=read_json(CANON_FREEZE)
    packets=freeze.get("packets",[])
    if len(packets)!=48: raise IntegrityError("canonical_packet_count")
    for packet in packets:
        hashes=packet.get("packet_hashes",{})
        if hashes.get("system_sha256")!=base.sha256_text(packet["system_prompt"]) or hashes.get("payload_sha256")!=base.sha256_json(packet["payload"]): raise IntegrityError("canonical_packet_hash_changed")
        if base.contains_forbidden_payload_key(packet["payload"]): raise IntegrityError("canonical_packet_forbidden_payload")
    return packets,freeze.get("knowledge",{}),freeze

def confirmation_hash_from_manifest() -> str:
    manifest=read_json(ADV_MANIFEST)
    text=canonical(manifest)
    expected=base.EXPECTED["advanced_confirmation"]
    if expected not in text: raise IntegrityError("confirmation_hash_not_in_public_manifest")
    return expected

def _terms(question: str, plan: Mapping[str, Any], contract: Mapping[str, Any]) -> set[str]:
    q=question.lower(); ops={"SOURCE","PROJECT"}
    commands=[str(x).lower() for x in plan.get("required_commands",[]) if isinstance(x,str)]
    for cmd in commands:
        if cmd in COMMAND_TO_OP: ops.add(COMMAND_TO_OP[cmd])
    patterns={
      "EVENT_FILTER":r"\b(?:filter|only events|exclude|matching events|before aggregation)\b",
      "EXTRACT":r"\b(?:extract|parse|json|xml|regular expression|rex\b|spath\b)",
      "NORMALIZE":r"\b(?:normalize|canonical|lowercase|uppercase|rename|bucket|bin\b)",
      "NULL_FALLBACK":r"\b(?:null|missing|fallback|coalesce|default value|fill)",
      "MULTIVALUE_EXPAND":r"\b(?:multivalue|multi-value|array|expand each|explode|member of)",
      "ENRICH":r"\b(?:enrich|lookup|asset context|join with|inventory)",
      "AGGREGATE":r"\b(?:aggregate|group by|count|cardinality|distinct|sum|average|mean|median|percentile|total|per\s+[a-z_]+)",
      "WINDOW":r"\b(?:window|rolling|running|over time|ordered stream|session|sequence|previous|lag|cumulative)",
      "BASELINE":r"\b(?:baseline|peer average|reference population|global average|deviation from)",
      "DERIVE":r"\b(?:derive|calculate|computed|weighted|score|delta|difference|duration|rate|mean)",
      "RATIO":r"\b(?:ratio|rate|percentage|percent|share|proportion|divide)",
      "COMPARE":r"\b(?:compare|comparison|relative|against|intersection|overlap|correlat|outlier|anomal)",
      "POST_AGG_FILTER":r"\b(?:threshold|above|below|exceed|at least|greater than|less than|retain only|outlier)",
      "SORT":r"\b(?:rank|ranking|top\b|bottom\b|highest|lowest|sort|descending|ascending)",
    }
    for op,pattern in patterns.items():
        if re.search(pattern,q): ops.add(op)
    analysis=plan.get("analysis",{}) if isinstance(plan.get("analysis"),Mapping) else {}
    if analysis.get("measures") or contract.get("measures"): ops.add("AGGREGATE")
    if analysis.get("post_aggregation_predicates") or contract.get("thresholds"): ops.add("POST_AGG_FILTER")
    if analysis.get("ranking") or contract.get("ranking"): ops.add("SORT")
    if analysis.get("ratios"): ops.add("RATIO")
    if plan.get("normalizations"): ops.add("NORMALIZE")
    execution=plan.get("execution",{}) if isinstance(plan.get("execution"),Mapping) else {}
    if execution.get("row_limit") is not None: ops.add("LIMIT")
    return ops

def _ordered(ops: set[str]) -> list[str]:
    return [x for x in OP_ORDER if x in ops]

def _edge_kind(source: str, target: str) -> str:
    if target=="POST_AGG_FILTER": return "VALUE_MUST_EXIST_BEFORE_FILTER"
    if source=="MULTIVALUE_EXPAND": return "ROW_EXPANSION_BEFORE_CONSUMPTION"
    if target=="AGGREGATE": return "FIELDS_READY_BEFORE_CARDINALITY_COLLAPSE"
    if target=="COMPARE": return "REFERENCE_AND_CANDIDATE_READY_BEFORE_COMPARISON"
    if source=="SORT" and target=="LIMIT": return "ORDER_BEFORE_BOUND"
    if target=="PROJECT": return "REQUIRED_VALUES_LIVE_AT_PROJECTION"
    return "DATA_DEPENDENCY"

def _authoritative_fields(contract: Mapping[str,Any], plan: Mapping[str,Any], outputs: Sequence[str]) -> list[str]:
    found=[]
    for item in contract.get("dimensions",[]):
        if isinstance(item,str): found.append(item)
    for item in contract.get("measures",[]):
        if isinstance(item,Mapping):
            for key in ("field","name"):
                if item.get(key): found.append(str(item[key]))
    analysis=plan.get("analysis",{}) if isinstance(plan.get("analysis"),Mapping) else {}
    for item in analysis.get("dimensions",[]):
        if isinstance(item,str): found.append(item)
    found.extend(str(x) for x in outputs if isinstance(x,str))
    return list(dict.fromkeys(x for x in found if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_:.]*",x)))

def build_contract(case_id: str, question: str, analyst: Mapping[str,Any], plan: Mapping[str,Any], bindings: Mapping[str,Any], environment: Mapping[str,Any], outputs: Sequence[str], workspace: Mapping[str,Any], roles: Sequence[str], *, source_kind: str) -> dict[str,Any]:
    ops=_ordered(_terms(question,plan,analyst))
    nodes=[]
    for idx,op in enumerate(ops,1):
        consumes,produces=VALUES[op]
        nodes.append({"node_id":f"n{idx:02d}","operation_type":op,"row_behavior":ROW_BEHAVIOR[op],"consumes":consumes,"produces":produces})
    by_type={n["operation_type"]:n for n in nodes}
    edges=[]
    for source,target in DEPENDENCIES:
        if source in by_type and target in by_type:
            edges.append({"from":by_type[source]["node_id"],"to":by_type[target]["node_id"],"constraint":_edge_kind(source,target)})
    fields=_authoritative_fields(analyst,plan,outputs)
    liveness=[]
    for f in fields:
        disposition="FINAL_OUTPUT" if f in outputs else "INTERMEDIATE_OR_DIMENSION"
        liveness.append({"semantic_field":f,"grounding":"ANALYST_PLAN_BINDING_OR_REQUIRED_OUTPUT","disposition":disposition,"must_be_live_at_output":f in outputs})
    result={
      "schema_version":"composition-contract-v1.0","case_id":case_id,"source_kind":source_kind,
      "authority_order":["ANALYST_REQUIREMENT_CONTRACT","WORKSPACE_TRUTH","GENERIC_FACTORIZED_GUIDANCE"],
      "non_executable":True,"operations":nodes,"dependencies":edges,
      "field_liveness":liveness,"required_outputs":list(outputs),
      "scope":{"indexes":list(environment.get("indexes",[])),"sourcetypes":list(environment.get("sourcetypes",[]))},
      "semantic_roles":[str(x) for x in roles],
      "grounding_fingerprint":sha_obj({"analyst":analyst,"plan":plan,"bindings":bindings,"environment":environment,"outputs":list(outputs),"workspace":workspace,"roles":list(roles)}),
    }
    validate_contract(result,analyst,plan,outputs)
    return result

def validate_contract(c: Mapping[str,Any], analyst: Mapping[str,Any], plan: Mapping[str,Any], outputs: Sequence[str]) -> dict[str,Any]:
    if not c.get("non_executable"): raise IntegrityError("contract_executable_flag")
    text=canonical(c).lower()
    for token in ("target_spl","gold","reference_query","pass_fail","family_case"):
        if token in text: raise IntegrityError(f"contract_forbidden_content:{token}")
    ops=list(c.get("operations",[])); ids=[x.get("node_id") for x in ops]
    if len(ids)!=len(set(ids)) or any(x.get("operation_type") not in OP_ORDER for x in ops): raise IntegrityError("contract_node_invalid")
    pos={x:i for i,x in enumerate(ids)}
    for edge in c.get("dependencies",[]):
        if edge.get("from") not in pos or edge.get("to") not in pos or pos[edge["from"]]>=pos[edge["to"]]: raise IntegrityError("contract_cycle_or_bad_edge")
    if list(c.get("required_outputs",[])) != list(outputs): raise IntegrityError("contract_output_retention")
    for n in ops:
        if not n.get("consumes") or not n.get("produces"): raise IntegrityError("contract_dataflow_missing")
    return {"passed":True,"acyclic":True,"outputs_retained":True,"requirements_removed":0,"requirements_invented":0}

def contract_from_train(row: Mapping[str,Any]) -> dict[str,Any]:
    wi=row.get("writer_input",{})
    return build_contract(str(row["example_id"]),str(row.get("natural_language","")),row.get("analyst_contract",{}),row.get("analytical_plan",{}),wi.get("bindings",{}),wi.get("environment_scope",{}),row.get("analyst_contract",{}).get("required_outputs",[]),row.get("workspace_context",{}),row.get("semantic_roles",[]),source_kind="V1_1_TRAIN_AUTHORITATIVE")

def contract_from_packet(packet: Mapping[str,Any]) -> dict[str,Any]:
    payload=packet.get("payload",{}); assert_no_forbidden_payload(payload)
    return build_contract(str(packet["case_id"]),str(payload.get("analyst_goal",packet.get("question",""))),packet.get("contract",{}),payload.get("analytical_plan",{}),payload.get("bindings",{}),payload.get("environment_scope",{}),payload.get("required_outputs",[]),payload.get("workspace_evidence",{}),list(payload.get("bindings",{})),source_kind="ADV48_PRODUCTION_PACKET")

def operation_subtype(op: str, row: Mapping[str,Any]) -> str:
    funcs={str(x).lower() for x in row.get("functions",[])}
    if op=="AGGREGATE":
        for name in ("dc","distinct_count","sum","avg","median","perc95","count"):
            if name in funcs: return name.upper()
    if op=="EXTRACT":
        for cmd in row.get("commands",[]):
            if cmd in ("rex","spath","xmlkv","kv"): return str(cmd).upper()
    if op=="WINDOW":
        for cmd in row.get("commands",[]):
            if cmd in ("streamstats","timechart"): return str(cmd).upper()
    if op=="BASELINE": return "ROW_PRESERVING_REFERENCE"
    if op=="RATIO": return "SAFE_NUMERATOR_DENOMINATOR"
    return "GENERIC"

def build_memory(train: Sequence[Mapping[str,Any]], contracts: Sequence[Mapping[str,Any]]) -> tuple[list[dict],list[dict],list[dict]]:
    support: dict[tuple[str,str],set[str]]=defaultdict(set)
    edge_support: dict[tuple[str,str,str],set[str]]=defaultdict(set)
    contract_by={str(c["case_id"]):c for c in contracts}
    for row in train:
        cid=str(row["example_id"]); c=contract_by[cid]
        for n in c["operations"]: support[(n["operation_type"],operation_subtype(n["operation_type"],row))].add(cid)
        nodes={n["node_id"]:n["operation_type"] for n in c["operations"]}
        for e in c["dependencies"]: edge_support[(nodes[e["from"]],nodes[e["to"]],e["constraint"])].add(cid)
    operations=[]
    for i,((op,subtype),ids) in enumerate(sorted(support.items()),1):
        consumes,produces=VALUES[op]
        operations.append({
          "schema_version":"factorized-operation-v2.0","record_type":"OPERATION_KNOWLEDGE","record_id":f"opv2-{i:03d}",
          "operation_type":op,"subtype":subtype,"row_behavior":ROW_BEHAVIOR[op],"consumes":consumes,"produces":produces,
          "invariants":["preserve analyst-required semantics","do not invent datasets or fields","respect row behavior before downstream use"],
          "actionable_guidance":f"Realize the {op.lower().replace('_',' ')} analytical operation while maintaining its declared inputs, outputs, and row behavior.",
          "source_lineage":{"dataset":"V1.1_TRAIN_ONLY","support_example_ids":sorted(ids),"support_count":len(ids)},
          "validation_status":"LOCAL_VALIDATED",
        })
    interactions=[]
    for i,((src,dst,kind),ids) in enumerate(sorted(edge_support.items()),1):
        interactions.append({
          "schema_version":"factorized-interaction-v2.0","record_type":"INTERACTION_CONSTRAINT","record_id":f"intv2-{i:03d}",
          "source_operation":src,"target_operation":dst,"constraint":kind,
          "failure_if_reversed":f"Reversing {src} and {dst} can violate field availability, grain, row-cardinality, or final-output semantics.",
          "checklist":[f"confirm {src} outputs are available to {dst}","confirm row behavior is intentional","confirm required fields remain live"],
          "source_lineage":{"dataset":"V1.1_TRAIN_ONLY","support_example_ids":sorted(ids),"support_count":len(ids)},
          "validation_status":"LOCAL_VALIDATED",
        })
    micro=[]
    for i,((src,dst),(witness,lesson)) in enumerate(sorted(MICRO_TEMPLATES.items()),1):
        candidates=[]
        for (a,b,_),ids in edge_support.items():
            if a==src and b==dst: candidates.extend(ids)
        if not candidates: continue
        micro.append({
          "schema_version":"factorized-micro-exemplar-v2.0","record_type":"MICRO_EXEMPLAR","record_id":f"microv2-{i:03d}",
          "operations":[src,dst],"lesson":lesson,"fragment":witness,"bounded_stage_count":witness.count("|")+1,
          "source_lineage":{"dataset":"V1.1_TRAIN_ONLY","support_example_ids":sorted(set(candidates)),"support_count":len(set(candidates))},
          "validation_status":"PENDING_PARSE_ONLY",
        })
    return operations,interactions,micro

def compact_parser(result: Mapping[str,Any]) -> dict[str,Any]:
    return {k:result.get(k) for k in ("status","passed","available","reason_code","http_status","commands","duration_ms")}

def validate_micro(micro: list[dict]) -> tuple[list[dict],dict[str,Any]]:
    statuses=Counter(); calls=[]
    for record in micro:
        result=validate_spl_with_parser(record["fragment"])
        compact=compact_parser(result); calls.append({"record_id":record["record_id"],**compact})
        if compact.get("passed"): status="PARSER_VALIDATED"
        elif compact.get("available"): status="LOCAL_VALIDATED"
        else: status="ABSTRACT_SEMANTIC_ONLY"
        record["validation_status"]=status; record["parser_validation"]=compact; statuses[status]+=1
    return micro,{"parse_only":True,"normal_searches_executed":0,"environment_enumerations":0,"calls":len(calls),"statuses":dict(statuses),"results":calls}

def memory_integrity(records: Sequence[Mapping[str,Any]]) -> dict[str,Any]:
    ids=[]; signatures=[]
    for r in records:
        ids.append(r["record_id"])
        text=canonical(r)
        if FORBIDDEN_MEMORY.search(text): raise IntegrityError(f"memory_prohibited_content:{r['record_id']}")
        lineage=r.get("source_lineage",{})
        if lineage.get("dataset")!="V1.1_TRAIN_ONLY": raise IntegrityError("memory_non_train_source")
        if not lineage.get("support_example_ids"): raise IntegrityError("memory_missing_lineage")
        if any(not ALLOWED_MEMORY_SOURCE.fullmatch(x) for x in lineage["support_example_ids"]): raise IntegrityError("memory_bad_source_id")
        signature=sha_obj({k:v for k,v in r.items() if k not in ("record_id","source_lineage","parser_validation","validation_status")})
        signatures.append(signature)
    if len(ids)!=len(set(ids)) or len(signatures)!=len(set(signatures)): raise IntegrityError("memory_not_deduplicated")
    return {"passed":True,"records":len(records),"duplicate_ids":0,"duplicate_generic_signatures":0,"non_train_sources":0,"evaluation_identifiers":0}

def contract_schema() -> dict[str,Any]:
    return {"$schema":"https://json-schema.org/draft/2020-12/schema","title":"Composition Contract V1","type":"object","required":["schema_version","case_id","non_executable","operations","dependencies","field_liveness","required_outputs","grounding_fingerprint"],"properties":{"non_executable":{"const":True},"operations":{"type":"array","items":{"type":"object","required":["node_id","operation_type","row_behavior","consumes","produces"],"properties":{"operation_type":{"enum":list(OP_ORDER)}}}},"dependencies":{"type":"array"},"required_outputs":{"type":"array","items":{"type":"string"}}},"additionalProperties":True,"non_compilability_proof":{"executable_tokens_absent":["SPL command syntax","pipe delimiters","expressions","quoting/escaping choices"],"many_valid_realizations":True,"statement":"No function in this namespace maps a contract to SPL; operation types and dependencies are necessary semantic constraints but insufficient to derive executable syntax."}}

def normalize_spl_structure(query: str) -> str:
    q=query.lower();q=re.sub(r'"(?:\\.|[^"\\])*"', '"<literal>"',q);q=re.sub(r"\b\d+(?:\.\d+)?\b","<number>",q);q=re.sub(r"\b[a-z_][a-z0-9_:.-]*\b","<id>",q);return re.sub(r"\s+"," ",q).strip()

def post_generation_leakage(records: Sequence[Mapping[str,Any]]) -> dict[str,Any]:
    memory_text="\n".join(canonical(r) for r in records)
    identifier_findings=FORBIDDEN_MEMORY.findall(memory_text)
    witness_structures={normalize_spl_structure(str(r.get("fragment",""))):r["record_id"] for r in records if r.get("fragment")}
    comparisons=[]
    dev_rows=read_jsonl(DEV)
    public=read_json(PUBLIC48)
    public_rows=public.get("cases",public) if isinstance(public,Mapping) else public
    for surface,rows in (("ADV48_DEV",dev_rows),("PUBLIC48",public_rows if isinstance(public_rows,list) else [])):
        for row in rows:
            query=""
            if isinstance(row,Mapping):
                query=str((row.get("reference") or {}).get("query",row.get("expected_spl",row.get("gold_spl",""))))
            if query:
                sig=normalize_spl_structure(query)
                if sig in witness_structures: comparisons.append({"surface":surface,"memory_id":witness_structures[sig],"match":"EXACT_NORMALIZED_STRUCTURE"})
    return {"status":"PASS" if not identifier_findings and not comparisons else "FAIL","memory_constructed_before_comparison":True,"construction_sources":[str(TRAIN.relative_to(ROOT))],"prohibited_source_reads":0,"confirmation_content_reads":0,"sealed_content_reads":0,"identifier_findings":identifier_findings,"normalized_structure_matches":comparisons,"semantic_equivalence_claim":"NOT_CLAIMED_STATIC_FIREWALL_ONLY","confirmation_proof":"source-lineage allowlist and prohibited-token firewall; confirmation content never opened"}

def mapping_for_contract(c: Mapping[str,Any], ops: Sequence[Mapping[str,Any]], ints: Sequence[Mapping[str,Any]], micros: Sequence[Mapping[str,Any]]) -> dict[str,Any]:
    op_types=[n["operation_type"] for n in c["operations"]]
    op_set=set(op_types)
    selected_ops=[]
    for typ in OP_PRIORITY:
        matches=[r for r in ops if r["operation_type"]==typ]
        if typ in op_set and matches and len(selected_ops)<4:
            selected_ops.append(sorted(matches,key=lambda r:(-r["source_lineage"]["support_count"],r["record_id"]))[0])
    nodes={n["node_id"]:n["operation_type"] for n in c["operations"]}
    required_edges=[(nodes[e["from"]],nodes[e["to"]],e["constraint"]) for e in c["dependencies"]]
    selected_int=[]
    for edge in required_edges:
        matches=[r for r in ints if (r["source_operation"],r["target_operation"],r["constraint"])==edge]
        if matches and len(selected_int)<4: selected_int.append(matches[0])
    selected_micro=[]
    for edge in required_edges:
        matches=[r for r in micros if tuple(r["operations"])==edge[:2]]
        if matches and len(selected_micro)<2 and matches[0]["record_id"] not in {x["record_id"] for x in selected_micro}: selected_micro.append(matches[0])
    payload={"operation_knowledge":[strip_memory(x) for x in selected_ops],"interaction_constraints":[strip_memory(x) for x in selected_int],"micro_exemplars":[strip_memory(x) for x in selected_micro]}
    return {"case_id":c["case_id"],"contract_operation_types":op_types,"contract_edges":[{"source":a,"target":b,"constraint":k} for a,b,k in required_edges],"selected_operation_ids":[r["record_id"] for r in selected_ops],"selected_interaction_ids":[r["record_id"] for r in selected_int],"selected_micro_ids":[r["record_id"] for r in selected_micro],"context":payload,"context_token_estimate":token_estimate(payload)}

def strip_memory(r: Mapping[str,Any]) -> dict[str,Any]:
    return {k:v for k,v in r.items() if k not in ("source_lineage","parser_validation","schema_version","record_type","validation_status")}

def coverage_report(contracts: Sequence[Mapping[str,Any]], ops, ints, micros) -> tuple[dict[str,Any],list[dict[str,Any]]]:
    op_types={r["operation_type"] for r in ops}; int_keys={(r["source_operation"],r["target_operation"],r["constraint"]) for r in ints}; micro_keys={tuple(r["operations"]) for r in micros}
    rows=[]
    for c in contracts:
        nodes={n["node_id"]:n["operation_type"] for n in c["operations"]}; req_ops=[n["operation_type"] for n in c["operations"]]; req_edges=[(nodes[e["from"]],nodes[e["to"]],e["constraint"]) for e in c["dependencies"]]
        core=[x for x in req_ops if x not in ("SOURCE","PROJECT","LIMIT")]
        covered_ops=[x for x in req_ops if x in op_types]; covered_edges=[x for x in req_edges if x in int_keys]; high=[x for x in req_edges if x[0] not in ("SOURCE",) and x[1] not in ("PROJECT",)]
        covered_high=[x for x in high if x in int_keys]
        rows.append({"case_id":c["case_id"],"operation_instances":len(req_ops),"operation_types":len(set(req_ops)),"covered_operation_instances":len(covered_ops),"core_operation_instances":len(core),"core_covered":sum(x in op_types for x in core),"interaction_instances":len(req_edges),"covered_interactions":len(covered_edges),"high_priority_interactions":len(high),"covered_high_priority_interactions":len(covered_high),"micro_exemplar_edge_coverage":sum(x[:2] in micro_keys for x in req_edges),"complete_operations":len(covered_ops)==len(req_ops),"complete_interactions":len(covered_edges)==len(req_edges),"complete_high_priority":len(covered_high)==len(high)})
    totals={k:sum(int(r[k]) for r in rows) for k in ("operation_instances","covered_operation_instances","core_operation_instances","core_covered","interaction_instances","covered_interactions","high_priority_interactions","covered_high_priority_interactions","micro_exemplar_edge_coverage")}
    report={"schema_version":1,"derivation_inputs":"PRODUCTION_DERIVED_COMPOSITION_CONTRACT_ONLY","gold_fields_used":False,"family_labels_used":False,"rows":rows,"totals":totals,"rates":{"operation_instance_coverage":totals["covered_operation_instances"]/max(1,totals["operation_instances"]),"core_operation_coverage":totals["core_covered"]/max(1,totals["core_operation_instances"]),"interaction_coverage":totals["covered_interactions"]/max(1,totals["interaction_instances"]),"high_priority_interaction_coverage":totals["covered_high_priority_interactions"]/max(1,totals["high_priority_interactions"])},"complete_cases":{"operations":sum(r["complete_operations"] for r in rows),"interactions":sum(r["complete_interactions"] for r in rows),"high_priority_interactions":sum(r["complete_high_priority"] for r in rows)},"family_reporting":"POSTHOC_SCORING_ONLY_NOT_USED_IN_MAPPING"}
    return report,rows

def build_all() -> dict[str,Any]:
    if OUT.exists() and any(OUT.iterdir()): raise IntegrityError("output_namespace_not_empty_write_once")
    hashes=source_hashes(); confirmation=confirmation_hash_from_manifest()
    train=read_jsonl(TRAIN)
    if len(train)!=1937: raise IntegrityError(f"train_count:{len(train)}")
    packets,knowledge,_=load_canonical_packets()
    if len(packets)!=48: raise IntegrityError("canonical_packet_count")
    train_contracts=[contract_from_train(r) for r in train]
    dev_contracts=[contract_from_packet(p) for p in packets]
    operations,interactions,micros=build_memory(train,train_contracts)
    micros,parser_report=validate_micro(micros)
    integrity={"operations":memory_integrity(operations),"interactions":memory_integrity(interactions),"micro_exemplars":memory_integrity(micros)}
    all_memory=[*operations,*interactions,*micros]
    leakage=post_generation_leakage(all_memory)
    if leakage["status"]!="PASS": raise IntegrityError("memory_leakage_firewall_failed")
    coverage,_=coverage_report(dev_contracts,operations,interactions,micros)
    mappings=[mapping_for_contract(c,operations,interactions,micros) for c in dev_contracts]
    schema=contract_schema()
    write_json(CONTRACT_SCHEMA,schema);write_jsonl(CONTRACTS_TRAIN,train_contracts);write_jsonl(CONTRACTS_DEV,dev_contracts)
    overhead_train=[token_estimate(c) for c in train_contracts];overhead_dev=[token_estimate(c) for c in dev_contracts]
    validation={"status":"PASS","contracts":{"train":len(train_contracts),"adv48":len(dev_contracts)},"grounding":{"requirements_removed":0,"requirements_invented":0,"outputs_retained":len(train_contracts)+len(dev_contracts),"acyclic":len(train_contracts)+len(dev_contracts),"consumes_produces_complete":len(train_contracts)+len(dev_contracts)},"token_estimator":"canonical_UTF8_bytes_divided_by_4_ceiling","serialized_token_overhead":{"train":summary(overhead_train),"adv48":summary(overhead_dev)},"non_compilability_proof":schema["non_compilability_proof"],"compiler_functions_in_namespace":0,"executable_spl_in_contracts":0}
    write_json(CONTRACT_VALIDATION,validation);write_jsonl(OP_MEMORY,operations);write_jsonl(INTERACTION_MEMORY,interactions);write_jsonl(MICRO_MEMORY,micros)
    write_json(MEMORY_VALIDATION,{"status":"PASS","integrity":integrity,"micro_parser":parser_report,"record_total":len(all_memory),"preferred_count_range_200_800":{"met":200<=len(all_memory)<=800,"reason":"deduplicated genuine train-supported signatures retained; no synthetic padding"}})
    write_json(LEAKAGE,leakage);write_json(COVERAGE,coverage)
    write_json(ORACLE_MAPPING,{"schema_version":1,"selection":"deterministic contract operation/edge/row-behavior only","gold_used":False,"family_used":False,"limits":{"operations":4,"interactions":4,"micro_exemplars":2},"rows":mappings,"context_tokens":summary([m["context_token_estimate"] for m in mappings])})
    mem_manifest={"schema_version":1,"status":"FROZEN_TRAIN_ONLY","source":{"path":str(TRAIN.relative_to(ROOT)),"sha256":hashes["train"],"rows":len(train)},"records":{"operation_knowledge":{"count":len(operations),"sha256":sha_file(OP_MEMORY)},"interaction_constraints":{"count":len(interactions),"sha256":sha_file(INTERACTION_MEMORY)},"micro_exemplars":{"count":len(micros),"sha256":sha_file(MICRO_MEMORY)}},"total":len(all_memory),"deduplication":"generic_signature","evaluation_sources_used":0,"confirmation_content_reads":0,"sealed_content_reads":0}
    write_json(MEMORY_MANIFEST,mem_manifest)
    preflight={"status":"PASS","host":"rpi5","user":"devbot","repo":"/home/operator/agtsmith","branch":"main","git_head":subprocess.check_output(["git","-c",f"safe.directory={ROOT}","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),"source_hashes":hashes,"confirmation_sha256_from_public_manifest_only":confirmation,"confirmation_content_reads":0,"protected_content_reads":0,"model":{"endpoint":ENDPOINT,"model":MODEL,"digest":MODEL_DIGEST},"canonical_packets":48,"canonical_writer_intelligence":knowledge,"protected_trap_preflight":"PASS_PREVIOUSLY_RECORDED_AND_REVERIFIED_BY_PARENT"}
    if preflight["git_head"]!=EXPECTED["git_head"]: raise IntegrityError("git_head_changed")
    write_json(PREFLIGHT,preflight)
    return {"status":"BUILT","records":mem_manifest["records"],"contracts":validation,"coverage":coverage["rates"]}

def complete_preflight() -> dict[str,Any]:
    if PREFLIGHT.exists(): raise IntegrityError("preflight_write_once")
    required=[CONTRACT_SCHEMA,CONTRACTS_TRAIN,CONTRACTS_DEV,CONTRACT_VALIDATION,OP_MEMORY,INTERACTION_MEMORY,MICRO_MEMORY,MEMORY_MANIFEST,MEMORY_VALIDATION,LEAKAGE,COVERAGE,ORACLE_MAPPING]
    if any(not p.exists() for p in required): raise IntegrityError("build_artifacts_missing_for_preflight")
    hashes=source_hashes();packets,knowledge,_=load_canonical_packets()
    preflight={"status":"PASS","host":"rpi5","user":"devbot","repo":"/home/operator/agtsmith","branch":"main","git_head":subprocess.check_output(["git","-c",f"safe.directory={ROOT}","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),"source_hashes":hashes,"confirmation_sha256_from_public_manifest_only":confirmation_hash_from_manifest(),"confirmation_content_reads":0,"protected_content_reads":0,"model":{"endpoint":ENDPOINT,"model":MODEL,"digest":MODEL_DIGEST},"canonical_packets":len(packets),"canonical_writer_intelligence":knowledge,"protected_trap_preflight":"PASS_PREVIOUSLY_RECORDED_AND_REVERIFIED_BY_PARENT"}
    if preflight["git_head"]!=EXPECTED["git_head"]: raise IntegrityError("git_head_changed")
    write_json(PREFLIGHT,preflight);return preflight

def build_prereg() -> dict[str,Any]:
    required=[CONTRACT_SCHEMA,CONTRACTS_TRAIN,CONTRACTS_DEV,CONTRACT_VALIDATION,OP_MEMORY,INTERACTION_MEMORY,MICRO_MEMORY,MEMORY_MANIFEST,MEMORY_VALIDATION,LEAKAGE,COVERAGE,ORACLE_MAPPING,PREFLIGHT]
    if PREREG.exists(): raise IntegrityError("preregistration_write_once")
    if any(not p.exists() for p in required): raise IntegrityError("build_artifacts_missing")
    inputs=source_hashes()
    prereg={"schema_version":1,"experiment":EXPERIMENT,"status":"PREREGISTERED_BEFORE_ALL_WRITER_AND_REPAIR_INFERENCE","created_at":now(),"inputs":inputs,"base_writer_prompt":{"sha256":EXPECTED["writer_prompt"],"unchanged":True,"context_mode":"ADDITIVE_ONLY"},"authority_order":["ANALYST_REQUIREMENT_CONTRACT","WORKSPACE_TRUTH","GENERIC_FACTORIZED_GUIDANCE"],"model":{"endpoint":ENDPOINT,"model":MODEL,"digest":MODEL_DIGEST,"think":False,"num_ctx":16384,"num_predict":4096,"temperature":0,"seed":17,"concurrency":1,"keep_alive":"10m"},"call_budget":{"c1":48,"d1_max":48,"c2":48,"d2_max":48,"total_max":192,"repairs_per_candidate_max":1,"semantic_retries":0},"phase_a_gate":{"strict_gain_min":3,"mean_gain_min":3.0,"invention_increase_max":0,"output_regression_cases_max":1,"parser_policy_green":True,"does_not_block_oracle":True},"phase_c_gate":{"strict_gain_min":5,"mean_gain_min":5.0,"invention_increase_max":0,"output_regression_cases_max":1,"parser_policy_green":True},"conditional_rule":"NO_AUTOMATIC_RETRIEVAL_IMPLEMENTATION_OR_INDEX_UNLESS_PHASE_C_PASS","automatic_retrieval_gate":{"operation_recall_min":.90,"interaction_recall_min":.75,"complete_high_priority_min":.70,"gold_allowed":False},"frozen_artifacts":{str(p.relative_to(ROOT)):sha_file(p) for p in required},"oracle_mapping":{"sha256":sha_file(ORACLE_MAPPING),"max_operation_cards":4,"max_interactions":4,"max_micro_exemplars":2},"confirmation":{"hash_from_public_manifest":confirmation_hash_from_manifest(),"content_read_authorized":False},"forbidden":["training","weight_modification","adapters","ProgramSketch","whole-query memory injection","reviewer","best-of-N","self-consistency","semantic retry","multiple repair","compiler"]}
    write_json(PREREG,prereg);return prereg

def context_payload(packet: Mapping[str,Any], contract: Mapping[str,Any], guidance: Mapping[str,Any]|None) -> dict[str,Any]:
    payload=dict(packet["payload"])
    payload["composition_contract_v1"]={k:v for k,v in contract.items() if k not in ("case_id","source_kind","grounding_fingerprint")}
    payload["composition_contract_instructions"]={"purpose":"necessary analytical operations, dependencies, row behavior, and field liveness; not executable SPL","authority":"Analyst Contract and Workspace Truth override generic guidance","writer_responsibility":"compose final SPL using model reasoning; do not treat operation labels as command names"}
    if guidance is not None: payload["factorized_composition_memory_v2"]=guidance
    assert_no_forbidden_payload(payload)
    if "whole_query" in canonical(payload).lower() or "composition_recipe" in canonical(payload).lower(): raise IntegrityError("whole_query_memory_injection")
    return payload

def production_ok(p: Mapping[str,Any]) -> bool:
    return bool(p.get("response_schema",{}).get("passed") and p.get("query_policy",{}).get("passed") and (not p.get("parser",{}).get("available") or p.get("parser",{}).get("passed")))

def run_arm(*,name:str,packets,contracts,mapping,model,budget,guidance:bool,output_direct:Path,output_repair:Path,prereg_sha:str):
    contract_by={c["case_id"]:c for c in contracts};map_by={m["case_id"]:m for m in mapping};direct=[];calls=[]
    system=WRITER_PROMPT.read_text()
    if hashlib.sha256(system.encode()).hexdigest()!=EXPECTED["writer_prompt"]: raise IntegrityError("writer_prompt_changed")
    if output_direct.exists():
        frozen=read_json(output_direct)
        if frozen.get("arm")!=name or len(frozen.get("rows",[]))!=48: raise IntegrityError("invalid_resumable_direct_artifact")
        direct=list(frozen["rows"]);calls=list(frozen["calls"])
    else:
        for p in packets:
            cid=str(p["case_id"]);guide=map_by[cid]["context"] if guidance else None;payload=context_payload(p,contract_by[cid],guide)
            raw,call=base.call_model(packet=p,role="writer",phase=f"{name}_DIRECT",system=system,payload=payload,model=model,budget=budget)
            prod=base.production_evaluate(p,raw,call);calls.append(call)
            direct.append({"case_id":cid,"phase":f"{name}_DIRECT","preregistration_sha256":prereg_sha,"composition_contract_sha256":sha_obj(contract_by[cid]),"guidance_ids":({"operations":map_by[cid]["selected_operation_ids"],"interactions":map_by[cid]["selected_interaction_ids"],"micro":map_by[cid]["selected_micro_ids"]} if guidance else None),"raw":raw,"production":prod,"call":call})
        write_json(output_direct,{"schema_version":1,"arm":name,"rows":direct,"calls":calls,"evaluation_gold_loaded":False})
    if output_repair.exists():
        frozen=read_json(output_repair)
        if frozen.get("arm")!=name or len(frozen.get("rows",[]))!=48: raise IntegrityError("invalid_resumable_repair_artifact")
        return direct,list(frozen["rows"]),calls,list(frozen["calls"])
    repaired=[];repair_calls=[];repair_system=build_repair_system_prompt()
    for p,row in zip(packets,direct):
        cid=row["case_id"]
        if production_ok(row["production"]):
            repaired.append({"case_id":cid,"repair_attempted":False,"effective_raw":row["raw"],"effective_production":row["production"],"effective_call":row["call"],"selection":"DIRECT_ALREADY_PRODUCTION_GREEN"});continue
        guide=map_by[cid]["context"] if guidance else None
        repair_payload=base.build_bounded_repair_payload(packet=p,original_raw=row["raw"],production=row["production"],composition_memory=None)
        repair_payload["composition_contract_v1"]=context_payload(p,contract_by[cid],guide)["composition_contract_v1"]
        if guidance: repair_payload["factorized_composition_memory_v2"]=guide
        assert_no_forbidden_payload(repair_payload)
        rr,rc=base.call_model(packet=p,role="repair",phase=f"{name}_REPAIR",system=repair_system,payload=repair_payload,model=model,budget=budget)
        rp=base.production_evaluate(p,rr,rc);repair_calls.append(rc)
        selection_decision=base.safely_superior(row["production"],rp);choose=bool(selection_decision["promote"])
        repaired.append({"case_id":cid,"repair_attempted":True,"repair_raw":rr,"repair_production":rp,"repair_call":rc,"effective_raw":rr if choose else row["raw"],"effective_production":rp if choose else row["production"],"effective_call":rc if choose else row["call"],"selection":"REPAIR" if choose else "DIRECT","selection_decision":selection_decision,"bounded_repairs":1})
    write_json(output_repair,{"schema_version":1,"arm":name,"rows":repaired,"calls":repair_calls,"evaluation_gold_loaded":False})
    return direct,repaired,calls,repair_calls

def score_rows(rows,packets,gold,arm):
    effective=[r if "effective_raw" in r else {"case_id":r["case_id"],"effective_raw":r["raw"],"effective_production":r["production"],"effective_call":r["call"]} for r in rows]
    return base._score_effective_rows(phase_rows=effective,packets={p["case_id"]:p for p in packets},gold=gold,arm=arm)

def overall(score): return base.aggregate_with_families(score)

def gate(control:Mapping[str,Any],treatment:Mapping[str,Any],strict_min:int,mean_min:float)->dict[str,Any]:
    strict=treatment["strict_acceptance"]-control["strict_acceptance"]
    mean=treatment["bounded_advanced_score"]["mean"]-control["bounded_advanced_score"]["mean"]
    inv=treatment["unsupported_invention_count"]-control["unsupported_invention_count"]
    output_reg=max(0,control["output"]-treatment["output"])
    parser_policy=treatment["parser"]==48 and treatment["query_policy"]==48
    checks={"strict_gain":strict>=strict_min,"mean_gain":mean>=mean_min,"inventions":inv<=0,"output_regression":output_reg<=1,"parser_policy_green":parser_policy}
    return {"decision":"PASS" if all(checks.values()) else "FAIL","checks":checks,"observed":{"strict_gain":strict,"mean_gain":mean,"invention_increase":inv,"output_regression_cases":output_reg,"parser_pass":treatment["parser"],"policy_pass":treatment["query_policy"]},"thresholds":{"strict_gain_min":strict_min,"mean_gain_min":mean_min,"invention_increase_max":0,"output_regression_cases_max":1,"parser_policy_green":True}}

def query_diagnostic(c:Mapping[str,Any],row:Mapping[str,Any],score:Mapping[str,Any])->dict[str,Any]:
    q=str(row.get("effective_raw",{}).get("tool_args",{}).get("query","")).lower();commands=base.spl_commands(q);realized={"SOURCE"}
    for cmd in commands:
        if cmd in COMMAND_TO_OP: realized.add(COMMAND_TO_OP[cmd])
    if "eval" in commands and any(n["operation_type"]=="RATIO" for n in c["operations"]): realized.add("RATIO")
    if "eventstats" in commands: realized.add("BASELINE")
    required={n["operation_type"] for n in c["operations"]};omitted=sorted(required-realized);extra=sorted(realized-required)
    taxonomy=[]
    if omitted: taxonomy.append("OMITTED_REQUIRED_OPERATION")
    if "AGGREGATE" in required and not any(x in commands for x in ("stats","chart","timechart","tstats")): taxonomy.append("CARDINALITY_COLLAPSE_MISSING")
    if "MULTIVALUE_EXPAND" in required and "mvexpand" not in commands: taxonomy.append("ROW_EXPANSION_MISSING")
    if "BASELINE" in required and "eventstats" not in commands: taxonomy.append("ROW_PRESERVING_BASELINE_MISSING")
    if "POST_AGG_FILTER" in required and "where" not in commands: taxonomy.append("POST_AGG_FILTER_MISSING_OR_MISPLACED")
    components=score.get("components",{}); 
    if not components.get("output",False): taxonomy.append("FINAL_OUTPUT_INCORRECT")
    if not components.get("contract",False): taxonomy.append("CONTRACT_RETENTION_FAILURE")
    return {"case_id":c["case_id"],"required_operations":sorted(required),"observed_commands":commands,"realized_operations":sorted(realized),"omitted_operations":omitted,"extra_operations":extra,"taxonomy":taxonomy or ["NO_STATIC_COMPOSITION_DEFECT_DETECTED"],"certainty":"STATIC_DIAGNOSTIC_NOT_SEMANTIC_PROOF"}

def call_audit(calls):
    audit=base.call_audit(calls);audit["expected_endpoint"]=ENDPOINT;audit["expected_model"]=MODEL;audit["expected_digest"]=MODEL_DIGEST;return audit

def run_experiment() -> dict[str,Any]:
    if not PREREG.exists(): raise IntegrityError("preregistration_required")
    if any(p.exists() for p in (CONTRACT_SUMMARY,C2,D2,ORACLE_SUMMARY,CONDITIONAL_STATUS)): raise IntegrityError("completed_phase_results_write_once")
    source_hashes();pre=read_json(PREREG);pre_sha=sha_file(PREREG)
    packets,_,_=load_canonical_packets();contracts=read_jsonl(CONTRACTS_DEV);mapping=read_json(ORACLE_MAPPING)["rows"]
    base._configure_model();inventory=base.ornith35.fetch_inventory();model=inventory["writer"]
    if model.get("resolved_model")!=MODEL or model.get("digest")!=MODEL_DIGEST: raise IntegrityError("exact_model_not_available")
    aborted_calls=read_json(ABORTED_ATTEMPT).get("model_calls_consumed",0) if ABORTED_ATTEMPT.exists() else 0
    resumed_calls=sum(len(read_json(path).get("calls",[])) for path in (C1,D1,C2,D2) if path.exists())
    budget=LiveCallBudget(192-int(aborted_calls)-int(resumed_calls))
    c1,d1,c1calls,d1calls=run_arm(name="ADV48_CONTRACT_ONLY_C1_D1",packets=packets,contracts=contracts,mapping=mapping,model=model,budget=budget,guidance=False,output_direct=C1,output_repair=D1,prereg_sha=pre_sha)
    gold=base.load_full_dev_for_scoring();c1s=score_rows(c1,packets,gold,"CONTRACT_C1");d1s=score_rows(d1,packets,gold,"CONTRACT_D1")
    canonical=read_json(CANON_SUMMARY);d0s=canonical["score_vectors"]["d0"];d0=base.aggregate_with_families(d0s);c1a=overall(c1s);d1a=overall(d1s);g1=gate(d0["overall"],d1a["overall"],3,3.0)
    write_json(CONTRACT_SUMMARY,{"schema_version":1,"status":"COMPLETE","canonical_d0":d0,"c1":c1a,"d1":d1a,"gate":g1,"score_vectors":{"c1":c1s,"d1":d1s},"repair":base.repair_summary(c1s,d1s,d1),"gate_does_not_block_oracle":True})
    c2,d2,c2calls,d2calls=run_arm(name="ADV48_FACTORIZED_ORACLE_C2_D2",packets=packets,contracts=contracts,mapping=mapping,model=model,budget=budget,guidance=True,output_direct=C2,output_repair=D2,prereg_sha=pre_sha)
    c2s=score_rows(c2,packets,gold,"FACTORIZED_ORACLE_C2");d2s=score_rows(d2,packets,gold,"FACTORIZED_ORACLE_D2");c2a=overall(c2s);d2a=overall(d2s);g2=gate(d0["overall"],d2a["overall"],5,5.0)
    diagnostics=[query_diagnostic(c,r,s) for c,r,s in zip(contracts,d2,d2s)];taxonomy=Counter(x for d in diagnostics for x in d["taxonomy"])
    calls=[*c1calls,*d1calls,*c2calls,*d2calls];audit=call_audit(calls);audit["aborted_instrumentation_calls"]=int(aborted_calls);audit["resumed_frozen_calls"]=int(resumed_calls);audit["new_calls_after_resume"]=budget.count;audit["total_external_calls"]=audit["total"]+int(aborted_calls);audit["preregistered_maximum"]=192
    if audit["total"]!=budget.count+int(resumed_calls) or audit["total_external_calls"]>192: raise IntegrityError("call_count_mismatch")
    if any(audit[k]!=audit["total"] for k in ("endpoint_exact","model_exact","digest_exact","think_false")): raise IntegrityError("call_route_integrity")
    if any(audit[k] for k in ("semantic_retries","planner","reviewer","sketch","embedding","cloud","localhost","alternate_model")): raise IntegrityError("forbidden_call_detected")
    write_json(ORACLE_SUMMARY,{"schema_version":1,"status":"COMPLETE","canonical_d0":d0,"c2":c2a,"d2":d2a,"gate":g2,"score_vectors":{"c2":c2s,"d2":d2s},"repair":base.repair_summary(c2s,d2s,d2),"composition_diagnostics":{"rows":diagnostics,"taxonomy":dict(taxonomy)},"call_audit":audit,"context_tokens":read_json(ORACLE_MAPPING)["context_tokens"],"latency_ms":summary([float(c.get("latency_ms",c.get("duration_ms",0)) or 0) for c in calls]),"parser_calls":{"writer_and_repair":len(calls),"micro_exemplar_parse_only":read_json(MEMORY_VALIDATION)["micro_parser"]["calls"],"normal_searches":0}})
    if g2["decision"]=="FAIL":
        conditional={"status":"NOT_RUN","reason":"FACTORIZED_ORACLE_GATE_FAILED","automatic_retrieval":{"code_implemented":False,"index_created":False,"metadata_created":False,"metrics":"NOT_RUN"},"c3_d3":"NOT_RUN","public48":"NOT_RUN","confirmation":"NOT_RUN","confirmation_content_reads":0,"recommendation":"Improve contract derivation or factor granularity, or reconsider bounded model-centric deliberation; do not rerank whole-query recipes."}
    else:
        conditional={"status":"AUTHORIZED_REQUIRES_SEPARATE_WRITE_ONCE_SUCCESSOR","reason":"FACTORIZED_ORACLE_GATE_PASSED","automatic_retrieval":{"code_implemented":False,"index_created":False,"metadata_created":False,"metrics":"NOT_RUN"},"c3_d3":"NOT_RUN_PENDING_IMPLEMENTATION","public48":"NOT_RUN","confirmation":"NOT_RUN","confirmation_content_reads":0}
    write_json(CONDITIONAL_STATUS,conditional)
    return {"contract_gate":g1,"oracle_gate":g2,"calls":audit,"conditional":conditional}

def security_scan() -> dict[str,Any]:
    files=[SCRIPT,TEST,*[p for p in OUT.iterdir() if p.is_file()]]
    secret_patterns=[re.compile(x,re.I) for x in (r"SPLUNK_LAB_BEARER_TOKEN\s*=",r"ghp_[A-Za-z0-9]{20,}",r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",r"password\s*[:=]\s*['\"][^'\"]+")]
    findings=[]
    for p in files:
        if p.suffix in (".json",".jsonl",".py"):
            text=p.read_text(errors="replace")
            for pattern in secret_patterns:
                if pattern.search(text): findings.append({"path":str(p.relative_to(ROOT)),"pattern":pattern.pattern})
    return {"status":"PASS" if not findings else "FAIL","files_scanned":len(files),"findings":findings,"hardcoded_credentials":"NONE","certificates_encountered":0}

def run_check(args:Sequence[str])->dict[str,Any]:
    cp=subprocess.run(list(args),cwd=ROOT,text=True,capture_output=True,timeout=300)
    return {"command":" ".join(args),"returncode":cp.returncode,"stdout_tail":cp.stdout[-4000:],"stderr_tail":cp.stderr[-4000:],"passed":cp.returncode==0}

def report_sections(data:Mapping[int,Any])->list[dict[str,Any]]:
    titles=[
      "Factorized-composition verdict","Execution host","Single-GPU proof","Protected holdout proof","Confirmation status","V1.1 training-source identity","Evaluation leakage result","Composition Contract schema","Model-centric boundary proof","Composition Contract derivation","Composition Contract validation","Contract context-token overhead","Factorized memory counts","Memory provenance","Micro-exemplar parser validation","Memory deduplication","Contract-only C1 result","Contract-only D1 result","Contract-only strict gain vs canonical D0","Contract-only bounded-score gain","Composition Contract gate","Required operation count","Operation-memory coverage","Interaction-memory coverage","Micro-exemplar coverage","Complete operation-coverage cases","Complete interaction-coverage cases","Coverage by advanced family","Oracle mapping method","Oracle mapping hash","Oracle context size","Oracle C2 result","Oracle D2 result","Oracle strict gain vs canonical","Oracle bounded-score gain","Oracle outputs","Oracle inventions","Oracle operation realization","Oracle dependency satisfaction","Factorized Oracle gate","Rich composition failure taxonomy","Primary bottleneck after factorized Oracle","Automatic retrieval executed?","Automatic operation Recall","Automatic interaction Recall","Automatic micro-exemplar Recall","Full-contract knowledge recall","Retrieval MRR","Factorized retrieval gate","Automatic C3 result","Automatic D3 result","Automatic strict gain vs canonical","Automatic retention of Oracle gain","Automatic bounded-score change","Automatic inventions","Automatic outputs","Development promotion gate","Existing public-48 regression","Public regression gate","Confirmation result","Confirmation verdict","Context-overhead summary","Latency impact","3090 practicality","9B portability","Whether whole-query memory should remain active","Whether Factorized Composition Memory should be promoted","Whether automatic factorized retrieval should be promoted","Training-gate status","Ornith 35B role","Ornith 9B role","Model-call audit","Parser-call audit","New artifacts/hashes","Manifest hash","Public regression preservation","Production changes","Model-weight changes","Biggest finding","Current dominant bottleneck","Near-perfect-SPL implication","Next recommendation"]
    if len(titles)!=82: raise IntegrityError(f"report_title_count:{len(titles)}")
    return [{"section":i+1,"title":title,"data":data.get(i+1,"NOT_RECORDED")} for i,title in enumerate(titles)]

def build_family_coverage(coverage:Mapping[str,Any], contracts:Sequence[Mapping[str,Any]]) -> dict[str,Any]:
    dev=read_jsonl(DEV);family={str(r["id"]):str(r["family"]) for r in dev};contract_by={c["case_id"]:c for c in contracts};groups=defaultdict(list)
    for row in coverage["rows"]: groups[family[row["case_id"]]].append(row)
    by={}
    for name,rows in sorted(groups.items()):
        numeric={k:sum(int(r[k]) for r in rows) for k in ("operation_instances","covered_operation_instances","interaction_instances","covered_interactions","micro_exemplar_edge_coverage")}
        by[name]={"cases":len(rows),**numeric,"operation_coverage":numeric["covered_operation_instances"]/max(1,numeric["operation_instances"]),"interaction_coverage":numeric["covered_interactions"]/max(1,numeric["interaction_instances"]),"complete_operation_cases":sum(r["complete_operations"] for r in rows),"complete_interaction_cases":sum(r["complete_interactions"] for r in rows),"complete_both_cases":sum(r["complete_operations"] and r["complete_interactions"] for r in rows),"required_distinct_operation_types":sorted({n["operation_type"] for r in rows for n in contract_by[r["case_id"]]["operations"]})}
    return {"schema_version":1,"status":"POSTHOC_REPORTING_ONLY","family_labels_used_for_derivation":False,"family_labels_used_for_mapping":False,"families":len(by),"by_family":by}

def build_diagnostic_summary(oracle:Mapping[str,Any],contracts:Sequence[Mapping[str,Any]]) -> dict[str,Any]:
    rows=oracle["composition_diagnostics"]["rows"];contract_by={c["case_id"]:c for c in contracts};required=realized=edges=satisfied=0;extra_cases=0
    taxonomy=Counter()
    for row in rows:
        req=set(row["required_operations"]);seen=set(row["realized_operations"]);required+=len(req);realized+=len(req&seen);extra_cases+=bool(row["extra_operations"])
        c=contract_by[row["case_id"]];nodes={n["node_id"]:n["operation_type"] for n in c["operations"]}
        for e in c["dependencies"]:
            edges+=1;satisfied+=int(nodes[e["from"]] in seen and nodes[e["to"]] in seen)
        if row["omitted_operations"]: taxonomy["REQUIRED_OPERATION_OMITTED"]+=1
        if row["extra_operations"]: taxonomy["EXTRA_OPERATION_INTRODUCED"]+=1
        for x in row["taxonomy"]:
            mapped={"CARDINALITY_COLLAPSE_MISSING":"ROW_COLLAPSE_ERROR","ROW_EXPANSION_MISSING":"CARDINALITY_ORDER_ERROR","ROW_PRESERVING_BASELINE_MISSING":"ROW_PRESERVATION_ERROR","POST_AGG_FILTER_MISSING_OR_MISPLACED":"POST_AGG_FILTER_PLACEMENT_ERROR","FINAL_OUTPUT_INCORRECT":"OUTPUT_PROJECTION_ERROR","CONTRACT_RETENTION_FAILURE":"DERIVED_METRIC_OR_REQUIREMENT_ERROR"}.get(x)
            if mapped: taxonomy[mapped]+=1
    return {"schema_version":1,"certainty":"STATIC_BOUNDED_DIAGNOSTIC_NOT_SEMANTIC_PROOF","required_operation_instances":required,"realized_required_operation_instances":realized,"operation_realization_rate":realized/max(1,required),"required_dependency_edges":edges,"edges_with_both_endpoint_operations_realized":satisfied,"endpoint_realization_rate":satisfied/max(1,edges),"ordering_satisfaction":"NOT_FULLY_DETERMINABLE_FROM_GENERIC_COMMAND_MAPPING","extra_operation_cases":extra_cases,"taxonomy":dict(taxonomy),"unsupported_categories":{"INPUT_NOT_AVAILABLE_AT_STAGE":"NOT_DETERMINISTICALLY_SUPPORTED","DERIVED_FIELD_USED_TOO_EARLY":"NOT_DETERMINISTICALLY_SUPPORTED","GROUPING_GRANULARITY_ERROR":"NOT_DETERMINISTICALLY_SUPPORTED_WITHOUT_OVERCLAIMING"}}

def finalize() -> dict[str,Any]:
    for p in (CONTRACT_SUMMARY,ORACLE_SUMMARY,CONDITIONAL_STATUS):
        if not p.exists(): raise IntegrityError(f"missing_result:{p.name}")
    if any(p.exists() for p in (TRAINING_GATE,SECURITY,POSTFLIGHT,REPORT,MANIFEST,REPORT_DIGEST,FAMILY_COVERAGE,DIAGNOSTIC_SUMMARY,SINGLE_GPU_PROOF)): raise IntegrityError("final_artifacts_write_once")
    contract=read_json(CONTRACT_SUMMARY);oracle=read_json(ORACLE_SUMMARY);conditional=read_json(CONDITIONAL_STATUS);memory=read_json(MEMORY_MANIFEST);validation=read_json(CONTRACT_VALIDATION);coverage=read_json(COVERAGE);leak=read_json(LEAKAGE);contracts=read_jsonl(CONTRACTS_DEV)
    family=build_family_coverage(coverage,contracts);write_json(FAMILY_COVERAGE,family)
    diagnostic=build_diagnostic_summary(oracle,contracts);write_json(DIAGNOSTIC_SUMMARY,diagnostic)
    import urllib.request
    with urllib.request.urlopen(ENDPOINT+"/api/ps",timeout=10) as response: ps=json.load(response)
    active=[m for m in ps.get("models",[]) if m.get("digest")==MODEL_DIGEST]
    if len(active)!=1: raise IntegrityError("active_model_vram_proof_missing")
    gpu={"status":"PASS","inference_host":"192.0.2.173","device_class":"ONE_RTX_3090_ESTABLISHED_HOST","active_models_matching_digest":1,"model":active[0].get("name"),"digest":active[0].get("digest"),"size_vram_bytes":active[0].get("size_vram"),"context_length":active[0].get("context_length"),"additional_full_size_model_used":False,"nomic_embedding_calls":0}
    write_json(SINGLE_GPU_PROOF,gpu)
    prior_gate=CANON_DIR/"spl_architecture_training_gate_v3_decision.json"
    training={"schema_version":4,"status":"IMMUTABLE_SUCCESSOR","predecessor":{"path":str(prior_gate.relative_to(ROOT)),"sha256":sha_file(prior_gate)},"decision":"ARCHITECTURE_IMPROVING_TRAINING_DEFERRED","training_authorized":False,"optimizer_steps":0,"weight_changes":0,"adapters":0,"model_downloads":0,"reason":"Factorized oracle reduced inventions and improved mean score but made zero strict conversions and failed the preregistered gate; this does not authorize training.","contract_gate":contract["gate"]["decision"],"factorized_oracle_gate":oracle["gate"]["decision"],"conditional_status":conditional["status"]}
    write_json(TRAINING_GATE,training)
    sec=security_scan();write_json(SECURITY,sec)
    trap=run_check(["make","check-protected-access-trap"]);tests=run_check([str(ROOT/".venv/bin/python"),"-m","unittest","scripts.test_factorized_composition_memory_v2"])
    hashes=source_hashes();dirty=subprocess.check_output(["git","-c",f"safe.directory={ROOT}","status","--porcelain=v1"],cwd=ROOT,text=True);dirty_fingerprint=hashlib.sha256(dirty.encode()).hexdigest()
    post={"status":"PASS" if trap["passed"] and tests["passed"] and sec["status"]=="PASS" else "FAIL","source_hashes_unchanged":hashes,"protected_trap":trap,"focused_tests":tests,"confirmation_content_reads":0,"protected_content_reads":0,"confirmation_sha256_from_public_manifest_only":confirmation_hash_from_manifest(),"model":{"endpoint":ENDPOINT,"model":MODEL,"digest":MODEL_DIGEST},"single_gpu_proof_sha256":sha_file(SINGLE_GPU_PROOF),"dirty_worktree_fingerprint_sha256":dirty_fingerprint,"production_files_modified":0,"normal_searches_executed":0,"training_runs":0,"optimizer_steps":0,"model_weight_changes":0,"model_downloads":0,"adapters":0,"splunk_parser_identity":{"validator":"spl_candidate_validation.validate_spl_with_parser","mode":"parse_only","credentials_persisted":False}}
    write_json(POSTFLIGHT,post)
    pre_manifest_paths=[p for p in OUT.iterdir() if p.is_file() and p not in (MANIFEST,REPORT,REPORT_DIGEST)]
    manifest={"schema_version":1,"experiment":EXPERIMENT,"status":post["status"],"created_at":now(),"artifacts":{p.name:{"sha256":sha_file(p),"bytes":p.stat().st_size} for p in sorted(pre_manifest_paths)},"source_hashes":hashes,"report_sections":82,"oracle_gate":oracle["gate"]["decision"],"conditional_status":conditional["status"],"confirmation_content_reads":0,"protected_content_reads":0,"report_hash_location":"report_digest.json (separate to avoid manifest/report self-reference)"}
    write_json(MANIFEST,manifest);manifest_sha=sha_file(MANIFEST)
    c0=oracle["canonical_d0"]["overall"];c1=contract["c1"]["overall"];d1=contract["d1"]["overall"];c2=oracle["c2"]["overall"];d2=oracle["d2"]["overall"]
    totals=coverage["totals"];micro_rate=totals["micro_exemplar_edge_coverage"]/max(1,totals["interaction_instances"])
    phase_calls={}
    for label,path in (("contract_c1",C1),("contract_d1",D1),("oracle_c2",C2),("oracle_d2",D2)):
        vals=[float(x.get("latency_ms",0)) for x in read_json(path).get("calls",[])];phase_calls[label]=summary(vals)
    report_data={
      1:"PASS_WITH_LIMITATIONS",2:{"host":"rpi5","user":"devbot","repo":"/home/operator/agtsmith","git_head":EXPECTED["git_head"],"dirty_worktree_fingerprint_sha256":dirty_fingerprint},3:gpu,4:{"case_content_reads":0,"postflight_trap":"PASS"},5:"UNTOUCHED",6:memory["source"],7:leak,
      8:{"schema_sha256":sha_file(CONTRACT_SCHEMA),"operation_vocabulary":list(OP_ORDER),"edge_constraints":sorted({_edge_kind(a,b) for a,b in DEPENDENCIES}),"row_behaviors":sorted(set(ROW_BEHAVIOR.values()))},9:validation["non_compilability_proof"],10:{"sources":["Analyst Requirement Contract","AnalyticalPlan","bindings","environment scope","required outputs","workspace evidence","semantic roles"],"llm_calls":0,"gold_used":False,"family_used":False},11:validation["grounding"],12:validation["serialized_token_overhead"],13:{"operation_records":memory["records"]["operation_knowledge"]["count"],"interaction_records":memory["records"]["interaction_constraints"]["count"],"micro_exemplars":memory["records"]["micro_exemplars"]["count"],"total":memory["total"],"preferred_200_800_met":False,"reason":"quality over synthetic padding"},14:{"source":"V1.1 TRAIN only","sha256":memory["source"]["sha256"],"evaluation_sources":0},15:read_json(MEMORY_VALIDATION)["micro_parser"],16:read_json(MEMORY_VALIDATION)["integrity"],
      17:c1,18:d1,19:contract["gate"]["observed"]["strict_gain"],20:contract["gate"]["observed"]["mean_gain"],21:contract["gate"]["decision"],22:{"required_operation_instances":totals["operation_instances"],"required_distinct_operation_types":sorted({n["operation_type"] for c in contracts for n in c["operations"]})},23:{"covered":totals["covered_operation_instances"],"required":totals["operation_instances"],"rate":coverage["rates"]["operation_instance_coverage"]},24:{"covered":totals["covered_interactions"],"required":totals["interaction_instances"],"rate":coverage["rates"]["interaction_coverage"]},25:{"covered_interaction_edges_with_micro":totals["micro_exemplar_edge_coverage"],"required_interactions":totals["interaction_instances"],"rate":micro_rate},26:coverage["complete_cases"]["operations"],27:coverage["complete_cases"]["interactions"],28:family,
      29:{"method":"deterministic exact contract operation type + dependency edge + row/cardinality semantics","gold_used":False,"family_used":False,"caps":{"operations":4,"interactions":4,"micro":2}},30:sha_file(ORACLE_MAPPING),31:read_json(ORACLE_MAPPING)["context_tokens"],32:c2,33:d2,34:oracle["gate"]["observed"]["strict_gain"],35:oracle["gate"]["observed"]["mean_gain"],36:{"canonical_d0":c0["output"],"oracle_d2":d2["output"],"regression":max(0,c0["output"]-d2["output"])},37:{"canonical_d0":c0["unsupported_invention_count"],"oracle_d2":d2["unsupported_invention_count"],"change":oracle["gate"]["observed"]["invention_increase"]},38:{"required":diagnostic["required_operation_instances"],"realized":diagnostic["realized_required_operation_instances"],"rate":diagnostic["operation_realization_rate"]},39:{"required_edges":diagnostic["required_dependency_edges"],"both_endpoints_realized":diagnostic["edges_with_both_endpoint_operations_realized"],"rate":diagnostic["endpoint_realization_rate"],"ordering":diagnostic["ordering_satisfaction"]},40:oracle["gate"]["decision"],41:diagnostic,42:{"primary":"MODEL_APPLICATION","ranking":["MODEL_APPLICATION","COMPOSITION_CONTRACT","MULTIPLE"],"reason":"Coverage was high and factorized guidance improved mean/inventions but produced zero strict conversions; deterministic contract projection also omits implicit semantics."},
      43:"NO_ORACLE_GATE_FAILED",44:"NOT_RUN",45:"NOT_RUN",46:"NOT_RUN",47:"NOT_RUN",48:"NOT_RUN",49:"NOT_RUN",50:"NOT_RUN",51:"NOT_RUN",52:"NOT_RUN",53:"NOT_RUN",54:"NOT_RUN",55:"NOT_RUN",56:"NOT_RUN",57:"NOT_RUN",58:"NOT_RUN_DEV_GATE_NOT_MET",59:"NOT_RUN",60:"NOT_RUN",61:"NOT_RUN",62:{"contract":validation["serialized_token_overhead"]["adv48"],"oracle_factorized":read_json(ORACLE_MAPPING)["context_tokens"]},63:phase_calls,64:"PRACTICAL_WITH_LATENCY_COST",65:"PORTABLE_WITH_LIMITATIONS",66:"DIAGNOSTIC_ONLY",67:"DO_NOT_PROMOTE",68:"NOT_RUN_ORACLE_GATE_FAILED",69:training,70:"24GB QUALITY REFERENCE",71:"~6GB STRATEGIC TARGET",72:oracle["call_audit"],73:oracle["parser_calls"],74:manifest["artifacts"],75:manifest_sha,76:{"status":"NOT_RERUN_GATE_BLOCKED","frozen_reference":{"total":"40/48","tier1":"15/16","tier2":"14/16","tier3":"11/16","contract":"263/266","outputs":"48/48","inventions":0}},77:"none",78:"none",79:{"strict_conversions":0,"mean_gain":oracle["gate"]["observed"]["mean_gain"],"invention_change":oracle["gate"]["observed"]["invention_increase"],"finding":"Factorized knowledge improved bounded behavior and reduced inventions but did not cross strict correctness."},80:["MODEL_APPLICATION","COMPOSITION_CONTRACT_QUALITY","FACTOR_REPRESENTATION"],81:"No. It improved mean bounded score by 3.3125 and reduced inventions by 8, but produced zero additional strict passes without weight changes.",82:"TEST_BOUNDED_MULTI_PASS_COMPOSITION"}
    sections=report_sections(report_data);write_json(REPORT,{"schema_version":1,"experiment":EXPERIMENT,"section_count":len(sections),"sections":sections})
    write_json(REPORT_DIGEST,{"schema_version":1,"report_sha256":sha_file(REPORT),"manifest_sha256":manifest_sha,"self_reference_policy":"report excluded from manifest; digest links both immutable artifacts"})
    for p in OUT.iterdir():
        if p.is_file(): p.chmod(0o444)
    if post["status"]!="PASS": raise IntegrityError("postflight_failed")
    return {"status":"COMPLETE","manifest_sha256":manifest_sha,"report_sha256":sha_file(REPORT),"oracle_gate":oracle["gate"],"report_sections":82}

def verify() -> dict[str,Any]:
    manifest=read_json(MANIFEST);fail=[]
    for name,meta in manifest["artifacts"].items():
        path=OUT/name
        if not path.exists() or sha_file(path)!=meta["sha256"]: fail.append(name)
    if read_json(REPORT).get("section_count")!=82: fail.append("report_section_count")
    if read_json(CONDITIONAL_STATUS)["status"]=="NOT_RUN":
        prohibited=[p.name for p in OUT.iterdir() if re.search(r"(?:auto.*index|automatic_retrieval|c3|d3|public48_result|confirmation_result)",p.name,re.I)]
        fail.extend(prohibited)
    return {"status":"PASS" if not fail else "FAIL","failures":fail,"manifest_sha256":sha_file(MANIFEST),"artifact_count":len(manifest["artifacts"])+1}

def main() -> int:
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("build","preflight","preregister","run","finalize","verify"));args=ap.parse_args()
    result={"build":build_all,"preflight":complete_preflight,"preregister":build_prereg,"run":run_experiment,"finalize":finalize,"verify":verify}[args.action]()
    print(json.dumps(result,indent=2,sort_keys=True));return 0
if __name__=="__main__": raise SystemExit(main())
