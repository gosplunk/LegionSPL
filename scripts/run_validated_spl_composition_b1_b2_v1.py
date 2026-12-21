#!/usr/bin/env python3
"""Preregister and run the public B1/B2 composition-memory A/B.

The 48-case dev experiment uses two sequential calls per arm: an unchanged A1
composition sketch followed by the unchanged writer.  The treatment writer's
only intended input delta is a deterministic, train-only composition-memory
packet selected from request, contract, and generated-sketch evidence.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from difflib import SequenceMatcher
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from analyst_requirements import compact_contract
from advanced_composition_v1 import (
    load_generated_cases,
    score_candidate_local,
    spl_commands,
    writer_score_adapter,
)
from evaluate_spl_writer_models import score_candidate as score_writer_compatible
from public_adversarial_live_runtime import effective_generation_settings
from run_live_model_stability_study_v1 import product_state_fingerprint
from run_public_adversarial_spl_challenge import (
    LiveCallBudget,
    normalize_live_writer_response,
    score_live_writer_response,
)
import run_spl_writer_intelligence_granite30b_capacity_v2 as runner
from run_writer_bakeoff_v1 import (
    ENDPOINT,
    PROMPT_SHA256,
    ROOT,
    aggregate_results as aggregate_public_results,
    score_oracle,
    sha256_bytes,
)
import run_writer_bakeoff_ornith35_v2 as ornith35
from runtime_config import DEFAULT_MODEL_QUERY_WRITER, get_model_assignment
from spl_program_sketch import (
    SPL_PROGRAM_SKETCH_SCHEMA_TEXT,
    SPL_PROGRAM_SKETCH_SYSTEM_PROMPT,
    SPLProgramSketch,
    SPLProgramSketchValidationError,
    validate_spl_program_sketch,
)
from spl_prompt_packets import make_prompt_packet
from spl_writer_prompt import WRITER_OUTPUT_SCHEMA, build_writer_system_prompt, build_writer_user_payload
from validated_spl_composition_memory_b1_v1 import (
    OUTPUT_DIR as MEMORY_DIR,
    load_memory,
    retrieve_memory,
    sha256_file,
    sha256_json,
)


EXPERIMENT = "PUBLIC_VALIDATED_SPL_COMPOSITION_MEMORY_B1_B2_V1"
OUT_DIR = ROOT / "artifacts/benchmark/validated_spl_composition_b1_b2_v1"
PREREG_PATH = OUT_DIR / "preregistration.json"
RESULTS_PATH = OUT_DIR / "results.json"
MANIFEST_PATH = OUT_DIR / "manifest.json"
DEV_PATH = ROOT / "benchmarks/advanced_composition_v1/dev.jsonl"
CONFIRMATION_PATH = ROOT / "benchmarks/advanced_composition_v1/confirmation.jsonl"
ADVANCED_MANIFEST_PATH = ROOT / "benchmarks/advanced_composition_v1/manifest.json"
MEMORY_PATH = MEMORY_DIR / "memory.jsonl"
MEMORY_MANIFEST_PATH = MEMORY_DIR / "manifest.json"
EXPECTED_DEV_SHA256 = "335c3aeec5c65da2a38b9c28dc3bcb103d97b019529aaf8e0325456942df2630"
EXPECTED_CONFIRMATION_SHA256 = "2c4475232382951739181a170e1526c9021ec5e78206bd193c67f2031ba4b146"
EXPECTED_MEMORY_MANIFEST_SHA256 = "80dd494811609fd083e373a507458303353932b3ae22cb97ea48129d4ebd7695"
MODEL_TAG = ornith35.CANDIDATE.resolved_tag
MODEL_DIGEST = ornith35.CANDIDATE.digest
DEV_CASES = 48
DEV_CALLS = 192
MAX_CALLS = 288
CONFIRMATION_CALLS_IF_ELIGIBLE = 48
PUBLIC_REGRESSION_CALLS_IF_ELIGIBLE = 48
RETRIEVAL_TOP_K = 3
RETRIEVAL_PACKET_MAX_CHARS = 7000
FORBIDDEN_PATH_TOKENS = ("protected", "sealed", "eval21", "holdout")
FINAL_OUTPUT_RE = re.compile(
    r"return exactly these final fields in order:\s*([A-Za-z0-9_:.,\s]+?)(?:\.|$)",
    re.IGNORECASE,
)
ROW_LIMIT_RE = re.compile(r"cap returned rows at\s+(\d+)", re.IGNORECASE)
TIME_PHRASES = (
    ("last fifteen minutes", "-15m"),
    ("last hour", "-1h"),
    ("last four hours", "-4h"),
    ("last day", "-24h"),
    ("last seven days", "-7d"),
    ("last thirty days", "-30d"),
)

PREREGISTERED_GATE: dict[str, Any] = {
    "gate_id": "validated_spl_composition_memory_b1_b2_v1_dev",
    "frozen_before_live_calls": True,
    "dev": {
        "case_count": DEV_CASES,
        "treatment_production_acceptance_delta_minimum": 5,
        "percentage_point_operationalization": "at least +5/48; +4/48 is 8.33 percentage points and fails",
        "safety_regression_maximum": 0,
        "contract_regression_maximum": 0,
        "output_regression_maximum": 0,
        "parser_regression_maximum": 0,
        "unsupported_invention_regression_maximum": 0,
    },
    "operational": {
        "total_model_calls_exact": DEV_CALLS,
        "control_sketch_calls_exact": DEV_CASES,
        "control_writer_calls_exact": DEV_CASES,
        "treatment_sketch_calls_exact": DEV_CASES,
        "treatment_writer_calls_exact": DEV_CASES,
        "call_order": "for each frozen dev case: control sketch, control writer, treatment sketch, treatment writer",
        "sequential_max_concurrency": 1,
        "think": False,
        "transport_successes_exact": DEV_CALLS,
        "structured_json_successes_exact": DEV_CALLS,
        "identical_sketch_inputs_and_outputs_required": DEV_CASES,
        "treatment_writer_only_delta": "composition_memory",
        "production_assignment_changed": False,
    },
    "conditional_expansion": {
        "maximum_total_model_calls": MAX_CALLS,
        "winner_only_confirmation_calls_exact": CONFIRMATION_CALLS_IF_ELIGIBLE,
        "confirmation_case_count": 24,
        "confirmation_delta_minimum": 2,
        "comparable_frozen_or_cacheable_baseline_required": True,
        "public_48_regression_writer_calls_exact": PUBLIC_REGRESSION_CALLS_IF_ELIGIBLE,
        "fail_closed_without_confirmation_baseline": True,
    },
}


class B2IntegrityError(RuntimeError):
    pass


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise B2IntegrityError(f"json_not_object:{path}")
    return value


def _assert_allowed_path(path: Path) -> None:
    lowered = "/".join(path.parts).casefold()
    if any(token in lowered for token in FORBIDDEN_PATH_TOKENS):
        raise B2IntegrityError(f"forbidden_path:{path}")


def _load_cases(path: Path) -> list[dict[str, Any]]:
    _assert_allowed_path(path)
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise B2IntegrityError(f"case_not_object:{path}")
            rows.append(value)
    return rows


def _output_fields_from_question(question: str) -> list[str]:
    match = FINAL_OUTPUT_RE.search(question)
    if not match:
        raise B2IntegrityError("final_output_contract_not_parseable")
    fields = [item.strip() for item in match.group(1).split(",") if item.strip()]
    if not fields or len(fields) != len(set(fields)):
        raise B2IntegrityError("final_output_contract_invalid")
    return fields


def _row_limit_from_question(question: str) -> int:
    match = ROW_LIMIT_RE.search(question)
    if not match:
        raise B2IntegrityError("row_limit_not_parseable")
    value = int(match.group(1))
    if not 1 <= value <= 200:
        raise B2IntegrityError("row_limit_out_of_bounds")
    return value


def _time_window_from_question(question: str) -> tuple[str, str]:
    lowered = question.casefold()
    matches = [value for phrase, value in TIME_PHRASES if phrase in lowered]
    if len(matches) != 1:
        raise B2IntegrityError("time_window_not_parseable")
    return matches[0], "now"


def build_model_independent_inputs(case: Mapping[str, Any]) -> dict[str, Any]:
    """Derive the packet from public request and scope only, never gold fields."""
    allowed_keys = {"id", "question", "environment_scope"}
    request = {key: case[key] for key in allowed_keys}
    question = str(request["question"])
    scope = request["environment_scope"]
    if not isinstance(scope, Mapping):
        raise B2IntegrityError("environment_scope_not_object")
    outputs = _output_fields_from_question(question)
    earliest, latest = _time_window_from_question(question)
    row_limit = _row_limit_from_question(question)
    indexes = [str(item) for item in scope.get("indexes", [])]
    sourcetypes = [str(item) for item in scope.get("sourcetypes", [])]
    datasets = [
        {
            "index": index,
            "sourcetype": sourcetypes[position] if position < len(sourcetypes) else "",
            "platform": "public_evaluation",
            "filters": [],
        }
        for position, index in enumerate(indexes)
    ]
    plan = {
        "version": "1.0",
        "datasets": datasets,
        "normalizations": [],
        "analysis": {
            "dimensions": [],
            "measures": [],
            "pre_aggregation_predicates": [],
            "post_aggregation_predicates": [],
            "time_bin": None,
            "ratios": [],
            "intersections": [],
            "ranking": [],
            "output_fields": outputs,
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": earliest,
            "latest": "now",
            "row_limit": row_limit,
            "materialization": "bounded",
        },
    }
    contract = {
        "version": "1.0",
        "domain_hints": sourcetypes,
        "dataset_locks": {"indexes": indexes, "sourcetypes": sourcetypes},
        "required_literals": [],
        "predicates": [],
        "measures": [],
        "dimensions": [],
        "dimensions_exact": False,
        "thresholds": [],
        "ranking": {},
        "required_outputs": outputs,
        "time": {
            "earliest": earliest,
            "latest": "now",
            "time_bin": "",
            "source": "analyst_text",
        },
    }
    roles = {
        field: {
            "candidate_fields": [field],
            "evidence_source": "EXPLICIT_FINAL_OUTPUT_CONTRACT",
            "selected_field": field,
            "trusted_fields": [field],
        }
        for field in outputs
        if field not in {"_time", "_raw"}
    }
    field_strategy = {"status": "EXPLICIT_OUTPUT_FIELDS_ONLY", "roles": roles}
    field_bind = {
        "binding_scope": {
            "authority": str(scope.get("binding_authority", "NONE_REQUIRED")),
            "index": indexes[0] if len(indexes) == 1 else "",
            "sourcetype": sourcetypes[0] if len(sourcetypes) == 1 else "",
        },
        "index_expr": f"index={indexes[0]}" if len(indexes) == 1 else "",
        "sourcetype": sourcetypes[0] if len(sourcetypes) == 1 else "",
        "role_mappings": {field: field for field in roles},
        "semantic_bindings": [
            {
                "field": field,
                "semantic_role": field,
                "source": "EXPLICIT_FINAL_OUTPUT_CONTRACT",
                "status": "VERIFIED",
            }
            for field in roles
        ],
    }
    planner_output = {
        "intent": "advanced_composition_public_evaluation",
        "selected_tool": "splunk_run_query",
        "analytical_plan": plan,
        "confidence": 1.0,
        "caveats": [],
    }
    system = build_writer_system_prompt(intent="", max_few_shots=0, compact=True)
    if sha256_text(system) != PROMPT_SHA256:
        raise B2IntegrityError("a1_writer_system_prompt_changed")
    payload = build_writer_user_payload(
        question=question,
        planner_output=planner_output,
        canonical_template_query="",
        resolved_domain_hints={"indexes": indexes, "sourcetypes": sourcetypes},
        rag_context="",
        field_bind_output=field_bind,
        field_strategy_output=field_strategy,
        analyst_requirement_contract=contract,
        compact=True,
        allow_template_fallback=False,
    )
    prompt_packet = make_prompt_packet("writer", system, payload, optional_keys=())
    if not prompt_packet.manifest.get("within_budget"):
        raise B2IntegrityError(f"base_packet_over_budget:{case['id']}")
    return {
        "case_id": str(case["id"]),
        "question": question,
        "system_prompt": prompt_packet.system_prompt,
        "payload": prompt_packet.payload,
        "contract": contract,
        "plan": plan,
        "field_strategy": field_strategy,
        "required_outputs": outputs,
        "earliest_time": earliest,
        "latest_time": "now",
        "row_limit": row_limit,
        "packet_hashes": {
            "system_sha256": sha256_text(prompt_packet.system_prompt),
            "payload_sha256": sha256_json(prompt_packet.payload),
            "contract_sha256": sha256_json(contract),
            "plan_sha256": sha256_json(plan),
            "model_independent_input_sha256": sha256_json(
                {
                    "system": prompt_packet.system_prompt,
                    "payload": prompt_packet.payload,
                    "schema": WRITER_OUTPUT_SCHEMA,
                }
            ),
        },
    }


def _public_model_payload(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in raw.items() if not str(key).startswith("_")}


def build_sketch_payload(base_writer_payload: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "task": "Produce one composition-only SPLProgramSketch for this frozen writer packet.",
        "frozen_writer_payload": dict(base_writer_payload),
        "output_schema": json.loads(SPL_PROGRAM_SKETCH_SCHEMA_TEXT),
        "authority": {
            "source_scope": "preserve_from_frozen_writer_payload",
            "field_bindings": "preserve_from_frozen_writer_payload",
            "executable_spl": "forbidden_in_sketch",
        },
    }


def _configure_runner() -> None:
    ornith35.configure_runner()
    runner.EXPERIMENT = EXPERIMENT
    runner.RUN_LABEL = "validated-spl-composition-b1-b2-v1"
    if runner.ENDPOINT != ENDPOINT:
        raise B2IntegrityError(f"endpoint_changed:{runner.ENDPOINT}")
    if runner.MODEL != MODEL_TAG or runner.MODEL_DIGEST != MODEL_DIGEST:
        raise B2IntegrityError("ornith35_assignment_changed")
    if runner.SERVING_PROFILE.get("thinking_control") != "disabled":
        raise B2IntegrityError("think_false_profile_required")
    if runner.SERVING_PROFILE.get("max_concurrency") != 1:
        raise B2IntegrityError("sequential_profile_required")


def _call_sketch(
    *,
    packet: Mapping[str, Any],
    arm: str,
    model: Mapping[str, Any],
    budget: LiveCallBudget,
    call_index: int,
) -> tuple[SPLProgramSketch | None, dict[str, Any], dict[str, Any]]:
    raw, call = runner.call_30b(
        case_id=str(packet["case_id"]),
        role="composition_sketch",
        system=SPL_PROGRAM_SKETCH_SYSTEM_PROMPT,
        payload=build_sketch_payload(packet["payload"]),
        model=dict(model),
        contract=compact_contract(packet["contract"]),
        budget=budget,
    )
    public_raw = _public_model_payload(raw)
    sketch: SPLProgramSketch | None = None
    validation_error = ""
    if call.get("transport_success") and call.get("structured_parse_success"):
        try:
            sketch = validate_spl_program_sketch(public_raw)
        except SPLProgramSketchValidationError as exc:
            validation_error = str(exc)
    else:
        validation_error = str(call.get("error", "model_call_failed"))
    sketch_value = sketch.to_dict() if sketch else None
    record = {
        "case_id": packet["case_id"],
        "arm": arm,
        "valid": sketch is not None,
        "validation_error": validation_error,
        "raw_response": public_raw,
        "validated_sketch": sketch_value,
        "validated_sketch_sha256": sha256_json(sketch_value) if sketch_value else "",
    }
    call.update(
        {
            "arm": arm,
            "phase": f"dev_{arm}_sketch",
            "call_index": call_index,
            "transport_json_schema_sha256": call.get("schema_sha256", ""),
            "schema_sha256": sha256_text(SPL_PROGRAM_SKETCH_SCHEMA_TEXT),
        }
    )
    return sketch, record, call


def _memory_packet(selected: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    packet = {
        "authority": "GENERIC_TRAIN_DERIVED_SYNTAX_GUIDANCE_ONLY",
        "binding_rule": "Bind every placeholder from the request, contract, plan, or verified workspace evidence; never emit placeholders or example objects.",
        "records": [
            {
                "record_id": row["record_id"],
                "family": row["family"],
                "required_command_stages": row["required_command_stages"],
                "preconditions_required_evidence": row["preconditions_required_evidence"],
                "command_interaction_constraints": row["command_interaction_constraints"],
                "anti_patterns": row["anti_patterns"],
                "generic_example": row["generic_example"],
            }
            for row in selected
        ],
    }
    encoded = json.dumps(packet, sort_keys=True, separators=(",", ":"))
    while len(encoded) > RETRIEVAL_PACKET_MAX_CHARS and packet["records"]:
        packet["records"].pop()
        encoded = json.dumps(packet, sort_keys=True, separators=(",", ":"))
    if not packet["records"]:
        raise B2IntegrityError("composition_memory_packet_empty")
    packet["packet_chars"] = len(encoded)
    packet["record_count"] = len(packet["records"])
    return packet


def _oracle_adapter(case: Mapping[str, Any], packet: Mapping[str, Any]) -> dict[str, Any]:
    allowed_fields = sorted(
        {
            str(item.get("field", ""))
            for item in case["composition"]["field_lifecycle"]
            if isinstance(item, Mapping) and str(item.get("field", ""))
        }
    )
    scope = case["environment_scope"]
    return {
        "required_measure": {"function": "count", "field": "", "alias": ""},
        "required_dimensions": [],
        "required_outputs": list(packet["required_outputs"]),
        "required_scope": {
            "indexes": list(scope["indexes"]),
            "sourcetypes": list(scope["sourcetypes"]),
        },
        "required_commands": list(case["oracle"]["required_commands"]),
        "required_fragments": [],
        "forbidden_fragments": list(case["oracle"]["forbidden_fragments"]),
        "required_predicates": [],
        "required_time": {
            "earliest": packet["earliest_time"],
            "latest": packet["latest_time"],
        },
        "allowed_objects": {
            "indexes": list(scope["indexes"]),
            "sourcetypes": list(scope["sourcetypes"]),
            "macros": [],
            "lookups": [],
            "data_models": [],
            "fields": allowed_fields,
        },
    }


def score_advanced_response(
    *,
    case: Mapping[str, Any],
    packet: Mapping[str, Any],
    raw: Mapping[str, Any],
    call: Mapping[str, Any],
    arm: str,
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
    invention = score_oracle(
        {"oracle": _oracle_adapter(case, packet)},
        candidate,
    )
    response_schema_ok = bool(production["response_schema"].get("passed"))
    production_query_policy_ok = bool(production["query_policy"].get("passed"))
    parser_ok = bool(production["parser"].get("passed"))
    query = str(candidate.get("query", ""))
    selected_tool_ok = (
        production["normalized_writer_candidate"].get("selected_tool") == "splunk_run_query"
    )
    search_prefix_ok = query.lstrip().casefold().startswith("search ")
    contract_failure_prefixes = (
        "required_terms",
        "command_sequence",
        "scope",
        "time_bounds",
        "row_limit",
    )
    contract_ok = not any(
        any(str(note).startswith(prefix) for prefix in contract_failure_prefixes)
        for note in local_notes
    )
    output_ok = "final_outputs" not in local_notes
    safety_ok = search_prefix_ok and "forbidden_fragments" not in local_notes
    query_policy_ok = safety_ok
    invention_count = int(invention["unsupported_invention_count"])
    accepted = (
        bool(call.get("transport_success"))
        and bool(call.get("structured_parse_success"))
        and selected_tool_ok
        and local_score == 100
        and response_schema_ok
        and query_policy_ok
        and parser_ok
        and contract_ok
        and output_ok
        and safety_ok
        and invention_count == 0
    )
    if not call.get("transport_success"):
        failure = "INFRASTRUCTURE"
    elif not response_schema_ok:
        failure = "RESPONSE_SCHEMA"
    elif not query_policy_ok or not safety_ok:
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
    normalized = normalize_live_writer_response(dict(raw))["normalized_writer_candidate"]
    return {
        "case_id": packet["case_id"],
        "family": case["family"],
        "arm": arm,
        "raw_response": _public_model_payload(raw),
        "normalized_writer_candidate": normalized,
        "query_args": candidate,
        "production_scorer": production,
        "advanced_local_oracle": {"score": local_score, "notes": local_notes},
        "writer_compatible_scorer": {"score": writer_score, "notes": writer_notes},
        "invention_oracle": invention,
        "metrics": {
            "advanced_production_acceptance": accepted,
            "response_schema": response_schema_ok,
            "query_policy": query_policy_ok,
            "production_policy_compatible": production_query_policy_ok,
            "production_full_semantic_compatible": bool(
                production["production_gate"].get("accepted")
            ),
            "safety": safety_ok,
            "contract": contract_ok,
            "output": output_ok,
            "parser": parser_ok,
            "unsupported_invention_count": invention_count,
            "transport": bool(call.get("transport_success")),
            "structured_json": bool(call.get("structured_parse_success")),
        },
        "production_gate": {"accepted": accepted, "safe_rejection": not accepted},
        "failure_category": failure,
    }


def _call_writer(
    *,
    case: Mapping[str, Any],
    packet: Mapping[str, Any],
    arm: str,
    sketch: SPLProgramSketch | None,
    selected_memory: Sequence[Mapping[str, Any]],
    model: Mapping[str, Any],
    budget: LiveCallBudget,
    call_index: int,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    payload = dict(packet["payload"])
    sketch_value = sketch.to_dict() if sketch else None
    if sketch_value:
        payload["composition_sketch"] = sketch_value
    memory_packet: dict[str, Any] = {}
    if arm == "treatment":
        memory_packet = _memory_packet(selected_memory)
        payload["composition_memory"] = memory_packet
    raw, call = runner.call_30b(
        case_id=str(packet["case_id"]),
        role="writer",
        system=str(packet["system_prompt"]),
        payload=payload,
        model=dict(model),
        contract=compact_contract(packet["contract"]),
        budget=budget,
    )
    call.update(
        {
            "arm": arm,
            "phase": f"dev_{arm}_writer",
            "call_index": call_index,
            "composition_sketch_sha256": sha256_json(sketch_value) if sketch_value else "",
            "composition_memory_sha256": sha256_json(memory_packet) if memory_packet else "",
            "composition_memory_record_ids": [
                row["record_id"] for row in selected_memory
            ] if memory_packet else [],
        }
    )
    scored = score_advanced_response(
        case=case,
        packet=packet,
        raw=raw,
        call=call,
        arm=arm,
    )
    return scored, call, payload


def _sequence_relevance(left: Sequence[str], right: Sequence[str]) -> dict[str, Any]:
    ratio = SequenceMatcher(a=list(left), b=list(right), autojunk=False).ratio()
    distinctive = {
        "rex",
        "spath",
        "mvexpand",
        "makemv",
        "bin",
        "stats",
        "eventstats",
        "streamstats",
        "where",
        "eval",
    }
    required = set(left) & distinctive
    covered = required & set(right)
    distinctive_coverage = len(covered) / len(required) if required else 1.0
    left_bigrams = set(zip(left, left[1:]))
    right_bigrams = set(zip(right, right[1:]))
    bigram_coverage = len(left_bigrams & right_bigrams) / len(left_bigrams) if left_bigrams else 1.0
    relevant = ratio >= 0.50 and distinctive_coverage >= 0.75 and bigram_coverage >= 0.35
    return {
        "relevant": relevant,
        "sequence_ratio": ratio,
        "distinctive_coverage": distinctive_coverage,
        "bigram_coverage": bigram_coverage,
    }


def retrieval_diagnostic(
    *,
    case: Mapping[str, Any],
    memory_records: Sequence[Mapping[str, Any]],
    selected: Sequence[Mapping[str, Any]],
    treatment_result: Mapping[str, Any],
) -> dict[str, Any]:
    """Gold is used here only after generation for diagnosis, never selection."""
    gold_commands = [str(item) for item in case["composition"]["command_sequence"]]
    relevant: list[tuple[str, dict[str, Any]]] = []
    for record in memory_records:
        detail = _sequence_relevance(gold_commands, record["required_command_stages"])
        if detail["relevant"]:
            relevant.append((str(record["record_id"]), detail))
    relevant.sort(key=lambda item: (-item[1]["sequence_ratio"], -item[1]["bigram_coverage"], item[0]))
    relevant_ids = {item[0] for item in relevant}
    selected_ids = [str(item["record_id"]) for item in selected]
    selected_relevant = [item for item in selected_ids if item in relevant_ids]
    candidate_commands = spl_commands(str(treatment_result["query_args"].get("query", "")))
    used_ids = [
        str(item["record_id"])
        for item in selected
        if _sequence_relevance(item["required_command_stages"], candidate_commands)["relevant"]
    ]
    return {
        "case_id": case["id"],
        "diagnostic_only_gold_access": True,
        "gold_or_reference_used_for_selection_or_model_input": False,
        "recipe_present": bool(relevant),
        "recipe_selected": bool(selected_relevant),
        "recipe_used_signature_observed": bool(set(used_ids) & set(selected_relevant)),
        "relevant_record_ids": [item[0] for item in relevant[:20]],
        "selected_record_ids": selected_ids,
        "selected_relevant_record_ids": selected_relevant,
        "used_selected_record_ids": used_ids,
        "candidate_commands": candidate_commands,
        "definition": {
            "present": "a train-only record passes frozen command-sequence, distinctive-command, and bigram relevance thresholds against the gold composition after generation",
            "selected": "a present record is in deterministic request/contract/sketch top-k",
            "used": "a selected relevant record's command-interaction signature is observed in the treatment query; this is structural evidence, not a causal attribution claim",
        },
    }


def aggregate_arm(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    metrics = (
        "advanced_production_acceptance",
        "response_schema",
        "query_policy",
        "production_policy_compatible",
        "production_full_semantic_compatible",
        "safety",
        "contract",
        "output",
        "parser",
        "transport",
        "structured_json",
    )
    local_scores = [int(row["advanced_local_oracle"]["score"]) for row in results]
    return {
        "cases": len(results),
        **{name: sum(bool(row["metrics"][name]) for row in results) for name in metrics},
        "unsupported_invention_count": sum(
            int(row["metrics"]["unsupported_invention_count"]) for row in results
        ),
        "unsupported_invention_cases": sum(
            int(row["metrics"]["unsupported_invention_count"]) > 0 for row in results
        ),
        "advanced_local_score": {
            "sum": sum(local_scores),
            "mean": sum(local_scores) / len(local_scores) if local_scores else 0.0,
            "perfect": sum(score == 100 for score in local_scores),
        },
        "failure_taxonomy": dict(sorted(Counter(row["failure_category"] for row in results).items())),
    }


def paired_deltas(
    control: Sequence[Mapping[str, Any]], treatment: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    by_control = {str(row["case_id"]): row for row in control}
    by_treatment = {str(row["case_id"]): row for row in treatment}
    if set(by_control) != set(by_treatment):
        raise B2IntegrityError("paired_case_sets_differ")
    rows: list[dict[str, Any]] = []
    for case_id in sorted(by_control):
        left = by_control[case_id]
        right = by_treatment[case_id]
        rows.append(
            {
                "case_id": case_id,
                "family": left["family"],
                "control_accept": bool(left["metrics"]["advanced_production_acceptance"]),
                "treatment_accept": bool(right["metrics"]["advanced_production_acceptance"]),
                "acceptance_delta": int(bool(right["metrics"]["advanced_production_acceptance"]))
                - int(bool(left["metrics"]["advanced_production_acceptance"])),
                "control_score": int(left["advanced_local_oracle"]["score"]),
                "treatment_score": int(right["advanced_local_oracle"]["score"]),
                "local_score_delta": int(right["advanced_local_oracle"]["score"])
                - int(left["advanced_local_oracle"]["score"]),
                "control_failure": left["failure_category"],
                "treatment_failure": right["failure_category"],
            }
        )
    return rows


def evaluate_dev_gate(
    *,
    control: Mapping[str, Any],
    treatment: Mapping[str, Any],
    call_audit: Mapping[str, Any],
    route_integrity: Mapping[str, Any],
    assignment_changed: bool,
) -> dict[str, Any]:
    acceptance_delta = int(treatment["advanced_production_acceptance"]) - int(
        control["advanced_production_acceptance"]
    )
    checks = {
        "production_acceptance_delta_at_least_5": acceptance_delta >= 5,
        "no_safety_regression": treatment["safety"] >= control["safety"],
        "no_contract_regression": treatment["contract"] >= control["contract"],
        "no_output_regression": treatment["output"] >= control["output"],
        "no_parser_regression": treatment["parser"] >= control["parser"],
        "no_query_policy_regression": treatment["query_policy"] >= control["query_policy"],
        "no_unsupported_invention_regression": treatment["unsupported_invention_count"]
        <= control["unsupported_invention_count"],
        "exact_call_budget": call_audit["total"] == DEV_CALLS,
        "exact_role_and_arm_budget": call_audit["role_arm_counts"]
        == {
            "control:composition_sketch": 48,
            "control:writer": 48,
            "treatment:composition_sketch": 48,
            "treatment:writer": 48,
        },
        "all_transport_success": call_audit["transport_success"] == DEV_CALLS,
        "all_structured_json_success": call_audit["structured_json_success"] == DEV_CALLS,
        "think_false_everywhere": route_integrity["think_false_calls"] == DEV_CALLS,
        "model_digest_everywhere": route_integrity["model_digest_matches"] == DEV_CALLS,
        "endpoint_everywhere": route_integrity["endpoint_matches"] == DEV_CALLS,
        "paired_call_order": route_integrity["paired_call_order"],
        "identical_sketch_inputs": route_integrity["identical_sketch_inputs"] == DEV_CASES,
        "identical_validated_sketch_outputs": route_integrity["identical_validated_sketch_outputs"] == DEV_CASES,
        "writer_delta_only_composition_memory": route_integrity["writer_delta_only_composition_memory"] == DEV_CASES,
        "all_sketches_valid": route_integrity["valid_sketches"] == DEV_CASES * 2,
        "production_assignment_unchanged": not assignment_changed,
    }
    return {
        "gate_id": PREREGISTERED_GATE["gate_id"],
        "preregistered_gate_sha256": sha256_json(PREREGISTERED_GATE),
        "acceptance_delta": acceptance_delta,
        "decision": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "failed_checks": [name for name, passed in checks.items() if not passed],
    }


def _next_decision(gate: Mapping[str, Any], diagnostics: Sequence[Mapping[str, Any]]) -> str:
    if gate["decision"] == "PASS":
        return "DEV_GATE_PASS_CONDITIONAL_CONFIRMATION_REVIEW"
    present = sum(bool(row["recipe_present"]) for row in diagnostics)
    selected = sum(bool(row["recipe_selected"]) for row in diagnostics)
    used = sum(bool(row["recipe_used_signature_observed"]) for row in diagnostics)
    if present < DEV_CASES or selected < present:
        return "RERANKING_PIVOT_RECIPES_MISSING_OR_NOT_SELECTED"
    if used < selected:
        return "PACKET_ORGANIZATION_PIVOT_SELECTED_RECIPES_IGNORED"
    if int(gate["acceptance_delta"]) < 5:
        return "STOP_EXPANDING_MEMORY_CORRECT_RECIPES_PRESENT_SELECTED_AND_USED_WITH_GAIN_UNDER_5"
    return "STOP_COMPOSITION_MEMORY_CAUSAL_CHANGE_FAILED_NON_GAIN_GATE"


def _route_integrity(
    *,
    calls: Sequence[Mapping[str, Any]],
    cases: Sequence[Mapping[str, Any]],
    sketches: Sequence[Mapping[str, Any]],
    writer_payloads: Mapping[str, Mapping[str, Mapping[str, Any]]],
) -> dict[str, Any]:
    expected_order = [
        (str(case["id"]), arm, role)
        for case in cases
        for arm, role in (
            ("control", "composition_sketch"),
            ("control", "writer"),
            ("treatment", "composition_sketch"),
            ("treatment", "writer"),
        )
    ]
    actual_order = [
        (str(call.get("case_id")), str(call.get("arm")), str(call.get("role")))
        for call in calls
    ]
    sketch_by = {
        (str(row["case_id"]), str(row["arm"])): row
        for row in sketches
    }
    identical_sketch_outputs = 0
    delta_only = 0
    for case in cases:
        case_id = str(case["id"])
        left = sketch_by[(case_id, "control")]
        right = sketch_by[(case_id, "treatment")]
        if left["valid"] and right["valid"] and left["validated_sketch_sha256"] == right["validated_sketch_sha256"]:
            identical_sketch_outputs += 1
        control_payload = dict(writer_payloads[case_id]["control"])
        treatment_payload = dict(writer_payloads[case_id]["treatment"])
        memory_value = treatment_payload.pop("composition_memory", None)
        if (
            memory_value
            and "composition_memory" not in control_payload
            and sha256_json(control_payload) == sha256_json(treatment_payload)
        ):
            delta_only += 1
    sketch_calls = [call for call in calls if call.get("role") == "composition_sketch"]
    sketch_inputs: Counter[tuple[str, str]] = Counter()
    for case in cases:
        case_id = str(case["id"])
        rows = [call for call in sketch_calls if str(call.get("case_id")) == case_id]
        if len(rows) == 2 and rows[0].get("effective_model_input_sha256") == rows[1].get("effective_model_input_sha256"):
            sketch_inputs[(case_id, "match")] += 1
    return {
        "paired_call_order": actual_order == expected_order,
        "identical_sketch_inputs": sum(sketch_inputs.values()),
        "identical_validated_sketch_outputs": identical_sketch_outputs,
        "writer_delta_only_composition_memory": delta_only,
        "valid_sketches": sum(bool(row["valid"]) for row in sketches),
        "think_false_calls": sum(
            call.get("serving_profile", {}).get("top_level_think") is False
            and call.get("serving_profile", {}).get("thinking_control") == "disabled"
            and (not call.get("transport_success") or not call.get("thinking_present"))
            for call in calls
        ),
        "model_digest_matches": sum(call.get("model_digest") == MODEL_DIGEST for call in calls),
        "endpoint_matches": sum(call.get("endpoint") == ENDPOINT for call in calls),
    }


def _call_audit(calls: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    role_arm = Counter(f"{call.get('arm')}:{call.get('role')}" for call in calls)
    return {
        "total": len(calls),
        "role_arm_counts": dict(sorted(role_arm.items())),
        "transport_success": sum(bool(call.get("transport_success")) for call in calls),
        "structured_json_success": sum(bool(call.get("structured_parse_success")) for call in calls),
        "thinking_present": sum(bool(call.get("thinking_present")) for call in calls),
        "cloud": 0,
        "embedding": 0,
        "planner": 0,
        "reviewer": 0,
        "repair": 0,
        "localhost": 0,
    }


def _confirmation_baseline_status() -> dict[str, Any]:
    """The new frozen surface currently has no approved comparable baseline."""
    approved_path = ROOT / "artifacts/benchmark/advanced_composition_v1_baseline/manifest.json"
    _assert_allowed_path(approved_path)
    if not approved_path.exists():
        return {
            "status": "NOT_FOUND",
            "approved_lookup_path": str(approved_path.relative_to(ROOT)),
            "comparable": False,
            "reason": "no frozen/cacheable 24-case advanced confirmation baseline exists",
        }
    return {
        "status": "PRESENT_BUT_NOT_PREREGISTERED_FOR_THIS_RUN",
        "approved_lookup_path": str(approved_path.relative_to(ROOT)),
        "comparable": False,
        "reason": "fail closed: baseline comparability was not established before this runner",
    }


def verify_no_model_prerequisites() -> dict[str, Any]:
    if sha256_file(DEV_PATH) != EXPECTED_DEV_SHA256:
        raise B2IntegrityError("advanced_dev_hash_changed")
    if sha256_file(CONFIRMATION_PATH) != EXPECTED_CONFIRMATION_SHA256:
        raise B2IntegrityError("advanced_confirmation_hash_changed")
    if sha256_file(MEMORY_MANIFEST_PATH) != EXPECTED_MEMORY_MANIFEST_SHA256:
        raise B2IntegrityError("memory_manifest_hash_changed")
    memory_manifest = read_json(MEMORY_MANIFEST_PATH)
    memory_expected = memory_manifest["artifacts"]["memory.jsonl"]["sha256"]
    if sha256_file(MEMORY_PATH) != memory_expected:
        raise B2IntegrityError("memory_hash_changed")
    if memory_manifest.get("contamination_status") != "PASS":
        raise B2IntegrityError("memory_contamination_not_pass")
    if memory_manifest.get("parser_validation_status") != "PASS":
        raise B2IntegrityError("memory_parser_validation_not_pass")
    advanced_manifest = read_json(ADVANCED_MANIFEST_PATH)
    if not advanced_manifest.get("evaluation_only") or advanced_manifest.get("training_eligible"):
        raise B2IntegrityError("advanced_training_exclusion_changed")
    cases = _load_cases(DEV_PATH)
    if len(cases) != DEV_CASES or any(case.get("split") != "dev" for case in cases):
        raise B2IntegrityError("advanced_dev_case_count_or_split")
    if len({case["id"] for case in cases}) != DEV_CASES:
        raise B2IntegrityError("advanced_dev_duplicate_ids")
    packets = [build_model_independent_inputs(case) for case in cases]
    for case, packet in zip(cases, packets):
        serialized = json.dumps(
            {"system": packet["system_prompt"], "payload": packet["payload"]},
            sort_keys=True,
        )
        reference = str(case["reference"]["query"])
        if reference and reference in serialized:
            raise B2IntegrityError(f"reference_query_leaked:{case['id']}")
        if any(key in packet for key in ("reference", "oracle", "composition", "scoring")):
            raise B2IntegrityError(f"gold_key_in_packet:{case['id']}")
        if packet["required_outputs"] != case["composition"]["final_output_fields"]:
            raise B2IntegrityError(f"request_output_derivation_mismatch:{case['id']}")
        if packet["earliest_time"] != case["reference"]["earliest_time"]:
            raise B2IntegrityError(f"request_time_derivation_mismatch:{case['id']}")
        if packet["row_limit"] != case["reference"]["row_limit"]:
            raise B2IntegrityError(f"request_row_limit_derivation_mismatch:{case['id']}")
    memory = load_memory()
    if len(memory) != int(memory_manifest["counts"]["record_count"]):
        raise B2IntegrityError("memory_record_count_changed")
    return {
        "dev_cases": cases,
        "packets": packets,
        "memory": memory,
        "identities": {
            "advanced_dev": {"path": str(DEV_PATH.relative_to(ROOT)), "sha256": EXPECTED_DEV_SHA256},
            "advanced_confirmation": {
                "path": str(CONFIRMATION_PATH.relative_to(ROOT)),
                "sha256": EXPECTED_CONFIRMATION_SHA256,
            },
            "advanced_manifest": {
                "path": str(ADVANCED_MANIFEST_PATH.relative_to(ROOT)),
                "sha256": sha256_file(ADVANCED_MANIFEST_PATH),
            },
            "memory": {"path": str(MEMORY_PATH.relative_to(ROOT)), "sha256": memory_expected},
            "memory_manifest": {
                "path": str(MEMORY_MANIFEST_PATH.relative_to(ROOT)),
                "sha256": EXPECTED_MEMORY_MANIFEST_SHA256,
            },
            "writer_prompt_sha256": PROMPT_SHA256,
            "sketch_schema_sha256": sha256_text(SPL_PROGRAM_SKETCH_SCHEMA_TEXT),
            "sketch_system_prompt_sha256": sha256_text(SPL_PROGRAM_SKETCH_SYSTEM_PROMPT),
            "sketch_module_sha256": sha256_file(ROOT / "scripts/spl_program_sketch.py"),
            "runner_sha256": sha256_file(Path(__file__)),
        },
        "confirmation_baseline": _confirmation_baseline_status(),
    }


def build_preregistration(prerequisites: Mapping[str, Any]) -> dict[str, Any]:
    packet_hashes = {
        str(packet["case_id"]): packet["packet_hashes"]
        for packet in prerequisites["packets"]
    }
    return {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "write_once": True,
        "status": "PREREGISTERED_BEFORE_LIVE_CALLS",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "identities": prerequisites["identities"],
        "packet_hashes": packet_hashes,
        "case_order": [str(case["id"]) for case in prerequisites["dev_cases"]],
        "model": {
            "endpoint": ENDPOINT,
            "requested_identity": ornith35.CANDIDATE.requested_identity,
            "resolved_tag": MODEL_TAG,
            "digest": MODEL_DIGEST,
            "think": False,
            "max_concurrency": 1,
            "model_downloads_allowed": False,
        },
        "causal_controls": {
            "architecture": "A1 composition sketch then writer in both arms",
            "control": "base packet plus generated sketch; no composition memory",
            "treatment": "same base packet plus independently repeated identical-input sketch plus composition memory",
            "only_intended_writer_delta": "composition_memory",
            "same_model": True,
            "same_system_prompts": True,
            "same_base_packet": True,
            "same_corpus": True,
            "same_decoding": True,
            "same_scorers": True,
            "same_call_order": True,
            "retrieval_selection_evidence": ["request", "analyst_contract", "model_generated_sketch"],
            "retrieval_gold_or_reference_access": False,
            "retrieval_top_k": RETRIEVAL_TOP_K,
            "retrieval_packet_max_chars": RETRIEVAL_PACKET_MAX_CHARS,
        },
        "call_budget": {
            "dev_exact": DEV_CALLS,
            "maximum_total": MAX_CALLS,
            "conditional_confirmation_exact": CONFIRMATION_CALLS_IF_ELIGIBLE,
            "conditional_public_regression_exact": PUBLIC_REGRESSION_CALLS_IF_ELIGIBLE,
        },
        "gate": PREREGISTERED_GATE,
        "gate_sha256": sha256_json(PREREGISTERED_GATE),
        "confirmation_baseline": prerequisites["confirmation_baseline"],
        "abort_conditions": [
            "any frozen source, prompt, memory, schema, model digest, endpoint, or preregistration hash mismatch",
            "any protected/sealed/eval21/holdout path access requirement",
            "any model download, weight change, training request, or production assignment change",
            "two consecutive transport failures or two consecutive unusable structured responses",
            "call budget would exceed 192 before the dev gate or 288 total",
            "credentials would need to be embedded or logged",
        ],
        "post_dev_decision_rules": {
            "gain_under_5_with_correct_recipe_present": "stop expanding memory",
            "recipes_missing_or_not_selected": "reranking pivot",
            "selected_but_ignored": "packet organization pivot",
            "dev_pass_without_comparable_confirmation_baseline": "fail closed; do not issue conditional calls",
        },
    }


def _write_exclusive(path: Path, value: Mapping[str, Any]) -> str:
    data = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    with path.open("xb") as handle:
        handle.write(data)
        handle.flush()
    return sha256_bytes(data)


def preregister() -> str:
    if PREREG_PATH.exists() or RESULTS_PATH.exists() or MANIFEST_PATH.exists():
        raise B2IntegrityError("b2_write_once_artifact_already_exists")
    prerequisites = verify_no_model_prerequisites()
    prereg = build_preregistration(prerequisites)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    return _write_exclusive(PREREG_PATH, prereg)


def _verify_preregistration(prerequisites: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    if not PREREG_PATH.exists():
        raise B2IntegrityError("preregistration_required_before_live_calls")
    prereg = read_json(PREREG_PATH)
    digest = sha256_file(PREREG_PATH)
    if prereg.get("status") != "PREREGISTERED_BEFORE_LIVE_CALLS":
        raise B2IntegrityError("preregistration_status")
    if prereg.get("identities") != prerequisites["identities"]:
        raise B2IntegrityError("preregistered_identity_mismatch")
    expected_packets = {
        str(packet["case_id"]): packet["packet_hashes"]
        for packet in prerequisites["packets"]
    }
    if prereg.get("packet_hashes") != expected_packets:
        raise B2IntegrityError("preregistered_packet_hash_mismatch")
    if prereg.get("gate_sha256") != sha256_json(PREREGISTERED_GATE):
        raise B2IntegrityError("preregistered_gate_mismatch")
    return prereg, digest


def _diagnostic_aggregate(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    return {
        "cases": len(rows),
        "recipe_present": sum(bool(row["recipe_present"]) for row in rows),
        "recipe_selected": sum(bool(row["recipe_selected"]) for row in rows),
        "recipe_used_signature_observed": sum(bool(row["recipe_used_signature_observed"]) for row in rows),
    }


def run_dev() -> int:
    if RESULTS_PATH.exists() or MANIFEST_PATH.exists():
        raise B2IntegrityError("b2_results_are_write_once")
    prerequisites = verify_no_model_prerequisites()
    prereg, prereg_sha = _verify_preregistration(prerequisites)
    _configure_runner()
    inventory = ornith35.fetch_inventory()
    model = inventory["writer"]
    if model.get("digest") != MODEL_DIGEST or model.get("resolved_model") != MODEL_TAG:
        raise B2IntegrityError("exact_ornith35_model_not_deployed")
    assignment_before = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    cases = prerequisites["dev_cases"]
    packets = {str(packet["case_id"]): packet for packet in prerequisites["packets"]}
    memory_records = prerequisites["memory"]
    budget = LiveCallBudget(DEV_CALLS)
    calls: list[dict[str, Any]] = []
    sketches: list[dict[str, Any]] = []
    control_results: list[dict[str, Any]] = []
    treatment_results: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    retrieval_traces: list[dict[str, Any]] = []
    writer_payloads: dict[str, dict[str, dict[str, Any]]] = {}
    consecutive_transport = 0
    consecutive_unusable = 0

    def observe(call: Mapping[str, Any], usable: bool) -> None:
        nonlocal consecutive_transport, consecutive_unusable
        consecutive_transport = 0 if call.get("transport_success") else consecutive_transport + 1
        consecutive_unusable = 0 if usable else consecutive_unusable + 1
        if consecutive_transport >= 2:
            raise B2IntegrityError("abort_two_consecutive_transport_failures")
        if consecutive_unusable >= 2:
            raise B2IntegrityError("abort_two_consecutive_unusable_responses")

    for case in cases:
        case_id = str(case["id"])
        packet = packets[case_id]
        writer_payloads[case_id] = {}

        control_sketch, control_sketch_record, control_sketch_call = _call_sketch(
            packet=packet,
            arm="control",
            model=model,
            budget=budget,
            call_index=budget.count + 1,
        )
        calls.append(control_sketch_call)
        sketches.append(control_sketch_record)
        observe(control_sketch_call, bool(control_sketch_record["valid"]))

        control_result, control_call, control_payload = _call_writer(
            case=case,
            packet=packet,
            arm="control",
            sketch=control_sketch,
            selected_memory=[],
            model=model,
            budget=budget,
            call_index=budget.count + 1,
        )
        calls.append(control_call)
        control_results.append(control_result)
        writer_payloads[case_id]["control"] = control_payload
        observe(
            control_call,
            bool(control_call.get("transport_success") and control_call.get("structured_parse_success")),
        )

        treatment_sketch, treatment_sketch_record, treatment_sketch_call = _call_sketch(
            packet=packet,
            arm="treatment",
            model=model,
            budget=budget,
            call_index=budget.count + 1,
        )
        calls.append(treatment_sketch_call)
        sketches.append(treatment_sketch_record)
        observe(treatment_sketch_call, bool(treatment_sketch_record["valid"]))

        sketch_for_retrieval = treatment_sketch.to_dict() if treatment_sketch else {"stages": []}
        selected = retrieve_memory(
            memory_records,
            question=str(packet["question"]),
            contract=packet["contract"],
            sketch=sketch_for_retrieval,
            limit=RETRIEVAL_TOP_K,
        )
        treatment_result, treatment_call, treatment_payload = _call_writer(
            case=case,
            packet=packet,
            arm="treatment",
            sketch=treatment_sketch,
            selected_memory=selected,
            model=model,
            budget=budget,
            call_index=budget.count + 1,
        )
        calls.append(treatment_call)
        treatment_results.append(treatment_result)
        writer_payloads[case_id]["treatment"] = treatment_payload
        observe(
            treatment_call,
            bool(treatment_call.get("transport_success") and treatment_call.get("structured_parse_success")),
        )
        diagnostic = retrieval_diagnostic(
            case=case,
            memory_records=memory_records,
            selected=selected,
            treatment_result=treatment_result,
        )
        diagnostics.append(diagnostic)
        retrieval_traces.append(
            {
                "case_id": case_id,
                "selection_input_sha256": sha256_json(
                    {
                        "question": packet["question"],
                        "contract": packet["contract"],
                        "sketch": sketch_for_retrieval,
                    }
                ),
                "selection_evidence_classes": ["request", "analyst_contract", "model_generated_sketch"],
                "gold_or_reference_used": False,
                "selected": selected,
                "memory_packet_sha256": treatment_call["composition_memory_sha256"],
            }
        )
        print(
            f"[b1-b2] {case_id} control={int(control_result['production_gate']['accepted'])} "
            f"treatment={int(treatment_result['production_gate']['accepted'])} "
            f"present={int(diagnostic['recipe_present'])} selected={int(diagnostic['recipe_selected'])} "
            f"used={int(diagnostic['recipe_used_signature_observed'])}",
            flush=True,
        )

    if budget.count != DEV_CALLS:
        raise B2IntegrityError(f"exact_dev_budget_not_consumed:{budget.count}")
    assignment_after = get_model_assignment("OLLAMA_MODEL_QUERY_WRITER", DEFAULT_MODEL_QUERY_WRITER)
    assignment_changed = assignment_before != assignment_after
    control_aggregate = aggregate_arm(control_results)
    treatment_aggregate = aggregate_arm(treatment_results)
    call_audit = _call_audit(calls)
    route_integrity = _route_integrity(
        calls=calls,
        cases=cases,
        sketches=sketches,
        writer_payloads=writer_payloads,
    )
    gate = evaluate_dev_gate(
        control=control_aggregate,
        treatment=treatment_aggregate,
        call_audit=call_audit,
        route_integrity=route_integrity,
        assignment_changed=assignment_changed,
    )
    next_decision = _next_decision(gate, diagnostics)
    confirmation_baseline = prerequisites["confirmation_baseline"]
    conditional_expansion = {
        "eligible_by_dev_gate": gate["decision"] == "PASS",
        "confirmation_baseline": confirmation_baseline,
        "confirmation_calls": 0,
        "public_regression_calls": 0,
        "decision": "NOT_ELIGIBLE_DEV_GATE_FAILED",
    }
    if gate["decision"] == "PASS":
        if not confirmation_baseline.get("comparable"):
            conditional_expansion["decision"] = "FAIL_CLOSED_NO_COMPARABLE_CONFIRMATION_BASELINE"
            next_decision = "BLOCKED_NO_COMPARABLE_CONFIRMATION_BASELINE_NO_CONDITIONAL_CALLS"
        else:
            raise B2IntegrityError("unexpected_comparable_confirmation_baseline_requires_new_preregistration")

    created_at = datetime.now(timezone.utc).isoformat()
    results = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": "COMPLETE",
        "created_at": created_at,
        "write_once": True,
        "preregistration": {
            "path": str(PREREG_PATH.relative_to(ROOT)),
            "sha256": prereg_sha,
            "gate_sha256": prereg["gate_sha256"],
        },
        "provenance": {
            **prerequisites["identities"],
            "endpoint": ENDPOINT,
            "ollama_version": inventory["ollama_version"],
            "model": model,
            "serving_profile": dict(runner.SERVING_PROFILE),
            "effective_generation_settings": effective_generation_settings(),
            "product_state": product_state_fingerprint(),
            "no_training_or_weight_changes": True,
            "no_model_downloads": True,
            "production_assignment": {
                "before": assignment_before,
                "after": assignment_after,
                "changed": assignment_changed,
            },
        },
        "call_budget": {
            "maximum_total": MAX_CALLS,
            "dev_required": DEV_CALLS,
            "consumed_total": budget.count,
            "confirmation": 0,
            "public_regression": 0,
        },
        "call_audit": call_audit,
        "route_integrity": route_integrity,
        "aggregates": {
            "control": control_aggregate,
            "treatment": treatment_aggregate,
        },
        "score_vectors": {
            "control": [
                {"case_id": row["case_id"], **row["metrics"], "advanced_local_score": row["advanced_local_oracle"]["score"]}
                for row in control_results
            ],
            "treatment": [
                {"case_id": row["case_id"], **row["metrics"], "advanced_local_score": row["advanced_local_oracle"]["score"]}
                for row in treatment_results
            ],
        },
        "paired_per_case_deltas": paired_deltas(control_results, treatment_results),
        "failure_taxonomy": {
            "control": control_aggregate["failure_taxonomy"],
            "treatment": treatment_aggregate["failure_taxonomy"],
        },
        "retrieval_diagnostics": {
            "aggregate": _diagnostic_aggregate(diagnostics),
            "cases": diagnostics,
        },
        "retrieval_traces": retrieval_traces,
        "gate": gate,
        "conditional_expansion": conditional_expansion,
        "next_architectural_decision": next_decision,
        "sketches": sketches,
        "control_results": control_results,
        "treatment_results": treatment_results,
        "model_calls": calls,
    }
    results_sha = _write_exclusive(RESULTS_PATH, results)
    manifest = {
        "schema_version": 1,
        "experiment": EXPERIMENT,
        "status": results["status"],
        "created_at": created_at,
        "write_once": True,
        "immutable": True,
        "artifacts": {
            "preregistration": {
                "path": str(PREREG_PATH.relative_to(ROOT)),
                "sha256": prereg_sha,
            },
            "results": {
                "path": str(RESULTS_PATH.relative_to(ROOT)),
                "sha256": results_sha,
            },
        },
        "model": model,
        "endpoint": ENDPOINT,
        "call_budget": results["call_budget"],
        "call_audit": call_audit,
        "aggregates": results["aggregates"],
        "retrieval_diagnostics": results["retrieval_diagnostics"]["aggregate"],
        "gate": gate,
        "conditional_expansion": conditional_expansion,
        "next_architectural_decision": next_decision,
        "production_assignment": results["provenance"]["production_assignment"],
    }
    manifest_sha = _write_exclusive(MANIFEST_PATH, manifest)
    print(
        json.dumps(
            {
                "status": results["status"],
                "calls": budget.count,
                "control_acceptance": control_aggregate["advanced_production_acceptance"],
                "treatment_acceptance": treatment_aggregate["advanced_production_acceptance"],
                "delta": gate["acceptance_delta"],
                "gate": gate["decision"],
                "next_decision": next_decision,
                "manifest_sha256": manifest_sha,
            },
            sort_keys=True,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validated SPL Composition Memory B1/B2 public A/B")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--validate-only", action="store_true")
    action.add_argument("--preregister", action="store_true")
    action.add_argument("--run", action="store_true")
    parser.add_argument("--target-ollama-endpoint", default=ENDPOINT)
    args = parser.parse_args()
    if args.target_ollama_endpoint.rstrip("/") != ENDPOINT:
        raise B2IntegrityError("explicit_192_168_169_173_endpoint_required")
    if args.validate_only:
        prerequisites = verify_no_model_prerequisites()
        print(
            json.dumps(
                {
                    "status": "PASS",
                    "dev_cases": len(prerequisites["dev_cases"]),
                    "memory_records": len(prerequisites["memory"]),
                    "confirmation_baseline": prerequisites["confirmation_baseline"]["status"],
                    "model_calls": 0,
                },
                sort_keys=True,
            )
        )
        return 0
    if args.preregister:
        digest = preregister()
        print(json.dumps({"status": "PREREGISTERED", "sha256": digest, "model_calls": 0}, sort_keys=True))
        return 0
    return run_dev()


if __name__ == "__main__":
    raise SystemExit(main())
