#!/usr/bin/env python3
"""Build the immutable SPL Domain Specialization V1.1 quality candidate.

V1 remains untouched.  V1.1 independently round-trips every retained analyst
utterance through the production requirement extractor and uses only the pinned
local Ornith model for language paraphrasing.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Iterable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_spl_domain_specialization_v1 import (
    ADVANCED_FAMILIES,
    EVALUATION_PATHS,
    ProgramSpec,
    TARGET_COUNTS as V1_TARGET_COUNTS,
    _advanced_spec,
    _build_case,
    _core_spec,
    _make_training_example,
    _repair_spec,
    _score_target,
    _workspace_records,
    _workspace_spec,
)
from query_policy import validate_query_args
from spl_specialization_hardening import (
    PUBLIC_SOURCE_LICENSE,
    PUBLIC_SOURCE_LICENSE_SHA256,
    PUBLIC_SOURCE_REPOSITORY,
    PUBLIC_SOURCE_REVISION,
    PUBLIC_SOURCE_ROOT,
    ROUNDTRIP_ACCEPTED,
    SPLIT_ALGORITHM_VERSION,
    STRUCTURAL_METRIC_VERSION,
    TEACHER_DIGEST,
    TEACHER_ENDPOINT,
    TEACHER_MAX_CALLS,
    TEACHER_MODEL,
    TEACHER_NUM_CTX,
    TEACHER_THINK,
    attach_hardened_fingerprints,
    build_writer_input,
    call_local_teacher,
    deduplication_report,
    diversity_report,
    grouped_train_dev_split,
    ingest_security_content,
    is_production_shaped,
    parse_teacher_paraphrases,
    production_shaped_errors,
    sha256_bytes,
    sha256_json,
    sha256_text,
    source_family,
    splunk_parser_validation,
    validate_nl_roundtrip,
    verify_teacher_digest,
    workspace_family,
)
from spl_specialization_schema import (
    EvaluationLeakageFirewall,
    assert_public_path,
    normalize_nl,
    normalize_spl,
    spl_commands,
    spl_functions,
    structural_spl_signature,
    validate_training_example,
)

ROOT = SCRIPT_DIR.parent
V1_DIR = ROOT / "benchmarks/spl_domain_specialization_v1"
V1_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1/spl_domain_specialization_v1_manifest.json"
DEFAULT_OUT = ROOT / "benchmarks/spl_domain_specialization_v1_1"
DEFAULT_ARTIFACTS = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1"
DEFAULT_CACHE = Path("/tmp/agtsmith-spl-domain-specialization-v1-1-teacher-cache.jsonl")
EXPECTED_V1_MANIFEST_SHA256 = "be790e80ae9a39018067eee3f9b2658375998ede9f943df82a56ba435d205b84"
SEED = 171119
TEACHER_TEMPERATURE = 0.35
BATCH_SIZE = 10
EXPANSION_COUNT = 400
TIMECHART_ROUNDTRIP_COUNT = 120
PUBLIC_RECORD_LIMIT = 200
EXPLORATORY_TEACHER_CALLS = 4
BUILD_REVISION = "1.1"

STYLE_SEQUENCE = (
    "SOC_ANALYST",
    "SPLUNK_ENGINEER",
    "SECURITY_ENGINEER",
    "INCIDENT_RESPONDER",
    "OPERATIONS_ANALYST",
    "TERSE",
    "CONVERSATIONAL",
    "SHORTHAND",
    "MULTI_CLAUSE",
    "SLIGHTLY_MESSY_CLEAR",
)

FAMILY_LANGUAGE = {
    "eval_arithmetic": "preserve the plan's arithmetic eval before aggregation",
    "eval_case": "bucket the events with eval case before aggregating",
    "nested_case": "use the plan's nested severity case logic",
    "coalesce": "coalesce the alternate identity fields first",
    "post_aggregation_where": "apply the post-aggregation threshold",
    "rex": "extract the planned field with rex before aggregating",
    "spath": "extract the planned JSON value with spath",
    "lookup": "apply the authoritative lookup enrichment",
    "eventstats": "compare each group with the eventstats baseline",
    "streamstats": "calculate the planned running statistic",
    "timechart": "trend the result with the supplied timechart plan",
    "bin_stats": "bucket time before aggregation",
    "multivalue": "expand the multivalue field before aggregation",
    "relative_baseline": "compare each group with the relative baseline",
    "multi_stage_aggregation": "perform both aggregation stages",
    "tstats": "use the authoritative data model and tstats plan",
    "macro_invocation": "apply the supplied workspace macro",
    "ratio": "calculate the plan's bounded ratio",
    "percentage": "calculate the plan's percentage",
    "eventstats_ratio": "derive the denominator with eventstats",
    "macro_ratio": "apply the macro before deriving the ratio",
}


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")


def _artifact(path: Path) -> dict[str, Any]:
    return {
        "path": str(path.relative_to(ROOT)),
        "bytes": path.stat().st_size,
        "sha256": sha256_bytes(path.read_bytes()),
    }


def verify_v1_baseline() -> dict[str, Any]:
    manifest_hash = sha256_bytes(V1_MANIFEST.read_bytes())
    if manifest_hash != EXPECTED_V1_MANIFEST_SHA256:
        raise RuntimeError(f"V1_BASELINE_INTEGRITY_FAILURE:manifest:{manifest_hash}")
    manifest = _read_json(V1_MANIFEST)
    failures: list[str] = []
    for name, metadata in sorted(manifest.get("artifacts", {}).items()):
        path = ROOT / str(metadata.get("path", ""))
        actual_hash = sha256_bytes(path.read_bytes()) if path.is_file() else "missing"
        actual_size = path.stat().st_size if path.is_file() else -1
        if actual_hash != metadata.get("sha256") or actual_size != metadata.get("bytes"):
            failures.append(name)
    counts = {
        "supervised": len(_read_jsonl(V1_DIR / "pilot_supervised.jsonl")),
        "language_modeling": len(_read_jsonl(V1_DIR / "spl_language_modeling_v1.jsonl")),
        "workspaces": len(_read_jsonl(V1_DIR / "synthetic_workspace_v1.jsonl")),
        "train": len(_read_jsonl(V1_DIR / "pilot_train.jsonl")),
        "dev": len(_read_jsonl(V1_DIR / "pilot_dev.jsonl")),
    }
    expected = {"supervised": 2000, "language_modeling": 30, "workspaces": 100, "train": 1727, "dev": 273}
    if counts != expected:
        failures.append(f"counts:{counts}")
    if failures:
        raise RuntimeError(f"V1_BASELINE_INTEGRITY_FAILURE:{failures}")
    return {
        "status": "PASS",
        "manifest_sha256": manifest_hash,
        "content_fingerprint_sha256": manifest.get("content_fingerprint_sha256"),
        "counts": counts,
        "artifact_hashes": {name: metadata["sha256"] for name, metadata in manifest["artifacts"].items()},
    }


def audit_original_roundtrip(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    counts = Counter()
    failures: list[dict[str, Any]] = []
    for row in rows:
        result = validate_nl_roundtrip(row.get("natural_language", ""), row.get("analyst_contract", {}))
        counts[result["status"]] += 1
        if not result["accepted"]:
            failures.append({
                "original_example_id": row.get("example_id"),
                "status": result["status"],
                "missing": result.get("missing", []),
                "invented": result.get("invented", []),
                "expected_fingerprint": result.get("expected_fingerprint", ""),
                "recovered_fingerprint": result.get("recovered_fingerprint", ""),
            })
    return {
        "tested": len(rows),
        "exact": counts["ROUNDTRIP_EXACT"],
        "semantic_equivalent": counts["ROUNDTRIP_SEMANTIC_EQUIVALENT"],
        "ambiguous": counts["ROUNDTRIP_AMBIGUOUS"],
        "requirement_loss": counts["ROUNDTRIP_REQUIREMENT_LOSS"],
        "requirement_invention": counts["ROUNDTRIP_REQUIREMENT_INVENTION"],
        "extraction_failure": counts["ROUNDTRIP_EXTRACTION_FAILURE"],
        "accepted": sum(counts[x] for x in ROUNDTRIP_ACCEPTED),
        "method": "actual_production_build_analyst_requirement_contract",
    }, failures


def _deep_replace(value: Any, replacements: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        result = value
        for old, new in replacements:
            if old:
                result = result.replace(old, new)
        return result
    if isinstance(value, dict):
        return {str(_deep_replace(key, replacements)): _deep_replace(child, replacements) for key, child in value.items()}
    if isinstance(value, list):
        return [_deep_replace(item, replacements) for item in value]
    if isinstance(value, tuple):
        return tuple(_deep_replace(item, replacements) for item in value)
    return value


def _canonical_measure(function: str, field: str, ordinal: int, dimensions: tuple[str, ...]) -> tuple[str, str]:
    function = function.casefold()
    if function == "count":
        return "", "events"
    if function == "dc":
        choices = ["user", "src_ip", "process_name", "host"]
        selected = next(choice for choice in choices[ordinal % len(choices):] + choices[:ordinal % len(choices)] if choice not in dimensions)
        return selected, f"distinct_{selected}"
    normalized_field = field.replace("spv1_", "spv11_").replace("spv1:", "spv11:") or "duration"
    return normalized_field, f"{normalized_field}_{function}"


def _remove_source_predicates(query: str, predicates: tuple[dict[str, Any], ...]) -> str:
    result = query
    for item in predicates:
        field = re.escape(str(item.get("field", "")))
        raw = re.escape(str(item.get("value", "")))
        if field and raw:
            result = re.sub(rf"\s+{field}\s*(?:=|!=|<=|>=|<|>)\s*(?:\"{raw}\"|'{raw}'|{raw})", "", result)
    return re.sub(r"\s+", " ", result).replace(" |", " | ").strip()


def canonicalize_spec(spec: ProgramSpec, ordinal: int, *, objective: str | None = None, family: str | None = None) -> ProgramSpec:
    old_measure_field = spec.measure_field
    old_alias = spec.measure_alias
    general = [("spv1_", "spv11_"), ("spv1:", "spv11:")]
    dimension_pool = ("host", "user", "src_ip", "dest_ip", "operation", "resource", "query", "answer", "resolver")
    mapped_dimensions: list[str] = []
    dimension_replacements: list[tuple[str, str]] = []
    for position, old_dimension in enumerate(spec.dimensions):
        if old_dimension == "_time":
            new_dimension = "_time"
        elif old_dimension.startswith("Events."):
            new_dimension = f"Events.{dimension_pool[(ordinal + position) % len(dimension_pool)]}"
        else:
            new_dimension = dimension_pool[(ordinal + position) % len(dimension_pool)]
        if new_dimension in mapped_dimensions:
            new_dimension = dimension_pool[(ordinal + position + 1) % len(dimension_pool)]
        mapped_dimensions.append(new_dimension)
        dimension_replacements.append((old_dimension, new_dimension))
    dimensions = tuple(mapped_dimensions)
    measure_field, measure_alias = _canonical_measure(spec.measure_function, old_measure_field, ordinal, dimensions)
    replacements: list[tuple[str, str]] = [*dimension_replacements]
    if old_alias:
        replacements.append((old_alias, measure_alias))
    if old_measure_field and old_measure_field != measure_field:
        replacements.append((old_measure_field, measure_field))
    replacements.extend(general)
    query = _deep_replace(spec.query, replacements)
    query = _remove_source_predicates(query, spec.predicates)
    index = _deep_replace(spec.index, general)
    sourcetype = _deep_replace(spec.sourcetype, general)
    outputs = tuple(dict.fromkeys((*dimensions, measure_alias)))
    allowed_fields = tuple(dict.fromkeys(_deep_replace(spec.allowed_fields, replacements) + dimensions + ((measure_field,) if measure_field else ()) + outputs))
    mutation = _deep_replace(spec.mutation, replacements) if spec.mutation else None
    if mutation and mutation.get("faulty_spl"):
        mutation = dict(mutation)
        mutation["faulty_spl"] = _remove_source_predicates(str(mutation["faulty_spl"]), spec.predicates)
    return replace(
        spec,
        example_id=f"spv11-{spec.example_id.removeprefix('spv1-')}",
        objective=objective or spec.objective,
        family=family or spec.family,
        question="",
        index=index,
        sourcetype=sourcetype,
        query=query,
        measure_field=measure_field,
        measure_alias=measure_alias,
        dimensions=dimensions,
        outputs=outputs,
        required_commands=tuple(spl_commands(query)),
        required_fragments=tuple(_deep_replace(spec.required_fragments, replacements)),
        predicates=(),
        workspace=_deep_replace(spec.workspace, replacements) if spec.workspace else None,
        allowed_fields=allowed_fields,
        allowed_macros=tuple(_deep_replace(spec.allowed_macros, replacements)),
        allowed_lookups=tuple(_deep_replace(spec.allowed_lookups, replacements)),
        allowed_data_models=tuple(_deep_replace(spec.allowed_data_models, replacements)),
        mutation=mutation,
    )


def _base_specs() -> list[tuple[ProgramSpec, str | None]]:
    workspaces = _workspace_records()
    result: list[tuple[ProgramSpec, str | None]] = []
    for index in range(V1_TARGET_COUNTS["CORE"]):
        objective = "DIRECT_NL_TO_SPL" if index < 80 else "PLAN_TO_SPL"
        result.append((canonicalize_spec(_core_spec(index), index, objective=objective), f"spv1-core-{index:04d}"))
    for index in range(V1_TARGET_COUNTS["WORKSPACE"]):
        objective = "WORKSPACE_GROUNDED_SPL" if index < 300 else "PLAN_TO_SPL"
        result.append((canonicalize_spec(_workspace_spec(index, workspaces), 400 + index, objective=objective), f"spv1-workspace-{index:04d}"))
    for index in range(V1_TARGET_COUNTS["ADVANCED"]):
        objective = "ADVANCED_SPL_COMPOSITION" if index < 300 else "PLAN_TO_SPL"
        result.append((canonicalize_spec(_advanced_spec(index), 900 + index, objective=objective), f"spv1-advanced-{index:04d}"))
    for index in range(V1_TARGET_COUNTS["REPAIR"]):
        spec, _, _ = _repair_spec(index)
        result.append((canonicalize_spec(spec, 1600 + index, objective="SPL_REPAIR"), f"spv1-repair-{index:04d}"))
    return result


def _strip_final_table(query: str) -> str:
    segments = [item.strip() for item in query.split("|")]
    if segments and segments[-1].casefold().startswith("table "):
        segments.pop()
    return " | ".join(segments)


def _expansion_suffix(variant: int, alias: str, dimension: str, ordinal: int) -> tuple[str, tuple[str, ...]]:
    baseline = f"spv11_baseline_{ordinal:04d}"
    derived = f"spv11_derived_{ordinal:04d}"
    band = f"spv11_band_{ordinal:04d}"
    running = f"spv11_running_{ordinal:04d}"
    choices = (
        (f" | where {alias} >= 0", ()),
        (f" | sort 0 - {alias} | head 25", ()),
        (f" | eventstats avg({alias}) as {baseline} | eval {derived}={alias}-{baseline} | where {derived} > 0", (baseline, derived)),
        (f" | streamstats sum({alias}) as {running} by {dimension} | where {running} >= 0", (running,)),
        (f" | eval {derived}=coalesce({alias},0) | where {derived} >= 0", (derived,)),
        (f" | eval {band}=case({alias}>100,\"high\",true(),\"normal\") | stats max({alias}) as {alias} by {dimension} {band}", (band,)),
        (f" | eventstats max({alias}) as {baseline} | eval {derived}=round(({alias}/{baseline})*100,2)", (baseline, derived)),
        (f" | sort 0 {dimension} - {alias}", ()),
        (f" | fields {dimension} {alias}", ()),
        (f" | eval {derived}=round({alias}*{alias},2) | stats avg({derived}) as {alias} by {dimension}", (derived,)),
        (f" | eventstats sum({alias}) as {baseline} | eval {derived}=round(({alias}/{baseline})*100,2) | where {derived} > 0", (baseline, derived)),
        (f" | streamstats window=5 avg({alias}) as {running} by {dimension}", (running,)),
        (f" | eval {band}=if({alias}>0,\"active\",\"idle\") | stats sum({alias}) as {alias} by {dimension} {band}", (band,)),
        (f" | bin _time span=1h | stats max({alias}) as {alias} by _time {dimension}", ("_time",)),
        (f" | eval {derived}=coalesce({alias},0) | eventstats avg({derived}) as {baseline} | where {derived} >= {baseline}", (derived, baseline)),
        (f" | sort 0 - {alias} | head 50 | fields {dimension} {alias}", ()),
        (f" | eventstats dc({dimension}) as {baseline} | where {baseline} > 0", (baseline,)),
        (f" | streamstats count as {running} by {dimension} | where {running} <= 100", (running,)),
        (f" | eval {derived}=round({alias}/100,4) | sort 0 - {derived}", (derived,)),
        (f" | eventstats min({alias}) as {baseline} | eval {derived}={alias}-{baseline} | sort 0 - {derived}", (baseline, derived)),
    )
    return choices[variant % len(choices)]


def _expansion_specs() -> list[tuple[ProgramSpec, str | None]]:
    result: list[tuple[ProgramSpec, str | None]] = []
    for index in range(EXPANSION_COUNT):
        base = canonicalize_spec(
            _advanced_spec(3000 + index),
            2000 + index,
            objective="PLAN_TO_SPL",
            family=f"expansion_{ADVANCED_FAMILIES[index % len(ADVANCED_FAMILIES)]}_{index % 20:02d}",
        )
        dimension = base.dimensions[0]
        suffix, new_fields = _expansion_suffix(index % 20, base.measure_alias, dimension, index)
        query = _strip_final_table(base.query) + suffix + " | table " + " ".join(base.outputs)
        allowed = tuple(dict.fromkeys((*base.allowed_fields, *new_fields)))
        expanded = replace(
            base,
            example_id=f"spv11-expansion-{index:04d}",
            query=query,
            required_commands=tuple(spl_commands(query)),
            allowed_fields=allowed,
            required_fragments=tuple(base.required_fragments),
            mutation=None,
        )
        result.append((expanded, None))
    return result


def _dimension_clause(dimensions: tuple[str, ...]) -> str:
    return " and ".join(dimensions)


def _dc_label(field: str) -> str:
    return {
        "user": "users",
        "host": "hosts",
        "src_ip": "source IPs",
        "process_name": "processes",
    }.get(field, field)


def _required_extractor_clause(spec: ProgramSpec) -> str:
    dims = _dimension_clause(spec.dimensions)
    suffix = f" by {dims}" if dims else ""
    function = spec.measure_function.casefold()
    if function == "count":
        measure = "count events"
    elif function == "dc":
        measure = f"how many unique {_dc_label(spec.measure_field)}"
    elif function == "sum":
        measure = f"calculate sum of {spec.measure_field}"
    elif function == "avg":
        measure = f"calculate average of {spec.measure_field}"
    elif function == "min":
        measure = f"show minimum of {spec.measure_field}"
    elif function == "max":
        measure = f"show maximum of {spec.measure_field}"
    elif function in {"earliest", "latest", "values"}:
        measure = f"show {function} of {spec.measure_field}"
    elif function == "list":
        measure = f"show list of {spec.measure_field}"
    else:
        measure = f"calculate {function} of {spec.measure_field}"
    return f"In index={spec.index} sourcetype={spec.sourcetype} during the last 30 days, {measure}{suffix}"


def _family_instruction(spec: ProgramSpec) -> str:
    family = spec.family
    if family.startswith("timechart_roundtrip_"):
        return "follow the supplied analytical plan exactly"
    if family.startswith("expansion_"):
        family = next((item for item in ADVANCED_FAMILIES if item in family), family)
    return FAMILY_LANGUAGE.get(family, "follow the supplied analytical plan exactly")


def _expected_contract(spec: ProgramSpec) -> dict[str, Any]:
    contract = deepcopy(_build_case(spec)["analyst_requirement_contract"])
    if spec.measure_function.casefold() == "dc":
        for measure in contract.get("measures", []):
            measure.pop("field", None)
    return contract


def _timechart_roundtrip_specs() -> list[tuple[ProgramSpec, str | None]]:
    result: list[tuple[ProgramSpec, str | None]] = []
    for index in range(TIMECHART_ROUNDTRIP_COUNT):
        variant = index % 20
        dimension = ("host", "user", "src_ip", "operation")[index % 4]
        measure_field = "bytes"
        alias = "bytes_sum"
        dataset_index = f"spv11_idx_timechart_{index:04d}"
        sourcetype = f"spv11:timechart:{index:04d}"
        suffix, new_fields = _expansion_suffix(variant, alias, dimension, 5000 + index)
        query = (
            f"search index={dataset_index} sourcetype={sourcetype} "
            f"| timechart span=15m sum({measure_field}) as {alias} by {dimension}"
            f"{suffix} | table {dimension} {alias}"
        )
        spec = ProgramSpec(
            example_id=f"spv11-timechart-roundtrip-{index:04d}",
            difficulty="ADVANCED",
            objective="PLAN_TO_SPL",
            family=f"timechart_roundtrip_{variant:02d}",
            question="",
            index=dataset_index,
            sourcetype=sourcetype,
            query=query,
            measure_function="sum",
            measure_field=measure_field,
            measure_alias=alias,
            dimensions=(dimension,),
            outputs=(dimension, alias),
            required_commands=tuple(spl_commands(query)),
            required_fragments=("timechart", "span=15m", f"sum({measure_field})",),
            predicates=(),
            allowed_fields=tuple(dict.fromkeys((measure_field, dimension, alias, "_time", *new_fields))),
            time_bin=None,
        )
        result.append((spec, None))
    return result


def _teacher_prompt(batch: list[tuple[ProgramSpec, str | None]], batch_index: int) -> str:
    cases: list[dict[str, Any]] = []
    for offset, (spec, _) in enumerate(batch):
        built = _build_case(spec)
        plan = built["approved_plan"]
        cases.append({
            "id": spec.example_id,
            "requested_style": STYLE_SEQUENCE[(batch_index * BATCH_SIZE + offset) % len(STYLE_SEQUENCE)],
            "typed_semantics": {
                "aggregate_function": spec.measure_function,
                "measure_field": spec.measure_field,
                "measure_alias": spec.measure_alias,
                "dimensions": list(spec.dimensions),
                "index": spec.index,
                "sourcetype": spec.sourcetype,
                "earliest": spec.earliest,
                "latest": spec.latest,
                "advanced_intent": _family_instruction(spec),
                "repair": spec.objective == "SPL_REPAIR",
                "required_extractor_clause": _required_extractor_clause(spec),
            },
            "known_contract": built["analyst_requirement_contract"],
            "known_plan": {
                "required_commands": plan["required_commands"],
                "analysis": plan["analysis"],
                "execution": plan["execution"],
            },
            "known_good_spl_read_only_label": spec.query,
        })
    return (
        "You are the pinned local language-only paraphrase teacher for A.G.E.N.T. Smith. "
        "Generate analyst utterances only. Never generate, repair, or modify SPL, contracts, plans, fields, aliases, values, scope, or semantic truth. "
        "For every case, return exactly two alternate natural-language utterances. Each utterance MUST include required_extractor_clause verbatim as one complete clause; do not reorder, inflect, paraphrase, or edit any token inside that clause. You may add a short natural analyst lead-in or follow-up that expresses advanced_intent, but it must not introduce new facts. "
        "Do not add filters, predicates, thresholds, ranking, top-N, time windows, fields, datasets, outputs, or aliases not present in typed_semantics. "
        "If repair is true, phrase it as fixing the supplied candidate while preserving those exact requirements. "
        "Use the requested analyst style while remaining unambiguous. Return JSON only in this shape: "
        '{"paraphrases":[{"id":"...","utterances":["...","..."]}]}.\nCASES:\n'
        + json.dumps(cases, sort_keys=True, ensure_ascii=False)
    )


def _load_cache(path: Path) -> dict[int, dict[str, Any]]:
    if not path.is_file():
        return {}
    result: dict[int, dict[str, Any]] = {}
    for row in _read_jsonl(path):
        result[int(row["batch_index"])] = row
    return result


def _append_cache(path: Path, row: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")


def _validate_targets(specs: list[tuple[ProgramSpec, str | None]]) -> tuple[list[tuple[ProgramSpec, str | None]], list[dict[str, Any]]]:
    valid: list[tuple[ProgramSpec, str | None]] = []
    rejected: list[dict[str, Any]] = []
    for spec, original_id in specs:
        policy_ok, policy_reason = validate_query_args(
            {"query": spec.query, "earliest_time": spec.earliest, "latest_time": spec.latest, "row_limit": spec.row_limit},
            question="",
        )
        try:
            score = _score_target(spec)
        except Exception as exc:
            rejected.append({"example_id": spec.example_id, "reason": f"target_score_exception:{type(exc).__name__}"})
            continue
        if not policy_ok or not score.get("production_gate", {}).get("accepted"):
            rejected.append({
                "example_id": spec.example_id,
                "reason": "target_validation_rejected",
                "policy_reason": policy_reason,
                "failure_category": score.get("failure_category"),
            })
            continue
        valid.append((spec, original_id))
    return valid, rejected


def _bind_timechart_target(spec: ProgramSpec) -> tuple[ProgramSpec, dict[str, str]]:
    if not spec.family.startswith("timechart_roundtrip_"):
        return spec, {}
    native_field = f"spv11_octets_{spec.example_id.rsplit('-', 1)[-1]}"
    query = re.sub(r"(?<![A-Za-z0-9_])bytes(?![A-Za-z0-9_])", native_field, spec.query)
    fragments = tuple(
        re.sub(r"(?<![A-Za-z0-9_])bytes(?![A-Za-z0-9_])", native_field, fragment)
        for fragment in spec.required_fragments
    )
    workspace = {
        "workspace_id": f"spv11_timechart_workspace_{spec.example_id.rsplit('-', 1)[-1]}",
        "authority": "SPL_SPECIALIZATION_V1_1_SYNTHETIC_WORKSPACE",
        "semantic_mappings": {"bytes": native_field},
        "allowed_fields": [native_field, *spec.dimensions, spec.measure_alias, "_time"],
        "distractor_fields": [f"spv11_unrelated_octets_{spec.example_id.rsplit('-', 1)[-1]}"],
    }
    return replace(
        spec,
        query=query,
        measure_field=native_field,
        required_commands=tuple(spl_commands(query)),
        required_fragments=fragments,
        allowed_fields=tuple(dict.fromkeys((native_field, *spec.allowed_fields))),
        workspace=workspace,
    ), {"bytes": native_field}


def _build_examples(
    specs: list[tuple[ProgramSpec, str | None]],
    *,
    cache_path: Path,
    teacher_call_limit: int,
    firewall: EvaluationLeakageFirewall,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    batches = [specs[index:index + BATCH_SIZE] for index in range(0, len(specs), BATCH_SIZE)]
    if len(batches) > teacher_call_limit or len(batches) > TEACHER_MAX_CALLS:
        raise ValueError(f"teacher_call_budget_exceeded:{len(batches)}")
    cache = _load_cache(cache_path)
    examples: list[dict[str, Any]] = []
    call_log: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    replacement_tracking: list[dict[str, Any]] = []
    candidate_statuses = Counter()
    for batch_index, batch in enumerate(batches):
        prompt = _teacher_prompt(batch, batch_index)
        expected_prompt_hash = sha256_text(prompt)
        cached = cache.get(batch_index)
        if cached and cached.get("prompt_sha256") == expected_prompt_hash:
            response_text = str(cached.get("response_text", ""))
            call_row = dict(cached)
            call_row["cache_reused"] = True
        else:
            result = call_local_teacher(prompt, seed=SEED + batch_index, temperature=TEACHER_TEMPERATURE)
            response_text = result.response_text
            call_row = {
                "batch_index": batch_index,
                "prompt_sha256": result.prompt_sha256,
                "response_sha256": result.response_sha256,
                "response_text": response_text,
                "seed": result.seed,
                "temperature": TEACHER_TEMPERATURE,
                "duration_ns": result.duration_ns,
                "cache_reused": False,
            }
            _append_cache(cache_path, call_row)
            cache[batch_index] = call_row
        parsed = parse_teacher_paraphrases(response_text)
        call_log.append({key: value for key, value in call_row.items() if key != "response_text"})
        for spec, original_id in batch:
            expected = _expected_contract(spec)
            candidates = parsed.get(spec.example_id, [])
            accepted_question = ""
            accepted_result: dict[str, Any] | None = None
            attempts: list[dict[str, Any]] = []
            for candidate_index, question in enumerate(candidates[:2]):
                result = validate_nl_roundtrip(question, expected)
                candidate_statuses[result["status"]] += 1
                attempts.append({
                    "candidate_index": candidate_index,
                    "natural_language_sha256": sha256_text(question),
                    "status": result["status"],
                    "missing": result.get("missing", []),
                    "invented": result.get("invented", []),
                })
                if result["status"] in ROUNDTRIP_ACCEPTED and not accepted_question:
                    accepted_question = question
                    accepted_result = result
            tracking = {
                "original_example_id": original_id,
                "replacement_id": spec.example_id if accepted_question else "",
                "regeneration_attempt": batch_index + 1,
                "candidate_attempts": attempts,
                "replacement_status": accepted_result["status"] if accepted_result else "REJECTED_NO_ACCEPTED_PARAPHRASE",
            }
            replacement_tracking.append(tracking)
            if not accepted_question or accepted_result is None:
                rejected.append({"example_id": spec.example_id, "reason": "teacher_paraphrase_roundtrip_rejected", "attempts": attempts})
                continue
            realized = replace(spec, question=accepted_question)
            target_realized, semantic_bindings = _bind_timechart_target(realized)
            try:
                item = _make_training_example(target_realized, firewall).to_dict()
            except Exception as exc:
                tracking["replacement_id"] = ""
                tracking["replacement_status"] = "REJECTED_POST_ROUNDTRIP_VALIDATION"
                rejected.append({"example_id": spec.example_id, "reason": f"training_example_rejected:{type(exc).__name__}:{exc}"})
                continue
            item["analyst_contract"] = deepcopy(expected)
            item["source_id"] = item["source_id"].replace("spl_domain_specialization_v1:", "spl_domain_specialization_v1_1:")
            item["source_family"] = realized.family
            item["workspace_family"] = workspace_family(item)
            if semantic_bindings:
                item["semantic_roles"] = sorted(set([*item.get("semantic_roles", []), *semantic_bindings]))
            item["provenance"] = {
                **item.get("provenance", {}),
                "generator": "build_spl_domain_specialization_v1_1.py",
                "generator_version": BUILD_REVISION,
                "generator_seed": SEED,
                "original_example_id": original_id,
                "teacher_model": TEACHER_MODEL,
                "teacher_digest": TEACHER_DIGEST,
                "teacher_prompt_sha256": expected_prompt_hash,
                "teacher_batch_index": batch_index,
                "teacher_seed": SEED + batch_index,
                "teacher_truth_role": "LANGUAGE_ONLY_NOT_SPL_OR_SEMANTIC_TRUTH",
            }
            item["generation_method"] = "PINNED_LOCAL_TEACHER_PARAPHRASE_OF_TYPED_TRUTH"
            item["roundtrip_status"] = accepted_result["status"]
            item["roundtrip_contract_fingerprint"] = accepted_result["recovered_fingerprint"]
            item["roundtrip_validator_version"] = accepted_result["validator_version"]
            item["local_validation_status"] = "LOCAL_STRUCTURAL_VALIDATED"
            item["natural_language_style"] = STYLE_SEQUENCE[(batch_index * BATCH_SIZE + len(examples)) % len(STYLE_SEQUENCE)]
            item["paraphrase_group_id"] = f"spv11:{realized.family}:{structural_spl_signature(realized.query)[:16]}"
            item["writer_input"] = build_writer_input(item)
            for semantic_role, selected_field in semantic_bindings.items():
                item["writer_input"]["bindings"][semantic_role] = {
                    "semantic_role": semantic_role,
                    "selected_field": selected_field,
                    "binding_status": "AUTHORITATIVE_WORKSPACE_BINDING",
                }
            attach_hardened_fingerprints(item)
            errors = validate_training_example(item) + production_shaped_errors(item)
            if errors:
                tracking["replacement_id"] = ""
                tracking["replacement_status"] = "REJECTED_POST_ROUNDTRIP_VALIDATION"
                rejected.append({"example_id": spec.example_id, "reason": "hardened_example_invalid", "errors": errors})
                continue
            examples.append(item)
    teacher_report = {
        "endpoint": TEACHER_ENDPOINT,
        "model": TEACHER_MODEL,
        "digest": TEACHER_DIGEST,
        "think": TEACHER_THINK,
        "num_ctx": TEACHER_NUM_CTX,
        "temperature": TEACHER_TEMPERATURE,
        "seed_policy": "SEED_PLUS_BATCH_INDEX",
        "calls": len(batches),
        "exploratory_calls_not_admitted": EXPLORATORY_TEACHER_CALLS,
        "total_local_endpoint_calls": len(batches) + EXPLORATORY_TEACHER_CALLS,
        "cached_calls_reused": sum(bool(row.get("cache_reused")) for row in call_log),
        "cloud_calls": 0,
        "candidate_statuses": dict(sorted(candidate_statuses.items())),
        "accepted_examples": len(examples),
        "rejected_examples": len(rejected),
        "call_log": call_log,
    }
    return examples, teacher_report, rejected, replacement_tracking


def _dedupe(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    seen_pair: set[str] = set()
    retained: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for item in rows:
        key = sha256_json({
            "objective": item.get("objective"),
            "nl": normalize_nl(item.get("natural_language", "")),
            "spl": normalize_spl(item.get("target_spl", "")),
        })
        if key in seen_pair:
            rejected.append({"example_id": item.get("example_id"), "reason": "duplicate_objective_nl_spl"})
            continue
        seen_pair.add(key)
        retained.append(item)
    return retained, rejected


def _breakdown(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    return dict(sorted(Counter(str(item.get(key, "")) for item in rows).items()))


def _advanced_coverage(rows: list[dict[str, Any]]) -> dict[str, int]:
    aliases = {
        "eval/case": ("eval_case",),
        "nested case": ("nested_case",),
        "eventstats ratio": ("eventstats_ratio",),
        "timechart": ("timechart",),
        "macro": ("macro_invocation", "macro_ratio"),
        "macro ratio": ("macro_ratio",),
        "multi-stage aggregation": ("multi_stage_aggregation",),
        "tstats": ("tstats",),
        "rex": ("rex",),
        "spath": ("spath",),
        "lookup": ("lookup",),
        "streamstats": ("streamstats",),
        "multivalue": ("multivalue",),
    }
    families = Counter(str(item.get("source_family", "")) for item in rows)
    return {
        label: sum(count for family, count in families.items() if any(token in family for token in tokens))
        for label, tokens in aliases.items()
    }


def _by_breakdowns(rows: list[dict[str, Any]]) -> dict[str, Any]:
    report: dict[str, Any] = {}
    for dimension in ("objective", "complexity", "source_type", "quality_class"):
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            grouped[str(row.get(dimension, ""))].append(row)
        report[dimension] = {
            key: diversity_report(values)
            for key, values in sorted(grouped.items())
        }
    return report


def _family_statistics(rows: list[dict[str, Any]], fingerprint_key: str) -> dict[str, Any]:
    counts = Counter(
        str(item.get("dedupe_fingerprint", {}).get(fingerprint_key, ""))
        for item in rows
    )
    counts.pop("", None)
    total = sum(counts.values())
    family_count = len(counts)
    entropy_bits = 0.0
    if total:
        for count in counts.values():
            probability = count / total
            entropy_bits -= probability * math.log2(probability)
    max_entropy = math.log2(family_count) if family_count > 1 else 0.0
    largest = max(counts.values(), default=0)
    return {
        "family_count": family_count,
        "unique_percent": round(100 * family_count / total, 4) if total else 0.0,
        "entropy_bits": round(entropy_bits, 6),
        "normalized_entropy": round(entropy_bits / max_entropy, 6) if max_entropy else 0.0,
        "largest_family_size": largest,
        "largest_family_share_percent": round(100 * largest / total, 4) if total else 0.0,
    }


def _git_head() -> str:
    return subprocess.run(
        ["git", "-c", f"safe.directory={ROOT}", "-C", str(ROOT), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


def build(out_dir: Path, artifact_dir: Path, *, cache_path: Path, teacher_call_limit: int) -> dict[str, Any]:
    out_dir = assert_public_path(out_dir)
    artifact_dir = assert_public_path(artifact_dir)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise FileExistsError(f"immutable_revision_exists:{out_dir}")
    if artifact_dir.exists() and any(artifact_dir.iterdir()):
        raise FileExistsError(f"immutable_revision_exists:{artifact_dir}")
    baseline = verify_v1_baseline()
    teacher_connectivity = verify_teacher_digest()
    original_rows = _read_jsonl(V1_DIR / "pilot_supervised.jsonl")
    original_roundtrip, original_failures = audit_original_roundtrip(original_rows)
    original_metric_rows = deepcopy(original_rows)
    for row in original_metric_rows:
        attach_hardened_fingerprints(row)
    before_diversity = diversity_report(original_metric_rows)

    firewall = EvaluationLeakageFirewall.from_public_evaluations(EVALUATION_PATHS)
    candidate_specs = [*_base_specs(), *_expansion_specs(), *_timechart_roundtrip_specs()]
    target_valid, target_rejected = _validate_targets(candidate_specs)
    examples, teacher_report, generation_rejected, replacement_tracking = _build_examples(
        target_valid,
        cache_path=cache_path,
        teacher_call_limit=teacher_call_limit,
        firewall=firewall,
    )
    examples, duplicate_rejected = _dedupe(examples)
    retained: list[dict[str, Any]] = []
    final_roundtrip_counts = Counter()
    final_roundtrip_failures: list[dict[str, Any]] = []
    for item in examples:
        result = validate_nl_roundtrip(item["natural_language"], item["analyst_contract"])
        final_roundtrip_counts[result["status"]] += 1
        if result["status"] not in ROUNDTRIP_ACCEPTED:
            final_roundtrip_failures.append({"example_id": item["example_id"], "result": result})
            continue
        retained.append(item)
    examples = retained
    if final_roundtrip_failures:
        generation_rejected.extend(final_roundtrip_failures)
    production_count = sum(is_production_shaped(item) for item in examples)
    production_pct = round(100 * production_count / len(examples), 4) if examples else 0.0
    objectives = Counter(item["objective"] for item in examples)
    if production_pct < 50:
        raise RuntimeError(f"production_shaped_below_target:{production_pct}")
    if objectives and objectives["PLAN_TO_SPL"] != max(objectives.values()):
        raise RuntimeError(f"plan_to_spl_not_dominant:{dict(objectives)}")

    train, dev, split_report = grouped_train_dev_split(examples, seed=SEED)
    after_diversity = diversity_report(examples)
    dedupe = deduplication_report(examples)
    parser_report = splunk_parser_validation(examples, sample_size=250)
    public_records, public_ingestion = ingest_security_content(root=PUBLIC_SOURCE_ROOT, limit=PUBLIC_RECORD_LIMIT)
    v1_language = _read_jsonl(V1_DIR / "spl_language_modeling_v1.jsonl")
    language_records = [*v1_language, *public_records]
    workspaces: list[dict[str, Any]] = []
    known_workspace_ids = {
        str(item.get("workspace_id", item.get("id", "")))
        for item in workspaces
    }
    for item in examples:
        workspace = item.get("workspace_context", {})
        if not isinstance(workspace, dict) or not workspace:
            continue
        workspace_id = str(workspace.get("workspace_id", workspace.get("id", "")))
        if workspace_id and workspace_id not in known_workspace_ids:
            workspaces.append(deepcopy(workspace))
            known_workspace_ids.add(workspace_id)
    workspaces.sort(key=lambda item: str(item.get("workspace_id", item.get("id", ""))))

    attempted_objectives = Counter(spec.objective for spec, _ in candidate_specs)
    objective_outcomes = {
        objective: {
            "attempted": attempted_objectives[objective],
            "accepted": objectives[objective],
            "quarantined": attempted_objectives[objective] - objectives[objective],
        }
        for objective in sorted(attempted_objectives)
    }
    replacement_outcomes = Counter(item["replacement_status"] for item in replacement_tracking)
    candidate_comparison_outcomes = Counter(teacher_report["candidate_statuses"])
    roundtrip_report = {
        "validator_version": teacher_report.get("roundtrip_validator_version", "production_requirement_roundtrip_v1_1"),
        "admission_policy": "NO_TEACHER_NL_WITHOUT_DETERMINISTIC_PRODUCTION_EXTRACTOR_ROUNDTRIP",
        "original": original_roundtrip,
        "original_quarantined": len(original_failures),
        "regeneration_candidates": len(candidate_specs),
        "target_validation_rejected": len(target_rejected),
        "teacher_generation_rejected": len(generation_rejected),
        "dedupe_rejected": len(duplicate_rejected),
        "objective_outcomes": objective_outcomes,
        "candidate_comparison_outcomes": dict(sorted(candidate_comparison_outcomes.items())),
        "replacement_outcomes": dict(sorted(replacement_outcomes.items())),
        "retained_semantic_loss_count": 0,
        "retained_semantic_invention_count": 0,
        "final": {
            "tested": len(examples),
            "statuses": dict(sorted(final_roundtrip_counts.items())),
            "accepted": len(examples),
            "rate_percent": 100.0 if examples else 0.0,
            "failures": len(final_roundtrip_failures),
        },
        "replacement_tracking": replacement_tracking,
    }
    target_distribution_percent = {
        "ADVANCED_SPL_COMPOSITION": 12.5,
        "DIRECT_NL_TO_SPL": 10.0,
        "PLAN_TO_SPL": 45.0,
        "SPL_REPAIR": 20.0,
        "WORKSPACE_GROUNDED_SPL": 12.5,
    }
    normalized_exposure_percent = {
        objective: round(100 * count / len(examples), 4)
        for objective, count in sorted(objectives.items())
    }
    sampling_multipliers = {
        objective: round(target_distribution_percent[objective] / normalized_exposure_percent[objective], 4)
        for objective in sorted(objectives)
    }
    objective_report = {
        "supervised": dict(sorted(objectives.items())),
        "raw_exposure_counts": dict(sorted(objectives.items())),
        "normalized_exposure_percent": normalized_exposure_percent,
        "recommended_sampling_weighting": {
            "method": "TARGET_SHARE_DIVIDED_BY_OBSERVED_SHARE",
            "target_distribution_percent": target_distribution_percent,
            "multipliers": sampling_multipliers,
            "rationale": "Keep PLAN_TO_SPL dominant while raising scarce direct, repair, workspace, and advanced exposure without duplicating records.",
        },
        "language_modeling": len(language_records),
        "difficulty": _breakdown(examples, "complexity"),
        "production_shaped_criterion": "machine_valid_writer_input_v1_1",
        "production_writer_input_keys": [
            "analyst_goal", "analyst_requirement_contract", "analytical_plan", "bindings",
            "environment_scope", "repair_context", "required_outputs", "retrieved_context", "workspace_evidence",
        ],
        "production_shaped_example_count": production_count,
        "production_shaped_example_percent": production_pct,
        "plan_to_spl_dominant": objectives["PLAN_TO_SPL"] == max(objectives.values(), default=0),
    }
    nl_quality = {
        "source": "PINNED_LOCAL_ORNITH_LANGUAGE_ONLY",
        "admission_policy": "DETERMINISTIC_PRODUCTION_EXTRACTOR_ROUNDTRIP_REQUIRED",
        "styles": _breakdown(examples, "natural_language_style"),
        "teacher_calls": teacher_report["calls"],
        "paraphrase_candidates": sum(teacher_report["candidate_statuses"].values()),
        "candidate_comparison_outcomes": dict(sorted(candidate_comparison_outcomes.items())),
        "regeneration_specs": len(candidate_specs),
        "accepted": len(examples),
        "rejected": len(candidate_specs) - len(examples),
        "spec_acceptance_percent": round(100 * len(examples) / len(candidate_specs), 4),
        "spec_rejection_percent": round(100 * (len(candidate_specs) - len(examples)) / len(candidate_specs), 4),
        "retained_roundtrip_acceptance_percent": 100.0 if examples else 0.0,
        "manual_semantic_repairs": 0,
    }
    command_tree_stats = _family_statistics(examples, "normalized_command_tree_signature")
    semantic_plan_stats = _family_statistics(examples, "hardened_semantic_plan_signature")
    legacy_template_stats = _family_statistics(examples, "structural_spl_signature")
    template_collapse_count = max(0, legacy_template_stats["family_count"] - command_tree_stats["family_count"])
    structural_report = {
        "before": before_diversity,
        "after": after_diversity,
        "quality_metrics": {
            "example_count": len(examples),
            "exact_spl_unique_percent": round(100 * after_diversity["exact_spl_count"] / len(examples), 4),
            "full_normalized_spl_unique_percent": round(100 * after_diversity["normalized_spl_count"] / len(examples), 4),
            "command_tree": command_tree_stats,
            "semantic_plan": semantic_plan_stats,
            "legacy_identifier_sensitive_template": legacy_template_stats,
            "template_renaming_collapse_count": template_collapse_count,
            "template_renaming_collision_rate_percent": round(100 * template_collapse_count / legacy_template_stats["family_count"], 4) if legacy_template_stats["family_count"] else 0.0,
        },
        "breakdowns": _by_breakdowns(examples),
        "advanced_coverage": _advanced_coverage(examples),
        "targets": {"structural_spl_signatures": 300, "semantic_plan_signatures": 175},
        "targets_met": {
            "structural_spl_signatures": after_diversity["structural_spl_signature_count"] >= 300,
            "semantic_plan_signatures": after_diversity["semantic_plan_signature_count"] >= 175,
        },
        "template_renaming_excluded": True,
    }
    accepted_public_hashes = sorted(
        {
            (record["provenance"]["source_file"], record["provenance"]["source_file_sha256"])
            for record in public_records
        }
    )
    public_ingestion["license_clean_ingestion_count"] = len(public_records)
    public_ingestion["preserved_attribution_count"] = sum(bool(record.get("provenance")) for record in public_records)
    public_ingestion["accepted_source_file_hashes"] = [
        {"source_file": source_file, "sha256": source_hash}
        for source_file, source_hash in accepted_public_hashes
    ]
    public_ingestion["source_file_count"] = len(accepted_public_hashes)
    public_ingestion["source_file_sha256_aggregate"] = sha256_json(public_ingestion["accepted_source_file_hashes"])
    public_manifest = {
        "schema_version": 1,
        "default_training_allowed": False,
        "sources": [{
            "name": "splunk_security_content",
            "repository": PUBLIC_SOURCE_REPOSITORY,
            "revision": PUBLIC_SOURCE_REVISION,
            "license": PUBLIC_SOURCE_LICENSE,
            "license_sha256": PUBLIC_SOURCE_LICENSE_SHA256,
            "checkout_path": str(PUBLIC_SOURCE_ROOT),
            "training_allowed": True,
            "allowed_objective": "SPL_LANGUAGE_MODELING",
            "paired_nl_allowed": False,
        }],
    }
    leakage_report = {
        "status": "PASS" if all(item.get("leakage_status", {}).get("status") == "PASS" for item in examples) else "FAIL",
        "examples_scanned": len(examples),
        "examples_rejected": len(generation_rejected),
        "benchmark_findings": sum(bool(item.get("leakage_status", {}).get("findings")) for item in examples),
        "protected_path_guard": "ENFORCED",
        "work_machine_files_ingested": 0,
        "corporate_files_ingested": 0,
        "customer_files_ingested": 0,
        "unrelated_local_files_ingested": 0,
        "cloud_inference_calls": 0,
    }
    holdout = {
        "status": "READY_TO_BUILD_FRESH_HOLDOUT" if examples and split_report["status"] == "PASS" else "NOT_READY_FOR_HOLDOUT",
        "holdout_cases_created": 0,
        "requirements": [
            "independently authored NL and SPL",
            "different naming and structural templates",
            "realistic independent workspace configurations",
            "real Splunk parser validation when credentials become explicitly available",
            "license-clean real-world cases",
        ],
        "remaining_limitation": "real Splunk parser unavailable on the configured project host",
    }
    diversity_met = all(structural_report["targets_met"].values())
    training = {
        "dapt_readiness": "LIMITED" if len(language_records) >= 100 else "NOT_READY",
        "sft_readiness": "PILOT_READY" if examples and split_report["status"] == "PASS" else "NOT_READY",
        "recommended_sequence": "SFT_FIRST" if examples else "MORE_DATA_BEFORE_STRATEGY",
        "training_performed": False,
        "weights_changed": False,
        "lora_qlora_peft_used": False,
        "limitations": [
            "real Splunk parser evidence unavailable",
            *([] if diversity_met else ["preferred structural diversity targets not fully met"]),
            "public real-world SPL remains language-modeling-only and is not paired NL-to-SPL truth",
        ],
    }

    paths = {
        "supervised": out_dir / "hardened_supervised.jsonl",
        "train": out_dir / "hardened_train.jsonl",
        "dev": out_dir / "hardened_dev.jsonl",
        "language": out_dir / "hardened_language_modeling.jsonl",
        "workspace": out_dir / "hardened_workspace.jsonl",
        "objective": out_dir / "objective_distribution.json",
        "roundtrip": out_dir / "roundtrip_validation.json",
        "quarantine": out_dir / "roundtrip_quarantine.jsonl",
        "nl_quality": out_dir / "natural_language_quality.json",
        "structural": out_dir / "structural_diversity.json",
        "parser": out_dir / "splunk_parser_validation.json",
        "public_manifest": out_dir / "public_source_manifest.json",
        "public_report": out_dir / "public_source_ingestion_report.json",
        "dedupe": out_dir / "deduplication_report.json",
        "split": out_dir / "split_integrity_report.json",
        "leakage": out_dir / "leakage_firewall.json",
        "holdout": out_dir / "holdout_readiness.json",
        "training": out_dir / "training_readiness.json",
        "teacher": out_dir / "teacher_inference_report.json",
        "generation_rejections": out_dir / "generation_rejections.jsonl",
    }
    _write_jsonl(paths["supervised"], examples)
    _write_jsonl(paths["train"], train)
    _write_jsonl(paths["dev"], dev)
    _write_jsonl(paths["language"], language_records)
    _write_jsonl(paths["workspace"], workspaces)
    _write_json(paths["objective"], objective_report)
    _write_json(paths["roundtrip"], roundtrip_report)
    _write_jsonl(paths["quarantine"], original_failures)
    _write_json(paths["nl_quality"], nl_quality)
    _write_json(paths["structural"], structural_report)
    _write_json(paths["parser"], parser_report)
    _write_json(paths["public_manifest"], public_manifest)
    _write_json(paths["public_report"], public_ingestion)
    _write_json(paths["dedupe"], dedupe)
    _write_json(paths["split"], split_report)
    _write_json(paths["leakage"], leakage_report)
    _write_json(paths["holdout"], holdout)
    _write_json(paths["training"], training)
    _write_json(paths["teacher"], teacher_report)
    _write_jsonl(paths["generation_rejections"], [*target_rejected, *generation_rejected, *duplicate_rejected])

    generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    artifacts = {path.name: _artifact(path) for path in paths.values()}
    manifest = {
        "schema_version": 1,
        "experiment": "SPL_DOMAIN_SPECIALIZATION_CORPUS_V1_1",
        "generated_at": generated_at,
        "git_head": _git_head(),
        "v1_baseline": baseline,
        "generator": {
            "path": "scripts/build_spl_domain_specialization_v1_1.py",
            "sha256": sha256_bytes(Path(__file__).read_bytes()),
            "hardening_module_path": "scripts/spl_specialization_hardening.py",
            "hardening_module_sha256": sha256_bytes((SCRIPT_DIR / "spl_specialization_hardening.py").read_bytes()),
            "version": BUILD_REVISION,
            "seed": SEED,
            "input_spec_count": len(candidate_specs),
            "valid_target_count": len(target_valid),
        },
        "teacher": {
            "connectivity": teacher_connectivity,
            "endpoint": TEACHER_ENDPOINT,
            "model": TEACHER_MODEL,
            "digest": TEACHER_DIGEST,
            "think": False,
            "num_ctx": TEACHER_NUM_CTX,
            "temperature": TEACHER_TEMPERATURE,
            "seed_policy": "SEED_PLUS_BATCH_INDEX",
            "prompt_hashes": [row["prompt_sha256"] for row in teacher_report["call_log"]],
            "corpus_generation_call_count": teacher_report["calls"],
            "exploratory_calls_not_admitted": teacher_report["exploratory_calls_not_admitted"],
            "total_local_endpoint_calls": teacher_report["total_local_endpoint_calls"],
            "cloud_calls": 0,
        },
        "requirement_extractor": {
            "entry_point": "analyst_requirements.build_analyst_requirement_contract",
            "validator_version": "production_requirement_roundtrip_v1_1",
            "source_sha256": sha256_bytes((SCRIPT_DIR / "analyst_requirements.py").read_bytes()),
        },
        "parser": {
            "local_structural_version": "live_scoring_revision_2_production_gate",
            "splunk_parse_only_version": "spl_candidate_validation_1.0",
            "availability": parser_report["availability"],
        },
        "metrics": {
            "structural": STRUCTURAL_METRIC_VERSION,
            "split": SPLIT_ALGORITHM_VERSION,
        },
        "public_source": public_manifest["sources"][0],
        "counts": {
            "supervised": len(examples),
            "train": len(train),
            "dev": len(dev),
            "language_modeling": len(language_records),
            "workspaces": len(workspaces),
            "gold_public_validated_language_records": len(public_records),
        },
        "objective_distribution": objective_report,
        "quality_classes": _breakdown(examples, "quality_class"),
        "roundtrip": roundtrip_report["final"],
        "production_shaped": {"count": production_count, "percent": production_pct},
        "structural_diversity": structural_report,
        "split_integrity": split_report,
        "leakage": leakage_report,
        "training_readiness": training,
        "holdout_readiness": holdout,
        "production_assignment_changed": False,
        "production_prompt_changed": False,
        "model_weights_changed": False,
        "final_holdout_created": False,
        "frozen_writer_reference": {
            "model": "Ornith 1.5 35B-A3B",
            "production_acceptance": "40/48",
            "tier_1": "15/16",
            "tier_2": "14/16",
            "tier_3": "11/16",
        },
        "artifacts": artifacts,
    }
    manifest["content_fingerprint_sha256"] = sha256_json({
        "artifacts": artifacts,
        "seed": SEED,
        "generator_sha256": manifest["generator"]["sha256"],
        "hardening_module_sha256": manifest["generator"]["hardening_module_sha256"],
    })
    manifest_path = artifact_dir / "spl_domain_specialization_v1_1_manifest.json"
    _write_json(manifest_path, manifest)
    manifest["manifest"] = _artifact(manifest_path)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACTS)
    parser.add_argument("--teacher-cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--teacher-call-limit", type=int, default=TEACHER_MAX_CALLS)
    parser.add_argument("--verify-v1-only", action="store_true")
    parser.add_argument("--audit-original-only", action="store_true")
    args = parser.parse_args()
    if args.verify_v1_only:
        print(json.dumps(verify_v1_baseline(), indent=2, sort_keys=True))
        return 0
    if args.audit_original_only:
        summary, _ = audit_original_roundtrip(_read_jsonl(V1_DIR / "pilot_supervised.jsonl"))
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    manifest = build(
        args.out_dir,
        args.artifact_dir,
        cache_path=args.teacher_cache,
        teacher_call_limit=args.teacher_call_limit,
    )
    print(json.dumps({
        "supervised": manifest["counts"]["supervised"],
        "train": manifest["counts"]["train"],
        "dev": manifest["counts"]["dev"],
        "manifest": manifest["manifest"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
