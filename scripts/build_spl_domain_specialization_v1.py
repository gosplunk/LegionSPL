#!/usr/bin/env python3
"""Build the public, deterministic SPL Domain Specialization Corpus V1 pilot."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import random
import re
import sys
from typing import Any, Iterable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from query_policy import validate_query_args
from run_writer_bakeoff_v1 import score_response
from spl_specialization_schema import (
    EvaluationLeakageFirewall,
    SUPERVISED_OBJECTIVES,
    TrainingExampleV1,
    assert_public_path,
    canonical_json,
    dedupe_fingerprint,
    normalize_nl,
    normalize_spl,
    sha256_bytes,
    sha256_json,
    spl_commands,
    spl_functions,
    structural_spl_signature,
    training_example_json_schema,
    validate_training_example,
)


ROOT = SCRIPT_DIR.parent
DEFAULT_OUT = ROOT / "benchmarks/spl_domain_specialization_v1"
DEFAULT_ARTIFACTS = ROOT / "artifacts/benchmark/spl_domain_specialization_v1"
SEED = 170219
BUILD_TIMESTAMP = "2026-09-03T00:00:00Z"
SOURCE_RETRIEVAL_DATE = "2026-09-03"
TARGET_COUNTS = {"CORE": 400, "WORKSPACE": 500, "ADVANCED": 700, "REPAIR": 400}
FOUNDATION = "ORNITH_1_5_35B_A3B"
INFERENCE_MODEL = "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M"
INFERENCE_DIGEST = "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e"
EVALUATION_PATHS = (
    ROOT / "benchmarks/writer_bakeoff_v1_corpus.json",
    ROOT / "benchmarks/public_adversarial_spl_challenge_v1.json",
    ROOT / "benchmarks/gold_spl_oracles.json",
)
EVALUATION_ISOLATION_PATHS = (
    "benchmarks/writer_bakeoff_v1_corpus.json",
    "artifacts/benchmark/writer_bakeoff_v1",
    "artifacts/benchmark/writer_bakeoff_ornith_v1",
    "artifacts/benchmark/writer_bakeoff_starcoder2_v1",
    "artifacts/benchmark/spl_writer_intelligence_v1",
    "benchmarks/public_adversarial_spl_challenge_v1.json",
    "benchmarks/gold_spl_oracles.json",
    "benchmarks/public_adversarial_spl_challenge_live_baseline_v1.json",
    "artifacts/benchmark/public_adversarial_spl_challenge/stability_v1_manifest.json",
)
ADVANCED_FAMILIES = (
    "eval_arithmetic", "eval_case", "nested_case", "coalesce", "post_aggregation_where",
    "rex", "spath", "lookup", "eventstats", "streamstats", "timechart", "bin_stats",
    "multivalue", "relative_baseline", "multi_stage_aggregation", "tstats", "macro_invocation",
    "ratio", "percentage", "eventstats_ratio", "macro_ratio",
)
MUTATION_FAMILIES = (
    "wrong_aggregation_function", "latest_to_max", "earliest_to_min", "count_to_dc",
    "values_to_list", "wrong_measure_field", "missing_by_dimension", "extra_by_dimension",
    "wrong_index", "wrong_sourcetype", "wrong_alias", "missing_alias", "malformed_pipe",
    "malformed_rex", "incorrect_lookup", "stats_eventstats_confusion", "invalid_ratio_denominator",
    "incorrect_time_bin", "wrong_macro", "incorrect_command_ordering",
)


@dataclass(frozen=True)
class ProgramSpec:
    example_id: str
    difficulty: str
    objective: str
    family: str
    question: str
    index: str
    sourcetype: str
    query: str
    measure_function: str
    measure_field: str
    measure_alias: str
    dimensions: tuple[str, ...]
    outputs: tuple[str, ...]
    required_commands: tuple[str, ...]
    required_fragments: tuple[str, ...]
    predicates: tuple[dict[str, Any], ...]
    earliest: str = "-30d"
    latest: str = "now"
    row_limit: int = 200
    workspace: dict[str, Any] | None = None
    allowed_fields: tuple[str, ...] = ()
    allowed_macros: tuple[str, ...] = ()
    allowed_lookups: tuple[str, ...] = ()
    allowed_data_models: tuple[str, ...] = ()
    ratios: tuple[dict[str, Any], ...] = ()
    time_bin: dict[str, Any] | None = None
    mutation: dict[str, Any] | None = None


def _scope(i: int, family: str) -> tuple[str, str]:
    safe_family = family.replace("_", "")[:12]
    return f"spv1_idx_{safe_family}_{i:04d}", f"spv1:{safe_family}:{i:04d}"


def _target_response(spec: ProgramSpec) -> dict[str, Any]:
    return {
        "selected_tool": "splunk_run_query",
        "tool_args": {
            "query": spec.query,
            "earliest_time": spec.earliest,
            "latest_time": spec.latest,
            "row_limit": spec.row_limit,
        },
        "confidence": 1.0,
        "reason": "",
        "caveats": [],
    }


def _build_case(spec: ProgramSpec) -> dict[str, Any]:
    measure = {"function": spec.measure_function, "name": spec.measure_alias}
    if spec.measure_field:
        measure["field"] = spec.measure_field
    plan = {
        "version": "1.0",
        "required_commands": list(spec.required_commands),
        "datasets": [{"index": spec.index, "sourcetype": spec.sourcetype, "platform": "synthetic", "filters": []}],
        "normalizations": [],
        "analysis": {
            "dimensions": list(spec.dimensions),
            "measures": [measure],
            "pre_aggregation_predicates": list(spec.predicates),
            "post_aggregation_predicates": [],
            "time_bin": spec.time_bin,
            "ratios": list(spec.ratios),
            "intersections": [],
            "ranking": [],
            "output_fields": list(spec.outputs),
            "unresolved_requirements": [],
        },
        "execution": {
            "earliest": spec.earliest,
            "latest": spec.latest,
            "row_limit": spec.row_limit,
            "materialization": "bounded",
        },
    }
    contract_measure = {"function": spec.measure_function, "name": spec.measure_alias, "required": True, "source": "typed_generator"}
    if spec.measure_field:
        contract_measure["field"] = spec.measure_field
    contract = {
        "version": "1.0",
        "domain_hints": [spec.sourcetype],
        "required_literals": [],
        "predicates": [
            {
                "semantic_role": item["field"],
                "operator": item["operator"],
                "value": item["value"],
                "source": "typed_generator",
                "required": True,
            }
            for item in spec.predicates
        ],
        "measures": [contract_measure],
        "dimensions": list(spec.dimensions),
        "dimensions_exact": True,
        "ranking": {},
        "thresholds": [],
        "time": {
            "earliest": spec.earliest,
            "latest": spec.latest,
            "source": "typed_generator",
            "time_bin": str((spec.time_bin or {}).get("span", "")),
        },
        "dataset_locks": {"indexes": [spec.index], "sourcetypes": [spec.sourcetype]},
        "required_outputs": list(spec.outputs),
    }
    fields = sorted(
        {
            *spec.allowed_fields,
            *spec.dimensions,
            *spec.outputs,
            *(item["field"] for item in spec.predicates),
            *([spec.measure_field] if spec.measure_field else []),
        }
        - {"", "_time", "_raw"}
    )
    field_strategy = {
        "status": "VERIFIED_FIXTURE_BINDINGS",
        "roles": {
            item: {
                "selected_field": item,
                "trusted_fields": [item],
                "candidate_fields": [item],
                "evidence_source": "SPL_SPECIALIZATION_V1_SYNTHETIC",
            }
            for item in fields
        },
    }
    return {
        "id": spec.example_id,
        "tier": {"CORE": 1, "WORKSPACE": 2, "ADVANCED": 3}[spec.difficulty],
        "question": spec.question,
        "approved_plan": plan,
        "analyst_requirement_contract": contract,
        "field_strategy_output": field_strategy,
        "required_outputs": list(spec.outputs),
        "evidence": {"mode": "SYNTHETIC_TRAINING_AUTHORITY", "text": ""},
        "oracle": {
            "required_commands": list(spec.required_commands),
            "required_fragments": list(spec.required_fragments),
            "forbidden_fragments": [],
            "required_scope": {"indexes": [spec.index], "sourcetypes": [spec.sourcetype]},
            "required_measure": {
                "function": spec.measure_function,
                "field": spec.measure_field,
                "alias": spec.measure_alias,
            },
            "required_dimensions": list(spec.dimensions),
            "required_predicates": list(spec.predicates),
            "required_time": {"earliest": spec.earliest, "latest": spec.latest},
            "required_outputs": list(spec.outputs),
            "allowed_objects": {
                "indexes": [spec.index],
                "sourcetypes": [spec.sourcetype],
                "fields": fields,
                "macros": list(spec.allowed_macros),
                "lookups": list(spec.allowed_lookups),
                "data_models": list(spec.allowed_data_models),
            },
            "advanced_category": spec.family if spec.difficulty == "ADVANCED" else "",
        },
    }


def _score_target(spec: ProgramSpec, response: dict[str, Any] | None = None) -> dict[str, Any]:
    case = _build_case(spec)
    result = score_response({"case": case, "packet_hashes": {}}, response or _target_response(spec))
    return result


def _core_spec(i: int) -> ProgramSpec:
    functions = ("count", "dc", "sum", "avg", "min", "max", "earliest", "latest", "values", "list")
    function = functions[i % len(functions)]
    index, sourcetype = _scope(i, "core")
    field = "" if function == "count" else ("spv1_event_time" if function in {"earliest", "latest"} else f"spv1_metric_{i:04d}")
    alias = f"spv1_{function}_result_{i:04d}"
    dim1 = f"spv1_group_{i % 37:02d}"
    dim2 = f"spv1_zone_{i % 19:02d}"
    dimensions = (dim1, dim2) if i % 5 == 0 else (dim1,)
    predicate_field = f"spv1_status_{i % 23:02d}"
    predicates: tuple[dict[str, Any], ...] = ()
    base = f"search index={index} sourcetype={sourcetype}"
    if i % 4 == 1:
        base += f" {predicate_field}=enabled_{i % 7}"
        predicates = ({"field": predicate_field, "operator": "eq", "value": f"enabled_{i % 7}"},)
    aggregate = f"{function}({field})" if field else "count"
    query = f"{base} | stats {aggregate} as {alias} by {' '.join(dimensions)}"
    required_commands = ["search", "stats"]
    required_fragments: list[str] = []
    if i % 4 == 2:
        threshold = 10 + i % 31
        query += f" | where {alias} > {threshold}"
        required_commands.append("where")
        required_fragments.append(f"where {alias} > {threshold}")
    elif i % 4 == 3:
        limit = 5 + i % 11
        query += f" | sort - {alias} | head {limit}"
        required_commands.extend(["sort", "head"])
        required_fragments.append(f"head {limit}")
    query += f" | table {' '.join((*dimensions, alias))}"
    required_commands.append("table")
    field_phrase = "events" if not field else field
    question = (
        f"Within the supplied tenant scope, compute {function} of {field_phrase} grouped by "
        f"{' and '.join(dimensions)} and return {' '.join((*dimensions, alias))}."
    )
    objective = "DIRECT_NL_TO_SPL" if i < 80 else "PLAN_TO_SPL"
    return ProgramSpec(
        f"spv1-core-{i:04d}", "CORE", objective, f"core_{function}_{i % 20}", question,
        index, sourcetype, query, function, field, alias, dimensions, (*dimensions, alias),
        tuple(required_commands), tuple(required_fragments), predicates,
        allowed_fields=(predicate_field,),
    )


def _workspace_records() -> list[dict[str, Any]]:
    organizations = ("aurora", "bramble", "cobalt", "delta", "ember", "fjord", "grove", "harbor", "ion", "juniper")
    records: list[dict[str, Any]] = []
    for i in range(100):
        org = organizations[i % len(organizations)]
        prefix = f"spv1_{org}_{i:03d}"
        records.append(
            {
                "workspace_id": prefix,
                "indexes": [f"{prefix}_identity", f"{prefix}_network", f"{prefix}_endpoint"],
                "sourcetypes": [f"spv1:{org}:identity:{i:03d}", f"spv1:{org}:flow:{i:03d}", f"spv1:{org}:process:{i:03d}"],
                "semantic_mappings": {
                    "user": f"{prefix}_principal",
                    "src_ip": f"{prefix}_origin_addr",
                    "dest_ip": f"{prefix}_remote_addr",
                    "bytes_out": f"{prefix}_sent_octets",
                    "process_name": f"{prefix}_image_name",
                    "host": f"{prefix}_node",
                },
                "macros": [f"{prefix}_approved_scope", f"{prefix}_legacy_scope"],
                "lookups": [f"{prefix}_asset_inventory", f"{prefix}_retired_inventory"],
                "data_models": [f"{prefix}.Network_Events", f"{prefix}.Legacy_Network"],
                "distractors": {
                    "user_fields": [f"{prefix}_display_name", f"{prefix}_owner_text"],
                    "ip_fields": [f"{prefix}_relay_addr", f"{prefix}_nat_addr"],
                    "indexes": [f"{prefix}_archive", f"{prefix}_sandbox"],
                },
                "authority": "SPL_SPECIALIZATION_V1_SYNTHETIC_WORKSPACE",
            }
        )
    return records


def _workspace_spec(i: int, workspaces: list[dict[str, Any]]) -> ProgramSpec:
    workspace = workspaces[i // 5]
    variant = i % 5
    wid = workspace["workspace_id"]
    mapping = workspace["semantic_mappings"]
    index = workspace["indexes"][variant % 3]
    sourcetype = workspace["sourcetypes"][variant % 3]
    alias = f"spv1_workspace_result_{i:04d}"
    required_fragments: list[str] = []
    allowed_macros: tuple[str, ...] = ()
    allowed_lookups: tuple[str, ...] = ()
    if variant == 0:
        function, field, dimensions = "values", mapping["user"], (mapping["host"],)
        query = f"search index={index} sourcetype={sourcetype} | stats values({field}) as {alias} by {dimensions[0]} | table {dimensions[0]} {alias}"
        commands = ("search", "stats", "table")
        question = f"Using workspace {wid}, return unique authenticated principals by its authoritative node field."
    elif variant == 1:
        function, field, dimensions = "sum", mapping["bytes_out"], (mapping["dest_ip"],)
        query = f"search index={index} sourcetype={sourcetype} | stats sum({field}) as {alias} by {dimensions[0]} | table {dimensions[0]} {alias}"
        commands = ("search", "stats", "table")
        question = f"Using workspace {wid}, sum transmitted octets by the authoritative remote-address field."
    elif variant == 2:
        function, field, dimensions = "count", "", (mapping["process_name"],)
        macro = workspace["macros"][0]
        query = f"search index={index} sourcetype={sourcetype} `{macro}` | stats count as {alias} by {dimensions[0]} | table {dimensions[0]} {alias}"
        commands = ("search", "stats", "table")
        required_fragments.append(f"`{macro}`")
        allowed_macros = (macro,)
        question = f"Apply the approved {wid} scope macro and count process events by the verified image field."
    elif variant == 3:
        function, field = "count", ""
        owner = f"{wid}_asset_owner"
        dimensions = (owner,)
        lookup = workspace["lookups"][0]
        host = mapping["host"]
        query = f"search index={index} sourcetype={sourcetype} | lookup {lookup} {host} OUTPUT {owner} | stats count as {alias} by {owner} | table {owner} {alias}"
        commands = ("search", "lookup", "stats", "table")
        required_fragments.append(f"lookup {lookup} {host} OUTPUT {owner}")
        allowed_lookups = (lookup,)
        question = f"Enrich {wid} nodes through the approved asset inventory and count events by asset owner."
    else:
        function, field, dimensions = "dc", mapping["src_ip"], (mapping["dest_ip"],)
        query = f"search index={index} sourcetype={sourcetype} | stats dc({field}) as {alias} by {dimensions[0]} | table {dimensions[0]} {alias}"
        commands = ("search", "stats", "table")
        question = f"In workspace {wid}, count distinct authoritative origin addresses by authoritative remote address."
    shape_variant = (i // 5) % 3
    if shape_variant == 1:
        query += f" | sort 0 {dimensions[0]}"
        commands = (*commands, "sort")
        required_fragments.append(f"sort 0 {dimensions[0]}")
    elif shape_variant == 2:
        limit = 20 + (i % 7)
        query += f" | head {limit}"
        commands = (*commands, "head")
        required_fragments.append(f"head {limit}")
    objective = "PLAN_TO_SPL" if i < 100 else "WORKSPACE_GROUNDED_SPL"
    allowed = tuple(mapping.values()) + tuple(workspace["distractors"]["user_fields"]) + tuple(workspace["distractors"]["ip_fields"])
    return ProgramSpec(
        f"spv1-workspace-{i:04d}", "WORKSPACE", objective, f"workspace_variant_{variant}", question,
        index, sourcetype, query, function, field, alias, dimensions, (*dimensions, alias), commands,
        tuple(required_fragments), (), workspace=workspace, allowed_fields=allowed,
        allowed_macros=allowed_macros, allowed_lookups=allowed_lookups,
    )


def _advanced_spec(i: int, *, prefix: str = "advanced") -> ProgramSpec:
    family = ADVANCED_FAMILIES[i % len(ADVANCED_FAMILIES)]
    serial = i
    index, sourcetype = _scope(serial, f"a{family}")
    group = f"spv1_entity_{serial:04d}"
    value = f"spv1_value_{serial:04d}"
    alias = f"spv1_result_{serial:04d}"
    out = (group, alias)
    commands: tuple[str, ...]
    fragments: tuple[str, ...] = ()
    function, field = "count", ""
    allowed_fields: set[str] = {group, value, alias}
    allowed_macros: tuple[str, ...] = ()
    allowed_lookups: tuple[str, ...] = ()
    allowed_data_models: tuple[str, ...] = ()
    ratios: tuple[dict[str, Any], ...] = ()
    predicates: tuple[dict[str, Any], ...] = ()
    time_bin: dict[str, Any] | None = None
    if family == "eval_arithmetic":
        derived = f"spv1_scaled_{serial:04d}"
        function, field, alias = "sum", derived, f"spv1_total_scaled_{serial:04d}"
        query = f"search index={index} sourcetype={sourcetype} | eval {derived}=round({value}*1.25,2) | stats sum({derived}) as {alias} by {group} | table {group} {alias}"
        commands, fragments, out = ("search", "eval", "stats", "table"), (f"eval {derived}=round({value}*1.25,2)",), (group, alias)
        allowed_fields.add(derived)
    elif family in {"eval_case", "nested_case"}:
        band = f"spv1_band_{serial:04d}"
        if family == "eval_case":
            expression = f'case({value}>=90,"urgent",{value}>=60,"elevated",true(),"normal")'
        else:
            state = f"spv1_state_{serial:04d}"
            allowed_fields.add(state)
            expression = f'case({state}="blocked","critical",{value}>=80,"high",{value}>=40,"medium",true(),"low")'
        query = f"search index={index} sourcetype={sourcetype} | eval {band}={expression} | stats count as {alias} by {band} | table {band} {alias}"
        group, out = band, (band, alias)
        commands, fragments = ("search", "eval", "stats", "table"), (f"eval {band}=case(",)
        allowed_fields.add(band)
    elif family == "coalesce":
        merged, alt1, alt2 = f"spv1_identity_{serial:04d}", f"spv1_principal_{serial:04d}", f"spv1_subject_{serial:04d}"
        function, field, alias = "dc", merged, f"spv1_distinct_identity_{serial:04d}"
        query = f"search index={index} sourcetype={sourcetype} | eval {merged}=coalesce({alt1},{alt2}) | stats dc({merged}) as {alias} by {group} | table {group} {alias}"
        commands, fragments = ("search", "eval", "stats", "table"), (f"coalesce({alt1},{alt2})",)
        out = (group, alias)
        allowed_fields.update({merged, alt1, alt2})
    elif family == "post_aggregation_where":
        function, field, alias = "avg", value, f"spv1_avg_{serial:04d}"
        threshold = 40 + serial % 20
        query = f"search index={index} sourcetype={sourcetype} | stats avg({value}) as {alias} by {group} | where {alias} > {threshold} | table {group} {alias}"
        commands, fragments = ("search", "stats", "where", "table"), (f"where {alias} > {threshold}",)
        out = (group, alias)
    elif family == "rex":
        extracted = f"spv1_extracted_{serial:04d}"
        group, out = extracted, (extracted, alias)
        query = f'search index={index} sourcetype={sourcetype} | rex field=_raw "token=(?<{extracted}>[^ ]+)" | stats count as {alias} by {extracted} | table {extracted} {alias}'
        commands, fragments = ("search", "rex", "stats", "table"), ("rex field=_raw", f"?<{extracted}>")
        allowed_fields.add(extracted)
    elif family == "spath":
        extracted = f"spv1_actor_{serial:04d}"
        function, field, alias = "values", extracted, f"spv1_actor_values_{serial:04d}"
        query = f"search index={index} sourcetype={sourcetype} | spath input=_raw path=actor.identity output={extracted} | stats values({extracted}) as {alias} by {group} | table {group} {alias}"
        commands, fragments = ("search", "spath", "stats", "table"), (f"spath input=_raw path=actor.identity output={extracted}",)
        out = (group, alias)
        allowed_fields.add(extracted)
    elif family == "lookup":
        owner, lookup = f"spv1_owner_{serial:04d}", f"spv1_inventory_{serial:04d}"
        group, out = owner, (owner, alias)
        query = f"search index={index} sourcetype={sourcetype} | lookup {lookup} {value} OUTPUT {owner} | stats count as {alias} by {owner} | table {owner} {alias}"
        commands, fragments = ("search", "lookup", "stats", "table"), (f"lookup {lookup} {value} OUTPUT {owner}",)
        allowed_lookups = (lookup,)
        allowed_fields.add(owner)
    elif family in {"eventstats", "relative_baseline"}:
        function, field, alias = "avg", value, f"spv1_group_avg_{serial:04d}"
        baseline = f"spv1_baseline_{serial:04d}"
        query = f"search index={index} sourcetype={sourcetype} | stats avg({value}) as {alias} by {group} | eventstats avg({alias}) as {baseline} | where {alias} > {baseline} | table {group} {alias} {baseline}"
        out = (group, alias, baseline)
        commands, fragments = ("search", "stats", "eventstats", "where", "table"), (f"eventstats avg({alias}) as {baseline}", f"where {alias} > {baseline}")
        allowed_fields.add(baseline)
    elif family == "streamstats":
        alias = f"spv1_rolling_count_{serial:04d}"
        query = f"search index={index} sourcetype={sourcetype} | sort 0 {group} _time | streamstats count as {alias} by {group} | table _time {group} {alias}"
        out = ("_time", group, alias)
        commands, fragments = ("search", "sort", "streamstats", "table"), (f"streamstats count as {alias} by {group}",)
    elif family == "timechart":
        function, field, alias = "sum", value, f"spv1_total_{serial:04d}"
        span = ("5m", "15m", "1h")[serial % 3]
        query = f"search index={index} sourcetype={sourcetype} | timechart span={span} sum({value}) as {alias} by {group}"
        out, commands, fragments = ("_time", group, alias), ("search", "timechart"), (f"timechart span={span} sum({value}) as {alias} by {group}",)
        time_bin = {"field": "_time", "span": span}
    elif family == "bin_stats":
        span = ("10m", "30m", "2h")[serial % 3]
        query = f"search index={index} sourcetype={sourcetype} | bin _time span={span} | stats count as {alias} by _time {group} | table _time {group} {alias}"
        dimensions, out = ("_time", group), ("_time", group, alias)
        commands, fragments = ("search", "bin", "stats", "table"), (f"bin _time span={span}",)
        time_bin = {"field": "_time", "span": span}
    elif family == "multivalue":
        tag = f"spv1_tag_{serial:04d}"
        group, out = tag, (tag, alias)
        query = f"search index={index} sourcetype={sourcetype} | mvexpand {tag} | stats count as {alias} by {tag} | table {tag} {alias}"
        commands, fragments = ("search", "mvexpand", "stats", "table"), (f"mvexpand {tag}",)
        allowed_fields.add(tag)
    elif family == "multi_stage_aggregation":
        interim = f"spv1_interim_{serial:04d}"
        subgroup = f"spv1_subgroup_{serial:04d}"
        function, field, alias = "max", interim, f"spv1_peak_{serial:04d}"
        query = f"search index={index} sourcetype={sourcetype} | stats count as {interim} by {group} {subgroup} | stats max({interim}) as {alias} by {group} | table {group} {alias}"
        commands, fragments = ("search", "stats", "table"), (f"stats count as {interim} by {group} {subgroup}", f"stats max({interim}) as {alias} by {group}")
        out = (group, alias)
        allowed_fields.update({interim, subgroup})
    elif family == "tstats":
        dm = f"spv1_model_{serial:04d}.Events"
        qualified = f"Events.{group}"
        group, out = qualified, (qualified, alias)
        query = f"search index={index} sourcetype={sourcetype} | tstats count as {alias} from datamodel={dm} by {qualified} | table {qualified} {alias}"
        commands, fragments = ("search", "tstats", "table"), (f"from datamodel={dm}",)
        allowed_data_models = (dm,)
        allowed_fields.add(qualified)
    elif family == "macro_invocation":
        macro = f"spv1_scope_{serial:04d}"
        query = f"search index={index} sourcetype={sourcetype} `{macro}` | stats count as {alias} by {group} | table {group} {alias}"
        commands, fragments, allowed_macros = ("search", "stats", "table"), (f"`{macro}`",), (macro,)
    elif family in {"ratio", "percentage", "eventstats_ratio", "macro_ratio"}:
        numerator = f"spv1_numerator_{serial:04d}"
        denominator = f"spv1_denominator_{serial:04d}"
        ratio_alias = f"spv1_ratio_{serial:04d}"
        if family == "eventstats_ratio":
            alias = numerator
            query = f"search index={index} sourcetype={sourcetype} | stats count as {numerator} by {group} | eventstats sum({numerator}) as {denominator} | eval {ratio_alias}=round(({numerator}/{denominator})*100,2) | table {group} {numerator} {ratio_alias}"
            commands = ("search", "stats", "eventstats", "eval", "table")
            fragments = (f"eventstats sum({numerator}) as {denominator}", f"eval {ratio_alias}=round(({numerator}/{denominator})*100,2)")
            out = (group, numerator, ratio_alias)
        else:
            macro = f"spv1_ratio_scope_{serial:04d}"
            macro_text = f" `{macro}`" if family == "macro_ratio" else ""
            query = f"search index={index} sourcetype={sourcetype}{macro_text} | stats count as {denominator} count(eval({value}>0)) as {numerator} by {group} | eval {ratio_alias}=round(({numerator}/{denominator})*100,2) | table {group} {denominator} {numerator} {ratio_alias}"
            commands = ("search", "stats", "eval", "table")
            fragments = (f"count(eval({value}>0)) as {numerator}", f"eval {ratio_alias}=round(({numerator}/{denominator})*100,2)")
            out = (group, denominator, numerator, ratio_alias)
            if family == "macro_ratio":
                fragments = (f"`{macro}`", *fragments)
                allowed_macros = (macro,)
            alias = denominator
        ratios = ({"name": ratio_alias, "numerator": numerator, "denominator": denominator, "scale": 100},)
        allowed_fields.update({numerator, denominator, ratio_alias})
    else:
        raise AssertionError(family)
    dimensions = locals().get("dimensions", (group,))
    allowed_fields.update(out)
    allowed_fields.add(alias)
    shape_variant = (serial // len(ADVANCED_FAMILIES)) % 5
    if shape_variant == 1:
        predicate_field = f"spv1_signal_state_{serial:04d}"
        predicate_value = f"observed_{serial % 9}"
        query = query.replace(
            f"sourcetype={sourcetype}",
            f"sourcetype={sourcetype} {predicate_field}={predicate_value}",
            1,
        )
        predicates = ({"field": predicate_field, "operator": "eq", "value": predicate_value},)
        allowed_fields.add(predicate_field)
    elif shape_variant == 2:
        query += f" | sort 0 {dimensions[0]}"
        commands = (*commands, "sort")
        fragments = (*fragments, f"sort 0 {dimensions[0]}")
    elif shape_variant == 3:
        limit = 25 + serial % 13
        query += f" | head {limit}"
        commands = (*commands, "head")
        fragments = (*fragments, f"head {limit}")
    elif shape_variant == 4:
        query += f" | fields {' '.join(out)}"
        commands = (*commands, "fields")
        fragments = (*fragments, f"fields {' '.join(out)}")
    question = (
        f"Using the authoritative scope and bindings, perform the {family.replace('_', ' ')} composition "
        f"for scenario {serial:04d} and return exactly {', '.join(out)}."
    )
    objective = "PLAN_TO_SPL" if i < 150 else "ADVANCED_SPL_COMPOSITION"
    return ProgramSpec(
        f"spv1-{prefix}-{i:04d}", "ADVANCED", objective, family, question, index, sourcetype,
        query, function, field, alias, tuple(dimensions), tuple(out), tuple(commands), tuple(fragments), predicates,
        allowed_fields=tuple(sorted(allowed_fields)), allowed_macros=allowed_macros,
        allowed_lookups=allowed_lookups, allowed_data_models=allowed_data_models,
        ratios=ratios, time_bin=time_bin,
    )


def _mutate_query(spec: ProgramSpec, mutation: str) -> str:
    query = spec.query
    if mutation == "wrong_aggregation_function":
        return re.sub(r"\b(avg|sum|max|min|values|list|dc)\(", "latest(", query, count=1)
    if mutation == "latest_to_max":
        query = re.sub(r"\b(avg|sum|max|min|values|list|dc)\(", "latest(", query, count=1)
        return query.replace("latest(", "max(", 1)
    if mutation == "earliest_to_min":
        query = re.sub(r"\b(avg|sum|max|min|values|list|dc)\(", "earliest(", query, count=1)
        return query.replace("earliest(", "min(", 1)
    if mutation == "count_to_dc":
        return re.sub(r"\bcount\s+as\b", f"dc({spec.dimensions[0]}) as", query, count=1)
    if mutation == "values_to_list":
        query = re.sub(r"\b(avg|sum|max|min|dc)\(", "values(", query, count=1)
        return query.replace("values(", "list(", 1)
    if mutation == "wrong_measure_field":
        return query.replace(spec.measure_field, f"spv1_wrong_metric_{spec.example_id[-4:]}", 1) if spec.measure_field else query.replace("count as", f"sum(spv1_wrong_metric_{spec.example_id[-4:]}) as", 1)
    if mutation == "missing_by_dimension":
        return re.sub(r"\s+by\s+[^|]+(?=\s*\|)", "", query, count=1, flags=re.I)
    if mutation == "extra_by_dimension":
        return re.sub(r"(\s+by\s+[^|]+)(?=\s*\|)", r"\1 spv1_unapproved_dimension", query, count=1, flags=re.I)
    if mutation == "wrong_index":
        return query.replace(f"index={spec.index}", "index=spv1_unapproved_index", 1)
    if mutation == "wrong_sourcetype":
        return query.replace(f"sourcetype={spec.sourcetype}", "sourcetype=spv1:unapproved:events", 1)
    if mutation == "wrong_alias":
        return query.replace(f"as {spec.measure_alias}", "as spv1_wrong_alias", 1)
    if mutation == "missing_alias":
        return query.replace(f" as {spec.measure_alias}", "", 1)
    if mutation == "malformed_pipe":
        return query.replace(" | stats", " stats", 1)
    if mutation == "malformed_rex":
        return query.replace("?<", "?", 1) if "?<" in query else query.replace(" | stats", ' | rex field=_raw "(?<broken>" | stats', 1)
    if mutation == "incorrect_lookup":
        return query.replace(" | stats", " | lookup spv1_wrong_inventory spv1_key OUTPUT spv1_owner | stats", 1)
    if mutation == "stats_eventstats_confusion":
        return query.replace(" | eventstats", " | stats", 1)
    if mutation == "invalid_ratio_denominator":
        match = re.search(r"/([A-Za-z_][\w.]*)\)\*100", query)
        if match:
            return query[: match.start(1)] + "spv1_zero_denominator" + query[match.end(1) :]
        return query.replace(" | table", " | eval spv1_bad_ratio=spv1_value/spv1_zero_denominator | table", 1)
    if mutation == "incorrect_time_bin":
        return re.sub(r"\bspan=[^ |]+", "span=99m", query, count=1)
    if mutation == "wrong_macro":
        return query.replace(" | stats", " `spv1_wrong_scope` | stats", 1)
    if mutation == "incorrect_command_ordering":
        return query.replace(" | stats", " | table spv1_premature | stats", 1)
    raise AssertionError(mutation)


def _repair_spec(i: int) -> tuple[ProgramSpec, str, str]:
    mutation = MUTATION_FAMILIES[i % len(MUTATION_FAMILIES)]
    preferred_family = {
        "wrong_aggregation_function": "eval_arithmetic",
        "values_to_list": "spath",
        "wrong_measure_field": "eval_arithmetic",
        "missing_by_dimension": "eval_case",
        "extra_by_dimension": "eval_case",
        "malformed_pipe": "eval_arithmetic",
        "malformed_rex": "rex",
        "incorrect_lookup": "lookup",
        "stats_eventstats_confusion": "eventstats",
        "invalid_ratio_denominator": "eventstats_ratio",
        "incorrect_time_bin": "bin_stats",
        "wrong_macro": "macro_ratio",
        "incorrect_command_ordering": "eval_arithmetic",
    }.get(mutation)
    minimum = 1000 + i * len(ADVANCED_FAMILIES)
    if preferred_family:
        family_index = ADVANCED_FAMILIES.index(preferred_family)
        serial = minimum + ((family_index - minimum) % len(ADVANCED_FAMILIES))
    else:
        serial = minimum
    base = _advanced_spec(serial, prefix="repair")
    if mutation in {"latest_to_max", "earliest_to_min"}:
        serial = 1800 + i
        function = "latest" if mutation == "latest_to_max" else "earliest"
        index, sourcetype = _scope(serial, f"repair{function}")
        field = f"spv1_event_time_{serial:04d}"
        group = f"spv1_entity_{serial:04d}"
        alias = f"spv1_{function}_{serial:04d}"
        query = (
            f"search index={index} sourcetype={sourcetype} | stats {function}({field}) as {alias} "
            f"by {group} | table {group} {alias}"
        )
        base = ProgramSpec(
            f"spv1-repair-base-{serial:04d}", "ADVANCED", "SPL_REPAIR", function,
            f"Return the {function} observed event time by {group}.", index, sourcetype, query,
            function, field, alias, (group,), (group, alias), ("search", "stats", "table"), (), (),
            allowed_fields=(field, group, alias),
        )
    if mutation == "count_to_dc":
        serial = 2200 + i
        index, sourcetype = _scope(serial, "repaircount")
        group = f"spv1_entity_{serial:04d}"
        alias = f"spv1_count_{serial:04d}"
        query = (
            f"search index={index} sourcetype={sourcetype} | stats count as {alias} "
            f"by {group} | table {group} {alias}"
        )
        base = ProgramSpec(
            f"spv1-repair-base-{serial:04d}", "ADVANCED", "SPL_REPAIR", "count",
            f"Count events by {group}.", index, sourcetype, query, "count", "", alias,
            (group,), (group, alias), ("search", "stats", "table"), (), (),
            allowed_fields=(group, alias),
        )
    faulty = _mutate_query(base, mutation)
    base = ProgramSpec(
        example_id=f"spv1-repair-{i:04d}", difficulty="ADVANCED", objective="SPL_REPAIR",
        family=f"repair_{mutation}", question=(
            f"Correct the supplied candidate for independent repair scenario {i:04d} using only the "
            "authoritative contract and deterministic validator findings."
        ), index=base.index, sourcetype=base.sourcetype, query=base.query,
        measure_function=base.measure_function, measure_field=base.measure_field,
        measure_alias=base.measure_alias, dimensions=base.dimensions, outputs=base.outputs,
        required_commands=base.required_commands, required_fragments=base.required_fragments,
        predicates=base.predicates, earliest=base.earliest, latest=base.latest, row_limit=base.row_limit,
        workspace=base.workspace, allowed_fields=base.allowed_fields, allowed_macros=base.allowed_macros,
        allowed_lookups=base.allowed_lookups, allowed_data_models=base.allowed_data_models,
        ratios=base.ratios, time_bin=base.time_bin,
        mutation={"family": mutation, "faulty_spl": faulty},
    )
    return base, mutation, faulty


def _make_training_example(spec: ProgramSpec, firewall: EvaluationLeakageFirewall) -> TrainingExampleV1:
    case = _build_case(spec)
    response = _target_response(spec)
    target_score = _score_target(spec, response)
    policy_ok, policy_reason = validate_query_args(response["tool_args"], question="")
    if not target_score["production_gate"]["accepted"] or not policy_ok:
        raise ValueError(
            f"generated_target_rejected:{spec.example_id}:{target_score['failure_category']}:{policy_reason}:"
            f"{target_score['oracle']['components']}"
        )
    leakage = firewall.scan(spec.question, spec.query, case["approved_plan"])
    fingerprint = dedupe_fingerprint(spec.question, spec.query, case["approved_plan"])
    target_validation: dict[str, Any] = {
        "production_gate": True,
        "query_policy": {"passed": policy_ok, "reason": policy_reason},
        "response_schema": target_score["response_schema"],
    }
    mutation = dict(spec.mutation or {})
    if mutation:
        faulty_response = _target_response(spec)
        faulty_response["tool_args"] = dict(faulty_response["tool_args"])
        faulty_response["tool_args"]["query"] = mutation["faulty_spl"]
        faulty_score = _score_target(spec, faulty_response)
        if faulty_score["production_gate"]["accepted"]:
            raise ValueError(f"repair_mutation_not_rejected:{spec.example_id}:{mutation['family']}")
        target_validation["faulty_candidate"] = {
            "production_gate": False,
            "failure_category": faulty_score["failure_category"],
            "query_policy": faulty_score["query_policy"],
            "parser": faulty_score["parser"],
            "semantic_components": faulty_score["oracle"]["components"],
            "unsupported_inventions": faulty_score["oracle"]["unsupported_inventions"],
        }
    depth = len(spec.required_commands)
    example = TrainingExampleV1(
        example_id=spec.example_id,
        objective=spec.objective,
        source_type="PROGRAMMATIC_TYPED_SPL",
        source_id=f"spl_domain_specialization_v1:{spec.family}",
        provenance={
            "generator": "build_spl_domain_specialization_v1.py",
            "generator_version": 1,
            "seed": SEED,
            "authoritative_truth": "DETERMINISTIC_TYPED_SPEC",
        },
        license="Apache-2.0",
        generation_method="DETERMINISTIC_TYPED_GENERATION",
        natural_language=spec.question,
        analyst_contract=case["analyst_requirement_contract"],
        analytical_plan=case["approved_plan"],
        workspace_context=spec.workspace or {},
        retrieved_context=[],
        target_response=response,
        target_spl=spec.query,
        commands=list(spec.required_commands),
        functions=spl_functions(spec.query),
        semantic_roles=sorted(set([*spec.dimensions, *spec.outputs, spec.measure_field]) - {""}),
        complexity=spec.difficulty,
        composition_depth=depth,
        validator_results=target_validation,
        parser_result=target_score["parser"],
        semantic_result=target_score["oracle"],
        output_result={"passed": target_score["oracle"]["output_schema_passed"], "required": list(spec.outputs)},
        quality_class="SYNTHETIC_VALIDATED" if mutation else "GOLD_DETERMINISTIC",
        dedupe_fingerprint=fingerprint,
        leakage_status=leakage,
        paraphrase_group_id=f"spv1-group:{spec.family}:{structural_spl_signature(spec.query)[:16]}",
        mutation=mutation,
    )
    errors = validate_training_example(example.to_dict())
    if errors:
        raise ValueError(f"training_example_invalid:{spec.example_id}:{errors}:{leakage}")
    return example


def _deduplicate(examples: list[TrainingExampleV1]) -> tuple[list[TrainingExampleV1], dict[str, Any]]:
    exact_nl: set[str] = set()
    normalized_nl_hashes: set[str] = set()
    exact_spl: set[str] = set()
    normalized_spl_hashes: set[str] = set()
    combined: set[str] = set()
    retained: list[TrainingExampleV1] = []
    rejected = Counter()
    for example in examples:
        fp = example.dedupe_fingerprint
        pair = sha256_json({"objective": example.objective, "nl": normalize_nl(example.natural_language), "spl": normalize_spl(example.target_spl)})
        if pair in combined:
            rejected["exact_pair"] += 1
            continue
        # NL and target SPL may intentionally recur across different repair objectives,
        # but identical normalized pairs never do.
        combined.add(pair)
        exact_nl.add(fp["exact_nl_sha256"])
        normalized_nl_hashes.add(fp["normalized_nl_sha256"])
        exact_spl.add(fp["exact_spl_sha256"])
        normalized_spl_hashes.add(fp["normalized_spl_sha256"])
        retained.append(example)
    return retained, {
        "input": len(examples),
        "retained": len(retained),
        "rejected": sum(rejected.values()),
        "rejection_reasons": dict(sorted(rejected.items())),
        "unique_exact_nl": len(exact_nl),
        "unique_normalized_nl": len(normalized_nl_hashes),
        "unique_exact_spl": len(exact_spl),
        "unique_normalized_spl": len(normalized_spl_hashes),
        "unique_structural_signatures": len({item.dedupe_fingerprint["structural_spl_signature"] for item in retained}),
        "unique_semantic_plan_signatures": len({item.dedupe_fingerprint["semantic_plan_signature"] for item in retained}),
    }


def _split_grouped(examples: list[TrainingExampleV1]) -> tuple[list[TrainingExampleV1], list[TrainingExampleV1], dict[str, Any]]:
    groups: dict[str, list[TrainingExampleV1]] = defaultdict(list)
    for example in examples:
        # Structural twins must never cross the boundary, even when their
        # objective/family labels differ (for example, a repair target and an
        # independently generated advanced target).
        group_key = example.dedupe_fingerprint["structural_spl_signature"]
        groups[group_key].append(example)
    train: list[TrainingExampleV1] = []
    dev: list[TrainingExampleV1] = []
    by_bucket: dict[str, list[tuple[str, list[TrainingExampleV1]]]] = defaultdict(list)
    for key, rows in groups.items():
        bucket = "REPAIR" if rows[0].objective == "SPL_REPAIR" else rows[0].complexity
        by_bucket[bucket].append((key, rows))
    for bucket, grouped in sorted(by_bucket.items()):
        ordered = sorted(grouped, key=lambda item: sha256_bytes(f"{SEED}:{item[0]}".encode()))
        target = round(sum(len(rows) for _, rows in ordered) * 0.1)
        dev_count = 0
        for key, rows in ordered:
            if dev_count < target:
                dev.extend(rows)
                dev_count += len(rows)
            else:
                train.extend(rows)
    train.sort(key=lambda item: item.example_id)
    dev.sort(key=lambda item: item.example_id)
    train_groups = {item.paraphrase_group_id for item in train}
    dev_groups = {item.paraphrase_group_id for item in dev}
    train_structures = {item.dedupe_fingerprint["structural_spl_signature"] for item in train}
    dev_structures = {item.dedupe_fingerprint["structural_spl_signature"] for item in dev}
    overlap = train_groups & dev_groups
    structural_overlap = train_structures & dev_structures
    if overlap or structural_overlap:
        raise ValueError(f"grouped_split_leakage:{len(overlap)}:{len(structural_overlap)}")
    return train, dev, {
        "algorithm": "semantic_structural_grouped_greedy_v1",
        "seed": SEED,
        "train": len(train),
        "dev": len(dev),
        "train_groups": len(train_groups),
        "dev_groups": len(dev_groups),
        "paraphrase_group_overlap": 0,
        "structural_signature_overlap": 0,
        "by_split_complexity": {
            "train": dict(sorted(Counter("REPAIR" if item.objective == "SPL_REPAIR" else item.complexity for item in train).items())),
            "dev": dict(sorted(Counter("REPAIR" if item.objective == "SPL_REPAIR" else item.complexity for item in dev).items())),
        },
    }


def _language_records() -> list[dict[str, Any]]:
    commands = (
        "search", "stats", "eventstats", "streamstats", "timechart", "bin", "eval", "where",
        "rex", "spath", "lookup", "mvexpand", "tstats", "sort", "head", "table", "fields",
    )
    functions = ("count", "dc", "sum", "avg", "min", "max", "earliest", "latest", "values", "list", "case", "coalesce", "round")
    records: list[dict[str, Any]] = []
    for i, command in enumerate(commands):
        records.append(
            {
                "record_id": f"spv1-language-command-{i:03d}",
                "objective": "SPL_LANGUAGE_MODELING",
                "record_type": "COMMAND_KNOWLEDGE",
                "command": command,
                "syntax_primitives": [command, "pipe composition"],
                "semantics": f"Concise first-party description of the {command} transformation and its result-shape behavior.",
                "pitfalls": ["Preserve authoritative scope and fields.", "Do not invent output names."],
                "generic_example": f"search index=<index> sourcetype=<sourcetype> | {command} <arguments>",
                "provenance": "AGENT_SMITH_FIRST_PARTY_PARAPHRASE",
                "license": "Apache-2.0",
                "training_allowed": True,
            }
        )
    for i, function in enumerate(functions):
        records.append(
            {
                "record_id": f"spv1-language-function-{i:03d}",
                "objective": "SPL_LANGUAGE_MODELING",
                "record_type": "FUNCTION_KNOWLEDGE",
                "command": "stats" if function not in {"case", "coalesce", "round"} else "eval",
                "syntax_primitives": [f"{function}(<field>)"],
                "semantics": f"Concise first-party description of {function} with exact function identity preserved.",
                "pitfalls": ["Do not substitute a semantically different function."],
                "generic_example": f"search index=<index> sourcetype=<sourcetype> | stats {function}(<field>) as <output> by <dimension>",
                "provenance": "AGENT_SMITH_FIRST_PARTY_PARAPHRASE",
                "license": "Apache-2.0",
                "training_allowed": True,
            }
        )
    return records


def _source_manifest() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "policy": "training_allowed defaults false and requires explicit approval",
        "required_fields": ["name", "origin", "revision", "license", "retrieval_date", "permitted_training_use", "local_path", "sha256", "training_allowed"],
        "sources": [
            {
                "name": "agent_smith_typed_spl_generator_v1",
                "origin": "first_party_repository_generator",
                "revision": "v1",
                "license": "Apache-2.0",
                "retrieval_date": SOURCE_RETRIEVAL_DATE,
                "permitted_training_use": "deterministic generated SPL and first-party prose",
                "local_path": "scripts/build_spl_domain_specialization_v1.py",
                "sha256": sha256_bytes(Path(__file__).read_bytes()),
                "training_allowed": True,
            },
            {
                "name": "future_external_spl_source_placeholder",
                "origin": "unapproved_external",
                "revision": "unresolved",
                "license": "unverified",
                "retrieval_date": "",
                "permitted_training_use": "none",
                "local_path": "",
                "sha256": "",
                "training_allowed": False,
            },
        ],
    }


def validate_source_manifest(manifest: dict[str, Any]) -> list[str]:
    required = set(manifest.get("required_fields", []))
    errors: list[str] = []
    for source in manifest.get("sources", []):
        missing = required - set(source)
        if missing:
            errors.append(f"source_missing_fields:{source.get('name', '')}:{sorted(missing)}")
        if source.get("training_allowed"):
            local = str(source.get("local_path", ""))
            if not local:
                errors.append(f"approved_source_missing_path:{source.get('name', '')}")
            else:
                try:
                    approved_path = assert_public_path(ROOT / local)
                except ValueError as exc:
                    errors.append(str(exc))
                else:
                    if not approved_path.is_file():
                        errors.append(f"approved_source_missing_file:{source.get('name', '')}")
                    elif source.get("sha256") != sha256_bytes(approved_path.read_bytes()):
                        errors.append(f"approved_source_hash_mismatch:{source.get('name', '')}")
            if not source.get("license") or source.get("license") in {"unverified", "unknown"}:
                errors.append(f"approved_source_license_unverified:{source.get('name', '')}")
    return errors


def approved_training_sources(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Resolve only explicitly licensed, hash-pinned, public training sources."""
    errors = validate_source_manifest(manifest)
    if errors:
        raise ValueError(f"source_manifest_invalid:{errors}")
    approved: list[dict[str, Any]] = []
    for source in manifest.get("sources", []):
        # The secure default is deny. Missing training_allowed never opts in.
        if source.get("training_allowed") is not True:
            continue
        resolved = assert_public_path(ROOT / str(source["local_path"]))
        approved.append({**source, "resolved_path": str(resolved)})
    return approved


def _write_json(path: Path, value: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(data)
    return sha256_bytes(data)


def _write_jsonl(path: Path, values: Iterable[dict[str, Any]]) -> tuple[str, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = list(values)
    data = "".join(canonical_json(row) + "\n" for row in rows).encode("utf-8")
    path.write_bytes(data)
    return sha256_bytes(data), len(rows)


def _artifact(path: Path) -> dict[str, Any]:
    return {"path": str(path.relative_to(ROOT)), "sha256": sha256_bytes(path.read_bytes()), "bytes": path.stat().st_size}


def _training_feasibility() -> dict[str, Any]:
    parameters = 35_500_000_000
    gib = 1024 ** 3
    bf16 = parameters * 2 / gib
    fp32 = parameters * 4 / gib
    return {
        "classification": "MULTI_GPU_OR_LARGER_TRAINING_HOST_REQUIRED",
        "parameter_count_assumed": parameters,
        "all_expert_weights_must_be_resident_for_training": True,
        "active_parameters_do_not_bound_training_state": True,
        "full_adamw_mixed_precision_gib": {
            "bf16_weights": round(bf16, 2),
            "bf16_gradients": round(bf16, 2),
            "fp32_master_weights": round(fp32, 2),
            "fp32_adam_first_moment": round(fp32, 2),
            "fp32_adam_second_moment": round(fp32, 2),
            "subtotal_before_activations_and_buffers": round(2 * bf16 + 3 * fp32, 2),
            "activations_and_temporary_buffers": "workload-dependent; additional to subtotal",
        },
        "non_lora_routes": [
            "full_model_supervised_finetuning",
            "domain_adaptive_continued_pretraining_then_supervised_finetuning",
            "native_selective_layer_unfreezing",
            "native_selective_expert_unfreezing_if_framework_support_is_verified",
            "router_and_expert_specialization_if_architecture_support_is_verified",
        ],
        "required_system_techniques": [
            "gradient_checkpointing",
            "bf16_training",
            "FSDP_or_DeepSpeed_Zero3",
            "CPU_or_NVMe_optimizer_offload_where_needed",
            "multi_GPU_or_larger_temporary_training_host",
        ],
        "single_rtx_3090_assessment": "not realistic for native-parameter 35.5B MoE specialization",
        "lora_qlora_peft_used": False,
    }


def _advanced_coverage(examples: list[TrainingExampleV1]) -> dict[str, int]:
    coverage = Counter()
    for item in examples:
        source = item.source_id.split(":", 1)[-1]
        family = source.removeprefix("repair_")
        if item.complexity == "ADVANCED":
            coverage[family] += 1
    return dict(sorted(coverage.items()))


def build(out_dir: Path, artifact_dir: Path) -> dict[str, Any]:
    random.seed(SEED)
    out_dir = assert_public_path(out_dir)
    artifact_dir = assert_public_path(artifact_dir)
    firewall = EvaluationLeakageFirewall.from_public_evaluations(EVALUATION_PATHS)
    workspaces = _workspace_records()
    specs: list[ProgramSpec] = []
    specs.extend(_core_spec(i) for i in range(TARGET_COUNTS["CORE"]))
    specs.extend(_workspace_spec(i, workspaces) for i in range(TARGET_COUNTS["WORKSPACE"]))
    specs.extend(_advanced_spec(i) for i in range(TARGET_COUNTS["ADVANCED"]))
    repair_specs = [_repair_spec(i)[0] for i in range(TARGET_COUNTS["REPAIR"])]
    specs.extend(repair_specs)
    generated: list[TrainingExampleV1] = []
    rejected = Counter()
    for spec in specs:
        try:
            generated.append(_make_training_example(spec, firewall))
        except ValueError as exc:
            rejected[str(exc).split(":", 1)[0]] += 1
    examples, dedupe = _deduplicate(generated)
    if rejected:
        raise ValueError(f"generator_rejections:{dict(rejected)}")
    if len(examples) < 1000:
        raise ValueError(f"pilot_below_minimum:{len(examples)}")
    expected = sum(TARGET_COUNTS.values())
    if len(examples) != expected:
        raise ValueError(f"pilot_count_mismatch:{len(examples)}:{expected}:{dedupe}")
    train, dev, split = _split_grouped(examples)
    language = _language_records()
    source_manifest = _source_manifest()
    source_errors = validate_source_manifest(source_manifest)
    if source_errors:
        raise ValueError(f"source_manifest_invalid:{source_errors}")
    schema_path = out_dir / "training_example_v1.schema.json"
    workspace_path = out_dir / "synthetic_workspace_v1.jsonl"
    supervised_path = out_dir / "pilot_supervised.jsonl"
    train_path = out_dir / "pilot_train.jsonl"
    dev_path = out_dir / "pilot_dev.jsonl"
    language_path = out_dir / "spl_language_modeling_v1.jsonl"
    sources_path = out_dir / "source_manifest.json"
    firewall_path = out_dir / "evaluation_leakage_firewall.json"
    feasibility_path = out_dir / "training_feasibility_v1.json"
    _write_json(schema_path, training_example_json_schema())
    _write_jsonl(workspace_path, workspaces)
    _write_jsonl(supervised_path, [item.to_dict() for item in examples])
    _write_jsonl(train_path, [item.to_dict() for item in train])
    _write_jsonl(dev_path, [item.to_dict() for item in dev])
    _write_jsonl(language_path, language)
    _write_json(sources_path, source_manifest)
    leakage_summary = {
        "status": "PASS",
        "evaluation_sources": firewall.evaluation_sources,
        "evaluation_isolation_paths": list(EVALUATION_ISOLATION_PATHS),
        "examples_scanned": len(examples),
        "examples_rejected": 0,
        "exact_nl_duplicates": 0,
        "normalized_nl_duplicates": 0,
        "exact_spl_duplicates": 0,
        "normalized_spl_duplicates": 0,
        "benchmark_id_findings": 0,
        "benchmark_object_findings": 0,
        "renamed_benchmark_findings": 0,
        "high_structural_similarity_detected": sum(item.leakage_status["high_structural_similarity_detected"] for item in examples),
        "high_semantic_plan_similarity_detected": sum(item.leakage_status["high_semantic_plan_similarity_detected"] for item in examples),
        "generic_idioms_allowed": True,
        "protected_path_guard": "ENFORCED",
    }
    _write_json(firewall_path, leakage_summary)
    _write_json(feasibility_path, _training_feasibility())
    counts = Counter("REPAIR" if item.objective == "SPL_REPAIR" else item.complexity for item in examples)
    objectives = Counter(item.objective for item in examples)
    qualities = Counter(item.quality_class for item in examples)
    depths = Counter(item.composition_depth for item in examples)
    manifest = {
        "schema_version": 1,
        "experiment": "SPL_DOMAIN_SPECIALIZATION_CORPUS_V1",
        "created_at": BUILD_TIMESTAMP,
        "selected_foundation": FOUNDATION,
        "production_assignment_changed": False,
        "inference_reference": {"model": INFERENCE_MODEL, "digest": INFERENCE_DIGEST},
        "frozen_baseline": {"production_acceptance": "40/48", "tier_1": "15/16", "tier_2": "14/16", "tier_3": "11/16"},
        "generator": {"seed": SEED, "target_counts": TARGET_COUNTS, "teacher_calls": 0, "cloud_calls": 0},
        "supervised": {
            "count": len(examples),
            "mixture": dict(sorted(counts.items())),
            "mixture_pct": {key: round(value * 100 / len(examples), 2) for key, value in sorted(counts.items())},
            "objectives": dict(sorted(objectives.items())),
            "quality_classes": dict(sorted(qualities.items())),
            "composition_depth": {str(key): value for key, value in sorted(depths.items())},
            "advanced_coverage": _advanced_coverage(examples),
            "target_validation": {
                "policy": len(examples), "parser": len(examples), "semantic": len(examples),
                "outputs": len(examples), "workspace_objects": len(examples), "production_gate": len(examples),
            },
            "nl_contract_consistency": {"passed": len(examples), "total": len(examples), "method": "typed_spec_single_source_generation"},
        },
        "repair": {
            "examples": TARGET_COUNTS["REPAIR"],
            "mutation_families": {family: TARGET_COUNTS["REPAIR"] // len(MUTATION_FAMILIES) for family in MUTATION_FAMILIES},
            "faulty_candidates_rejected_by_real_validators": TARGET_COUNTS["REPAIR"],
            "fabricated_feedback": 0,
        },
        "deduplication": dedupe,
        "split": split,
        "language_modeling": {"count": len(language), "logically_separate": True},
        "leakage_firewall": leakage_summary,
        "source_controls": {"manifest_status": "PASS", "default_training_allowed": False},
        "teacher": {"calls": 0, "accepted": 0, "rejected": 0, "round_trip": "NOT_APPLICABLE_NO_TEACHER_GENERATION"},
        "upstream_checkpoint": {
            "repository": "ornith-ai/Ornith-1.5-35B-A3B",
            "revision": "10fbf86fed7ecee4a061f8b499a618f46001cac1",
            "architecture": "qwen3_5_moe",
            "parameters": "35.5B_total_256_experts_8_active",
            "dtype": "BF16",
            "weight_format": "16-shard_safetensors",
            "license": "MIT",
            "weights_downloaded": False,
        },
        "training_feasibility": _training_feasibility(),
        "recommended_specialization_sequence": ["DOMAIN_ADAPTIVE_PRETRAINING", "SUPERVISED_FINETUNING"],
        "artifacts": {},
    }
    data_artifacts = [
        schema_path, workspace_path, supervised_path, train_path, dev_path,
        language_path, sources_path, firewall_path, feasibility_path,
    ]
    manifest["artifacts"] = {path.name: _artifact(path) for path in data_artifacts}
    manifest["content_fingerprint_sha256"] = sha256_json(
        {"artifacts": manifest["artifacts"], "seed": SEED, "generator_sha256": sha256_bytes(Path(__file__).read_bytes())}
    )
    manifest_path = artifact_dir / "spl_domain_specialization_v1_manifest.json"
    _write_json(manifest_path, manifest)
    manifest["manifest"] = _artifact(manifest_path)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACTS)
    args = parser.parse_args()
    manifest = build(args.out_dir, args.artifact_dir)
    print(json.dumps({
        "count": manifest["supervised"]["count"],
        "mixture": manifest["supervised"]["mixture"],
        "train": manifest["split"]["train"],
        "dev": manifest["split"]["dev"],
        "manifest": manifest["manifest"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
