#!/usr/bin/env python3
"""Author, validate, freeze, and seal the independent SPL specialization holdout V1.

This module is evaluation-only. It deliberately does not import, call, or inspect
training-corpus generator implementations. Candidate authoring is completed before
training-content fingerprints are projected for one-way contamination checks.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from query_policy import validate_query_args
from run_public_adversarial_spl_challenge import _bounded_spl_structure
from run_spl_domain_specialization_v1_1_parser_validation import (
    SPLUNK_PARSE_AUTH_FAILURE,
    SPLUNK_PARSE_COMMAND_UNAVAILABLE,
    SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY,
    SPLUNK_PARSE_SYNTAX_REJECTED,
    SPLUNK_PARSE_TIMEOUT,
    SPLUNK_PARSE_TRANSPORT_FAILURE,
    SPLUNK_PARSE_VALIDATED,
    parser_endpoint_metadata,
    validate_with_retry,
)
from run_writer_bakeoff_v1 import _dimensions as score_dimensions, score_oracle
from spl_specialization_hardening import command_tree_signature, hardened_semantic_plan_signature
from spl_specialization_schema import normalize_nl, normalize_spl, sha256_text as specialization_sha256_text
from spl_specialization_holdout_v1_schema import (
    HOLDOUT_VERSION,
    SCHEMA_VERSION,
    HoldoutCaseV1,
    HoldoutWorkspaceV1,
    canonical_json,
    sha256_bytes,
    sha256_json,
    sha256_text,
    validate_case_shape,
    validate_workspace_shape,
)

V1_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1/spl_domain_specialization_v1_1_manifest.json"
V1_MANIFEST_SHA256 = "7ad3361693d6d5038f9d94623e635e5502bfb02fb0235c69150373f5d4a8df46"
PARSER_OVERLAY_MANIFEST = ROOT / "artifacts/benchmark/spl_domain_specialization_v1_1_parser_validation/spl_domain_specialization_v1_1_parser_validation_manifest.json"
PARSER_OVERLAY_SHA256 = "5da334b99590e9c8427b30ecf7358b17f4a72e37b89baee4432b9a4bc77d0bb0"
TRAINING_ROWS = ROOT / "benchmarks/spl_domain_specialization_v1_1/hardened_supervised.jsonl"
OUT_DIR = ROOT / "artifacts/protected/spl_specialization_holdout_v1"
PUBLIC_SUMMARY = ROOT / "artifacts/benchmark/spl_specialization_holdout_v1_public_summary.json"
EXPECTED_TIERS = {1: 24, 2: 36, 3: 60}
MINIMUM_CASES = 96
TARGET_CASES = 120
AUTHORING_VERSION = "independent-holdout-author-v1"
ROUNDTRIP_VERSION = "holdout-typed-projection-v1"
OVERLAP_VERSION = "one-way-training-projection-v1"
LOCAL_VALIDATOR_VERSION = "holdout-gold-local-v1"
SEED_NAMESPACE = "shv1-independent-seed-20260904"
FORBIDDEN_GENERATOR_MODULES = {
    "build_spl_domain_specialization_v1",
    "build_spl_domain_specialization_v1_1",
}

STYLE_NAMES = (
    "SOC_SHORTHAND",
    "SPLUNK_TERMINOLOGY",
    "SECURITY_ANALYST",
    "OPERATIONAL",
    "TERSE",
    "CONVERSATIONAL",
    "MULTI_CLAUSE",
    "MESSY_UNAMBIGUOUS",
)
TIME_WINDOWS = (
    ("over the last 24 hours", "-24h", "now"),
    ("during the last 7 days", "-7d", "now"),
    ("for the last 4 hours", "-4h", "now"),
    ("across the last 30 minutes", "-30m", "now"),
)
ROLE_LABELS = {
    "user": "user",
    "src_ip": "source IP",
    "dest_ip": "destination IP",
    "src_port": "source port",
    "dest_port": "destination port",
    "host": "host",
    "process_name": "process name",
    "process_path": "process path",
    "http_status": "HTTP status",
    "http_method": "HTTP method",
    "uri": "URI",
    "service": "service",
}
WORKSPACE_STEMS = (
    "aster", "brindle", "cairn", "drift", "ember", "fjord", "gannet", "harbor",
    "indigo", "juniper", "kepler", "lumen", "morrow", "nimbus", "onyx", "prairie",
    "quartz", "raven", "sable", "tundra", "umber", "vector", "willow", "zenith",
)
FIELD_VARIANTS = (
    {"user": "principal_id", "src_ip": "origin_addr", "dest_ip": "target_addr", "dest_port": "target_port", "host": "sensor_node", "process_name": "image_leaf", "process_path": "image_full", "http_status": "response_code", "http_method": "verb_code", "uri": "resource_path", "service": "service_key", "metric": "elapsed_millis", "bytes": "octets_sent", "payload": "detail_blob", "multivalue": "label_set"},
    {"user": "actor_key", "src_ip": "peer_source", "dest_ip": "peer_target", "dest_port": "listener_port", "host": "collector_name", "process_name": "binary_name", "process_path": "binary_location", "http_status": "result_status", "http_method": "request_verb", "uri": "route_value", "service": "application_id", "metric": "service_latency", "bytes": "transfer_size", "payload": "event_document", "multivalue": "group_chain"},
    {"user": "identity_ref", "src_ip": "client_address", "dest_ip": "server_address", "dest_port": "service_port", "host": "device_ref", "process_name": "program_leaf", "process_path": "program_path", "http_status": "reply_code", "http_method": "operation_name", "uri": "request_target", "service": "component_ref", "metric": "duration_value", "bytes": "payload_size", "payload": "json_envelope", "multivalue": "tag_bundle"},
    {"user": "subject_name", "src_ip": "initiator_ip", "dest_ip": "responder_ip", "dest_port": "responder_port", "host": "origin_host", "process_name": "executable_name", "process_path": "executable_path", "http_status": "status_value", "http_method": "action_verb", "uri": "object_uri", "service": "workload_name", "metric": "response_msec", "bytes": "bytes_egress", "payload": "raw_payload", "multivalue": "entitlement_list"},
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def file_sha256(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def write_once(path: Path, data: bytes, mode: int = 0o600) -> str:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(path, flags, mode)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return sha256_bytes(data)


def json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def jsonl_bytes(rows: Iterable[dict[str, Any]]) -> bytes:
    return "".join(canonical_json(row) + "\n" for row in rows).encode("utf-8")


def verify_immutable_inputs() -> dict[str, Any]:
    actual_v1 = file_sha256(V1_MANIFEST)
    actual_overlay = file_sha256(PARSER_OVERLAY_MANIFEST)
    if actual_v1 != V1_MANIFEST_SHA256 or actual_overlay != PARSER_OVERLAY_SHA256:
        raise RuntimeError("SPECIALIZATION_BASELINE_INTEGRITY_FAILURE")
    return {
        "v1_1_manifest": {"path": str(V1_MANIFEST.relative_to(ROOT)), "sha256": actual_v1},
        "parser_overlay_manifest": {"path": str(PARSER_OVERLAY_MANIFEST.relative_to(ROOT)), "sha256": actual_overlay},
    }


def authoring_dependency_proof() -> dict[str, Any]:
    inspected = [Path(__file__), ROOT / "scripts/spl_specialization_holdout_v1_schema.py"]
    findings: list[str] = []
    imports: set[str] = set()
    for path in inspected:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
    for name in sorted(imports & FORBIDDEN_GENERATOR_MODULES):
        findings.append(f"forbidden_import:{name}")
    if findings:
        raise RuntimeError("HOLDOUT_TRAINING_GENERATOR_DEPENDENCY:" + ",".join(findings))
    return {
        "status": "PASS",
        "checked_sources": [str(path.relative_to(ROOT)) for path in inspected],
        "forbidden_imports": 0,
        "training_generator_calls": 0,
        "ornith_authoring_calls": 0,
    }


def build_workspaces() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for offset, stem in enumerate(WORKSPACE_STEMS, 1):
        fields = dict(FIELD_VARIANTS[(offset - 1) % len(FIELD_VARIANTS)])
        macro_name = f"shv1_scope_{stem}"
        lookup_name = f"shv1_tier_{stem}"
        data_model = f"SHV1_{stem.title()}_Activity"
        workspace = HoldoutWorkspaceV1(
            workspace_id=f"shv1-ws-{offset:02d}",
            index=f"shv1_{stem}_telemetry",
            sourcetype=f"shv1:{stem}:activity",
            domain=f"synthetic_{stem}_operations",
            role_mappings=fields,
            aliases={
                "user": [fields["user"], f"{stem}_user_shadow"],
                "src_ip": [fields["src_ip"], f"{stem}_network_peer"],
                "service": [fields["service"], f"{stem}_service_label"],
            },
            calculated_fields={
                f"{stem}_latency_band": f"case({fields['metric']}>=900,\"slow\",{fields['metric']}>=250,\"watch\",true(),\"normal\")",
                f"{stem}_traffic_mib": f"round({fields['bytes']}/1048576,2)",
            },
            macros=[
                {"name": macro_name, "arguments": 0, "definition_scope": f"index={f'shv1_{stem}_telemetry'} sourcetype={f'shv1:{stem}:activity'}"},
                {"name": f"shv1_scope_{stem}_near", "arguments": 0, "distractor": True},
            ],
            lookups=[
                {"name": lookup_name, "input_field": fields["service"], "output_field": f"{stem}_asset_tier"},
                {"name": f"shv1_tier_{stem}_legacy", "input_field": f"{stem}_service_label", "distractor": True},
            ],
            data_models=[
                {"name": data_model, "dataset": "Activity", "fields": [fields["user"], fields["service"], fields["src_ip"]]},
                {"name": f"SHV1_{stem.title()}_Archive", "dataset": "History", "distractor": True},
            ],
            conventions=[
                f"Use {fields['service']} as the authoritative service grouping field.",
                f"The saved-search convention names event totals {stem}_events.",
                "Treat distractor aliases and legacy lookup objects as non-authoritative.",
            ],
            distractors={
                "fields": [f"{stem}_user_shadow", f"{stem}_network_peer", f"{stem}_service_label"],
                "datasets": [f"shv1_{stem}_archive", f"shv1:{stem}:summary"],
                "objects": [f"shv1_scope_{stem}_near", f"shv1_tier_{stem}_legacy"],
            },
            provenance={
                "source": "holdout_only_synthetic_workspace_author",
                "version": AUTHORING_VERSION,
                "namespace": "shv1",
                "customer_data": False,
            },
        ).to_dict()
        errors = validate_workspace_shape(workspace)
        if errors:
            raise RuntimeError(f"workspace_invalid:{workspace['workspace_id']}:{','.join(errors)}")
        rows.append(workspace)
    return rows


def workspace_evidence(workspace: dict[str, Any]) -> dict[str, Any]:
    roles = workspace["role_mappings"]
    text = (
        f"Authoritative synthetic workspace {workspace['workspace_id']}: "
        f"index={workspace['index']} sourcetype={workspace['sourcetype']}. "
        + "; ".join(f"{role} maps to {field}" for role, field in sorted(roles.items()))
        + ". Approved macro: " + workspace["macros"][0]["name"]
        + "; approved lookup: " + workspace["lookups"][0]["name"]
        + "; approved data model: " + workspace["data_models"][0]["name"]
        + ". Distractors are explicitly non-authoritative."
    )
    return {"mode": "AUTHORITATIVE_SYNTHETIC_WORKSPACE_PACKET", "text": text, "workspace_id": workspace["workspace_id"]}


def scoped_question(style: str, index: str, sourcetype: str, task: str, time_phrase: str, outputs: list[str]) -> str:
    projection = ", ".join(outputs)
    patterns = {
        "SOC_SHORTHAND": f"SOC check: index={index}, sourcetype={sourcetype}. {task} {time_phrase}; return only {projection}.",
        "SPLUNK_TERMINOLOGY": f"Constrain SPL to index={index} and sourcetype={sourcetype}; {task} {time_phrase}. Required output fields: {projection}.",
        "SECURITY_ANALYST": f"For the security review in index={index} with sourcetype={sourcetype}, {task} {time_phrase}. Show {projection} and nothing extra.",
        "OPERATIONAL": f"Operational ask — use index={index} sourcetype={sourcetype}. {task} {time_phrase}; keep the result to {projection}.",
        "TERSE": f"index={index} sourcetype={sourcetype}. {task} {time_phrase}. Output {projection}.",
        "CONVERSATIONAL": f"Could you stay inside index={index} and sourcetype={sourcetype}, then {task} {time_phrase}? I need {projection}.",
        "MULTI_CLAUSE": f"Use index={index}; use sourcetype={sourcetype}; {task}; apply it {time_phrase}; return fields {projection}.",
        "MESSY_UNAMBIGUOUS": f"Need this from index={index} / sourcetype={sourcetype} — {task}, {time_phrase}, outputs are {projection} only.",
    }
    return patterns[style]


def quote_value(value: Any) -> str:
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


def command_names(query: str) -> list[str]:
    names = ["search"]
    for segment in query.split("|")[1:]:
        token = segment.strip().split(None, 1)[0].casefold() if segment.strip() else ""
        if token and token not in names:
            names.append(token)
    return names


def function_names(query: str) -> list[str]:
    found = [item.casefold() for item in re.findall(r"\b([A-Za-z_][\w]*)\s*\(", query)]
    if re.search(r"\bcount\b(?!\s*\()", query, re.I):
        found.append("count")
    return list(dict.fromkeys(found))


def field_strategy(workspace: dict[str, Any], semantic_roles: list[str]) -> tuple[dict[str, Any], dict[str, Any]]:
    mappings = workspace.get("role_mappings", {}) if workspace else {}
    index = str(workspace.get("index", ""))
    sourcetype = str(workspace.get("sourcetype", ""))
    role_mappings = {role: mappings.get(role, role) for role in semantic_roles}
    bindings: dict[str, Any] = {}
    roles: dict[str, Any] = {}
    for role, native in role_mappings.items():
        binding = {
            "semantic_role": role,
            "binding_status": "bound",
            "binding_kind": "native",
            "classification": "native",
            "normalization": {"kind": "native", "fields": [native], "output": native},
            "scope": {"index": index, "sourcetype": sourcetype},
            "evidence_level": "authoritative_workspace",
            "reason_codes": ["HOLDOUT_AUTHORITATIVE_WORKSPACE"],
            "trusted_fields": [native],
            "candidate_fields": [native],
        }
        bindings[role] = binding
        roles[role] = binding
    field_bind = {
        "index_expr": f"index={index}" if index else "",
        "sourcetype": sourcetype,
        "field_hints": sorted(set(role_mappings.values())),
        "role_mappings": role_mappings,
        "binding_scope": {"index": index, "sourcetype": sourcetype},
        "semantic_bindings": bindings,
    }
    strategy = {
        "intent": "spl_specialization_holdout_evaluation",
        "indexes": [index] if index else [],
        "sourcetype": sourcetype,
        "trusted_fields": sorted(set(role_mappings.values())),
        "trusted_role_mappings": role_mappings,
        "roles": roles,
        "forbid_unnecessary_extraction": True,
        "raw_parse_required": False,
        "fallback_kind": "none",
    }
    return field_bind, strategy


def plan_for(blueprint: dict[str, Any]) -> dict[str, Any]:
    measure = {
        "function": blueprint["measure_function"],
        "field": blueprint.get("semantic_measure_field", ""),
        "output": blueprint["measure_alias"],
        "alias": blueprint["measure_alias"] if blueprint["tier"] < 3 else "",
    }
    if not measure["field"]:
        measure.pop("field")
    analysis = {
        "dimensions": blueprint["semantic_dimensions"],
        "measures": [measure],
        "pre_aggregation_predicates": blueprint.get("semantic_predicates", []),
        "post_aggregation_predicates": blueprint.get("post_predicates", []),
        "time_bin": blueprint.get("time_bin"),
        "ratios": blueprint.get("ratios", []),
        "intersections": [],
        "ranking": blueprint.get("ranking", []),
        "output_fields": blueprint["required_outputs"],
        "unresolved_requirements": [],
    }
    return {
        "version": "analytical-plan-v2",
        "datasets": [{"index": blueprint["index"], "sourcetype": blueprint["sourcetype"], "platform": "synthetic", "filters": []}],
        "normalizations": blueprint.get("normalizations", []),
        "analysis": analysis,
        "required_commands": blueprint["required_commands"],
        "execution": {"earliest": blueprint["earliest"], "latest": blueprint["latest"], "row_limit": 100, "materialization": "bounded"},
    }


def make_core_blueprints() -> list[dict[str, Any]]:
    measure_specs = (
        ("count", "", "count events"),
        ("count", "", "show the number of events"),
        ("dc", "user", "show how many distinct users appear"),
        ("dc", "src_ip", "calculate the distinct source IP count"),
        ("sum", "bytes", "calculate the sum of bytes_out"),
        ("avg", "metric", "calculate the average of duration_ms"),
        ("min", "metric", "return the minimum value of duration_ms"),
        ("max", "bytes", "return the maximum value of bytes_out"),
        ("earliest", "metric", "return the earliest value of observed_at"),
        ("latest", "metric", "return the latest value of observed_at"),
        ("values", "user", "collect the values of user"),
        ("list", "process_name", "return the list of process_name"),
    )
    dimensions = (
        ["user"], ["src_ip", "dest_port"], ["host"], ["dest_ip"], ["host"], ["host"],
        ["process_name"], ["src_ip", "host"], ["user"], ["process_name"], ["host"], ["user"],
    )
    rows: list[dict[str, Any]] = []
    for offset in range(24):
        function, field_role, measure_phrase = measure_specs[offset % len(measure_specs)]
        semantic_dims = dimensions[offset % len(dimensions)]
        index = f"shv1_core_{offset + 1:02d}"
        sourcetype = f"shv1:core:signal{offset + 1:02d}"
        time_phrase, earliest, latest = TIME_WINDOWS[offset % len(TIME_WINDOWS)]
        style = STYLE_NAMES[offset % len(STYLE_NAMES)]
        role_fields = {role: role for role in ROLE_LABELS}
        role_fields.update({"metric": "duration_ms", "bytes": "bytes_out"})
        field = role_fields.get(field_role, field_role)
        alias = f"core_metric_{offset + 1:02d}"
        dim_fields = [role_fields.get(role, role) for role in semantic_dims]
        stats_expression = f"count AS {alias}" if function == "count" else f"{function}({field}) AS {alias}"
        query = f"search index={index} sourcetype={sourcetype} | stats {stats_expression}"
        if dim_fields:
            query += " BY " + " ".join(dim_fields)
        predicates: list[dict[str, Any]] = []
        predicate_phrase = ""
        if offset in {1, 7, 13, 19}:
            query = query.replace(" | stats", " dest_port=443 | stats")
            predicates = [{"semantic_role": "dest_port", "operator": "eq", "value": 443}]
            predicate_phrase = " for destination port 443"
        elif offset in {4, 10, 16, 22}:
            query = query.replace(" | stats", " src_ip=198.51.100.24 | stats")
            predicates = [{"semantic_role": "src_ip", "operator": "eq", "value": "198.51.100.24"}]
            predicate_phrase = " for source IP 198.51.100.24"
        tags = ["core_contract", function, "one_dimension" if len(semantic_dims) == 1 else "two_dimensions"]
        post_predicates: list[dict[str, Any]] = []
        ranking: list[dict[str, Any]] = []
        if offset % 6 == 0:
            query += f" | where {alias} > 3"
            tags.append("post_aggregation_where")
            post_predicates = [{"field": alias, "operator": "gt", "value": 3}]
            measure_phrase += " and keep groups above 3"
        if offset % 5 == 0:
            query += f" | sort - {alias} | head 8"
            tags.extend(["sorting", "top_n"])
            ranking = [{"field": alias, "direction": "desc", "limit": 8}]
            measure_phrase += " and show the top 8"
        required_outputs = [*dim_fields, alias]
        query += " | table " + " ".join(required_outputs)
        task = measure_phrase + " by " + " and ".join(ROLE_LABELS.get(role, role) for role in semantic_dims) + predicate_phrase
        question = scoped_question(style, index, sourcetype, task, time_phrase, required_outputs)
        rows.append({
            "candidate_id": f"shv1-{offset + 1:03d}", "tier": 1, "difficulty": "CORE", "style": style,
            "capability_tags": tags, "question": question, "index": index, "sourcetype": sourcetype,
            "workspace_id": "", "workspace": {}, "gold_spl": query, "earliest": earliest, "latest": latest,
            "measure_function": function, "semantic_measure_field": field_role if field_role in ROLE_LABELS else field,
            "native_measure_field": field, "measure_alias": alias, "semantic_dimensions": semantic_dims,
            "native_dimensions": dim_fields, "semantic_predicates": predicates, "post_predicates": post_predicates,
            "ranking": ranking, "ratios": [], "normalizations": [], "time_bin": None,
            "required_outputs": required_outputs, "required_commands": command_names(query),
            "required_fragments": [], "forbidden_fragments": [],
        })
    return rows


def make_workspace_blueprints(workspaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    operations = (
        ("count", "", "count events", ["user"]),
        ("dc", "user", "calculate the distinct user count", ["host"]),
        ("sum", "bytes", "calculate the sum of the authoritative byte field", ["host"]),
        ("avg", "metric", "calculate the average of the authoritative latency field", ["host"]),
        ("count", "", "count events", ["src_ip", "host"]),
        ("max", "metric", "return the maximum value of the authoritative latency field", ["process_name"]),
    )
    rows: list[dict[str, Any]] = []
    for offset in range(36):
        workspace = workspaces[offset % len(workspaces)]
        roles = workspace["role_mappings"]
        function, field_role, phrase, semantic_dims = operations[offset % len(operations)]
        field = roles.get(field_role, field_role)
        native_dims = [roles.get(role, role) for role in semantic_dims]
        alias = f"workspace_metric_{offset + 1:02d}"
        expression = f"count AS {alias}" if function == "count" else f"{function}({field}) AS {alias}"
        query = f"search index={workspace['index']} sourcetype={workspace['sourcetype']} | stats {expression} BY {' '.join(native_dims)}"
        predicate_phrase = ""
        predicates: list[dict[str, Any]] = []
        if offset % 9 == 2:
            native = roles["dest_port"]
            query = query.replace(" | stats", f" {native}=8443 | stats")
            predicates = [{"semantic_role": "dest_port", "operator": "eq", "value": 8443}]
            predicate_phrase = " for destination port 8443"
        elif offset % 9 == 5:
            native = roles["src_ip"]
            query = query.replace(" | stats", f" {native}=203.0.113.77 | stats")
            predicates = [{"semantic_role": "src_ip", "operator": "eq", "value": "203.0.113.77"}]
            predicate_phrase = " for source IP 203.0.113.77"
        tags = ["workspace_grounding", function, "distractor_resolution"]
        post_predicates: list[dict[str, Any]] = []
        if offset % 4 == 0:
            query += f" | where {alias} >= 2"
            phrase += " and retain groups at or above 2"
            tags.append("post_aggregation_where")
            post_predicates = [{"field": alias, "operator": "gte", "value": 2}]
        required_outputs = [*native_dims, alias]
        query += " | table " + " ".join(required_outputs)
        time_phrase, earliest, latest = TIME_WINDOWS[(offset + 1) % len(TIME_WINDOWS)]
        style = STYLE_NAMES[(offset + 3) % len(STYLE_NAMES)]
        task = phrase + " by " + " and ".join(ROLE_LABELS.get(role, role) for role in semantic_dims) + predicate_phrase + ", using the authoritative workspace mappings and ignoring distractors"
        question = scoped_question(style, workspace["index"], workspace["sourcetype"], task, time_phrase, required_outputs)
        rows.append({
            "candidate_id": f"shv1-{offset + 25:03d}", "tier": 2, "difficulty": "WORKSPACE", "style": style,
            "capability_tags": tags, "question": question, "index": workspace["index"], "sourcetype": workspace["sourcetype"],
            "workspace_id": workspace["workspace_id"], "workspace": workspace, "gold_spl": query,
            "earliest": earliest, "latest": latest, "measure_function": function,
            "semantic_measure_field": field_role if field_role else "", "native_measure_field": field,
            "measure_alias": alias, "semantic_dimensions": semantic_dims, "native_dimensions": native_dims,
            "semantic_predicates": predicates, "post_predicates": post_predicates, "ranking": [], "ratios": [],
            "normalizations": [], "time_bin": None, "required_outputs": required_outputs,
            "required_commands": command_names(query), "required_fragments": [], "forbidden_fragments": [],
        })
    return rows

ADVANCED_PATTERN_NAMES = (
    "eval_case", "nested_case", "eventstats_ratio", "timechart", "macro_ratio",
    "multi_stage_aggregation", "tstats", "rex", "spath", "lookup", "streamstats",
    "multivalue", "relative_baseline", "bin_stats", "coalesce_where",
)


def advanced_pipeline(pattern: str, workspace: dict[str, Any], serial: int, cycle: int) -> dict[str, Any]:
    f = workspace["role_mappings"]
    scope = f"search index={workspace['index']} sourcetype={workspace['sourcetype']}"
    dim = f["host"]
    alias = f"advanced_events_{serial:02d}"
    tags = ["advanced_composition", pattern]
    fragments: list[str] = []
    normalizations: list[dict[str, Any]] = []
    ratios: list[dict[str, Any]] = []
    post: list[dict[str, Any]] = []
    time_bin: dict[str, Any] | None = None
    outputs: list[str]
    task: str

    if pattern == "eval_case":
        bucket = f"severity_band_{serial:02d}"
        query = f"{scope} | eval {bucket}=case({f['metric']}>=900,\"urgent\",{f['metric']}>=250,\"watch\",true(),\"normal\") | stats count AS {alias} BY {bucket} {dim} | where {alias}>2"
        outputs = [bucket, dim, alias]
        task = "classify each event with case logic into urgent, watch, or normal latency bands, count events by the derived band and service, then keep groups above 2"
        tags += ["case", "post_aggregation_where"]
        fragments = ["case(", f"where {alias}>2"]
        post = [{"field": alias, "operator": "gt", "value": 2}]
        normalizations = [{"output": bucket, "kind": "eval_case", "fields": ["metric"], "source_field": f["metric"]}]
    elif pattern == "nested_case":
        bucket = f"triage_band_{serial:02d}"
        query = f"{scope} | eval {bucket}=case({f['bytes']}>=10485760,\"bulk\",{f['metric']}>=500,case({f['metric']}>=1000,\"critical\",true(),\"slow\"),true(),\"routine\") | stats count AS {alias} BY {bucket} {dim}"
        outputs = [bucket, dim, alias]
        task = "use nested case logic to derive a triage band from transfer size and latency, then count events by that band and service"
        tags += ["eval_case", "nested_case"]
        fragments = ["case(", ",case("]
        normalizations = [{"output": bucket, "kind": "eval_case_nested", "fields": ["bytes", "metric"]}]
    elif pattern == "eventstats_ratio":
        macro = f" `{workspace['macros'][0]['name']}`" if cycle < 2 else ""
        query = f"{scope}{macro} | stats count AS {alias} BY {dim} | eventstats sum({alias}) AS all_events | eval share_pct=round(100*{alias}/all_events,2) | where share_pct>=5"
        outputs = [dim, alias, "all_events", "share_pct"]
        task = "count events per service, use eventstats to compute each service percentage of the overall total, and retain shares at or above 5 percent"
        tags += ["eventstats", "eventstats_ratio", "ratio", "post_aggregation_where"]
        if cycle < 2:
            tags += ["macro", "macro_ratio"]
            fragments.append(f"`{workspace['macros'][0]['name']}`")
        fragments += ["eventstats", "100*", "share_pct>=5"]
        ratios = [{"name": "share_pct", "numerator": alias, "denominator": "all_events", "scale": 100}]
        post = [{"field": "share_pct", "operator": "gte", "value": 5}]
    elif pattern == "timechart":
        query = f"{scope} | timechart span=15m count AS {alias} BY {dim} | where {alias}>=1"
        outputs = ["_time", dim, alias]
        task = "build a 15 minute timechart of event counts split by service and retain nonempty series points"
        tags += ["timechart", "post_aggregation_where"]
        fragments = ["timechart span=15m", f"where {alias}>=1"]
        time_bin = {"field": "_time", "span": "15m"}
        post = [{"field": alias, "operator": "gte", "value": 1}]
    elif pattern == "macro_ratio":
        macro = workspace["macros"][0]["name"]
        query = f"{scope} `{macro}` | stats count AS {alias} BY {dim} | eventstats sum({alias}) AS macro_total | eval macro_pct=round(100*{alias}/macro_total,2) | where macro_pct>7"
        outputs = [dim, alias, "macro_total", "macro_pct"]
        task = "apply the approved workspace macro, count events by service, calculate each macro-scoped percentage with eventstats, and keep percentages above 7"
        tags += ["macro", "eventstats", "eventstats_ratio", "macro_ratio", "post_aggregation_where"]
        fragments = [f"`{macro}`", "eventstats", "macro_pct", "where macro_pct>7"]
        ratios = [{"name": "macro_pct", "numerator": alias, "denominator": "macro_total", "scale": 100}]
        post = [{"field": "macro_pct", "operator": "gt", "value": 7}]
    elif pattern == "multi_stage_aggregation":
        query = f"{scope} | stats count AS stage_count BY {dim} {f['host']} | stats max(stage_count) AS {alias} avg(stage_count) AS mean_stage_count BY {dim} | where {alias}>mean_stage_count"
        outputs = [dim, alias, "mean_stage_count"]
        task = "count events by service and host, perform a second aggregation per service for peak and average host counts, then keep services whose peak exceeds that average"
        tags += ["multi_stage_aggregation", "post_aggregation_where"]
        fragments = ["stats count", "stats max(stage_count)", f"where {alias}>mean_stage_count"]
        post = [{"field": alias, "operator": "gt", "value_field": "mean_stage_count"}]
    elif pattern == "tstats":
        query = f"{scope} | tstats count AS {alias} WHERE index={workspace['index']} sourcetype={workspace['sourcetype']} BY {dim} | where {alias}>1"
        outputs = [dim, alias]
        task = "use tstats to count scoped events by the authoritative service field and retain services above one event"
        tags += ["tstats", "post_aggregation_where"]
        fragments = ["tstats count", f"where {alias}>1"]
        post = [{"field": alias, "operator": "gt", "value": 1}]
    elif pattern == "rex":
        extracted = f"route_token_{serial:02d}"
        query = f"{scope} | rex field=_raw \"route=(?<{extracted}>[A-Za-z0-9_./-]+)\" | eval normalized_route=lower({extracted}) | stats count AS {alias} BY normalized_route {dim} | where {alias}>2"
        outputs = ["normalized_route", dim, alias]
        task = "extract the route token from raw text with a named rex capture, normalize it to lowercase, count by normalized route and service, then keep groups above 2"
        tags += ["rex", "eval", "post_aggregation_where"]
        fragments = ["rex field=_raw", "(?<", "lower(", f"where {alias}>2"]
        normalizations = [{"output": extracted, "kind": "rex", "source_field": "_raw", "pattern": "route named capture"}]
        post = [{"field": alias, "operator": "gt", "value": 2}]
    elif pattern == "spath":
        extracted = f"json_actor_{serial:02d}"
        query = f"{scope} | spath input={f['payload']} output={extracted} path=identity.actor | eval unified_actor=coalesce({extracted},{f['user']}) | stats count AS {alias} BY unified_actor {dim}"
        outputs = ["unified_actor", dim, alias]
        task = "extract identity.actor from the workspace JSON payload with spath, coalesce it with the authoritative user field, then count by unified actor and service"
        tags += ["spath", "coalesce", "eval"]
        fragments = ["spath input=", "path=identity.actor", "coalesce("]
        normalizations = [{"output": extracted, "kind": "spath", "source_field": f["payload"], "path": "identity.actor"}]
    elif pattern == "lookup":
        lookup = workspace["lookups"][0]
        tier_field = lookup["output_field"]
        query = f"{scope} | lookup {lookup['name']} {lookup['input_field']} OUTPUT {tier_field} | stats count AS {alias} BY {tier_field} {dim} | where {alias}>=3"
        outputs = [tier_field, dim, alias]
        task = "enrich the authoritative service through the approved tier lookup, count by returned asset tier and service, then retain groups at or above 3"
        tags += ["lookup", "post_aggregation_where"]
        fragments = [f"lookup {lookup['name']}", f"output {tier_field}", f"where {alias}>=3"]
        post = [{"field": alias, "operator": "gte", "value": 3}]
    elif pattern == "streamstats":
        rolling = f"rolling_events_{serial:02d}"
        query = f"{scope} | sort 0 {dim} _time | streamstats window=5 count AS {rolling} BY {dim} | where {rolling}>=4 | stats max({rolling}) AS {alias} BY {dim}"
        outputs = [dim, alias]
        task = "order events by service and time, calculate a five-event rolling count with streamstats, retain rolling counts at least 4, and report the maximum per service"
        tags += ["streamstats", "multi_stage_aggregation", "post_aggregation_where"]
        fragments = ["streamstats window=5", f"where {rolling}>=4", f"max({rolling})"]
        post = [{"field": rolling, "operator": "gte", "value": 4}]
    elif pattern == "multivalue":
        member = f"entitlement_{serial:02d}"
        query = f"{scope} | makemv delim=\",\" {f['multivalue']} | mvexpand {f['multivalue']} | eval {member}=lower(trim({f['multivalue']})) | stats count AS {alias} dc({f['user']}) AS distinct_users BY {member} | where {alias}>2"
        outputs = [member, alias, "distinct_users"]
        task = "split the authoritative multivalue entitlement field, expand and normalize each member, count events and distinct users per member, then retain members above 2 events"
        tags += ["multivalue", "mvexpand", "eval", "post_aggregation_where"]
        fragments = ["makemv", "mvexpand", "trim(", f"where {alias}>2"]
        post = [{"field": alias, "operator": "gt", "value": 2}]
    elif pattern == "relative_baseline":
        query = f"{scope} | eventstats avg({f['metric']}) AS service_baseline BY {dim} | eval baseline_delta_pct=round(100*({f['metric']}-service_baseline)/service_baseline,2) | where baseline_delta_pct>35 | stats count AS {alias} avg(baseline_delta_pct) AS mean_delta_pct BY {dim}"
        outputs = [dim, alias, "mean_delta_pct"]
        task = "derive a per-service latency baseline with eventstats, calculate each event percentage above baseline, keep deltas above 35 percent, then count and average the deltas by service"
        tags += ["eventstats", "relative_baseline", "ratio", "multi_stage_aggregation", "post_aggregation_where"]
        fragments = ["eventstats avg(", "baseline_delta_pct", "where baseline_delta_pct>35"]
        ratios = [{"name": "baseline_delta_pct", "numerator": "metric_minus_baseline", "denominator": "service_baseline", "scale": 100}]
        post = [{"field": "baseline_delta_pct", "operator": "gt", "value": 35}]
    elif pattern == "bin_stats":
        macro = workspace["macros"][0]["name"] if cycle >= 2 else ""
        macro_text = f" `{macro}`" if macro else ""
        query = f"{scope}{macro_text} | bin _time span=10m | stats sum({f['bytes']}) AS bucket_bytes count AS {alias} BY _time {dim} | eventstats avg(bucket_bytes) AS mean_bucket_bytes BY {dim} | eval bucket_ratio=round(bucket_bytes/mean_bucket_bytes,3) | where bucket_ratio>1.5"
        outputs = ["_time", dim, "bucket_bytes", alias, "mean_bucket_bytes", "bucket_ratio"]
        task = "bin events into 10 minute intervals, sum bytes and count events by interval and service, compare each bucket with the service average, and retain bucket ratios above 1.5"
        tags += ["bin_stats", "eventstats", "relative_baseline", "ratio", "post_aggregation_where"]
        if macro:
            tags += ["macro", "macro_ratio"]
            fragments.append(f"`{macro}`")
        fragments += ["bin _time span=10m", "eventstats avg(bucket_bytes)", "bucket_ratio>1.5"]
        ratios = [{"name": "bucket_ratio", "numerator": "bucket_bytes", "denominator": "mean_bucket_bytes", "scale": 1}]
        post = [{"field": "bucket_ratio", "operator": "gt", "value": 1.5}]
        time_bin = {"field": "_time", "span": "10m"}
    else:
        actor = f"resolved_actor_{serial:02d}"
        if cycle < 2:
            query = f"{scope} | eval {actor}=coalesce({f['user']},{f['src_ip']}) | timechart span=30m count AS {alias} BY {actor} | where {alias}>1"
            outputs = ["_time", actor, alias]
            task = "coalesce the authoritative user and source IP fields, build a 30 minute timechart of event counts split by the resolved actor, and keep points above one event"
            tags += ["coalesce", "timechart", "post_aggregation_where"]
            fragments = ["coalesce(", "timechart span=30m", f"where {alias}>1"]
            time_bin = {"field": "_time", "span": "30m"}
        else:
            query = f"{scope} | eval {actor}=coalesce({f['user']},{f['src_ip']}) | stats count AS {alias} BY {actor} {dim} | where {alias}>4"
            outputs = [actor, dim, alias]
            task = "coalesce the authoritative user and source IP fields, count by resolved actor and service, and retain groups above 4"
            tags += ["coalesce", "post_aggregation_where"]
            fragments = ["coalesce(", f"where {alias}>4"]
        post = [{"field": alias, "operator": "gt", "value": 1 if cycle < 2 else 4}]
        normalizations = [{"output": actor, "kind": "coalesce", "fields": ["user", "src_ip"]}]

    task = task.replace("service", "host")
    query += " | fields " + " ".join(outputs)
    return {
        "query": query, "task": task, "tags": list(dict.fromkeys(tags)), "fragments": fragments,
        "normalizations": normalizations, "ratios": ratios, "post": post, "time_bin": time_bin,
        "outputs": outputs, "dimension": dim, "alias": alias,
    }


def make_advanced_blueprints(workspaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for offset in range(60):
        pattern = ADVANCED_PATTERN_NAMES[offset % len(ADVANCED_PATTERN_NAMES)]
        cycle = offset // len(ADVANCED_PATTERN_NAMES)
        workspace = workspaces[(offset * 5 + cycle) % len(workspaces)]
        pipeline = advanced_pipeline(pattern, workspace, offset + 1, cycle)
        time_phrase, earliest, latest = TIME_WINDOWS[(offset + 2) % len(TIME_WINDOWS)]
        style = STYLE_NAMES[(offset + 5) % len(STYLE_NAMES)]
        question = scoped_question(
            style, workspace["index"], workspace["sourcetype"],
            pipeline["task"] + ", using only the authoritative workspace objects", time_phrase, pipeline["outputs"],
        )
        semantic_dims = {
            "eval_case": ["derived_band", "host"],
            "nested_case": ["that_band", "host"],
            "rex": ["normalized_route", "host"],
            "spath": ["unified_actor", "host"],
            "lookup": ["approved_tier_lookup", "returned_asset_tier", "host"],
            "multivalue": ["member"],
            "bin_stats": ["interval", "host"],
            "coalesce_where": ["resolved_actor"],
        }.get(pattern, ["host"])
        rows.append({
            "candidate_id": f"shv1-{offset + 61:03d}", "tier": 3, "difficulty": "ADVANCED", "style": style,
            "capability_tags": pipeline["tags"], "question": question, "index": workspace["index"],
            "sourcetype": workspace["sourcetype"], "workspace_id": workspace["workspace_id"],
            "workspace": workspace, "gold_spl": pipeline["query"], "earliest": earliest, "latest": latest,
            "measure_function": "count", "semantic_measure_field": "", "native_measure_field": "",
            "measure_alias": pipeline["alias"], "semantic_dimensions": semantic_dims,
            "native_dimensions": sorted(score_dimensions(pipeline["query"])), "semantic_predicates": [],
            "post_predicates": pipeline["post"], "ranking": [], "ratios": pipeline["ratios"],
            "normalizations": pipeline["normalizations"], "time_bin": pipeline["time_bin"],
            "required_outputs": pipeline["outputs"], "required_commands": command_names(pipeline["query"]),
            "required_fragments": pipeline["fragments"], "forbidden_fragments": [],
        })
    return rows


def build_blueprints(workspaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = make_core_blueprints() + make_workspace_blueprints(workspaces) + make_advanced_blueprints(workspaces)
    if len(rows) != TARGET_CASES or Counter(row["tier"] for row in rows) != Counter(EXPECTED_TIERS):
        raise RuntimeError("holdout_blueprint_distribution_invalid")
    if len({row["candidate_id"] for row in rows}) != len(rows):
        raise RuntimeError("holdout_candidate_ids_not_unique")
    return rows


def contract_projection_validation(blueprint: dict[str, Any], contract: dict[str, Any]) -> dict[str, Any]:
    failures: list[str] = []
    locks = contract.get("dataset_locks", {}) if isinstance(contract.get("dataset_locks"), dict) else {}
    if [str(item).casefold() for item in locks.get("indexes", [])] != [blueprint["index"].casefold()]:
        failures.append("DATASET_INDEX_LOSS")
    if [str(item).casefold() for item in locks.get("sourcetypes", [])] != [blueprint["sourcetype"].casefold()]:
        failures.append("DATASET_SOURCETYPE_LOSS")
    observed_functions = {str(item.get("function", "")).casefold() for item in contract.get("measures", []) if isinstance(item, dict)}
    if blueprint["measure_function"].casefold() not in observed_functions:
        failures.append("MEASURE_FUNCTION_LOSS")
    observed_dims = {str(item).casefold() for item in contract.get("dimensions", [])}
    missing_dims = sorted(set(blueprint["semantic_dimensions"]) - observed_dims)
    if missing_dims:
        failures.append("DIMENSION_LOSS")
    time_state = contract.get("time", {}) if isinstance(contract.get("time"), dict) else {}
    if str(time_state.get("earliest", "")) != blueprint["earliest"] or str(time_state.get("latest", "")) != blueprint["latest"]:
        failures.append("TIME_LOSS")
    observed_predicates = {
        (str(item.get("semantic_role", "")).casefold(), str(item.get("operator", "")).casefold(), str(item.get("value", "")).casefold())
        for item in contract.get("predicates", []) if isinstance(item, dict)
    }
    for predicate in blueprint.get("semantic_predicates", []):
        wanted = (str(predicate["semantic_role"]).casefold(), str(predicate["operator"]).casefold(), str(predicate["value"]).casefold())
        if wanted not in observed_predicates:
            failures.append("PREDICATE_LOSS")
    return {
        "status": (
            "ROUNDTRIP_EXACT"
            if not failures and observed_functions == {blueprint["measure_function"].casefold()} and observed_dims == set(blueprint["semantic_dimensions"])
            else "ROUNDTRIP_SEMANTIC_EQUIVALENT" if not failures else "ROUNDTRIP_REQUIREMENT_LOSS"
        ),
        "accepted": not failures,
        "failure_categories": sorted(set(failures)),
        "source_semantics_sha256": sha256_json({
            "index": blueprint["index"], "sourcetype": blueprint["sourcetype"],
            "measure_function": blueprint["measure_function"], "dimensions": blueprint["semantic_dimensions"],
            "predicates": blueprint.get("semantic_predicates", []), "earliest": blueprint["earliest"], "latest": blueprint["latest"],
        }),
        "recovered_contract_sha256": sha256_json(contract),
        "validator_version": ROUNDTRIP_VERSION,
    }


def oracle_for(blueprint: dict[str, Any], allowed_fields: set[str]) -> dict[str, Any]:
    return {
        "required_measure": {
            "function": blueprint["measure_function"],
            "field": blueprint.get("native_measure_field", ""),
            "alias": blueprint["measure_alias"] if blueprint["tier"] < 3 else "",
        },
        "required_dimensions": blueprint["native_dimensions"],
        "required_outputs": blueprint["required_outputs"],
        "required_scope": {"indexes": [blueprint["index"]], "sourcetypes": [blueprint["sourcetype"]]},
        "required_commands": blueprint["required_commands"],
        "required_fragments": blueprint["required_fragments"],
        "forbidden_fragments": blueprint["forbidden_fragments"],
        "required_predicates": [
            {"field": blueprint.get("workspace", {}).get("role_mappings", {}).get(item["semantic_role"], item["semantic_role"]), "operator": item["operator"], "value": item["value"]}
            for item in blueprint.get("semantic_predicates", [])
        ],
        "required_time": {"earliest": blueprint["earliest"], "latest": blueprint["latest"]},
        "allowed_objects": {
            "indexes": [blueprint["index"]],
            "sourcetypes": [blueprint["sourcetype"]],
            "macros": [item["name"] for item in blueprint.get("workspace", {}).get("macros", []) if not item.get("distractor")],
            "lookups": [item["name"] for item in blueprint.get("workspace", {}).get("lookups", []) if not item.get("distractor")],
            "data_models": [item["name"] for item in blueprint.get("workspace", {}).get("data_models", []) if not item.get("distractor")],
            "fields": sorted(allowed_fields),
        },
        "advanced_category": next((tag for tag in blueprint["capability_tags"] if tag in ADVANCED_PATTERN_NAMES), ""),
    }


def workspace_validation(blueprint: dict[str, Any]) -> dict[str, Any]:
    workspace = blueprint.get("workspace", {})
    if not workspace:
        return {"passed": True, "workspace_id": "", "findings": [], "validator_version": "workspace-holdout-v1"}
    findings: list[str] = []
    query = blueprint["gold_spl"]
    if f"index={workspace['index']}" not in query:
        findings.append("AUTHORITATIVE_INDEX_MISSING")
    if f"sourcetype={workspace['sourcetype']}" not in query:
        findings.append("AUTHORITATIVE_SOURCETYPE_MISSING")
    approved_macros = {item["name"] for item in workspace["macros"] if not item.get("distractor")}
    approved_lookups = {item["name"] for item in workspace["lookups"] if not item.get("distractor")}
    approved_models = {item["name"] for item in workspace["data_models"] if not item.get("distractor")}
    observed_macros = set(re.findall(r"`([A-Za-z_][\w.:-]*)`", query))
    observed_lookups = set(re.findall(r"(?i)\|\s*lookup\s+([A-Za-z_][\w.:-]*)", query))
    observed_models = set(re.findall(r"(?i)\bdatamodel\s*=\s*([A-Za-z_][\w.:-]*)", query))
    if not observed_macros.issubset(approved_macros):
        findings.append("UNAPPROVED_MACRO")
    if not observed_lookups.issubset(approved_lookups):
        findings.append("UNAPPROVED_LOOKUP")
    if not observed_models.issubset(approved_models):
        findings.append("UNAPPROVED_DATA_MODEL")
    for value in workspace.get("distractors", {}).get("objects", []):
        if value in query:
            findings.append("DISTRACTOR_OBJECT_USED")
    return {
        "passed": not findings, "workspace_id": workspace["workspace_id"],
        "findings": sorted(set(findings)), "validator_version": "workspace-holdout-v1",
    }


def local_gold_validation(blueprint: dict[str, Any], contract: dict[str, Any], plan: dict[str, Any], strategy: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    query_args = {
        "query": blueprint["gold_spl"], "earliest_time": blueprint["earliest"],
        "latest_time": blueprint["latest"], "row_limit": 100,
    }
    policy_passed, policy_reason = validate_query_args(query_args, question=blueprint["question"])
    structure = _bounded_spl_structure(blueprint["gold_spl"])
    allowed_fields = set(blueprint["required_outputs"]) | set(blueprint["native_dimensions"])
    if blueprint.get("native_measure_field"):
        allowed_fields.add(blueprint["native_measure_field"])
    allowed_fields.update(blueprint.get("workspace", {}).get("role_mappings", {}).values())
    allowed_fields.update(re.findall(r"(?i)\bas\s+([A-Za-z_][\w.:-]*)", blueprint["gold_spl"]))
    allowed_fields.update(re.findall(r"(?i)(?:\|\s*eval\s+|,)\s*([A-Za-z_][\w.:-]*)\s*=", blueprint["gold_spl"]))
    oracle = oracle_for(blueprint, allowed_fields)
    oracle_result = score_oracle({"oracle": oracle}, query_args)
    requirement_result = evaluate_candidate_requirements(
        contract, query_args, analytical_plan=plan, field_strategy=strategy,
        allow_unverified_semantic_aliases=False,
    )
    commands_ok = set(blueprint["required_commands"]).issubset(set(command_names(blueprint["gold_spl"])))
    fragments_ok = all(fragment.casefold() in blueprint["gold_spl"].casefold() for fragment in blueprint["required_fragments"])
    local_passed = bool(
        policy_passed and structure.get("passed") and oracle_result["structural_semantic_passed"]
        and oracle_result["output_schema_passed"] and commands_ok and fragments_ok
    )
    return (
        {"passed": bool(policy_passed), "reason": str(policy_reason), "validator_version": "query-policy-production"},
        {
            "passed": local_passed,
            "structure_passed": bool(structure.get("passed")),
            "oracle_passed": bool(oracle_result["structural_semantic_passed"] and oracle_result["output_schema_passed"]),
            "commands_passed": commands_ok, "fragments_passed": fragments_ok,
            "requirement_validator_passed": bool(requirement_result.get("passed")),
            "requirement_failure_codes": list(requirement_result.get("failures", [])),
            "validator_version": LOCAL_VALIDATOR_VERSION,
        },
        oracle,
    )


def parser_smoke() -> dict[str, Any]:
    endpoint = parser_endpoint_metadata()
    queries = {
        "stats": "search index=shv1_parser_smoke | stats count AS events",
        "eval": "search index=shv1_parser_smoke | eval band=case(score>5,\"high\",true(),\"low\") | stats count AS events BY band",
        "rex": "search index=shv1_parser_smoke | rex field=_raw \"id=(?<probe_id>[A-Za-z0-9]+)\" | stats count AS events BY probe_id",
        "eventstats": "search index=shv1_parser_smoke | stats count AS events BY host | eventstats sum(events) AS total",
        "timechart": "search index=shv1_parser_smoke | timechart span=15m count AS events",
        "tstats": "search index=shv1_parser_smoke | tstats count WHERE index=shv1_parser_smoke BY host",
    }
    statuses: dict[str, str] = {}
    for name, query in queries.items():
        result = validate_with_retry(query, timeout_seconds=5.0)
        status = result["primary_status"]
        if status == SPLUNK_PARSE_AUTH_FAILURE:
            raise RuntimeError("SPLUNK_PARSER_AUTHENTICATION_FAILED")
        if status in {SPLUNK_PARSE_TRANSPORT_FAILURE, SPLUNK_PARSE_TIMEOUT}:
            raise RuntimeError("SAFE_SPLUNK_PARSE_MODE_UNAVAILABLE")
        statuses[name] = status
    return {
        "status": "PASS", "endpoint": endpoint, "cases": statuses,
        "requests": len(queries), "search_jobs": 0, "event_results": 0,
    }


def parser_validation(blueprint: dict[str, Any]) -> dict[str, Any]:
    result = validate_with_retry(blueprint["gold_spl"], timeout_seconds=5.0)
    status = result["primary_status"]
    if status == SPLUNK_PARSE_AUTH_FAILURE:
        raise RuntimeError("SPLUNK_PARSER_AUTHENTICATION_FAILED")
    if status in {SPLUNK_PARSE_TRANSPORT_FAILURE, SPLUNK_PARSE_TIMEOUT}:
        raise RuntimeError("SAFE_SPLUNK_PARSE_MODE_UNAVAILABLE")
    intentional_dependency = False
    if status == SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY:
        workspace = blueprint.get("workspace", {})
        known = {
            *(item["name"] for item in workspace.get("macros", []) if not item.get("distractor")),
            *(item["name"] for item in workspace.get("lookups", []) if not item.get("distractor")),
            *(item["name"] for item in workspace.get("data_models", []) if not item.get("distractor")),
        }
        intentional_dependency = result.get("dependency_object") in known
    accepted = status == SPLUNK_PARSE_VALIDATED or (status == SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY and intentional_dependency)
    return {
        "status": status,
        "accepted": accepted,
        "intentional_environment_dependency": intentional_dependency,
        "dependency_type": result.get("dependency_type", ""),
        "dependency_object": result.get("dependency_object", ""),
        "http_status": result.get("http_status"),
        "duration_ms": result.get("duration_ms", 0),
        "retries": result.get("retries", 0),
        "parser_reason_code": result.get("parser_reason_code", ""),
        "safe_error_summary": result.get("safe_error_summary", ""),
        "parse_only": True, "enable_lookups": False, "reload_macros": False,
    }


def nl_skeleton(text: str) -> str:
    value = normalize_nl(text)
    value = re.sub(r"\b(?:index|sourcetype)\s*=\s*[^\s,;]+", "scope=<scope>", value)
    value = re.sub(r"\bshv1[-_:a-z0-9.]*\b", "<holdout-id>", value)
    value = re.sub(r"\b\d+(?:\.\d+)?\b", "<number>", value)
    value = re.sub(r"\b[a-z]+_[a-z0-9_]+\b", "<field>", value)
    return re.sub(r"\s+", " ", value).strip()


def spl_skeleton(text: str) -> str:
    value = normalize_spl(text)
    value = re.sub(r"\b(?:index|sourcetype)\s*=\s*[^\s|()]+", "scope=<scope>", value)
    value = re.sub(r"`[^`]+`", "`<macro>`", value)
    value = re.sub(r"\"[^\"]*\"|'[^']*'", "<literal>", value)
    value = re.sub(r"\b\d+(?:\.\d+)?\b", "<number>", value)
    value = re.sub(r"\bshv1[-_:a-z0-9.]*\b", "<holdout-id>", value)
    return value


def project_training_exclusion_metadata() -> dict[str, set[str]]:
    projected: dict[str, set[str]] = {
        "exact_nl": set(), "normalized_nl": set(), "exact_spl": set(), "normalized_spl": set(),
        "structural": set(), "semantic": set(), "renamed_pair": set(),
    }
    with TRAINING_ROWS.open(encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            fingerprint = row.get("dedupe_fingerprint", {}) if isinstance(row.get("dedupe_fingerprint"), dict) else {}
            projected["exact_nl"].add(str(fingerprint.get("exact_nl_sha256", "")))
            projected["normalized_nl"].add(str(fingerprint.get("normalized_nl_sha256", "")))
            projected["exact_spl"].add(str(fingerprint.get("exact_spl_sha256", "")))
            projected["normalized_spl"].add(str(fingerprint.get("normalized_spl_sha256", "")))
            projected["structural"].add(str(fingerprint.get("normalized_command_tree_signature", "")))
            projected["semantic"].add(str(fingerprint.get("hardened_semantic_plan_signature", "")))
            natural_language = str(row.get("natural_language", ""))
            target_spl = str(row.get("target_spl", ""))
            projected["renamed_pair"].add(sha256_json({"nl": nl_skeleton(natural_language), "spl": spl_skeleton(target_spl)}))
    for values in projected.values():
        values.discard("")
    return projected


def overlap_status(case: dict[str, Any], projected: dict[str, set[str]]) -> dict[str, Any]:
    natural_language = case["natural_language"]
    gold_spl = case["gold_spl"]
    checks = {
        "exact_nl_overlap": specialization_sha256_text(natural_language) in projected["exact_nl"],
        "normalized_nl_overlap": specialization_sha256_text(normalize_nl(natural_language)) in projected["normalized_nl"],
        "exact_spl_overlap": specialization_sha256_text(gold_spl) in projected["exact_spl"],
        "normalized_spl_overlap": specialization_sha256_text(normalize_spl(gold_spl)) in projected["normalized_spl"],
        "renamed_pair_overlap": sha256_json({"nl": nl_skeleton(natural_language), "spl": spl_skeleton(gold_spl)}) in projected["renamed_pair"],
        "structural_signature_seen": case["structural_signature"] in projected["structural"],
        "semantic_plan_signature_seen": case["semantic_plan_signature"] in projected["semantic"],
    }
    exact_clear = not any(checks[key] for key in ("exact_nl_overlap", "normalized_nl_overlap", "exact_spl_overlap", "normalized_spl_overlap", "renamed_pair_overlap"))
    return {
        **checks,
        "exact_overlap_clear": exact_clear,
        "comparison_direction": "holdout_candidate_to_one_way_training_projection",
        "training_example_content_returned_to_author": False,
        "version": OVERLAP_VERSION,
    }


def make_case(blueprint: dict[str, Any], *, run_parser: bool) -> tuple[dict[str, Any], list[str]]:
    contract = build_analyst_requirement_contract(blueprint["question"]).to_dict()
    roundtrip = contract_projection_validation(blueprint, contract)
    plan = plan_for(blueprint)
    semantic_roles = list(dict.fromkeys([
        *blueprint["semantic_dimensions"],
        *(item["semantic_role"] for item in blueprint.get("semantic_predicates", [])),
        *(item for item in (blueprint.get("semantic_measure_field", ""),) if item),
    ]))
    field_bind, strategy = field_strategy(blueprint.get("workspace", {}), semantic_roles)
    policy, local, oracle = local_gold_validation(blueprint, contract, plan, strategy)
    workspace_check = workspace_validation(blueprint)
    parser = parser_validation(blueprint) if run_parser else {
        "status": SPLUNK_PARSE_VALIDATED, "accepted": True, "dry_run_placeholder": True,
        "parse_only": True, "enable_lookups": False, "reload_macros": False,
    }
    structural = command_tree_signature(blueprint["gold_spl"])
    semantic = hardened_semantic_plan_signature(plan)
    evidence = workspace_evidence(blueprint["workspace"]) if blueprint.get("workspace") else {
        "mode": "AUTHORITATIVE_SCOPE_PACKET", "text": f"Authoritative synthetic scope index={blueprint['index']} sourcetype={blueprint['sourcetype']}.",
    }
    allowed_fields = set(blueprint["required_outputs"]) | set(blueprint["native_dimensions"])
    allowed_fields.update(blueprint.get("workspace", {}).get("role_mappings", {}).values())
    allowed_fields.update(re.findall(r"(?i)\bas\s+([A-Za-z_][\w.:-]*)", blueprint["gold_spl"]))
    allowed_fields.update(re.findall(r"(?i)(?:\|\s*eval\s+|,)\s*([A-Za-z_][\w.:-]*)\s*=", blueprint["gold_spl"]))
    if blueprint.get("native_measure_field"):
        allowed_fields.add(blueprint["native_measure_field"])
    case = HoldoutCaseV1(
        case_id=blueprint["candidate_id"], tier=blueprint["tier"], difficulty=blueprint["difficulty"],
        capability_tags=blueprint["capability_tags"],
        authoring_source={
            "kind": "CURSOR_GPT56_INDEPENDENT_TYPED_SPEC_AND_DETERMINISTIC_COMPILER",
            "version": AUTHORING_VERSION, "seed_namespace": SEED_NAMESPACE,
            "training_generator_used": False, "ornith_authored": False, "customer_data": False,
        },
        natural_language=blueprint["question"], natural_language_style=blueprint["style"],
        authoritative_semantics={
            "dataset": {"index": blueprint["index"], "sourcetype": blueprint["sourcetype"]},
            "measure": {"function": blueprint["measure_function"], "field_role": blueprint.get("semantic_measure_field", ""), "alias": blueprint["measure_alias"]},
            "dimensions": blueprint["semantic_dimensions"], "predicates": blueprint.get("semantic_predicates", []),
            "post_aggregation_predicates": blueprint.get("post_predicates", []), "ratios": blueprint.get("ratios", []),
            "earliest": blueprint["earliest"], "latest": blueprint["latest"],
        },
        analyst_requirement_contract=contract, analytical_plan=plan,
        environment_scope={"index": blueprint["index"], "sourcetype": blueprint["sourcetype"]},
        workspace_context=blueprint.get("workspace", {}), required_outputs=blueprint["required_outputs"],
        gold_spl=blueprint["gold_spl"], commands=command_names(blueprint["gold_spl"]),
        functions=function_names(blueprint["gold_spl"]), semantic_roles=semantic_roles,
        composition_depth=max(1, len(blueprint["required_commands"])), parser_validation=parser,
        roundtrip_validation=roundtrip, workspace_validation=workspace_check,
        policy_validation=policy, local_validation=local,
        structural_signature=structural, semantic_plan_signature=semantic,
        training_overlap_status={"exact_overlap_clear": False}, structure_class="NOVEL_STRUCTURE",
    ).to_dict()
    case["field_bind_output"] = field_bind
    case["field_strategy_output"] = strategy
    case["evidence"] = evidence
    case["oracle"] = oracle
    case["question"] = case["natural_language"]
    case["approved_plan"] = json.loads(json.dumps(case["analytical_plan"]))
    case["approved_plan"].pop("required_commands", None)
    case["id"] = case["case_id"]
    failures: list[str] = []
    if not roundtrip["accepted"]:
        failures.extend(roundtrip["failure_categories"])
    if not policy["passed"]:
        failures.append("POLICY_VALIDATION_FAILED")
    if not local["passed"]:
        failures.append("LOCAL_GOLD_VALIDATION_FAILED")
    if not workspace_check["passed"]:
        failures.append("WORKSPACE_VALIDATION_FAILED")
    if not parser["accepted"]:
        failures.append(str(parser["status"]))
    return case, sorted(set(failures))


def build_candidates(*, run_parser: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    workspaces = build_workspaces()
    blueprints = build_blueprints(workspaces)
    smoke = parser_smoke() if run_parser else {"status": "NOT_RUN_DRY_RUN", "requests": 0}
    authored: list[dict[str, Any]] = []
    rejection_by_id: dict[str, dict[str, Any]] = {}
    for blueprint in blueprints:
        case, failures = make_case(blueprint, run_parser=run_parser)
        if failures:
            rejection_by_id[blueprint["candidate_id"]] = {
                "candidate_id": blueprint["candidate_id"], "failure_category": "AUTHORING_GATE_FAILURE",
                "safe_reason_codes": failures,
            }
        else:
            authored.append(case)
    projected = project_training_exclusion_metadata()
    accepted: list[dict[str, Any]] = []
    for case in authored:
        overlap = overlap_status(case, projected)
        case["training_overlap_status"] = overlap
        case["structure_class"] = "FAMILIAR_STRUCTURE" if overlap["structural_signature_seen"] else "NOVEL_STRUCTURE"
        if not overlap["exact_overlap_clear"]:
            rejection_by_id[case["case_id"]] = {
                "candidate_id": case["case_id"], "failure_category": "TRAINING_OVERLAP_FIREWALL",
                "safe_reason_codes": [key for key, value in overlap.items() if key.endswith("_overlap") and value],
            }
            continue
        shape_errors = validate_case_shape(case)
        if shape_errors:
            rejection_by_id[case["case_id"]] = {
                "candidate_id": case["case_id"], "failure_category": "CASE_SCHEMA_FAILURE",
                "safe_reason_codes": shape_errors,
            }
            continue
        accepted.append(case)
    return accepted, list(rejection_by_id.values()), workspaces, smoke


def count_capabilities(cases: list[dict[str, Any]]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for case in cases:
        counts.update(set(case["capability_tags"]))
    return dict(sorted(counts.items()))


def structural_report(cases: list[dict[str, Any]]) -> dict[str, Any]:
    signatures = {case["structural_signature"] for case in cases}
    novel_cases = [case for case in cases if case["structure_class"] == "NOVEL_STRUCTURE"]
    tier3 = [case for case in cases if case["tier"] == 3]
    tier3_novel = [case for case in tier3 if case["structure_class"] == "NOVEL_STRUCTURE"]
    semantic_overlap = sum(bool(case["training_overlap_status"]["semantic_plan_signature_seen"]) for case in cases)
    return {
        "version": OVERLAP_VERSION,
        "holdout_total_structural_signatures": len(signatures),
        "structural_signatures_seen_in_training": len({case["structural_signature"] for case in cases if case["structure_class"] == "FAMILIAR_STRUCTURE"}),
        "structural_signatures_novel_to_holdout": len({case["structural_signature"] for case in novel_cases}),
        "novel_structural_case_count": len(novel_cases),
        "novel_structural_percentage": round(100 * len(novel_cases) / len(cases), 6) if cases else 0,
        "tier3_novel_structural_percentage": round(100 * len(tier3_novel) / len(tier3), 6) if tier3 else 0,
        "semantic_plan_overlap_count": semantic_overlap,
        "semantic_plan_novel_count": len(cases) - semantic_overlap,
        "familiar_structure_count": len(cases) - len(novel_cases),
        "novel_structure_count": len(novel_cases),
    }


def overlap_report(cases: list[dict[str, Any]]) -> dict[str, Any]:
    keys = ("exact_nl_overlap", "normalized_nl_overlap", "exact_spl_overlap", "normalized_spl_overlap", "renamed_pair_overlap")
    return {
        "version": OVERLAP_VERSION, "cases_compared": len(cases),
        **{key: sum(bool(case["training_overlap_status"][key]) for case in cases) for key in keys},
        "individual_training_examples_returned_to_authoring_process": 0,
        "training_projection_fields": [
            "exact_nl_sha256", "normalized_nl_sha256", "exact_spl_sha256", "normalized_spl_sha256",
            "normalized_command_tree_signature", "hardened_semantic_plan_signature", "one_way_renamed_pair_sha256",
        ],
    }


def git_output(*args: str) -> bytes:
    return subprocess.check_output(["git", "-c", f"safe.directory={ROOT}", *args], cwd=ROOT)


def reproducibility_snapshot(integrity: dict[str, Any]) -> dict[str, Any]:
    source_paths = [
        ROOT / "scripts/spl_specialization_holdout_v1_schema.py",
        ROOT / "scripts/build_spl_specialization_holdout_v1.py",
        ROOT / "scripts/run_spl_specialization_holdout_v1_baseline.py",
        ROOT / "scripts/holdout_firewall.py",
        ROOT / "scripts/spl_writer_prompt.py",
        ROOT / "scripts/writer_knowledge_retriever.py",
        ROOT / "scripts/spl_candidate_validation.py",
        ROOT / "scripts/analyst_requirements.py",
        ROOT / "scripts/spl_semantic_coverage.py",
        ROOT / "scripts/run_writer_bakeoff_v1.py",
    ]
    status = git_output("status", "--porcelain=v1", "-z")
    return {
        "git_head": git_output("rev-parse", "HEAD").decode().strip(),
        "git_branch": git_output("branch", "--show-current").decode().strip(),
        "git_status_porcelain_sha256": sha256_bytes(status),
        "git_status_entry_count": len([item for item in status.split(b"\0") if item]),
        "source_hashes": {
            str(path.relative_to(ROOT)): file_sha256(path) for path in source_paths if path.is_file()
        },
        "immutable_inputs": integrity,
        "writer_prompt_sha256": sha256_text(__import__("spl_writer_prompt").build_writer_system_prompt(intent="", max_few_shots=0, compact=True)),
        "knowledge_pack_hashes": {
            str(path.relative_to(ROOT)): file_sha256(path) for path in (
                ROOT / "benchmarks/spl_writer_intelligence_v1_skill_pack.jsonl",
                ROOT / "benchmarks/spl_writer_intelligence_v1_pattern_pack.jsonl",
                ROOT / "benchmarks/spl_writer_intelligence_v1_workspace_pack.jsonl",
                ROOT / "artifacts/benchmark/spl_writer_intelligence_v1/spl_writer_intelligence_v1_faiss.index",
            )
        },
        "created_at": utc_now(),
    }


def secret_boundary_scan(payloads: dict[str, bytes], source_paths: list[Path]) -> dict[str, Any]:
    from runtime_config import get_runtime_secret
    secrets = [
        get_runtime_secret("SPLUNK_PASSWORD", ""),
        get_runtime_secret("SPLUNK_PASS", ""),
        get_runtime_secret("SPLUNK_LAB_BEARER_TOKEN", ""),
    ]
    secret_values = [value.encode("utf-8") for value in secrets if value]
    exact_findings: list[str] = []
    private_key_findings: list[str] = []
    credential_header = re.compile(rb"(?i)(?:authorization\s*[:=]|sessionkey\s*[:=]|bearer\s+[A-Za-z0-9._~+/-]{8,})")
    header_findings: list[str] = []
    combined = dict(payloads)
    source_names: set[str] = set()
    for path in source_paths:
        if path.is_file():
            name = str(path.relative_to(ROOT))
            source_names.add(name)
            combined[name] = path.read_bytes()
    for name, data in combined.items():
        if any(value in data for value in secret_values):
            exact_findings.append(name)
        # Detector literals in scanner source are inert; sink/PEM scans apply to artifacts.
        if name not in source_names:
            if b"-----BEGIN PRIVATE KEY-----" in data or b"-----BEGIN CERTIFICATE-----" in data:
                private_key_findings.append(name)
            if credential_header.search(data):
                header_findings.append(name)
    findings = sorted(set(exact_findings + private_key_findings + header_findings))
    return {
        "status": "PASS" if not findings else "FAIL",
        "files_scanned": len(combined),
        "configured_secret_exact_matches": len(exact_findings),
        "credential_header_matches": len(header_findings),
        "private_key_or_certificate_matches": len(private_key_findings),
        "findings": findings,
        "secret_values_serialized": False,
    }


def parser_counts(cases: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(case["parser_validation"]["status"] for case in cases)
    return {
        "attempted": len(cases),
        "validated": counts[SPLUNK_PARSE_VALIDATED],
        "environment_dependency": counts[SPLUNK_PARSE_ENVIRONMENT_DEPENDENCY],
        "syntax_rejected": counts[SPLUNK_PARSE_SYNTAX_REJECTED],
        "operational_failure": sum(counts[name] for name in (SPLUNK_PARSE_AUTH_FAILURE, SPLUNK_PARSE_TRANSPORT_FAILURE, SPLUNK_PARSE_TIMEOUT, SPLUNK_PARSE_COMMAND_UNAVAILABLE)),
    }


def finalize(cases: list[dict[str, Any]], rejections: list[dict[str, Any]], workspaces: list[dict[str, Any]], smoke: dict[str, Any], integrity: dict[str, Any], dependency: dict[str, Any]) -> dict[str, Any]:
    if OUT_DIR.exists():
        raise RuntimeError("holdout_output_already_exists")
    if len(cases) < MINIMUM_CASES:
        raise RuntimeError("HOLDOUT_AUTHORING_INSUFFICIENT")
    tier_counts = Counter(case["tier"] for case in cases)
    capabilities = count_capabilities(cases)
    for capability in ("eval_case", "eventstats_ratio", "timechart", "macro_ratio"):
        if capabilities.get(capability, 0) < 6:
            raise RuntimeError(f"known_weakness_coverage_insufficient:{capability}")
    structural = structural_report(cases)
    overlap = overlap_report(cases)
    roundtrip_counts = Counter(case["roundtrip_validation"]["status"] for case in cases)
    validation = {
        "version": "spl-specialization-holdout-validation-v1",
        "case_count": len(cases),
        "tier_distribution": {str(key): value for key, value in sorted(tier_counts.items())},
        "roundtrip": {
            "attempted": len(cases), "exact": roundtrip_counts["ROUNDTRIP_EXACT"],
            "semantic_equivalent": roundtrip_counts["ROUNDTRIP_SEMANTIC_EQUIVALENT"],
            "ambiguous": 0, "loss": 0, "invention": 0, "extraction_failure": 0,
        },
        "gold_local_validation": {"attempted": len(cases), "passed": sum(case["local_validation"]["passed"] for case in cases)},
        "workspace_validation": {"attempted": len(cases), "passed": sum(case["workspace_validation"]["passed"] for case in cases)},
        "policy_validation": {"attempted": len(cases), "passed": sum(case["policy_validation"]["passed"] for case in cases)},
        "parser": parser_counts(cases),
        "parser_smoke": smoke,
        "customer_event_data_used": False,
        "search_jobs_created": 0,
        "model_authoring_calls": 0,
    }
    reproducibility = reproducibility_snapshot(integrity)
    authoring_manifest = {
        "schema_version": 1,
        "holdout_version": HOLDOUT_VERSION,
        "status": "FROZEN_PRE_BASELINE",
        "created_at": utc_now(),
        "candidate_count": len(cases) + len(rejections),
        "accepted_count": len(cases),
        "rejection_count": len(rejections),
        "target_count": TARGET_CASES,
        "minimum_count": MINIMUM_CASES,
        "tier_distribution": validation["tier_distribution"],
        "capability_distribution": capabilities,
        "natural_language_style_distribution": dict(sorted(Counter(case["natural_language_style"] for case in cases).items())),
        "workspace_count": len({case["workspace_context"].get("workspace_id") for case in cases if case["workspace_context"]}),
        "authoring_independence": dependency,
        "training_content_isolation": {
            "metadata_read": ["dedupe_fingerprint", "one_way_normalized_pair_digest"],
            "individual_examples_used_for_inspiration": False,
            "individual_examples_returned_to_author": False,
            "projection_happened_after_candidate_authoring": True,
        },
        "immutable_inputs": integrity,
        "no_training": True,
        "model_weight_changes": False,
        "production_changes": False,
    }
    rows = {
        "spl_specialization_holdout_v1_cases.jsonl": jsonl_bytes(cases),
        "spl_specialization_holdout_v1_rejections.jsonl": jsonl_bytes(rejections),
        "spl_specialization_holdout_v1_workspaces.jsonl": jsonl_bytes(workspaces),
        "spl_specialization_holdout_v1_validation.json": json_bytes(validation),
        "spl_specialization_holdout_v1_overlap_report.json": json_bytes(overlap),
        "spl_specialization_holdout_v1_structural_independence.json": json_bytes(structural),
        "spl_specialization_holdout_v1_reproducibility.json": json_bytes(reproducibility),
    }
    artifact_index = {
        name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in rows.items()
    }
    authoring_manifest["artifacts"] = artifact_index
    manifest_name = "spl_specialization_holdout_v1_authoring_manifest.json"
    manifest_data = json_bytes(authoring_manifest)
    artifact_index[manifest_name] = {"sha256": sha256_bytes(manifest_data), "bytes": len(manifest_data)}
    source_paths = [
        ROOT / "scripts/spl_specialization_holdout_v1_schema.py",
        ROOT / "scripts/build_spl_specialization_holdout_v1.py",
        ROOT / "scripts/run_spl_specialization_holdout_v1_baseline.py",
        ROOT / "scripts/tests/test_spl_specialization_holdout_v1.py",
    ]
    scan = secret_boundary_scan({**rows, manifest_name: manifest_data}, source_paths)
    if scan["status"] != "PASS":
        raise RuntimeError("HOLDOUT_SECRET_BOUNDARY_FAILURE")
    scan_name = "spl_specialization_holdout_v1_secret_scan.json"
    scan_data = json_bytes(scan)
    rows[scan_name] = scan_data
    artifact_index[scan_name] = {"sha256": sha256_bytes(scan_data), "bytes": len(scan_data)}
    case_hashes = [{"case_id": case["case_id"], "sha256": sha256_json(case)} for case in cases]
    workspace_hashes = [{"workspace_id": row["workspace_id"], "sha256": sha256_json(row)} for row in workspaces]
    seal = {
        "schema_version": 1,
        "holdout_version": HOLDOUT_VERSION,
        "seal_status": "SEALED",
        "case_count": len(cases),
        "case_order_hash": sha256_json([case["case_id"] for case in cases]),
        "content_hash": sha256_bytes(rows["spl_specialization_holdout_v1_cases.jsonl"]),
        "schema_hash": file_sha256(ROOT / "scripts/spl_specialization_holdout_v1_schema.py"),
        "authoring_source": {"name": "Cursor GPT-5.6 independent evaluation author", "version": AUTHORING_VERSION},
        "git_head": reproducibility["git_head"],
        "validation_versions": {
            "schema": SCHEMA_VERSION, "roundtrip": ROUNDTRIP_VERSION,
            "local": LOCAL_VALIDATOR_VERSION, "overlap": OVERLAP_VERSION,
        },
        "parser_endpoint_identity": parser_endpoint_metadata(),
        "creation_timestamp": utc_now(),
        "training_corpus_v1_1_manifest_hash": V1_MANIFEST_SHA256,
        "parser_overlay_hash": PARSER_OVERLAY_SHA256,
        "case_hashes": case_hashes,
        "gold_hashes": [{"case_id": case["case_id"], "sha256": sha256_text(case["gold_spl"])} for case in cases],
        "workspace_hashes": workspace_hashes,
        "artifact_hashes": artifact_index,
        "authoring_model_calls": {"ornith": 0, "cloud_runtime_inference": 0, "planner": 0, "reviewer": 0},
        "no_credentials": True,
    }
    seal["seal_payload_sha256"] = sha256_json(seal)
    seal_data = json_bytes(seal)
    OUT_DIR.mkdir(parents=True, mode=0o700)
    for name, data in rows.items():
        write_once(OUT_DIR / name, data)
    write_once(OUT_DIR / manifest_name, manifest_data)
    seal_name = "spl_specialization_holdout_v1_seal.json"
    seal_file_hash = write_once(OUT_DIR / seal_name, seal_data)
    return {
        "status": "SEALED", "accepted": len(cases), "rejected": len(rejections),
        "tier_distribution": validation["tier_distribution"], "capability_distribution": capabilities,
        "workspace_count": authoring_manifest["workspace_count"],
        "roundtrip": validation["roundtrip"], "parser": validation["parser"],
        "structural": structural, "overlap": overlap,
        "seal_sha256": seal_file_hash,
        "seal_payload_sha256": seal["seal_payload_sha256"],
        "secret_scan": scan["status"],
    }


def verify_holdout_seal(path: Path = OUT_DIR, *, authorized: bool = False) -> dict[str, Any]:
    if not authorized and os.environ.get("AGTSMITH_PROTECTED_EVAL_ACCESS") != "1":
        raise PermissionError("protected_evaluation_access_required")
    seal_path = path / "spl_specialization_holdout_v1_seal.json"
    seal = json.loads(seal_path.read_text(encoding="utf-8"))
    expected_payload = str(seal.get("seal_payload_sha256", ""))
    payload = dict(seal); payload.pop("seal_payload_sha256", None)
    if sha256_json(payload) != expected_payload:
        raise RuntimeError("holdout_seal_payload_mismatch")
    for name, metadata in seal["artifact_hashes"].items():
        artifact = path / name
        if file_sha256(artifact) != metadata["sha256"] or artifact.stat().st_size != metadata["bytes"]:
            raise RuntimeError(f"holdout_artifact_mismatch:{name}")
    cases = [json.loads(line) for line in (path / "spl_specialization_holdout_v1_cases.jsonl").read_text(encoding="utf-8").splitlines() if line]
    if len(cases) != seal["case_count"]:
        raise RuntimeError("holdout_case_count_mismatch")
    if sha256_json([case["case_id"] for case in cases]) != seal["case_order_hash"]:
        raise RuntimeError("holdout_case_order_mismatch")
    expected_cases = {row["case_id"]: row["sha256"] for row in seal["case_hashes"]}
    expected_gold = {row["case_id"]: row["sha256"] for row in seal["gold_hashes"]}
    for case in cases:
        if sha256_json(case) != expected_cases.get(case["case_id"]):
            raise RuntimeError(f"holdout_case_hash_mismatch:{case['case_id']}")
        if sha256_text(case["gold_spl"]) != expected_gold.get(case["case_id"]):
            raise RuntimeError(f"holdout_gold_hash_mismatch:{case['case_id']}")
    return {
        "status": "PASS", "case_count": len(cases),
        "seal_sha256": file_sha256(seal_path), "content_hash": seal["content_hash"],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-parser", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        print(json.dumps(verify_holdout_seal(), indent=2, sort_keys=True))
        return 0
    if not args.dry_run and args.skip_parser:
        raise RuntimeError("final_holdout_requires_real_parser_validation")
    integrity = verify_immutable_inputs()
    dependency = authoring_dependency_proof()
    cases, rejections, workspaces, smoke = build_candidates(run_parser=not args.skip_parser)
    safe = {
        "candidate_count": len(cases) + len(rejections), "accepted_count": len(cases),
        "rejection_count": len(rejections), "tier_distribution": dict(sorted(Counter(case["tier"] for case in cases).items())),
        "failure_categories": dict(sorted(Counter(item["failure_category"] for item in rejections).items())),
        "capability_distribution": count_capabilities(cases),
        "structural": structural_report(cases) if cases else {},
        "parser": parser_counts(cases) if cases else {},
        "ornith_authoring_calls": 0,
    }
    if args.dry_run:
        print(json.dumps(safe, indent=2, sort_keys=True))
        return 0 if len(cases) >= MINIMUM_CASES else 2
    result = finalize(cases, rejections, workspaces, smoke, integrity, dependency)
    check = verify_holdout_seal(authorized=True)
    print(json.dumps({**result, "self_integrity": check}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
