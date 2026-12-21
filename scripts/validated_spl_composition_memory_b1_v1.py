#!/usr/bin/env python3
"""Build and retrieve from the train-only Validated SPL Composition Memory B1.

The memory is a deterministic derivative of hardened V1.1 training records.
It never consumes evaluation examples for generation; public evaluation files
are read only by the contamination checker after records have been built.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping, Sequence

from advanced_composition_v1 import normalize_nl, normalize_spl, structural_spl_signature


ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "validated-spl-composition-memory-b1-v1.0"
BUILDER_VERSION = "validated-spl-composition-memory-b1-builder.1"
TRAIN_PATH = ROOT / "benchmarks/spl_domain_specialization_v1_1/hardened_train.jsonl"
EXPECTED_TRAIN_SHA256 = "4c7f34bfc6569a42ff433cc22bdfd119975198b2ce98b004bb305365e039e774"
EXPECTED_TRAIN_RECORDS = 1937
OUTPUT_DIR = ROOT / "artifacts/benchmark/validated_spl_composition_memory_b1_v1"
EVALUATION_SURFACES = {
    "v1_1_dev": ROOT / "benchmarks/spl_domain_specialization_v1_1/hardened_dev.jsonl",
    "writer_bakeoff_48": ROOT / "benchmarks/writer_bakeoff_v1_corpus.json",
    "advanced_composition_dev_48": ROOT / "benchmarks/advanced_composition_v1/dev.jsonl",
    "advanced_composition_confirmation_24": ROOT / "benchmarks/advanced_composition_v1/confirmation.jsonl",
}
FORBIDDEN_PATH_TOKENS = ("protected", "sealed", "eval21", "holdout")
PLACEHOLDER_RE = re.compile(r"<[A-Z0-9_]+>")
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_:-]{1,63}")


class CompositionMemoryIntegrityError(RuntimeError):
    """Raised when a provenance, schema, contamination, or write-once check fails."""


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _assert_allowed_path(path: Path) -> None:
    lowered = "/".join(path.parts).casefold()
    if any(token in lowered for token in FORBIDDEN_PATH_TOKENS):
        raise CompositionMemoryIntegrityError(f"forbidden_path:{path}")


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    _assert_allowed_path(path)
    rows: list[dict[str, Any]] = []
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise CompositionMemoryIntegrityError(f"non_object_jsonl:{path}:{number}")
        rows.append(value)
    return rows


def _eligible(row: Mapping[str, Any]) -> tuple[bool, str]:
    checks = (
        (row.get("license") == "Apache-2.0", "license"),
        (row.get("quality_class") == "GOLD_DETERMINISTIC", "quality_class"),
        (row.get("source_type") == "PROGRAMMATIC_TYPED_SPL", "source_type"),
        (
            isinstance(row.get("provenance"), Mapping)
            and row["provenance"].get("authoritative_truth") == "DETERMINISTIC_TYPED_SPEC",
            "authoritative_truth",
        ),
        (
            isinstance(row.get("validator_results"), Mapping)
            and row["validator_results"].get("production_gate") is True,
            "production_gate",
        ),
        (
            isinstance(row.get("semantic_result"), Mapping)
            and row["semantic_result"].get("structural_semantic_passed") is True,
            "structural_semantic",
        ),
        (
            isinstance(row.get("semantic_result"), Mapping)
            and row["semantic_result"].get("unsupported_invention_count") == 0,
            "unsupported_invention",
        ),
        (row.get("roundtrip_status") == "ROUNDTRIP_SEMANTIC_EQUIVALENT", "roundtrip"),
        (bool(str(row.get("target_spl", "")).strip()), "target_spl"),
    )
    failed = [name for passed, name in checks if not passed]
    return not failed, ",".join(failed)


def normalized_family(value: object) -> str:
    family = str(value or "unknown").strip().casefold()
    if family.startswith("expansion_"):
        family = re.sub(r"_\d\d$", "", family[len("expansion_") :])
    family = re.sub(r"^timechart_roundtrip_\d+$", "timechart", family)
    family = re.sub(r"^core_([a-z]+)_\d+$", r"core_\1", family)
    family = re.sub(r"^workspace_variant_\d+$", "workspace_variant", family)
    if not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", family):
        raise CompositionMemoryIntegrityError(f"invalid_family:{family}")
    return family


def _generic_field_mapping(row: Mapping[str, Any]) -> dict[str, str]:
    semantic = row.get("semantic_result", {})
    observed = semantic.get("observed", {}) if isinstance(semantic, Mapping) else {}
    objects = observed.get("objects", {}) if isinstance(observed, Mapping) else {}
    fields = set(str(item) for item in objects.get("fields", []) if str(item))
    fields.update(str(item) for item in row.get("semantic_roles", []) if str(item))
    plan = row.get("analytical_plan", {})
    if isinstance(plan, Mapping):
        analysis = plan.get("analysis", {})
        if isinstance(analysis, Mapping):
            fields.update(str(item) for item in analysis.get("output_fields", []) if str(item))
            fields.update(str(item) for item in analysis.get("dimensions", []) if str(item))
            for measure in analysis.get("measures", []):
                if isinstance(measure, Mapping):
                    fields.update(str(measure.get(key, "")) for key in ("field", "name") if str(measure.get(key, "")))
        for norm in plan.get("normalizations", []):
            if isinstance(norm, Mapping):
                fields.add(str(norm.get("output", "")))
                fields.update(str(item) for item in norm.get("fields", []) if str(item))
                fields.add(str(norm.get("source_field", "")))
    fields.discard("")
    fields.difference_update({"_time", "_raw"})
    required_outputs = {
        str(item)
        for item in row.get("analyst_contract", {}).get("required_outputs", [])
        if str(item)
    }
    mapping: dict[str, str] = {}
    output_index = 0
    input_index = 0
    for field in sorted(fields, key=lambda item: (item not in required_outputs, item.casefold())):
        if field in required_outputs:
            output_index += 1
            mapping[field] = f"<OUTPUT_FIELD_{output_index}_FROM_REQUEST>"
        else:
            input_index += 1
            mapping[field] = f"<INPUT_FIELD_{input_index}_FROM_REQUEST_OR_EVIDENCE>"
    return mapping


def _replace_token(text: str, source: str, replacement: str) -> str:
    if not source:
        return text
    return re.sub(rf"(?<![A-Za-z0-9_:]){re.escape(source)}(?![A-Za-z0-9_:])", replacement, text)


def abstract_spl(row: Mapping[str, Any]) -> tuple[str, list[str], dict[str, str]]:
    """Replace all case-local authority with explicit provenance placeholders."""

    query = str(row["target_spl"]).strip()
    semantic = row.get("semantic_result", {})
    observed = semantic.get("observed", {}) if isinstance(semantic, Mapping) else {}
    objects = observed.get("objects", {}) if isinstance(observed, Mapping) else {}
    replacements: dict[str, str] = {}
    for kind, label in (
        ("indexes", "INDEX"),
        ("sourcetypes", "SOURCETYPE"),
        ("lookups", "LOOKUP"),
        ("macros", "MACRO"),
        ("data_models", "DATA_MODEL"),
    ):
        for index, value in enumerate(sorted({str(item) for item in objects.get(kind, []) if str(item)}), start=1):
            replacements[value] = f"<{label}_{index}_FROM_REQUEST_OR_WORKSPACE_EVIDENCE>"
    replacements.update(_generic_field_mapping(row))
    contract = row.get("analyst_contract", {})
    if isinstance(contract, Mapping):
        literal_values: list[str] = []
        for predicate in contract.get("predicates", []):
            if isinstance(predicate, Mapping) and str(predicate.get("value", "")):
                literal_values.append(str(predicate["value"]))
        for literal in contract.get("required_literals", []):
            if isinstance(literal, Mapping) and str(literal.get("value", "")):
                literal_values.append(str(literal["value"]))
            elif str(literal):
                literal_values.append(str(literal))
        for index, value in enumerate(sorted(set(literal_values)), start=1):
            replacements.setdefault(value, f"<LITERAL_{index}_FROM_REQUEST_OR_EVIDENCE>")
    generic = query
    for source in sorted(replacements, key=len, reverse=True):
        generic = _replace_token(generic, source, replacements[source])

    residual_fields = sorted(set(re.findall(r"\bspv(?:11|1)_[A-Za-z0-9_:-]+\b", generic)))
    next_input = 1 + sum(value.startswith("<INPUT_FIELD_") for value in replacements.values())
    for offset, source in enumerate(residual_fields):
        replacement = f"<INPUT_FIELD_{next_input + offset}_FROM_REQUEST_OR_EVIDENCE>"
        replacements[source] = replacement
        generic = _replace_token(generic, source, replacement)

    literal_counter = 0
    def quoted_literal(match: re.Match[str]) -> str:
        nonlocal literal_counter
        quote, content = match.group(1), match.group(2)
        if "<" in content or content in {"", "*"}:
            return match.group(0)
        literal_counter += 1
        return f'{quote}<LITERAL_{literal_counter}_FROM_REQUEST_OR_EVIDENCE>{quote}'

    generic = re.sub(r"""(["'])(.*?)(?<!\\)\1""", quoted_literal, generic)
    protected_placeholders: dict[str, str] = {}
    def protect_placeholder(match: re.Match[str]) -> str:
        token = f"B1PLACEHOLDER{len(protected_placeholders) + 1}"
        protected_placeholders[token] = match.group(0)
        return token

    generic = PLACEHOLDER_RE.sub(protect_placeholder, generic)
    bare_literal_counter = literal_counter
    def bare_literal(match: re.Match[str]) -> str:
        nonlocal bare_literal_counter
        operator, value = match.group(1), match.group(2)
        if re.match(r"\s*\(", match.string[match.end() :]):
            return match.group(0)
        if value.startswith("<") or value in {"*", "true", "false", "null", "now"}:
            return match.group(0)
        if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
            return match.group(0)
        bare_literal_counter += 1
        return f"{operator}<LITERAL_{bare_literal_counter}_FROM_REQUEST_OR_EVIDENCE>"

    generic = re.sub(
        r"((?:!=|<=|>=|=|<|>)\s*)(?!B1PLACEHOLDER\d+\b)([A-Za-z_][A-Za-z0-9_:-]*)\b",
        bare_literal,
        generic,
    )
    for token, placeholder in sorted(protected_placeholders.items(), key=lambda item: len(item[0]), reverse=True):
        generic = generic.replace(token, placeholder)
    number_counter = 0
    def numeric_literal(match: re.Match[str]) -> str:
        nonlocal number_counter
        number_counter += 1
        return f"<NUMBER_{number_counter}_FROM_REQUEST_OR_RECIPE>"

    generic = re.sub(r"(?<![A-Za-z0-9_])(?:\d+(?:\.\d+)?)(?![A-Za-z0-9_])", numeric_literal, generic)
    if re.search(r"\b(?:spv11|spv1)_[A-Za-z0-9_:-]+\b", generic):
        raise CompositionMemoryIntegrityError(f"source_identifier_survived:{row.get('example_id')}")
    for source in replacements:
        if source and re.search(
            rf"(?<![A-Za-z0-9_:]){re.escape(source)}(?![A-Za-z0-9_:])",
            generic,
        ):
            raise CompositionMemoryIntegrityError(f"authority_survived:{row.get('example_id')}:{source}")
    fragments = [segment.strip() for segment in generic.split("|") if segment.strip()]
    return generic, fragments, replacements


def instantiate_validation_witness(generic_spl: str) -> str:
    counters: Counter[str] = Counter()
    assigned: dict[str, str] = {}
    def replace(match: re.Match[str]) -> str:
        placeholder = match.group(0)
        if placeholder in assigned:
            return assigned[placeholder]
        if placeholder.startswith("<INDEX_") or placeholder.startswith("<SOURCETYPE_"):
            value = "*"
        elif placeholder.startswith("<NUMBER_"):
            value = "1"
        elif placeholder.startswith("<LITERAL_"):
            value = "b1_literal"
        elif placeholder.startswith("<LOOKUP_"):
            value = "b1_generic_lookup.csv"
        elif placeholder.startswith("<MACRO_"):
            value = "b1_generic_macro"
        elif placeholder.startswith("<DATA_MODEL_"):
            value = "b1_generic_datamodel"
        else:
            kind = "output" if placeholder.startswith("<OUTPUT_") else "input"
            counters[kind] += 1
            value = f"b1_{kind}_field_{counters[kind]}"
        assigned[placeholder] = value
        return value
    witness = PLACEHOLDER_RE.sub(replace, generic_spl)
    if PLACEHOLDER_RE.search(witness):
        raise CompositionMemoryIntegrityError("unresolved_witness_placeholder")
    return witness


def _grain_after(command: str, before: str) -> str:
    if command == "search":
        return "EVENT"
    if command == "tstats":
        return "AGGREGATE_GROUP"
    if command in {"stats", "chart", "top", "rare"}:
        return "AGGREGATE_GROUP"
    if command == "timechart":
        return "TIME_SERIES_GROUP"
    if command == "mvexpand":
        return "EXPANDED_EVENT" if before in {"RAW_EVENT", "EVENT"} else "EXPANDED_GROUP"
    if command in {"table", "fields"}:
        return "PRESENTATION_TABLE"
    return before if before != "RAW_EVENT" else "EVENT"


def _stage_evidence(command: str) -> list[str]:
    rules = {
        "search": ["source scope and predicates must come from the request or verified workspace evidence"],
        "tstats": ["index or data-model authority and accelerated-field compatibility must be verified"],
        "eval": ["all referenced input fields and literals must be request-bound or evidence-bound"],
        "rex": ["source field and extraction pattern must be explicit; extracted names remain provisional until requested"],
        "spath": ["structured input field and JSON path must be explicit"],
        "lookup": ["lookup object existence, key fields, and output fields require workspace evidence"],
        "bin": ["time or numeric field plus span must be request-bound"],
        "stats": ["measure functions, measure fields, aliases, and grouping dimensions must be explicit"],
        "eventstats": ["aggregate measure and grouping grain must be explicit while event grain is retained"],
        "streamstats": ["ordering field, partition fields, and window/reset semantics must be explicit"],
        "where": ["predicate fields must already exist at the current grain"],
        "mvexpand": ["target field must be confirmed multivalue before expansion"],
        "makemv": ["delimiter or tokenizer semantics must be explicit before multivalue creation"],
        "sort": ["sort fields and direction must be explicit"],
        "head": ["row limit must be request-bound and positive"],
        "table": ["final output fields and exact order must come from the output contract"],
        "fields": ["field retention/removal must preserve every required downstream and final field"],
    }
    return list(rules.get(command, ["command inputs must be request-bound or evidence-bound"]))


def _constraints(commands: Sequence[str]) -> tuple[list[str], list[str]]:
    constraints = [
        "preserve the approved source scope at the first source stage",
        "do not use a field before its producing stage",
        "keep final projection after all fields it consumes are produced",
    ]
    anti_patterns = [
        "never substitute an example index, sourcetype, lookup, macro, data model, field, or literal",
        "never execute a fragment containing unresolved placeholders",
        "never move post-aggregation predicates before their aggregate aliases exist",
    ]
    command_set = set(commands)
    if {"rex", "stats"}.issubset(command_set):
        constraints.append("rex must precede the first consumer aggregation")
        anti_patterns.append("aggregating away _raw before a required rex extraction")
    if {"spath", "stats"}.issubset(command_set):
        constraints.append("spath must precede aggregation of extracted JSON fields")
    if {"mvexpand", "stats"}.issubset(command_set):
        constraints.append("mvexpand must occur before aggregation at expanded-member grain")
        anti_patterns.append("counting parent events when the contract requires expanded-member grain")
    if {"eventstats", "where"}.issubset(command_set):
        constraints.append("eventstats must create peer/global context before where consumes it")
    if "streamstats" in command_set:
        constraints.append("streamstats requires deterministic ordering and explicit partition/window semantics")
        anti_patterns.append("using streamstats without a justified order")
    if {"eval", "stats"}.issubset(command_set):
        constraints.append("derived fields consumed by stats must be produced by an earlier eval")
    if "lookup" in command_set:
        anti_patterns.append("referencing a lookup without verified workspace existence")
    if any("macro" in item for item in commands):
        anti_patterns.append("referencing a macro without verified workspace existence")
    return list(dict.fromkeys(constraints)), list(dict.fromkeys(anti_patterns))


def _record_from_group(family: str, commands: tuple[str, ...], rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    representative = min(rows, key=lambda row: str(row.get("example_id", "")))
    generic_spl, fragments, mapping = abstract_spl(representative)
    stages: list[dict[str, Any]] = []
    before = "RAW_EVENT"
    for index, command in enumerate(commands, start=1):
        after = _grain_after(command, before)
        stages.append(
            {
                "ordinal": index,
                "command": command,
                "input_grain": before,
                "output_grain": after,
                "required_evidence": _stage_evidence(command),
            }
        )
        before = after
    constraints, anti_patterns = _constraints(commands)
    field_placeholders = sorted({value for value in mapping.values() if "FIELD_" in value})
    outputs = sorted({value for value in mapping.values() if value.startswith("<OUTPUT_")})
    inputs = sorted(set(field_placeholders) - set(outputs))
    functions = sorted({str(item).casefold() for row in rows for item in row.get("functions", []) if str(item)})
    retrieval_tokens = sorted(
        set(family.split("_"))
        | set(commands)
        | set(functions)
        | {"composition", "grain", "pipeline"}
    )
    representative_id = str(representative["example_id"])
    group_identity = {"family": family, "commands": list(commands), "representative": representative_id}
    external_commands = {"lookup", "tstats"}
    abstract_only = bool(set(commands) & external_commands) or "`" in generic_spl or " rex " in f" {generic_spl.casefold()} "
    validation_class = (
        "ABSTRACT_PLACEHOLDER_SCHEMA_VALIDATED_EXTERNAL_OR_EXTRACTION_EVIDENCE_REQUIRED"
        if abstract_only
        else "ABSTRACT_PLACEHOLDER_SCHEMA_VALIDATED_WITH_GENERIC_REAL_PARSE_WITNESS_REQUIRED"
    )
    witness = "" if abstract_only else instantiate_validation_witness(generic_spl)
    source_ids = sorted(str(row["example_id"]) for row in rows)
    source_hashes = sorted(sha256_bytes(str(row["target_spl"]).encode("utf-8")) for row in rows)
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_id": "b1-" + sha256_json(group_identity)[:20],
        "family": family,
        "semantic_operation_graph": {
            "nodes": stages,
            "edges": [
                {
                    "from_stage": index,
                    "to_stage": index + 1,
                    "valid_transition": f"{stages[index - 1]['output_grain']}->{stages[index]['input_grain']}",
                }
                for index in range(1, len(stages))
            ],
        },
        "required_command_stages": list(commands),
        "preconditions_required_evidence": sorted(
            {item for stage in stages for item in stage["required_evidence"]}
        ),
        "interface": {
            "inputs": inputs,
            "outputs": outputs,
            "initial_grain": "RAW_EVENT",
            "final_grain": before,
            "valid_transitions": [
                f"{stage['input_grain']}--{stage['command']}-->{stage['output_grain']}"
                for stage in stages
            ],
        },
        "command_interaction_constraints": constraints,
        "anti_patterns": anti_patterns,
        "generic_example": {
            "authority": "GENERIC_SYNTAX_GUIDANCE_ONLY",
            "placeholders_must_be_bound": True,
            "spl": generic_spl,
            "fragments": fragments,
        },
        "validation": {
            "class": validation_class,
            "abstract_fragment_parser_claim": "NOT_CLAIMED",
            "generic_parse_witness": witness,
            "source_validator_provenance": {
                "production_gate": "PASS",
                "semantic_validation": "STRUCTURAL_SEMANTIC_PASS",
                "roundtrip": "ROUNDTRIP_SEMANTIC_EQUIVALENT",
                "source_parser_kinds": sorted(
                    {
                        str(row.get("parser_result", {}).get("kind", ""))
                        for row in rows
                        if isinstance(row.get("parser_result"), Mapping)
                    }
                ),
                "real_splunk_parse_only": "PENDING_B1_BUILD_VALIDATION" if witness else "NOT_MEANINGFUL_FOR_ABSTRACT_EXTERNAL_OBJECT_OR_REX_FRAGMENT",
            },
        },
        "workspace_assumptions": {
            "objects_asserted_to_exist": [],
            "required_binding_rule": "all placeholders must resolve from the request, contract, plan, or verified workspace evidence",
            "workspace_neutral_by_default": True,
        },
        "provenance": {
            "derivation": "DETERMINISTIC_TRAIN_ONLY_NO_MODEL_CALLS",
            "source_artifact": str(TRAIN_PATH.relative_to(ROOT)),
            "source_artifact_sha256": EXPECTED_TRAIN_SHA256,
            "source_split": "train",
            "source_example_ids": source_ids,
            "source_target_spl_sha256": source_hashes,
            "representative_example_id": representative_id,
            "source_record_count": len(rows),
        },
        "training_eligibility": {
            "status": "TRAIN_ELIGIBLE_DERIVATIVE",
            "license": "Apache-2.0",
            "source_split": "train",
            "evaluation_surface_used_for_derivation": False,
            "evaluation_only": False,
        },
        "retrieval": {
            "tokens": retrieval_tokens,
            "command_signature": list(commands),
            "source_functions": functions,
        },
    }
    validate_record(record)
    return record


def validate_record(record: Mapping[str, Any]) -> None:
    required = {
        "schema_version",
        "record_id",
        "family",
        "semantic_operation_graph",
        "required_command_stages",
        "preconditions_required_evidence",
        "interface",
        "command_interaction_constraints",
        "anti_patterns",
        "generic_example",
        "validation",
        "workspace_assumptions",
        "provenance",
        "training_eligibility",
        "retrieval",
    }
    if set(record) != required:
        raise CompositionMemoryIntegrityError(
            f"record_keys:{record.get('record_id')}:{sorted(required - set(record))}:{sorted(set(record) - required)}"
        )
    if record["schema_version"] != SCHEMA_VERSION:
        raise CompositionMemoryIntegrityError("record_schema_version")
    if not re.fullmatch(r"b1-[0-9a-f]{20}", str(record["record_id"])):
        raise CompositionMemoryIntegrityError("record_id")
    commands = record["required_command_stages"]
    if not isinstance(commands, list) or not commands or any(not isinstance(item, str) for item in commands):
        raise CompositionMemoryIntegrityError("record_commands")
    nodes = record["semantic_operation_graph"].get("nodes", [])
    if [node.get("command") for node in nodes] != commands:
        raise CompositionMemoryIntegrityError("record_graph_command_mismatch")
    if [node.get("ordinal") for node in nodes] != list(range(1, len(nodes) + 1)):
        raise CompositionMemoryIntegrityError("record_graph_ordinals")
    generic = record["generic_example"]
    if generic.get("authority") != "GENERIC_SYNTAX_GUIDANCE_ONLY" or generic.get("placeholders_must_be_bound") is not True:
        raise CompositionMemoryIntegrityError("record_false_authority")
    if not PLACEHOLDER_RE.search(str(generic.get("spl", ""))):
        raise CompositionMemoryIntegrityError("record_missing_placeholders")
    if record["workspace_assumptions"].get("objects_asserted_to_exist") != []:
        raise CompositionMemoryIntegrityError("record_workspace_assertion")
    eligibility = record["training_eligibility"]
    if eligibility.get("source_split") != "train" or eligibility.get("evaluation_surface_used_for_derivation") is not False:
        raise CompositionMemoryIntegrityError("record_training_eligibility")
    provenance = record["provenance"]
    if provenance.get("source_artifact_sha256") != EXPECTED_TRAIN_SHA256:
        raise CompositionMemoryIntegrityError("record_source_hash")
    witness = str(record["validation"].get("generic_parse_witness", ""))
    if witness and PLACEHOLDER_RE.search(witness):
        raise CompositionMemoryIntegrityError("record_witness_unresolved")


def composition_memory_schema() -> dict[str, Any]:
    """Versioned public schema; the Python validator enforces cross-field invariants."""
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:agtsmith:validated-spl-composition-memory:b1:v1",
        "title": "Validated SPL Composition Memory B1 record",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "schema_version",
            "record_id",
            "family",
            "semantic_operation_graph",
            "required_command_stages",
            "preconditions_required_evidence",
            "interface",
            "command_interaction_constraints",
            "anti_patterns",
            "generic_example",
            "validation",
            "workspace_assumptions",
            "provenance",
            "training_eligibility",
            "retrieval",
        ],
        "properties": {
            "schema_version": {"const": SCHEMA_VERSION},
            "record_id": {"type": "string", "pattern": "^b1-[0-9a-f]{20}$"},
            "family": {"type": "string", "pattern": "^[a-z][a-z0-9_]{1,63}$"},
            "semantic_operation_graph": {"type": "object"},
            "required_command_stages": {"type": "array", "minItems": 1, "items": {"type": "string"}},
            "preconditions_required_evidence": {"type": "array", "items": {"type": "string"}},
            "interface": {"type": "object"},
            "command_interaction_constraints": {"type": "array", "items": {"type": "string"}},
            "anti_patterns": {"type": "array", "items": {"type": "string"}},
            "generic_example": {"type": "object"},
            "validation": {"type": "object"},
            "workspace_assumptions": {"type": "object"},
            "provenance": {"type": "object"},
            "training_eligibility": {"type": "object"},
            "retrieval": {"type": "object"},
        },
    }


def build_memory() -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    if sha256_file(TRAIN_PATH) != EXPECTED_TRAIN_SHA256:
        raise CompositionMemoryIntegrityError("train_source_hash_changed")
    rows = _load_jsonl(TRAIN_PATH)
    if len(rows) != EXPECTED_TRAIN_RECORDS:
        raise CompositionMemoryIntegrityError(f"train_record_count:{len(rows)}")
    eligible: list[dict[str, Any]] = []
    exclusions: Counter[str] = Counter()
    for row in rows:
        accepted, reason = _eligible(row)
        if accepted:
            eligible.append(row)
        else:
            exclusions[reason] += 1
    groups: dict[tuple[str, tuple[str, ...]], list[dict[str, Any]]] = defaultdict(list)
    for row in eligible:
        commands = tuple(str(item).strip().casefold() for item in row.get("commands", []) if str(item).strip())
        if not commands:
            raise CompositionMemoryIntegrityError(f"missing_commands:{row.get('example_id')}")
        groups[(normalized_family(row.get("source_family")), commands)].append(row)
    records = [
        _record_from_group(family, commands, group)
        for (family, commands), group in sorted(groups.items())
    ]
    ids = [record["record_id"] for record in records]
    if len(ids) != len(set(ids)):
        raise CompositionMemoryIntegrityError("record_id_collision")
    covered = sorted(
        source_id
        for record in records
        for source_id in record["provenance"]["source_example_ids"]
    )
    if covered != sorted(str(row["example_id"]) for row in eligible):
        raise CompositionMemoryIntegrityError("eligible_source_coverage_mismatch")
    report = {
        "schema_version": SCHEMA_VERSION,
        "builder_version": BUILDER_VERSION,
        "derivation": "DETERMINISTIC_TRAIN_ONLY_NO_MODEL_CALLS",
        "source": {
            "path": str(TRAIN_PATH.relative_to(ROOT)),
            "sha256": EXPECTED_TRAIN_SHA256,
            "records": len(rows),
        },
        "eligibility": {
            "eligible_records": len(eligible),
            "excluded_records": len(rows) - len(eligible),
            "exclusion_reasons": dict(sorted(exclusions.items())),
            "license": "Apache-2.0",
            "evaluation_surface_used_for_derivation": False,
        },
        "memory": {
            "record_count": len(records),
            "family_count": len({record["family"] for record in records}),
            "family_record_counts": dict(sorted(Counter(record["family"] for record in records).items())),
            "source_records_covered": len(covered),
            "real_parser_witness_required": sum(bool(record["validation"]["generic_parse_witness"]) for record in records),
            "abstract_external_or_extraction_records": sum(
                not bool(record["validation"]["generic_parse_witness"]) for record in records
            ),
        },
    }
    return records, report, eligible


def _evaluation_rows() -> dict[str, list[dict[str, str]]]:
    result: dict[str, list[dict[str, str]]] = {}
    result["v1_1_dev"] = [
        {"id": str(row["example_id"]), "nl": str(row["natural_language"]), "spl": str(row["target_spl"])}
        for row in _load_jsonl(EVALUATION_SURFACES["v1_1_dev"])
    ]
    writer_path = EVALUATION_SURFACES["writer_bakeoff_48"]
    _assert_allowed_path(writer_path)
    writer = json.loads(writer_path.read_text(encoding="utf-8"))
    result["writer_bakeoff_48"] = [
        {
            "id": str(row["id"]),
            "nl": str(row["question"]),
            "spl": str(row.get("oracle", {}).get("reference_validation_query", "")),
        }
        for row in writer.get("cases", [])
    ]
    for name in ("advanced_composition_dev_48", "advanced_composition_confirmation_24"):
        result[name] = [
            {
                "id": str(row["id"]),
                "nl": str(row["question"]),
                "spl": str(row.get("reference", {}).get("query", "")),
            }
            for row in _load_jsonl(EVALUATION_SURFACES[name])
        ]
    return result


def contamination_report(
    records: Sequence[Mapping[str, Any]], eligible_rows: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """Check after derivation; evaluation content never influences memory creation."""
    source_spl_exact = {str(row["target_spl"]).strip() for row in eligible_rows}
    source_spl_norm = {normalize_spl(str(row["target_spl"])) for row in eligible_rows}
    source_struct = {structural_spl_signature(str(row["target_spl"])) for row in eligible_rows}
    source_nl_exact = {str(row["natural_language"]).strip() for row in eligible_rows}
    source_nl_norm = {normalize_nl(str(row["natural_language"])) for row in eligible_rows}
    memory_spl_exact = {str(row["generic_example"]["spl"]).strip() for row in records}
    memory_spl_norm = {normalize_spl(str(row["generic_example"]["spl"])) for row in records}
    surfaces = _evaluation_rows()
    matrix: dict[str, Any] = {}
    collisions: list[dict[str, str]] = []
    for name, rows in surfaces.items():
        counts = Counter()
        for row in rows:
            spl = row["spl"].strip()
            nl = row["nl"].strip()
            flags = {
                "source_exact_nl": nl in source_nl_exact,
                "source_normalized_nl": normalize_nl(nl) in source_nl_norm,
                "source_exact_spl": spl in source_spl_exact,
                "source_normalized_spl": normalize_spl(spl) in source_spl_norm,
                "source_structural_spl": structural_spl_signature(spl) in source_struct,
                "memory_exact_spl": spl in memory_spl_exact,
                "memory_normalized_spl": normalize_spl(spl) in memory_spl_norm,
            }
            for dimension, collided in flags.items():
                counts[dimension] += bool(collided)
                if collided:
                    collisions.append({"surface": name, "case_id": row["id"], "dimension": dimension})
        matrix[name] = {
            "record_count": len(rows),
            "sha256": sha256_file(EVALUATION_SURFACES[name]),
            "collisions": dict(sorted(counts.items())),
        }
    return {
        "version": "validated-spl-composition-memory-b1-contamination.1",
        "comparison_after_derivation": True,
        "evaluation_used_for_generation_or_retrieval": False,
        "source_artifact": {
            "path": str(TRAIN_PATH.relative_to(ROOT)),
            "sha256": EXPECTED_TRAIN_SHA256,
            "eligible_records": len(eligible_rows),
        },
        "excluded_public_evaluation_surfaces": matrix,
        "collision_count": len(collisions),
        "collisions": collisions,
        "status": "PASS" if not collisions else "FAIL",
    }


def _compact_parser_result(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "version": str(value.get("version", "")),
        "status": str(value.get("status", "")),
        "passed": bool(value.get("passed")),
        "available": bool(value.get("available")),
        "reason_code": str(value.get("reason_code", "")),
        "auth_kind": str(value.get("auth_kind", "")),
        "http_status": value.get("http_status"),
        "commands": list(value.get("commands", [])),
        "duration_ms": int(value.get("duration_ms", 0) or 0),
    }


def validate_real_parser_witnesses(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    from spl_candidate_validation import validate_spl_with_parser

    results: list[dict[str, Any]] = []
    for record in records:
        witness = str(record["validation"]["generic_parse_witness"])
        if not witness:
            continue
        parsed = _compact_parser_result(validate_spl_with_parser(witness))
        results.append({"record_id": record["record_id"], "result": parsed})
    counts = Counter(row["result"]["status"] for row in results)
    all_available = all(row["result"]["available"] for row in results)
    all_passed = all(row["result"]["passed"] for row in results)
    return {
        "version": "validated-spl-composition-memory-b1-parser-validation.1",
        "validation_mode": "REAL_SPLUNK_PARSE_ONLY",
        "execution_performed": False,
        "enable_lookups": False,
        "reload_macros": False,
        "config_source": "existing_runtime_config",
        "credential_material_logged": False,
        "witness_count": len(results),
        "all_available": all_available,
        "all_passed": all_passed,
        "status_counts": dict(sorted(counts.items())),
        "results": results,
        "status": "PASS" if results and all_available and all_passed else "FAIL",
    }


def _tokenize(value: str) -> set[str]:
    stop = {"the", "and", "with", "from", "into", "then", "using", "through", "return", "exactly", "these"}
    return {token.casefold() for token in TOKEN_RE.findall(value) if token.casefold() not in stop}


def retrieve_memory(
    records: Sequence[Mapping[str, Any]],
    *,
    question: str,
    contract: Mapping[str, Any],
    sketch: Mapping[str, Any],
    limit: int = 4,
) -> list[dict[str, Any]]:
    """Deterministic retrieval using request, contract, and untrusted sketch only."""
    if not 1 <= limit <= 8:
        raise CompositionMemoryIntegrityError("retrieval_limit")
    stages = sketch.get("stages", []) if isinstance(sketch, Mapping) else []
    sketch_commands = [
        str(stage.get("command", "")).casefold()
        for stage in stages
        if isinstance(stage, Mapping) and str(stage.get("command", ""))
    ]
    evidence_text = " ".join(
        [
            question,
            json.dumps(contract, sort_keys=True),
            " ".join(
                str(stage.get("purpose", ""))
                for stage in stages
                if isinstance(stage, Mapping)
            ),
        ]
    )
    evidence_tokens = _tokenize(evidence_text)
    scored: list[tuple[int, str, Mapping[str, Any], dict[str, Any]]] = []
    for record in records:
        record_commands = list(record["retrieval"]["command_signature"])
        record_tokens = set(record["retrieval"]["tokens"])
        token_hits = sorted(evidence_tokens & record_tokens)
        command_hits = sum(min(sketch_commands.count(cmd), record_commands.count(cmd)) for cmd in set(record_commands))
        prefix_hits = sum(
            left == right for left, right in zip(sketch_commands, record_commands)
        )
        exact_sequence = bool(sketch_commands and sketch_commands == record_commands)
        length_penalty = abs(len(sketch_commands) - len(record_commands))
        score = 25 * int(exact_sequence) + 5 * command_hits + 3 * prefix_hits + 2 * len(token_hits) - length_penalty
        trace = {
            "score": score,
            "token_hits": token_hits,
            "command_hits": command_hits,
            "prefix_hits": prefix_hits,
            "exact_sequence": exact_sequence,
            "selection_evidence_classes": ["request", "analyst_contract", "model_generated_sketch"],
            "gold_or_reference_used": False,
        }
        scored.append((score, str(record["record_id"]), record, trace))
    selected: list[dict[str, Any]] = []
    for _score, _record_id, record, trace in sorted(scored, key=lambda item: (-item[0], item[1]))[:limit]:
        selected.append(
            {
                "record_id": record["record_id"],
                "family": record["family"],
                "required_command_stages": record["required_command_stages"],
                "preconditions_required_evidence": record["preconditions_required_evidence"],
                "command_interaction_constraints": record["command_interaction_constraints"],
                "anti_patterns": record["anti_patterns"],
                "generic_example": record["generic_example"],
                "workspace_assumptions": record["workspace_assumptions"],
                "retrieval_trace": trace,
            }
        )
    return selected


def load_memory(path: Path | None = None) -> list[dict[str, Any]]:
    memory_path = path or OUTPUT_DIR / "memory.jsonl"
    rows = _load_jsonl(memory_path)
    for row in rows:
        validate_record(row)
    if len({row["record_id"] for row in rows}) != len(rows):
        raise CompositionMemoryIntegrityError("loaded_memory_duplicate_ids")
    return rows


def _write_exclusive(path: Path, data: bytes) -> str:
    with path.open("xb") as handle:
        handle.write(data)
        handle.flush()
    return sha256_bytes(data)


def write_artifacts(
    records: Sequence[Mapping[str, Any]],
    build_report: Mapping[str, Any],
    contamination: Mapping[str, Any],
    parser_report: Mapping[str, Any],
) -> str:
    if OUTPUT_DIR.exists():
        raise CompositionMemoryIntegrityError("b1_output_directory_already_exists")
    if contamination.get("status") != "PASS":
        raise CompositionMemoryIntegrityError("contamination_failed")
    if parser_report.get("status") != "PASS":
        raise CompositionMemoryIntegrityError("real_parser_validation_failed")
    OUTPUT_DIR.mkdir(parents=True, exist_ok=False)
    memory_bytes = b"".join(canonical_bytes(record) + b"\n" for record in records)
    artifact_values: dict[str, Any] = {
        "schema.json": composition_memory_schema(),
        "build_report.json": dict(build_report),
        "contamination_report.json": dict(contamination),
        "parser_validation.json": dict(parser_report),
    }
    hashes = {"memory.jsonl": _write_exclusive(OUTPUT_DIR / "memory.jsonl", memory_bytes)}
    for name, value in artifact_values.items():
        hashes[name] = _write_exclusive(
            OUTPUT_DIR / name, json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        )
    created_at = datetime.now(timezone.utc).isoformat()
    manifest = {
        "schema_version": 1,
        "artifact": "VALIDATED_SPL_COMPOSITION_MEMORY_B1_V1",
        "created_at": created_at,
        "write_once": True,
        "immutable": True,
        "builder_version": BUILDER_VERSION,
        "source": build_report["source"],
        "training_eligibility": {
            "status": "TRAIN_ELIGIBLE_DERIVATIVE",
            "license": "Apache-2.0",
            "source_split": "train",
            "evaluation_only_material_in_memory": False,
        },
        "counts": build_report["memory"],
        "contamination_status": contamination["status"],
        "parser_validation_status": parser_report["status"],
        "artifacts": {
            name: {"path": str((OUTPUT_DIR / name).relative_to(ROOT)), "sha256": digest}
            for name, digest in sorted(hashes.items())
        },
        "record_set_sha256": sha256_json(
            [{"record_id": record["record_id"], "sha256": sha256_json(record)} for record in records]
        ),
        "no_model_calls": True,
        "no_training_performed": True,
        "model_weights_changed": False,
    }
    manifest_sha = _write_exclusive(
        OUTPUT_DIR / "manifest.json",
        json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8") + b"\n",
    )
    return manifest_sha


def main() -> int:
    parser = argparse.ArgumentParser(description="Build train-only Validated SPL Composition Memory B1")
    parser.add_argument("--preflight-real-parser", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.preflight_real_parser:
        raise CompositionMemoryIntegrityError("--write requires --preflight-real-parser")
    records, build_report, eligible = build_memory()
    contamination = contamination_report(records, eligible)
    parser_report: dict[str, Any] = {
        "status": "NOT_RUN",
        "reason": "use --preflight-real-parser before write",
    }
    if args.preflight_real_parser:
        parser_report = validate_real_parser_witnesses(records)
    summary = {
        "records": len(records),
        "families": build_report["memory"]["family_count"],
        "eligible_train": build_report["eligibility"]["eligible_records"],
        "contamination": contamination["status"],
        "parser": parser_report["status"],
        "write": args.write,
    }
    if contamination["status"] != "PASS":
        print(json.dumps(summary, sort_keys=True))
        return 2
    if args.preflight_real_parser and parser_report["status"] != "PASS":
        print(json.dumps(summary | {"parser_status_counts": parser_report.get("status_counts", {})}, sort_keys=True))
        return 3
    if args.write:
        summary["manifest_sha256"] = write_artifacts(records, build_report, contamination, parser_report)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
