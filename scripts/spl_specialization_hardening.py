#!/usr/bin/env python3
"""Independent quality gates for SPL specialization corpus revisions.

This module is deliberately data-only.  It calls the production requirement
extractor and optional parse-only validator, but it does not alter production
routing, prompts, validators, or model assignments.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable
import urllib.request

from analyst_requirements import build_analyst_requirement_contract
from spl_candidate_validation import SPL_PARSE_PASSED, validate_spl_with_parser
from spl_specialization_schema import (
    PROTECTED_PATH_MARKERS,
    canonical_json,
    normalize_nl,
    normalize_spl,
    semantic_plan_signature,
    sha256_bytes,
    sha256_json,
    sha256_text,
    spl_commands,
    spl_functions,
)

ROOT = Path(__file__).resolve().parent.parent
ROUNDTRIP_VALIDATOR_VERSION = "production_requirement_roundtrip_v1_1"
STRUCTURAL_METRIC_VERSION = "normalized_command_tree_v1_1"
SPLIT_ALGORITHM_VERSION = "coupled_family_grouped_greedy_v1_1"

ROUNDTRIP_EXACT = "ROUNDTRIP_EXACT"
ROUNDTRIP_SEMANTIC_EQUIVALENT = "ROUNDTRIP_SEMANTIC_EQUIVALENT"
ROUNDTRIP_AMBIGUOUS = "ROUNDTRIP_AMBIGUOUS"
ROUNDTRIP_REQUIREMENT_LOSS = "ROUNDTRIP_REQUIREMENT_LOSS"
ROUNDTRIP_REQUIREMENT_INVENTION = "ROUNDTRIP_REQUIREMENT_INVENTION"
ROUNDTRIP_EXTRACTION_FAILURE = "ROUNDTRIP_EXTRACTION_FAILURE"
ROUNDTRIP_ACCEPTED = frozenset({ROUNDTRIP_EXACT, ROUNDTRIP_SEMANTIC_EQUIVALENT})

TEACHER_ENDPOINT = "http://192.0.2.173:11434"
TEACHER_MODEL = "hf.co/ornith-ai/Ornith-1.5-35B-A3B-GGUF:Q4_K_M"
TEACHER_DIGEST = "e418857d056538b10aaffb08e62148e1841fed50ed8c0ba44b6d2de0036e332e"
TEACHER_MAX_CALLS = 256
TEACHER_THINK = False
TEACHER_NUM_CTX = 16384

PUBLIC_SOURCE_REPOSITORY = "https://github.com/splunk/security_content.git"
PUBLIC_SOURCE_REVISION = "ecb99de1319145b88bd8fecde1078bbec2c8aa79"
PUBLIC_SOURCE_LICENSE = "Apache-2.0"
PUBLIC_SOURCE_LICENSE_SHA256 = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"
PUBLIC_SOURCE_ROOT = Path("/tmp/agtsmith-public-security-content")

_CONTRACT_KEYS = (
    "dataset_locks",
    "measures",
    "dimensions",
    "predicates",
    "predicate_groups",
    "ratio_intents",
    "multi_dataset_intents",
    "time",
    "thresholds",
    "ranking",
    "required_outputs",
)
_SOURCE_ONLY_KEYS = frozenset({"source", "required", "version"})


def _casefold_scalar(value: Any) -> Any:
    return value.casefold() if isinstance(value, str) else value


def _normalize_value(value: Any, *, drop_source_metadata: bool = True) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, child in value.items():
            if drop_source_metadata and key in _SOURCE_ONLY_KEYS:
                continue
            if child in (None, "", [], {}):
                continue
            result[str(key)] = _normalize_value(child, drop_source_metadata=drop_source_metadata)
        return result
    if isinstance(value, (list, tuple)):
        normalized = [_normalize_value(item, drop_source_metadata=drop_source_metadata) for item in value]
        return sorted(normalized, key=canonical_json)
    return _casefold_scalar(value)


def normalized_contract(contract: dict[str, Any], *, semantic: bool = False) -> dict[str, Any]:
    """Normalize contract semantics without consulting the source generator."""
    raw = contract if isinstance(contract, dict) else {}
    result: dict[str, Any] = {}
    mapping_defaults = {"dataset_locks": {}, "ranking": {}, "time": {}}
    for key in _CONTRACT_KEYS:
        default: Any = mapping_defaults.get(key, [])
        value = raw.get(key, default)
        if value in (None, "", [], {}):
            value = default
        result[key] = _normalize_value(value)
    if not semantic:
        result["dimensions_exact"] = bool(raw.get("dimensions_exact", False))
        result["domain_hints"] = _normalize_value(raw.get("domain_hints", []))
    return result


def _atoms(value: Any, prefix: str = "") -> set[str]:
    atoms: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            atoms.update(_atoms(child, f"{prefix}.{key}" if prefix else str(key)))
    elif isinstance(value, list):
        for child in value:
            atoms.update(_atoms(child, prefix))
    else:
        atoms.add(f"{prefix}={canonical_json(value)}")
    return atoms


def compare_requirement_contracts(expected: dict[str, Any], recovered: dict[str, Any]) -> dict[str, Any]:
    """Classify independent production-extractor output against typed truth."""
    exact_expected = normalized_contract(expected, semantic=False)
    exact_recovered = normalized_contract(recovered, semantic=False)
    semantic_expected = normalized_contract(expected, semantic=True)
    semantic_recovered = normalized_contract(recovered, semantic=True)
    if exact_expected == exact_recovered:
        status = ROUNDTRIP_EXACT
    elif semantic_expected == semantic_recovered:
        status = ROUNDTRIP_SEMANTIC_EQUIVALENT
    else:
        expected_atoms = _atoms(semantic_expected)
        recovered_atoms = _atoms(semantic_recovered)
        missing = sorted(expected_atoms - recovered_atoms)
        extra = sorted(recovered_atoms - expected_atoms)
        unsupported = any(
            isinstance(item, dict)
            and str(item.get("kind", "")).startswith("unsupported_")
            for item in recovered.get("required_literals", [])
        )
        if unsupported:
            status = ROUNDTRIP_AMBIGUOUS
        elif missing:
            status = ROUNDTRIP_REQUIREMENT_LOSS
        elif extra:
            status = ROUNDTRIP_REQUIREMENT_INVENTION
        else:
            status = ROUNDTRIP_AMBIGUOUS
        return {
            "status": status,
            "accepted": False,
            "missing": missing,
            "invented": extra,
            "expected_fingerprint": sha256_json(semantic_expected),
            "recovered_fingerprint": sha256_json(semantic_recovered),
            "validator_version": ROUNDTRIP_VALIDATOR_VERSION,
        }
    return {
        "status": status,
        "accepted": True,
        "missing": [],
        "invented": [],
        "expected_fingerprint": sha256_json(semantic_expected),
        "recovered_fingerprint": sha256_json(semantic_recovered),
        "validator_version": ROUNDTRIP_VALIDATOR_VERSION,
    }


def validate_nl_roundtrip(natural_language: str, expected_contract: dict[str, Any]) -> dict[str, Any]:
    """Run the actual production extractor; never substitute generator truth."""
    try:
        recovered = build_analyst_requirement_contract(str(natural_language)).to_dict()
    except Exception as exc:  # defensive evidence boundary
        return {
            "status": ROUNDTRIP_EXTRACTION_FAILURE,
            "accepted": False,
            "missing": [],
            "invented": [],
            "error_type": type(exc).__name__,
            "expected_fingerprint": sha256_json(normalized_contract(expected_contract, semantic=True)),
            "recovered_fingerprint": "",
            "validator_version": ROUNDTRIP_VALIDATOR_VERSION,
            "recovered_contract": {},
        }
    result = compare_requirement_contracts(expected_contract, recovered)
    result["recovered_contract"] = recovered
    return result


def build_writer_input(example: dict[str, Any]) -> dict[str, Any]:
    contract = deepcopy(example.get("analyst_contract", {}))
    plan = deepcopy(example.get("analytical_plan", {}))
    workspace = deepcopy(example.get("workspace_context", {}))
    mutation = deepcopy(example.get("mutation", {}))
    roles = {
        str(role): {
            "semantic_role": str(role),
            "binding_status": "AUTHORITATIVE_FROM_PLAN_OR_WORKSPACE",
        }
        for role in example.get("semantic_roles", [])
    }
    return {
        "analyst_goal": str(example.get("natural_language", "")),
        "analyst_requirement_contract": contract,
        "analytical_plan": plan,
        "bindings": roles,
        "environment_scope": deepcopy(contract.get("dataset_locks", {})),
        "required_outputs": list(plan.get("analysis", {}).get("output_fields", contract.get("required_outputs", []))),
        "workspace_evidence": workspace,
        "retrieved_context": deepcopy(example.get("retrieved_context", [])),
        "repair_context": {
            "faulty_candidate": mutation.get("faulty_spl", ""),
            "validator_findings": deepcopy(
                example.get("validator_results", {}).get("faulty_candidate", {})
            ),
        } if example.get("objective") == "SPL_REPAIR" else {},
    }


def production_shaped_errors(example: dict[str, Any]) -> list[str]:
    writer = example.get("writer_input", {})
    errors: list[str] = []
    required = {
        "analyst_goal", "analyst_requirement_contract", "analytical_plan", "bindings",
        "environment_scope", "required_outputs", "workspace_evidence", "retrieved_context",
        "repair_context",
    }
    if not isinstance(writer, dict):
        return ["writer_input_missing"]
    missing = sorted(required - set(writer))
    if missing:
        errors.append("writer_input_missing:" + ",".join(missing))
    if writer.get("analyst_goal") != example.get("natural_language"):
        errors.append("writer_goal_mismatch")
    if writer.get("analyst_requirement_contract") != example.get("analyst_contract"):
        errors.append("writer_contract_mismatch")
    if writer.get("analytical_plan") != example.get("analytical_plan"):
        errors.append("writer_plan_mismatch")
    if writer.get("environment_scope") != example.get("analyst_contract", {}).get("dataset_locks", {}):
        errors.append("writer_scope_mismatch")
    if not isinstance(writer.get("required_outputs"), list) or not writer.get("required_outputs"):
        errors.append("writer_outputs_missing")
    if example.get("objective") == "SPL_REPAIR":
        repair = writer.get("repair_context", {})
        if not repair.get("faulty_candidate") or not repair.get("validator_findings"):
            errors.append("writer_repair_context_missing")
    return errors


def is_production_shaped(example: dict[str, Any]) -> bool:
    return not production_shaped_errors(example)


def _function_shapes(segment: str) -> list[dict[str, Any]]:
    shapes: list[dict[str, Any]] = []
    for match in re.finditer(r"\b([A-Za-z_][\w]*)\s*\(([^()]*)\)", segment):
        name = match.group(1).casefold()
        args = [item for item in match.group(2).split(",") if item.strip()]
        shapes.append({"name": name, "arity": len(args)})
    return shapes


def _count_group_fields(segment: str) -> int:
    match = re.search(r"\bby\s+(.+?)(?:\s+where\b|$)", segment, re.I)
    if not match:
        return 0
    text = re.sub(r"\s+", " ", match.group(1).strip())
    return len([item for item in re.split(r"\s+|,", text) if item and item.casefold() not in {"asc", "desc"}])


def normalized_command_tree(query: str) -> list[dict[str, Any]]:
    """Return a rename-insensitive structural tree for read-only SPL."""
    commands = spl_commands(query)
    segments = [item.strip() for item in str(query).split("|")]
    tree: list[dict[str, Any]] = []
    for offset, segment in enumerate(segments):
        command = commands[offset] if offset < len(commands) else ""
        if offset == 0:
            command = "search"
        lower = segment.casefold()
        node: dict[str, Any] = {"command": command}
        if command == "search":
            node.update({
                "index_scope": bool(re.search(r"\bindex=", lower)),
                "sourcetype_scope": bool(re.search(r"\bsourcetype=", lower)),
                "macro_count": len(re.findall(r"`[^`]+`", segment)),
                "predicate_count": max(0, len(re.findall(r"\b[A-Za-z_][\w.:-]*\s*(?:=|!=|<=|>=|<|>)", segment)) - 2),
                "boolean_ops": sorted(re.findall(r"\b(?:and|or|not)\b", lower)),
            })
        elif command in {"stats", "eventstats", "streamstats", "timechart", "tstats"}:
            node.update({
                "functions": _function_shapes(segment),
                "group_fields": _count_group_fields(segment),
                "assignment_count": len(re.findall(r"\bas\s+[A-Za-z_]", lower)),
                "span": bool(re.search(r"\bspan=", lower)),
                "window": bool(re.search(r"\bwindow=", lower)),
                "data_model": bool(re.search(r"\bdatamodel=", lower)),
            })
        elif command == "eval":
            node.update({
                "assignment_count": len(re.findall(r"(?:^|,)\s*[A-Za-z_][\w.:-]*\s*=", segment.split(None, 1)[-1])),
                "functions": _function_shapes(segment),
                "arithmetic": sorted(set(re.findall(r"(?<![<>=!])[-+*/%](?![=])", segment))),
                "comparisons": sorted(set(re.findall(r"(?:!=|<=|>=|=|<|>)", segment))),
                "case_branches": max(0, segment.casefold().count(",") // 2) if "case(" in lower else 0,
            })
        elif command == "where":
            node.update({
                "functions": _function_shapes(segment),
                "comparisons": sorted(re.findall(r"(?:!=|<=|>=|=|<|>)", segment)),
                "boolean_ops": sorted(re.findall(r"\b(?:and|or|not)\b", lower)),
            })
        elif command == "rex":
            node.update({
                "field_option": bool(re.search(r"\bfield=", lower)),
                "named_captures": len(re.findall(r"\(\?<[^>]+>", segment)),
                "max_match": bool(re.search(r"\bmax_match=", lower)),
            })
        elif command == "spath":
            node.update({
                "input": bool(re.search(r"\binput=", lower)),
                "output": bool(re.search(r"\boutput=", lower)),
                "path": bool(re.search(r"\bpath=", lower)),
            })
        elif command == "lookup":
            node.update({
                "output": " output " in f" {lower} ",
                "outputnew": " outputnew " in f" {lower} ",
                "field_pairs": len(re.findall(r"\b(?:as|output|outputnew)\b", lower)),
            })
        elif command == "bin":
            node.update({"span": bool(re.search(r"\bspan=", lower)), "time_field": "_time" in lower})
        elif command in {"table", "fields", "sort"}:
            body = segment.split(None, 1)[1] if len(segment.split(None, 1)) == 2 else ""
            fields = [item for item in re.split(r"\s+|,", body) if item and item not in {"0", "+", "-"}]
            node.update({"field_count": len(fields), "descending": "-" in body})
        elif command == "head":
            node["bounded"] = bool(re.search(r"\b\d+\b", lower))
        elif command == "mvexpand":
            node["limit"] = bool(re.search(r"\blimit=", lower))
        else:
            node["functions"] = _function_shapes(segment)
        tree.append(node)
    return tree


def command_tree_signature(query: str) -> str:
    return sha256_json(normalized_command_tree(query))


def command_sequence_signature(query: str) -> str:
    return sha256_json(spl_commands(query))


def hardened_semantic_plan_signature(plan: dict[str, Any]) -> str:
    analysis = plan.get("analysis", {}) if isinstance(plan, dict) else {}
    reduced = {
        "commands": list(plan.get("required_commands", [])),
        "measure_functions": sorted(str(x.get("function", "")).casefold() for x in analysis.get("measures", [])),
        "measure_count": len(analysis.get("measures", [])),
        "dimension_count": len(analysis.get("dimensions", [])),
        "pre_predicate_ops": sorted(str(x.get("operator", "")).casefold() for x in analysis.get("pre_aggregation_predicates", [])),
        "post_predicate_ops": sorted(str(x.get("operator", "")).casefold() for x in analysis.get("post_aggregation_predicates", [])),
        "ratio_count": len(analysis.get("ratios", [])),
        "normalization_count": len(plan.get("normalizations", [])),
        "time_bin": bool(analysis.get("time_bin")),
        "output_count": len(analysis.get("output_fields", [])),
    }
    return sha256_json(reduced)


def attach_hardened_fingerprints(example: dict[str, Any]) -> None:
    fp = dict(example.get("dedupe_fingerprint", {}))
    fp.update({
        "exact_nl_sha256": sha256_text(str(example.get("natural_language", ""))),
        "normalized_nl_sha256": sha256_text(normalize_nl(str(example.get("natural_language", "")))),
        "exact_spl_sha256": sha256_text(str(example.get("target_spl", ""))),
        "normalized_spl_sha256": sha256_text(normalize_spl(str(example.get("target_spl", "")))),
        "command_sequence_signature": command_sequence_signature(str(example.get("target_spl", ""))),
        "normalized_command_tree_signature": command_tree_signature(str(example.get("target_spl", ""))),
        "hardened_semantic_plan_signature": hardened_semantic_plan_signature(example.get("analytical_plan", {})),
    })
    example["dedupe_fingerprint"] = fp


def source_family(example: dict[str, Any]) -> str:
    explicit = str(example.get("source_family", "")).strip()
    if explicit:
        return explicit
    return str(example.get("source_id", "unknown")).split(":", 1)[-1]


def workspace_family(example: dict[str, Any]) -> str:
    workspace = example.get("workspace_context", {})
    return str(workspace.get("workspace_id", workspace.get("id", "none"))) if isinstance(workspace, dict) else "none"


def split_group_key(example: dict[str, Any]) -> str:
    payload = {
        "source_family": source_family(example),
        "workspace_family": workspace_family(example),
        "paraphrase_group": str(example.get("paraphrase_group_id", "")),
        "command_tree": example.get("dedupe_fingerprint", {}).get("normalized_command_tree_signature", ""),
        "semantic_plan": example.get("dedupe_fingerprint", {}).get("hardened_semantic_plan_signature", ""),
    }
    return sha256_json(payload)


def grouped_train_dev_split(examples: list[dict[str, Any]], *, seed: int, dev_fraction: float = 0.1) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Keep transitive template, structure, paraphrase, and workspace families together."""
    count = len(examples)
    parent = list(range(count))

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = root(left), root(right)
        if left_root != right_root:
            parent[max(left_root, right_root)] = min(left_root, right_root)

    constraint_maps: dict[str, dict[str, int]] = {
        "source_family": {},
        "workspace_family": {},
        "paraphrase_group": {},
        "command_tree": {},
        "semantic_plan": {},
    }
    for index, item in enumerate(examples):
        values = {
            "source_family": source_family(item),
            "workspace_family": workspace_family(item),
            "paraphrase_group": str(item.get("paraphrase_group_id", "")),
            "command_tree": str(item.get("dedupe_fingerprint", {}).get("normalized_command_tree_signature", "")),
            "semantic_plan": str(item.get("dedupe_fingerprint", {}).get("hardened_semantic_plan_signature", "")),
        }
        for category, value in values.items():
            if not value or (category == "workspace_family" and value == "none"):
                continue
            previous = constraint_maps[category].setdefault(value, index)
            union(index, previous)
    groups: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for index, item in enumerate(examples):
        groups[root(index)].append(item)
    keyed_groups: list[tuple[str, list[dict[str, Any]]]] = []
    for rows in groups.values():
        key = sha256_json(sorted(str(item.get("example_id", "")) for item in rows))
        for item in rows:
            item["split_group_key"] = key
        keyed_groups.append((key, rows))
    ordered = sorted(keyed_groups, key=lambda pair: sha256_text(f"{seed}:{pair[0]}"))
    target = round(len(examples) * dev_fraction)
    train: list[dict[str, Any]] = []
    dev: list[dict[str, Any]] = []
    dev_count = 0
    for _, rows in ordered:
        if dev_count < target:
            dev.extend(rows)
            dev_count += len(rows)
        else:
            train.extend(rows)
    train.sort(key=lambda x: str(x.get("example_id", "")))
    dev.sort(key=lambda x: str(x.get("example_id", "")))
    report = split_integrity(train, dev, algorithm=SPLIT_ALGORITHM_VERSION, seed=seed)
    report["constraint_component_count"] = len(groups)
    return train, dev, report


def _set_for(rows: Iterable[dict[str, Any]], path: tuple[str, ...]) -> set[str]:
    values: set[str] = set()
    for row in rows:
        value: Any = row
        for key in path:
            value = value.get(key, "") if isinstance(value, dict) else ""
        if isinstance(value, list):
            values.update(str(item) for item in value)
        elif str(value):
            values.add(str(value))
    return values


def split_integrity(train: list[dict[str, Any]], dev: list[dict[str, Any]], *, algorithm: str, seed: int) -> dict[str, Any]:
    dimensions = {
        "exact_nl": ("dedupe_fingerprint", "exact_nl_sha256"),
        "normalized_nl": ("dedupe_fingerprint", "normalized_nl_sha256"),
        "exact_spl": ("dedupe_fingerprint", "exact_spl_sha256"),
        "normalized_spl": ("dedupe_fingerprint", "normalized_spl_sha256"),
        "structural_signature": ("dedupe_fingerprint", "normalized_command_tree_signature"),
        "semantic_plan_signature": ("dedupe_fingerprint", "hardened_semantic_plan_signature"),
        "paraphrase_group": ("paraphrase_group_id",),
        "source_family": ("source_family",),
        "split_group_key": ("split_group_key",),
    }
    overlaps = {
        name: len(_set_for(train, path) & _set_for(dev, path))
        for name, path in dimensions.items()
    }
    return {
        "algorithm": algorithm,
        "seed": seed,
        "train": len(train),
        "dev": len(dev),
        "split_group_key_count": len(_set_for([*train, *dev], ("split_group_key",))),
        "train_split_group_key_count": len(_set_for(train, ("split_group_key",))),
        "dev_split_group_key_count": len(_set_for(dev, ("split_group_key",))),
        "overlap": overlaps,
        "status": "PASS" if not any(overlaps.values()) else "FAIL",
    }


def diversity_report(examples: list[dict[str, Any]]) -> dict[str, Any]:
    depths = Counter(int(item.get("composition_depth", 0)) for item in examples)
    command_counts = Counter(len(item.get("commands", [])) for item in examples)
    return {
        "exact_spl_count": len(_set_for(examples, ("dedupe_fingerprint", "exact_spl_sha256"))),
        "normalized_spl_count": len(_set_for(examples, ("dedupe_fingerprint", "normalized_spl_sha256"))),
        "structural_spl_signature_count": len(_set_for(examples, ("dedupe_fingerprint", "normalized_command_tree_signature"))),
        "legacy_structural_spl_signature_count": len(_set_for(examples, ("dedupe_fingerprint", "structural_spl_signature"))),
        "semantic_plan_signature_count": len(_set_for(examples, ("dedupe_fingerprint", "hardened_semantic_plan_signature"))),
        "legacy_semantic_plan_signature_count": len(_set_for(examples, ("dedupe_fingerprint", "semantic_plan_signature"))),
        "command_sequence_signature_count": len(_set_for(examples, ("dedupe_fingerprint", "command_sequence_signature"))),
        "normalized_command_tree_count": len(_set_for(examples, ("dedupe_fingerprint", "normalized_command_tree_signature"))),
        "composition_depth_histogram": {str(k): v for k, v in sorted(depths.items())},
        "commands_per_query_histogram": {str(k): v for k, v in sorted(command_counts.items())},
        "metric_versions": {
            "structural_spl_signature_count": STRUCTURAL_METRIC_VERSION,
            "split_group_key_count": SPLIT_ALGORITHM_VERSION,
        },
    }


def deduplication_report(examples: list[dict[str, Any]]) -> dict[str, Any]:
    fields = {
        "exact_nl": ("dedupe_fingerprint", "exact_nl_sha256"),
        "normalized_nl": ("dedupe_fingerprint", "normalized_nl_sha256"),
        "exact_spl": ("dedupe_fingerprint", "exact_spl_sha256"),
        "normalized_spl": ("dedupe_fingerprint", "normalized_spl_sha256"),
        "structural_spl_signature": ("dedupe_fingerprint", "normalized_command_tree_signature"),
        "semantic_plan_signature": ("dedupe_fingerprint", "hardened_semantic_plan_signature"),
        "command_sequence_signature": ("dedupe_fingerprint", "command_sequence_signature"),
        "paraphrase_group": ("paraphrase_group_id",),
        "workspace_family": ("workspace_family",),
        "source_family": ("source_family",),
    }
    return {f"unique_{name}": len(_set_for(examples, path)) for name, path in fields.items()}


def assert_ingestion_path(path: Path, *, repository_root: Path = ROOT, approved_public_roots: Iterable[Path] = ()) -> Path:
    resolved = path.resolve(strict=True)
    roots = [repository_root.resolve(), *(item.resolve(strict=True) for item in approved_public_roots)]
    owner: Path | None = None
    for root in roots:
        try:
            resolved.relative_to(root)
            owner = root
            break
        except ValueError:
            continue
    if owner is None:
        raise ValueError(f"external_training_source_blocked:{resolved}")
    relative = resolved.relative_to(owner)
    for part in relative.parts:
        lowered = part.casefold()
        if lowered in PROTECTED_PATH_MARKERS or lowered.startswith("protected"):
            raise ValueError(f"protected_training_source_blocked:{relative}")
    if resolved.is_symlink():
        raise ValueError(f"symlink_training_source_blocked:{relative}")
    return resolved


def validate_public_checkout(root: Path = PUBLIC_SOURCE_ROOT) -> dict[str, Any]:
    root = root.resolve(strict=True)
    import subprocess
    revision = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    origin = subprocess.run(
        ["git", "-C", str(root), "remote", "get-url", "origin"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    license_path = assert_ingestion_path(root / "LICENSE", approved_public_roots=(root,))
    license_hash = sha256_bytes(license_path.read_bytes())
    errors: list[str] = []
    if revision != PUBLIC_SOURCE_REVISION:
        errors.append("public_source_revision_mismatch")
    if origin.rstrip("/") != PUBLIC_SOURCE_REPOSITORY.rstrip("/"):
        errors.append("public_source_origin_mismatch")
    if license_hash != PUBLIC_SOURCE_LICENSE_SHA256:
        errors.append("public_source_license_hash_mismatch")
    return {
        "repository": origin,
        "revision": revision,
        "license": PUBLIC_SOURCE_LICENSE,
        "license_path": "LICENSE",
        "license_sha256": license_hash,
        "status": "PASS" if not errors else "REJECT",
        "errors": errors,
    }


def ingest_security_content(*, root: Path = PUBLIC_SOURCE_ROOT, limit: int = 200) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Ingest a bounded, hash-pinned Apache-2.0 SPL-only pilot."""
    checkout = validate_public_checkout(root)
    if checkout["status"] != "PASS":
        raise ValueError(f"public_source_rejected:{checkout['errors']}")
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("pyyaml_required_for_public_source") from exc
    candidates: list[tuple[str, Path, dict[str, Any], str]] = []
    detection_root = (root / "detections").resolve(strict=True)
    for path in sorted(detection_root.rglob("*.yml")):
        approved = assert_ingestion_path(path, approved_public_roots=(root,))
        if approved.stat().st_size > 1_000_000:
            continue
        try:
            payload = yaml.safe_load(approved.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(payload, dict):
            continue
        search = str(payload.get("search", "")).strip()
        if not search or len(search) > 100_000:
            continue
        object_id = str(payload.get("id", payload.get("name", approved.stem))).strip()
        rank = sha256_text(f"{checkout['revision']}:{approved.relative_to(root)}:{object_id}")
        candidates.append((rank, approved, payload, search))
    accepted: list[dict[str, Any]] = []
    rejected = Counter()
    for _, path, payload, search in sorted(candidates)[: max(0, int(limit) * 3)]:
        if len(accepted) >= limit:
            break
        lower = search.casefold()
        if any(token in lower for token in ("| delete", "| outputcsv", "| collect", "| sendemail")):
            rejected["write_or_side_effect_command"] += 1
            continue
        accepted.append({
            "record_id": f"security-content:{payload.get('id', path.stem)}",
            "objective": "SPL_LANGUAGE_MODELING",
            "quality_class": "GOLD_PUBLIC_VALIDATED",
            "spl": search,
            "commands": spl_commands(search if search.casefold().startswith("search ") else f"search {search}"),
            "functions": spl_functions(search),
            "validation_status": "LOCAL_STRUCTURAL_VALIDATED",
            "provenance": {
                "repository": checkout["repository"],
                "revision": checkout["revision"],
                "source_file": str(path.relative_to(root)),
                "source_object_id": str(payload.get("id", payload.get("name", path.stem))),
                "license": checkout["license"],
                "source_file_sha256": sha256_bytes(path.read_bytes()),
                "source_spl_sha256": sha256_text(search),
                "transformation_history": [],
            },
        })
    report = {
        "source": checkout,
        "candidate_count": len(candidates),
        "accepted": len(accepted),
        "rejected": sum(rejected.values()),
        "rejection_reasons": dict(sorted(rejected.items())),
        "limit": limit,
        "default_deny": True,
    }
    return accepted, report


def validate_teacher_config(*, endpoint: str, model: str, digest: str, call_count: int = 0) -> None:
    if endpoint.rstrip("/") != TEACHER_ENDPOINT:
        raise ValueError("teacher_endpoint_not_allowed")
    if model != TEACHER_MODEL:
        raise ValueError("teacher_model_not_allowed")
    if digest != TEACHER_DIGEST:
        raise ValueError("teacher_digest_mismatch")
    if call_count < 0 or call_count > TEACHER_MAX_CALLS:
        raise ValueError("teacher_call_budget_exceeded")


def verify_teacher_digest(endpoint: str = TEACHER_ENDPOINT) -> dict[str, Any]:
    validate_teacher_config(endpoint=endpoint, model=TEACHER_MODEL, digest=TEACHER_DIGEST)
    with urllib.request.urlopen(f"{endpoint.rstrip('/')}/api/tags", timeout=15) as response:
        data = json.load(response)
    match = next(
        (item for item in data.get("models", []) if item.get("name") == TEACHER_MODEL or item.get("model") == TEACHER_MODEL),
        None,
    )
    actual = str((match or {}).get("digest", ""))
    if actual != TEACHER_DIGEST:
        raise ValueError(f"teacher_digest_mismatch:{actual}")
    return {"endpoint": endpoint, "model": TEACHER_MODEL, "digest": actual, "reachable": True}


@dataclass(frozen=True)
class TeacherCallResult:
    response_text: str
    prompt_sha256: str
    response_sha256: str
    seed: int
    duration_ns: int


def call_local_teacher(prompt: str, *, seed: int, temperature: float = 0.35, timeout_seconds: float = 240.0) -> TeacherCallResult:
    import time
    validate_teacher_config(endpoint=TEACHER_ENDPOINT, model=TEACHER_MODEL, digest=TEACHER_DIGEST)
    payload = {
        "model": TEACHER_MODEL,
        "prompt": prompt,
        "stream": False,
        "format": {
            "type": "object",
            "properties": {
                "paraphrases": {
                    "type": "array",
                    "minItems": 10,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "utterances": {
                                "type": "array",
                                "items": {"type": "string"},
                                "minItems": 2,
                                "maxItems": 2,
                            },
                        },
                        "required": ["id", "utterances"],
                    },
                },
            },
            "required": ["paraphrases"],
        },
        "think": False,
        "keep_alive": "10m",
        "options": {
            "num_ctx": TEACHER_NUM_CTX,
            "num_predict": 4096,
            "temperature": float(temperature),
            "seed": int(seed),
        },
    }
    request = urllib.request.Request(
        f"{TEACHER_ENDPOINT}/api/generate",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    started = time.monotonic_ns()
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        body = json.load(response)
    duration = time.monotonic_ns() - started
    if str(body.get("thinking", "")).strip():
        raise ValueError("teacher_hidden_reasoning_returned")
    text = str(body.get("response", "")).strip()
    if not text:
        raise ValueError("teacher_empty_response")
    return TeacherCallResult(
        response_text=text,
        prompt_sha256=sha256_text(prompt),
        response_sha256=sha256_text(text),
        seed=int(seed),
        duration_ns=duration,
    )


def parse_teacher_paraphrases(text: str) -> dict[str, list[str]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.S)
        if not match:
            return {}
        payload = json.loads(match.group(0))
    raw = payload.get("paraphrases", payload) if isinstance(payload, dict) else {}
    result: dict[str, list[str]] = {}
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            identifier = str(item.get("id", "")).strip()
            values = item.get("utterances", item.get("paraphrases", []))
            if identifier and isinstance(values, list):
                result[identifier] = [str(value).strip() for value in values if str(value).strip()]
    elif isinstance(raw, dict):
        for key, values in raw.items():
            if isinstance(values, str):
                values = [values]
            if isinstance(values, list):
                result[str(key)] = [str(value).strip() for value in values if str(value).strip()]
    return result


def splunk_parser_validation(examples: list[dict[str, Any]], *, sample_size: int = 250) -> dict[str, Any]:
    sample = sorted(
        examples,
        key=lambda item: sha256_text(f"splunk-parse:{item.get('example_id', '')}"),
    )[: min(sample_size, len(examples))]
    if not sample:
        return {"availability": "NOT_AVAILABLE", "result": "NOT_RUN_ENDPOINT_UNAVAILABLE", "sampled": 0}
    probe = validate_spl_with_parser(sample[0]["target_spl"])
    if not probe.get("available"):
        return {
            "availability": "NOT_AVAILABLE",
            "result": "NOT_RUN_ENDPOINT_UNAVAILABLE",
            "sampled": 0,
            "probe": probe,
            "statuses": {"SPLUNK_PARSE_NOT_AVAILABLE": len(sample)},
        }
    statuses = Counter()
    rejected: list[dict[str, Any]] = []
    for index, item in enumerate(sample):
        result = probe if index == 0 else validate_spl_with_parser(item["target_spl"])
        if result.get("status") == SPL_PARSE_PASSED:
            statuses["SPLUNK_PARSE_VALIDATED"] += 1
        else:
            statuses["SPLUNK_PARSE_REJECTED"] += 1
            rejected.append({"example_id": item["example_id"], "result": result})
    return {
        "availability": "AVAILABLE",
        "result": "PASS" if not rejected else "REJECTIONS_QUARANTINED",
        "sampled": len(sample),
        "statuses": dict(sorted(statuses.items())),
        "rejected": rejected,
    }
