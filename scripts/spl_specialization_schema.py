#!/usr/bin/env python3
"""Typed records, validation, deduplication, and leakage controls for SPL SFT data."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Literal, TypedDict


ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "TrainingExampleV1"
SUPPORTED_OBJECTIVES = frozenset(
    {
        "DIRECT_NL_TO_SPL",
        "PLAN_TO_SPL",
        "WORKSPACE_GROUNDED_SPL",
        "ADVANCED_SPL_COMPOSITION",
        "SPL_REPAIR",
        "SPL_LANGUAGE_MODELING",
    }
)
SUPERVISED_OBJECTIVES = SUPPORTED_OBJECTIVES - {"SPL_LANGUAGE_MODELING"}
QUALITY_CLASSES = frozenset(
    {"GOLD_DETERMINISTIC", "GOLD_PUBLIC_VALIDATED", "SYNTHETIC_VALIDATED", "TEACHER_VALIDATED"}
)
DIFFICULTIES = frozenset({"CORE", "WORKSPACE", "ADVANCED"})
PROTECTED_PATH_MARKERS = frozenset(
    {"holdout", "eval21", "protected", "protected_manifests", "protected_hashes"}
)
BENCHMARK_ID_PATTERNS = (
    re.compile(r"\bwb1[-_]\d+\b", re.I),
    re.compile(r"\bchallenge[-_]\d+\b", re.I),
    re.compile(r"\bpublic[_ -]?adversarial\b", re.I),
)
GENERIC_SPL_SYMBOLS = frozenset(
    {
        "search", "index", "sourcetype", "stats", "eventstats", "streamstats", "timechart",
        "eval", "where", "rex", "spath", "lookup", "table", "fields", "sort", "head",
        "by", "as", "from", "output", "count", "dc", "sum", "avg", "min", "max",
        "earliest", "latest", "values", "list", "round", "case", "coalesce", "true",
        "user", "host", "src", "dest", "src_ip", "dest_ip", "_time", "_raw", "now",
    }
)


class TargetResponse(TypedDict):
    selected_tool: str
    tool_args: dict[str, Any]
    confidence: float
    reason: str
    caveats: list[str]


@dataclass(frozen=True)
class TrainingExampleV1:
    example_id: str
    objective: str
    source_type: str
    source_id: str
    provenance: dict[str, Any]
    license: str
    generation_method: str
    natural_language: str
    analyst_contract: dict[str, Any]
    analytical_plan: dict[str, Any]
    workspace_context: dict[str, Any]
    retrieved_context: list[dict[str, Any]]
    target_response: TargetResponse
    target_spl: str
    commands: list[str]
    functions: list[str]
    semantic_roles: list[str]
    complexity: str
    composition_depth: int
    validator_results: dict[str, Any]
    parser_result: dict[str, Any]
    semantic_result: dict[str, Any]
    output_result: dict[str, Any]
    quality_class: str
    dedupe_fingerprint: dict[str, str]
    leakage_status: dict[str, Any]
    paraphrase_group_id: str
    mutation: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


def normalize_nl(value: str) -> str:
    text = re.sub(r"[^a-z0-9_:.%/-]+", " ", str(value).casefold())
    return re.sub(r"\s+", " ", text).strip()


def normalize_spl(value: str) -> str:
    text = re.sub(r"\s*\|\s*", " | ", str(value).strip())
    text = re.sub(r"\s*=\s*", "=", text)
    text = re.sub(r"\s*,\s*", ",", text)
    return re.sub(r"\s+", " ", text).strip().casefold()


def spl_commands(query: str) -> list[str]:
    commands: list[str] = []
    if query.lstrip().casefold().startswith("search "):
        commands.append("search")
    for segment in query.split("|")[1:]:
        token = segment.strip().split(None, 1)[0].casefold() if segment.strip() else ""
        if token:
            commands.append(token)
    return commands


def spl_functions(query: str) -> list[str]:
    known = {
        "avg", "case", "coalesce", "count", "dc", "earliest", "first", "if", "last", "latest",
        "list", "max", "min", "mvcount", "mvindex", "round", "sum", "values",
    }
    found = [match.group(1).casefold() for match in re.finditer(r"\b([A-Za-z_][\w]*)\s*\(", query)]
    return sorted(set(item for item in found if item in known))


def structural_spl_signature(query: str) -> str:
    normalized = normalize_spl(query)
    normalized = re.sub(r"\bindex=[^ |()]+", "index=<scope>", normalized)
    normalized = re.sub(r"\bsourcetype=[^ |()]+", "sourcetype=<scope>", normalized)
    normalized = re.sub(r"`[^`]+`", "`<macro>`", normalized)
    normalized = re.sub(r"\b\d+(?:\.\d+)?\b", "<num>", normalized)
    normalized = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'', "<literal>", normalized)
    normalized = re.sub(r"\bspv1_[a-z0-9_.:-]+\b", "<id>", normalized)
    return sha256_text(normalized)


def semantic_plan_signature(plan: dict[str, Any]) -> str:
    analysis = plan.get("analysis", {}) if isinstance(plan, dict) else {}
    reduced = {
        "measure_functions": sorted(
            str(item.get("function", "")).casefold() for item in analysis.get("measures", [])
        ),
        "dimension_count": len(analysis.get("dimensions", [])),
        "predicate_ops": sorted(
            str(item.get("operator", "")).casefold()
            for item in [
                *analysis.get("pre_aggregation_predicates", []),
                *analysis.get("post_aggregation_predicates", []),
            ]
        ),
        "ratio_count": len(analysis.get("ratios", [])),
        "time_bin": bool(analysis.get("time_bin")),
        "commands": list(plan.get("required_commands", [])),
    }
    return sha256_json(reduced)


def dedupe_fingerprint(natural_language: str, target_spl: str, plan: dict[str, Any]) -> dict[str, str]:
    return {
        "exact_nl_sha256": sha256_text(natural_language),
        "normalized_nl_sha256": sha256_text(normalize_nl(natural_language)),
        "exact_spl_sha256": sha256_text(target_spl),
        "normalized_spl_sha256": sha256_text(normalize_spl(target_spl)),
        "structural_spl_signature": structural_spl_signature(target_spl),
        "semantic_plan_signature": semantic_plan_signature(plan),
    }


def _walk_strings(value: Any, *, keys: frozenset[str] | None = None) -> Iterable[tuple[str, str]]:
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and (keys is None or str(key) in keys):
                yield str(key), child
            else:
                yield from _walk_strings(child, keys=keys)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_strings(child, keys=keys)


def assert_public_path(path: Path, *, root: Path = ROOT) -> Path:
    from holdout_firewall import assert_training_source_path_allowed

    assert_training_source_path_allowed(path, asset_name="generic_training_source_importer")
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError(f"training_source_outside_repository:{resolved}") from exc
    for part in relative.parts:
        lowered = part.casefold()
        if lowered in PROTECTED_PATH_MARKERS or lowered.startswith("protected"):
            raise ValueError(f"protected_training_source_blocked:{relative}")
    return resolved


def read_public_json(path: Path) -> Any:
    approved = assert_public_path(path)
    return json.loads(approved.read_text(encoding="utf-8"))


def _token_set(value: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_:.%/-]+", normalize_nl(value)))


def _jaccard(left: set[str], right: set[str]) -> float:
    return len(left & right) / len(left | right) if left or right else 1.0


@dataclass
class EvaluationLeakageFirewall:
    exact_nl: set[str]
    normalized_nl: set[str]
    exact_spl: set[str]
    normalized_spl: set[str]
    nl_texts: list[str]
    spl_texts: list[str]
    benchmark_objects: set[str]
    semantic_plan_signatures: set[str]
    evaluation_sources: list[dict[str, str]]

    @classmethod
    def from_public_evaluations(cls, paths: Iterable[Path]) -> "EvaluationLeakageFirewall":
        exact_nl: set[str] = set()
        normalized_nl: set[str] = set()
        exact_spl: set[str] = set()
        normalized_spl: set[str] = set()
        nl_texts: list[str] = []
        spl_texts: list[str] = []
        objects: set[str] = set()
        semantic_signatures: set[str] = set()
        sources: list[dict[str, str]] = []
        nl_keys = frozenset({"question", "natural_language", "prompt", "analyst_goal"})
        spl_keys = frozenset({"reference_validation_query", "query", "expected_spl", "gold_spl", "target_spl"})
        for raw_path in paths:
            path = assert_public_path(raw_path)
            data = json.loads(path.read_text(encoding="utf-8"))
            sources.append({"path": str(path.relative_to(ROOT)), "sha256": sha256_bytes(path.read_bytes())})
            for _, value in _walk_strings(data, keys=nl_keys):
                if value.strip():
                    exact_nl.add(value)
                    normalized_nl.add(normalize_nl(value))
                    nl_texts.append(value)
            for _, value in _walk_strings(data, keys=spl_keys):
                if value.lstrip().casefold().startswith("search "):
                    exact_spl.add(value)
                    normalized_spl.add(normalize_spl(value))
                    spl_texts.append(value)
                    objects.update(
                        item.casefold()
                        for item in re.findall(
                            r"\b(?:index|sourcetype)=([^\s|()]+)|`([^`]+)`", value, re.I
                        )
                        for item in item
                        if item
                    )
            for mapping in _walk_mappings(data):
                if isinstance(mapping.get("analysis"), dict) and isinstance(mapping.get("required_commands"), list):
                    semantic_signatures.add(semantic_plan_signature(mapping))
                allowed = mapping.get("allowed_objects")
                if isinstance(allowed, dict):
                    for category in ("indexes", "sourcetypes", "fields", "macros", "lookups", "data_models"):
                        for item in allowed.get(category, []):
                            token = str(item).casefold()
                            if token and token not in GENERIC_SPL_SYMBOLS:
                                objects.add(token)
        return cls(
            exact_nl, normalized_nl, exact_spl, normalized_spl,
            sorted(set(nl_texts)), sorted(set(spl_texts)), objects, semantic_signatures, sources,
        )

    def scan(self, natural_language: str, target_spl: str, plan: dict[str, Any]) -> dict[str, Any]:
        findings: list[str] = []
        normalized_question = normalize_nl(natural_language)
        normalized_query = normalize_spl(target_spl)
        combined = f"{natural_language}\n{target_spl}"
        if natural_language in self.exact_nl:
            findings.append("EXACT_NL_DUPLICATE")
        if normalized_question in self.normalized_nl:
            findings.append("NORMALIZED_NL_DUPLICATE")
        if target_spl in self.exact_spl:
            findings.append("EXACT_SPL_DUPLICATE")
        if normalized_query in self.normalized_spl:
            findings.append("NORMALIZED_SPL_DUPLICATE")
        if any(pattern.search(combined) for pattern in BENCHMARK_ID_PATTERNS):
            findings.append("BENCHMARK_ID")
        scoped_objects = {
            item.casefold().strip("`\"'")
            for item in re.findall(r"(?:index|sourcetype)=([^\s|()]+)|`([^`]+)`", target_spl, re.I)
            for item in item
            if item
        }
        query_symbols = {
            item.casefold()
            for item in re.findall(r"\b[A-Za-z_][A-Za-z0-9_.:-]*\b", target_spl)
            if item.casefold() not in GENERIC_SPL_SYMBOLS
        }
        used_objects = scoped_objects | query_symbols
        if used_objects & self.benchmark_objects:
            findings.append("BENCHMARK_ONLY_OBJECT")
        question_tokens = _token_set(natural_language)
        near_nl = max((_jaccard(question_tokens, _token_set(item)) for item in self.nl_texts), default=0.0)
        if near_nl >= 0.82:
            findings.append("NEAR_IDENTICAL_NL")
        target_structural = structural_spl_signature(target_spl)
        target_semantic = semantic_plan_signature(plan)
        high_structural = any(structural_spl_signature(item) == target_structural for item in self.spl_texts)
        high_semantic = target_semantic in self.semantic_plan_signatures
        composite = high_structural and high_semantic and (near_nl >= 0.45 or bool(used_objects & self.benchmark_objects))
        if composite:
            findings.append("RENAMED_BENCHMARK_INSTANCE")
        return {
            "status": "REJECT" if findings else "PASS",
            "findings": sorted(set(findings)),
            "near_nl_jaccard_max": round(near_nl, 6),
            "high_structural_similarity_detected": high_structural,
            "high_semantic_plan_similarity_detected": high_semantic,
            "semantic_plan_signature": target_semantic,
        }


def _walk_mappings(value: Any) -> Iterable[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk_mappings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_mappings(child)


def validate_training_example(example: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    required = {
        "example_id", "objective", "source_type", "source_id", "provenance", "license",
        "generation_method", "natural_language", "analyst_contract", "analytical_plan",
        "workspace_context", "retrieved_context", "target_response", "target_spl", "commands",
        "functions", "semantic_roles", "complexity", "composition_depth", "validator_results",
        "parser_result", "semantic_result", "output_result", "quality_class", "dedupe_fingerprint",
        "leakage_status", "paraphrase_group_id",
    }
    missing = sorted(required - set(example))
    if missing:
        errors.append("missing_fields:" + ",".join(missing))
    if example.get("objective") not in SUPPORTED_OBJECTIVES:
        errors.append("unsupported_objective")
    if example.get("quality_class") not in QUALITY_CLASSES:
        errors.append("unsupported_quality_class")
    if example.get("complexity") not in DIFFICULTIES:
        errors.append("unsupported_complexity")
    if int(example.get("composition_depth", 0)) < 1:
        errors.append("invalid_composition_depth")
    target = example.get("target_response", {})
    if not isinstance(target, dict) or not isinstance(target.get("tool_args"), dict):
        errors.append("invalid_target_response")
    elif target["tool_args"].get("query") != example.get("target_spl"):
        errors.append("target_query_mismatch")
    if str(example.get("target_spl", "")).strip() and not str(example["target_spl"]).startswith("search "):
        errors.append("query_prefix")
    if example.get("leakage_status", {}).get("status") != "PASS":
        errors.append("leakage_rejected")
    forbidden_reasoning = ("chain_of_thought", "hidden_thinking", "reasoning_content", "message.thinking")
    serialized = canonical_json(example).casefold()
    if any(token in serialized for token in forbidden_reasoning):
        errors.append("reasoning_content_forbidden")
    return errors


def training_example_json_schema() -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "agtsmith://schemas/training-example-v1",
        "title": SCHEMA_VERSION,
        "type": "object",
        "required": sorted(
            {
                "example_id", "objective", "source_type", "source_id", "provenance", "license",
                "generation_method", "natural_language", "analyst_contract", "analytical_plan",
                "workspace_context", "retrieved_context", "target_response", "target_spl", "commands",
                "functions", "semantic_roles", "complexity", "composition_depth", "validator_results",
                "parser_result", "semantic_result", "output_result", "quality_class", "dedupe_fingerprint",
                "leakage_status", "paraphrase_group_id",
            }
        ),
        "properties": {
            "example_id": {"type": "string", "minLength": 1},
            "objective": {"enum": sorted(SUPPORTED_OBJECTIVES)},
            "quality_class": {"enum": sorted(QUALITY_CLASSES)},
            "complexity": {"enum": sorted(DIFFICULTIES)},
            "composition_depth": {"type": "integer", "minimum": 1},
            "natural_language": {"type": "string"},
            "target_spl": {"type": "string"},
            "target_response": {
                "type": "object",
                "required": ["selected_tool", "tool_args", "confidence", "reason", "caveats"],
                "properties": {
                    "selected_tool": {"const": "splunk_run_query"},
                    "tool_args": {
                        "type": "object",
                        "required": ["query", "earliest_time", "latest_time", "row_limit"],
                    },
                },
            },
        },
        "additionalProperties": True,
    }
