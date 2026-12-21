#!/usr/bin/env python3
"""Constrained SPL writer schema: WritePlan slots and materialization."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime
import math
from typing import Any


ALLOWED_AGGREGATIONS = {"count", "dc", "sum", "avg", "max", "min", "values", "list"}
ALLOWED_COMMANDS = {"stats", "table", "dedup", "sort", "head", "fields", "rename", "eval", "where", "regex"}


@dataclass
class WritePlan:
    index_expr: str = "index=* NOT index=_*"
    sourcetype: str = ""
    filters: list[str] = field(default_factory=list)
    aggregation: str = "count"
    group_by: list[str] = field(default_factory=list)
    sort_by: str = ""
    sort_dir: str = "desc"
    head_limit: int = 20
    earliest_time: str = "-7d"
    latest_time: str = "now"
    row_limit: int = 100
    extra_pipeline: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "WritePlan":
        data = data if isinstance(data, dict) else {}
        filters = data.get("filters", [])
        group_by = data.get("group_by", data.get("by_fields", []))
        extra = data.get("extra_pipeline", data.get("pipeline", []))
        return cls(
            index_expr=str(data.get("index_expr", data.get("index", "index=* NOT index=_*"))).strip(),
            sourcetype=str("" if data.get("sourcetype") is None else data["sourcetype"]).strip(),
            filters=[str(f).strip() for f in filters if str(f).strip()] if isinstance(filters, list) else [],
            aggregation=str(data.get("aggregation", "count")).strip().lower() or "count",
            group_by=[str(g).strip() for g in group_by if str(g).strip()] if isinstance(group_by, list) else [],
            sort_by=str(data.get("sort_by", "")).strip(),
            sort_dir=str(data.get("sort_dir", "desc")).strip().lower() or "desc",
            head_limit=int(data.get("head_limit", 20) or 20),
            earliest_time=str(data.get("earliest_time", "-7d")).strip() or "-7d",
            latest_time=str(data.get("latest_time", "now")).strip() or "now",
            row_limit=min(int(data.get("row_limit", 100) or 100), 200),
            extra_pipeline=[str(p).strip() for p in extra if str(p).strip()] if isinstance(extra, list) else [],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "index_expr": self.index_expr,
            "sourcetype": self.sourcetype,
            "filters": self.filters,
            "aggregation": self.aggregation,
            "group_by": self.group_by,
            "sort_by": self.sort_by,
            "sort_dir": self.sort_dir,
            "head_limit": self.head_limit,
            "earliest_time": self.earliest_time,
            "latest_time": self.latest_time,
            "row_limit": self.row_limit,
            "extra_pipeline": self.extra_pipeline,
        }


def writer_mode() -> str:
    import os

    return str(os.getenv("AGTSMITH_WRITER_MODE", "free")).strip().lower()


def constrained_mode_enabled() -> bool:
    return writer_mode() == "constrained"


def parse_write_plan(raw: Any) -> WritePlan | None:
    if isinstance(raw, WritePlan):
        return raw
    if isinstance(raw, dict):
        if "write_plan" in raw and isinstance(raw["write_plan"], dict):
            return WritePlan.from_dict(raw["write_plan"])
        if any(k in raw for k in ("index_expr", "sourcetype", "filters", "aggregation")):
            return WritePlan.from_dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        return WritePlan.from_dict(data) if isinstance(data, dict) else None
    return None


def validate_write_plan(plan: WritePlan) -> tuple[bool, str]:
    if not plan.index_expr or not plan.index_expr.lower().startswith("index"):
        return False, "index_expr_must_start_with_index"
    if plan.aggregation not in ALLOWED_AGGREGATIONS:
        return False, f"aggregation_not_allowed:{plan.aggregation}"
    if plan.row_limit <= 0 or plan.row_limit > 200:
        return False, "row_limit_out_of_range"
    for filt in plan.filters:
        if re.search(r"\b(collect|sendalert|outputlookup|delete|drop)\b", filt, re.I):
            return False, "filter_contains_blocked_command"
    for stage in plan.extra_pipeline:
        cmd = stage.split("|", 1)[0].strip().split()[0].lower() if stage.strip() else ""
        if cmd and cmd not in ALLOWED_COMMANDS:
            return False, f"pipeline_command_not_allowed:{cmd}"
    return True, "ok"


def materialize_write_plan(plan: WritePlan) -> str:
    search_parts = [plan.index_expr]
    if plan.sourcetype:
        if "=" in plan.sourcetype:
            search_parts.append(plan.sourcetype)
        else:
            search_parts.append(f'sourcetype="{plan.sourcetype}"')
    search_parts.extend(plan.filters)
    base = "search " + " ".join(part for part in search_parts if part).strip()
    pipeline: list[str] = []
    agg = plan.aggregation
    if plan.group_by:
        by_clause = ", ".join(plan.group_by)
        pipeline.append(f"stats {agg} as count by {by_clause}")
    else:
        pipeline.append(f"stats {agg}")
    pipeline.extend(plan.extra_pipeline)
    if plan.sort_by:
        pipeline.append(f"sort {plan.sort_dir} {plan.sort_by}")
    if plan.head_limit > 0:
        pipeline.append(f"head {plan.head_limit}")
    query = base + (" | " + " | ".join(pipeline) if pipeline else "")
    return re.sub(r"\s+", " ", query).strip()


def write_plan_to_tool_args(plan: WritePlan, *, intent: str = "") -> dict[str, Any]:
    query = materialize_write_plan(plan)
    return {
        "selected_tool": "splunk_run_query",
        "intent": intent,
        "tool_args": {
            "query": query,
            "earliest_time": plan.earliest_time,
            "latest_time": plan.latest_time,
            "row_limit": plan.row_limit,
        },
        "write_plan": plan.to_dict(),
    }


def extract_write_plan_from_candidate(candidate: dict[str, Any]) -> WritePlan | None:
    if not isinstance(candidate, dict):
        return None
    if isinstance(candidate.get("write_plan"), dict):
        return WritePlan.from_dict(candidate["write_plan"])
    tool_args = candidate.get("tool_args", {})
    if not isinstance(tool_args, dict):
        return None
    query = str(tool_args.get("query", "")).strip()
    if not query:
        return None
    return infer_write_plan_from_query(query, tool_args)


def infer_write_plan_from_query(query: str, tool_args: dict[str, Any] | None = None) -> WritePlan:
    tool_args = tool_args if isinstance(tool_args, dict) else {}
    text = " ".join(str(query or "").split())
    plan = WritePlan(
        earliest_time=str(tool_args.get("earliest_time", "-7d")),
        latest_time=str(tool_args.get("latest_time", "now")),
        row_limit=min(int(tool_args.get("row_limit", 100) or 100), 200),
    )
    if not text.lower().startswith("search "):
        plan.index_expr = "index=* NOT index=_*"
        plan.filters = [text] if text else []
        return plan
    body = text[7:]
    segments = [seg.strip() for seg in body.split("|")]
    search_seg = segments[0] if segments else body
    tokens = search_seg.split()
    idx_tokens: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.lower().startswith("index=") or tok.lower() == "index":
            if tok.lower() == "index" and i + 1 < len(tokens):
                idx_tokens.append(f"index={tokens[i + 1]}")
                i += 2
                continue
            idx_tokens.append(tok)
        elif tok.upper() in {"NOT", "OR", "AND"} or tok.startswith("("):
            idx_tokens.append(tok)
        elif tok.lower().startswith("sourcetype="):
            plan.sourcetype = tok.split("=", 1)[1].strip('"')
        elif tok.lower() == "sourcetype" and i + 1 < len(tokens):
            plan.sourcetype = tokens[i + 1].strip('"')
            i += 2
            continue
        else:
            plan.filters.append(tok)
        i += 1
    if idx_tokens:
        plan.index_expr = " ".join(idx_tokens)
    for seg in segments[1:]:
        lower = seg.lower()
        if lower.startswith("stats "):
            m = re.match(r"stats\s+(\w+)(?:\s+as\s+\w+)?(?:\s+by\s+(.+))?$", seg, re.I)
            if m:
                plan.aggregation = m.group(1).lower()
                if m.group(2):
                    plan.group_by = [f.strip() for f in m.group(2).split(",") if f.strip()]
        elif lower.startswith("sort "):
            parts = seg.split()
            if len(parts) >= 3:
                plan.sort_dir = parts[1].lower()
                plan.sort_by = parts[2]
        elif lower.startswith("head "):
            try:
                plan.head_limit = int(seg.split()[1])
            except (IndexError, ValueError):
                pass
        else:
            plan.extra_pipeline.append(seg)
    return plan


def constrained_writer_schema_hint() -> str:
    return (
        "Return JSON with write_plan object: "
        "{index_expr, sourcetype, filters[], aggregation, group_by[], sort_by, sort_dir, "
        "head_limit, earliest_time, latest_time, row_limit, extra_pipeline[]}. "
        "Do not emit raw SPL when constrained mode is enabled."
    )


# AnalyticalPlan is the authoritative semantic handoff for compiler-supported
# routine analysis. WritePlan remains the bounded writer contract for explicit
# unsupported/specialized fallback paths.
ANALYTICAL_PLAN_VERSION = "1.3"
LEGACY_ANALYTICAL_PLAN_VERSIONS = {"1.0", "1.1"}
BOOLEAN_ANALYTICAL_PLAN_VERSION = "1.2"
SUPPORTED_ANALYTICAL_PLAN_VERSIONS = {
    ANALYTICAL_PLAN_VERSION,
    BOOLEAN_ANALYTICAL_PLAN_VERSION,
}
MAX_ANALYTICAL_ROWS = 200
MAX_DATASET_BRANCHES = 8
MAX_PLAN_ITEMS = 32
MAX_BOOLEAN_GROUP_MEMBERS = 8

ALLOWED_FILTER_OPERATORS = {
    "eq", "neq", "lt", "lte", "gt", "gte", "in", "not_in",
    "exists", "not_exists", "contains", "prefix", "suffix", "cidr",
}
ALLOWED_NORMALIZATION_KINDS = {"native", "coalesce", "basename", "rex", "spath"}
ALLOWED_MEASURE_FUNCTIONS = {
    "count", "dc", "sum", "avg", "min", "max", "values", "list",
    "earliest", "latest", "first", "last",
}
ALLOWED_RATIO_ZERO_POLICIES = {"null", "zero"}
ALLOWED_RANK_DIRECTIONS = {"asc", "desc"}
ALLOWED_MATERIALIZATION_PROFILES = {"probe", "interactive", "bounded"}
ALLOWED_TIME_SPANS = re.compile(r"^(?:[1-9]\d*)(?:s|m|h|d|w|mon|q|y)$")
ALLOWED_TIME_VALUES = re.compile(
    r"^(?:0|now|-[1-9]\d*(?:s|m|h|d|w|mon|q|y)"
    r"(?:@(?:s|m|h|d|mon|q|y|w[0-6]?))?|"
    r"@(?:s|m|h|d|mon|q|y|w[0-6]?)(?:\+\d+[smhdw])?"
    r"|\d{4}-\d{2}-\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$",
    re.IGNORECASE,
)
UTC_ISO_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SAFE_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]*$")
SAFE_DATASET_NAME = re.compile(r"^[A-Za-z0-9_*.:-]+$")
SAFE_PLATFORM = re.compile(r"^[A-Za-z0-9_.:-]+$")


def _list_of_dicts(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, dict)]


def _list_of_strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if str(item).strip()]


def normalize_dataset_branches(branches: list["DatasetBranch"]) -> list["DatasetBranch"]:
    """Deduplicate structural dataset branches while preserving analyst order."""
    normalized: list[DatasetBranch] = []
    seen: set[tuple[Any, ...]] = set()
    for branch in branches:
        filter_key = tuple(
            sorted(
                (
                    str(item.get("field", "")).strip().casefold(),
                    str(item.get("operator", "")).strip().casefold(),
                    json.dumps(item.get("value"), sort_keys=True, separators=(",", ":")),
                )
                for item in branch.filters
                if isinstance(item, dict)
            )
        )
        key = (
            branch.index.casefold(),
            branch.sourcetype.casefold(),
            branch.platform.casefold(),
            filter_key,
        )
        if key not in seen:
            normalized.append(branch)
            seen.add(key)
    return normalized


@dataclass
class DatasetBranch:
    index: str
    sourcetype: str = ""
    platform: str = ""
    filters: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DatasetBranch":
        return cls(
            index=str(data.get("index", "")).strip(),
            sourcetype=str("" if data.get("sourcetype") is None else data["sourcetype"]).strip(),
            platform=str("" if data.get("platform") is None else data["platform"]).strip(),
            filters=_list_of_dicts(data.get("filters")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "sourcetype": self.sourcetype,
            "platform": self.platform,
            "filters": self.filters,
        }


@dataclass
class FieldNormalization:
    output: str
    kind: str = "native"
    fields: list[str] = field(default_factory=list)
    source_field: str = "_raw"
    pattern: str = ""
    path: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FieldNormalization":
        return cls(
            output=str(data.get("output", "")).strip(),
            kind=str(data.get("kind", "native")).strip().lower(),
            fields=_list_of_strings(data.get("fields")),
            source_field=str(data.get("source_field", "_raw")).strip() or "_raw",
            pattern=str(data.get("pattern", "")).strip(),
            path=str(data.get("path", "")).strip(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "output": self.output,
            "kind": self.kind,
            "fields": self.fields,
            "source_field": self.source_field,
            "pattern": self.pattern,
            "path": self.path,
        }


@dataclass
class AnalyticalExecution:
    earliest: str = "-7d"
    latest: str = "now"
    row_limit: int = 100
    materialization: str = "bounded"

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AnalyticalExecution":
        data = data if isinstance(data, dict) else {}
        try:
            row_limit = int(data.get("row_limit", 100) or 100)
        except (TypeError, ValueError):
            row_limit = 0
        return cls(
            earliest=str(data.get("earliest", data.get("earliest_time", "-7d"))).strip(),
            latest=str(data.get("latest", data.get("latest_time", "now"))).strip(),
            row_limit=row_limit,
            materialization=str(data.get("materialization", "bounded")).strip().lower(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "earliest": self.earliest,
            "latest": self.latest,
            "row_limit": self.row_limit,
            "materialization": self.materialization,
        }


@dataclass
class PredicateGroup:
    operator: str = "or"
    members: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PredicateGroup":
        return cls(
            operator=str(data.get("operator", "or")).strip().lower(),
            members=_list_of_dicts(data.get("members")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"operator": self.operator, "members": self.members}


@dataclass
class AnalyticalSemantics:
    """Reasoning-model interpretation metadata; never direct execution authority."""

    domains: list[str] = field(default_factory=list)
    activities: list[str] = field(default_factory=list)
    qualifiers: list[dict[str, Any]] = field(default_factory=list)
    relationships: list[dict[str, Any]] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    confidence: float = 0.0

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AnalyticalSemantics":
        payload = data if isinstance(data, dict) else {}
        try:
            confidence = float(payload.get("confidence", 0.0) or 0.0)
        except (TypeError, ValueError):
            confidence = -1.0
        return cls(
            domains=_list_of_strings(payload.get("domains")),
            activities=_list_of_strings(payload.get("activities")),
            qualifiers=_list_of_dicts(payload.get("qualifiers")),
            relationships=_list_of_dicts(payload.get("relationships")),
            assumptions=_list_of_strings(payload.get("assumptions")),
            confidence=confidence,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "domains": self.domains,
            "activities": self.activities,
            "qualifiers": self.qualifiers,
            "relationships": self.relationships,
            "assumptions": self.assumptions,
            "confidence": self.confidence,
        }


@dataclass
class AnalyticalPlan:
    version: str = ANALYTICAL_PLAN_VERSION
    datasets: list[DatasetBranch] = field(default_factory=list)
    normalizations: list[FieldNormalization] = field(default_factory=list)
    dimensions: list[str] = field(default_factory=list)
    measures: list[dict[str, Any]] = field(default_factory=list)
    pre_aggregation_predicates: list[dict[str, Any]] = field(default_factory=list)
    pre_aggregation_predicate_groups: list[PredicateGroup] = field(default_factory=list)
    post_aggregation_predicates: list[dict[str, Any]] = field(default_factory=list)
    time_bin: dict[str, Any] | None = None
    ratios: list[dict[str, Any]] = field(default_factory=list)
    intersections: list[dict[str, Any]] = field(default_factory=list)
    ranking: list[dict[str, Any]] = field(default_factory=list)
    output_fields: list[str] = field(default_factory=list)
    unresolved_requirements: list[dict[str, Any]] = field(default_factory=list)
    semantics: AnalyticalSemantics = field(default_factory=AnalyticalSemantics)
    execution: AnalyticalExecution = field(default_factory=AnalyticalExecution)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AnalyticalPlan":
        data = data if isinstance(data, dict) else {}
        analysis = data.get("analysis", {})
        analysis = analysis if isinstance(analysis, dict) else {}
        raw_time_bin = analysis.get("time_bin")
        raw_version = str(data.get("version", ANALYTICAL_PLAN_VERSION)).strip()
        has_boolean_groups = bool(
            _list_of_dicts(analysis.get("pre_aggregation_predicate_groups"))
        )
        version = (
            ANALYTICAL_PLAN_VERSION
            if raw_version in LEGACY_ANALYTICAL_PLAN_VERSIONS
            and not has_boolean_groups
            else raw_version
        )
        return cls(
            version=version,
            datasets=normalize_dataset_branches([
                DatasetBranch.from_dict(item)
                for item in _list_of_dicts(data.get("datasets"))
            ]),
            normalizations=[
                FieldNormalization.from_dict(item)
                for item in _list_of_dicts(data.get("normalizations"))
            ],
            dimensions=_list_of_strings(analysis.get("dimensions")),
            measures=_list_of_dicts(analysis.get("measures")),
            pre_aggregation_predicates=_list_of_dicts(
                analysis.get("pre_aggregation_predicates")
            ),
            pre_aggregation_predicate_groups=[
                PredicateGroup.from_dict(item)
                for item in _list_of_dicts(
                    analysis.get("pre_aggregation_predicate_groups")
                )
            ],
            post_aggregation_predicates=_list_of_dicts(
                analysis.get("post_aggregation_predicates")
            ),
            time_bin=dict(raw_time_bin) if isinstance(raw_time_bin, dict) else None,
            ratios=_list_of_dicts(analysis.get("ratios")),
            intersections=_list_of_dicts(analysis.get("intersections")),
            ranking=_list_of_dicts(analysis.get("ranking")),
            output_fields=_list_of_strings(analysis.get("output_fields")),
            unresolved_requirements=_list_of_dicts(
                analysis.get("unresolved_requirements", data.get("unresolved_requirements"))
            ),
            semantics=AnalyticalSemantics.from_dict(data.get("semantics")),
            execution=AnalyticalExecution.from_dict(data.get("execution")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "datasets": [item.to_dict() for item in self.datasets],
            "normalizations": [item.to_dict() for item in self.normalizations],
            "analysis": {
                "dimensions": self.dimensions,
                "measures": self.measures,
                "pre_aggregation_predicates": self.pre_aggregation_predicates,
                **(
                    {
                        "pre_aggregation_predicate_groups": [
                            item.to_dict()
                            for item in self.pre_aggregation_predicate_groups
                        ]
                    }
                    if self.pre_aggregation_predicate_groups
                    else {}
                ),
                "post_aggregation_predicates": self.post_aggregation_predicates,
                "time_bin": self.time_bin,
                "ratios": self.ratios,
                "intersections": self.intersections,
                "ranking": self.ranking,
                "output_fields": self.output_fields,
                "unresolved_requirements": self.unresolved_requirements,
            },
            "semantics": self.semantics.to_dict(),
            "execution": self.execution.to_dict(),
        }


def parse_analytical_plan(raw: Any) -> AnalyticalPlan | None:
    if isinstance(raw, AnalyticalPlan):
        return raw
    data: Any = raw
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("analytical_plan"), dict):
        data = data["analytical_plan"]
    if not any(key in data for key in ("version", "datasets", "analysis")):
        return None
    return AnalyticalPlan.from_dict(data)


def _valid_identifier(value: Any) -> bool:
    return bool(SAFE_IDENTIFIER.fullmatch(str(value or "").strip()))


def _valid_time_value(value: Any) -> bool:
    text = str(value or "").strip()
    if re.fullmatch(r'\d+(?:\.\d+)?', text):
        numeric = float(text)
        if not math.isfinite(numeric) or not numeric.is_integer():
            return False
        try:
            from datetime import timezone
            datetime.fromtimestamp(numeric, timezone.utc)
            return True
        except (OverflowError, OSError, ValueError):
            return False
    if not ALLOWED_TIME_VALUES.fullmatch(text):
        return False
    if re.search(r"\d{4}-\d{2}-\d{2}[Tt]", text):
        if not UTC_ISO_DATETIME.fullmatch(text):
            return False
        try:
            datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return False
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        try:
            date.fromisoformat(text)
        except ValueError:
            return False
    return True


def _validate_predicate(predicate: dict[str, Any], *, fields_are_measures: bool = False) -> str:
    field_name = str(predicate.get("field", "")).strip()
    operator = str(predicate.get("operator", "")).strip().lower()
    if not _valid_identifier(field_name):
        return "predicate_field_invalid"
    if operator not in ALLOWED_FILTER_OPERATORS:
        return f"predicate_operator_not_allowed:{operator}"
    value = predicate.get("value")
    if operator in {"in", "not_in"}:
        if not isinstance(value, list) or not value or len(value) > MAX_PLAN_ITEMS:
            return "predicate_list_invalid"
    elif operator not in {"exists", "not_exists"} and value is None:
        return "predicate_value_required"
    if fields_are_measures and field_name.startswith("_"):
        return "predicate_measure_invalid"
    return ""


def validate_analytical_plan(plan: AnalyticalPlan) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if plan.version not in SUPPORTED_ANALYTICAL_PLAN_VERSIONS:
        errors.append(f"unsupported_version:{plan.version}")
    if (
        plan.pre_aggregation_predicate_groups
        and plan.version
        not in {BOOLEAN_ANALYTICAL_PLAN_VERSION, ANALYTICAL_PLAN_VERSION}
    ):
        errors.append("boolean_group_version_required")
    if (
        len(plan.semantics.domains) > 16
        or len(plan.semantics.activities) > 16
        or len(plan.semantics.qualifiers) > 16
        or len(plan.semantics.relationships) > 16
        or len(plan.semantics.assumptions) > 16
    ):
        errors.append("semantic_interpretation_count_invalid")
    if any(not _valid_identifier(item) for item in plan.semantics.domains):
        errors.append("semantic_domain_invalid")
    if any(not _valid_identifier(item) for item in plan.semantics.activities):
        errors.append("semantic_activity_invalid")
    if (
        any(
            not item
            or len(json.dumps(item, sort_keys=True, ensure_ascii=True)) > 1024
            for item in [*plan.semantics.qualifiers, *plan.semantics.relationships]
        )
    ):
        errors.append("semantic_relationship_invalid")
    if any(
        len(item) > 256 or any(ord(char) < 32 and char not in "\t" for char in item)
        for item in plan.semantics.assumptions
    ):
        errors.append("semantic_assumption_invalid")
    if not 0.0 <= plan.semantics.confidence <= 1.0:
        errors.append("semantic_confidence_invalid")
    if not plan.datasets or len(plan.datasets) > MAX_DATASET_BRANCHES:
        errors.append("dataset_branch_count_invalid")
    for branch in plan.datasets:
        if not SAFE_DATASET_NAME.fullmatch(branch.index):
            errors.append(f"dataset_index_invalid:{branch.index}")
        if branch.sourcetype and not SAFE_DATASET_NAME.fullmatch(branch.sourcetype):
            errors.append(f"dataset_sourcetype_invalid:{branch.sourcetype}")
        if branch.platform and not SAFE_PLATFORM.fullmatch(branch.platform):
            errors.append(f"dataset_platform_invalid:{branch.platform}")
        if len(branch.filters) > MAX_PLAN_ITEMS:
            errors.append("dataset_filter_count_invalid")
        for predicate in branch.filters:
            reason = _validate_predicate(predicate)
            if reason:
                errors.append(reason)
    if len(plan.normalizations) > MAX_PLAN_ITEMS:
        errors.append("normalization_count_invalid")
    outputs: set[str] = set()
    for normalization in plan.normalizations:
        if not _valid_identifier(normalization.output) or normalization.output in outputs:
            errors.append(f"normalization_output_invalid:{normalization.output}")
        outputs.add(normalization.output)
        if normalization.kind not in ALLOWED_NORMALIZATION_KINDS:
            errors.append(f"normalization_kind_not_allowed:{normalization.kind}")
        if not normalization.fields or any(not _valid_identifier(item) for item in normalization.fields):
            errors.append(f"normalization_fields_invalid:{normalization.output}")
        if normalization.kind == "native" and len(normalization.fields) != 1:
            errors.append(f"normalization_native_arity_invalid:{normalization.output}")
        if normalization.kind == "coalesce" and len(normalization.fields) < 2:
            errors.append(f"normalization_coalesce_arity_invalid:{normalization.output}")
        if normalization.kind == "basename" and not normalization.fields:
            errors.append(f"normalization_basename_arity_invalid:{normalization.output}")
        if normalization.kind == "rex":
            if (
                not _valid_identifier(normalization.source_field)
                or not normalization.pattern
                or len(normalization.pattern) > 512
                or f"?<{normalization.output}>" not in normalization.pattern
            ):
                errors.append(f"normalization_rex_invalid:{normalization.output}")
        if normalization.kind == "spath" and (
            not _valid_identifier(normalization.source_field)
            or not normalization.path
            or len(normalization.path) > 256
        ):
            errors.append(f"normalization_spath_invalid:{normalization.output}")
    if any(not _valid_identifier(item) for item in plan.dimensions):
        errors.append("dimension_invalid")
    if len(plan.dimensions) > MAX_PLAN_ITEMS or len(plan.measures) > MAX_PLAN_ITEMS:
        errors.append("analysis_item_count_invalid")
    measure_names: set[str] = set()
    for measure in plan.measures:
        name = str(measure.get("name", "")).strip()
        function = str(measure.get("function", "")).strip().lower()
        field_name = str(measure.get("field", "")).strip()
        if not _valid_identifier(name) or name in measure_names:
            errors.append(f"measure_name_invalid:{name}")
        measure_names.add(name)
        if function not in ALLOWED_MEASURE_FUNCTIONS:
            errors.append(f"measure_function_not_allowed:{function}")
        if (function != "count" or field_name) and not _valid_identifier(field_name):
            errors.append(f"measure_field_invalid:{name}")
        condition = measure.get("condition")
        if condition is not None:
            if not isinstance(condition, dict):
                errors.append(f"measure_condition_invalid:{name}")
            else:
                reason = _validate_predicate(condition)
                if reason:
                    errors.append(f"measure_condition_invalid:{name}:{reason}")
    if len(plan.pre_aggregation_predicates) > MAX_PLAN_ITEMS:
        errors.append("pre_aggregation_predicate_count_invalid")
    for predicate in plan.pre_aggregation_predicates:
        reason = _validate_predicate(predicate)
        if reason:
            errors.append(f"pre_aggregation_{reason}")
    grouped_item_count = 0
    if plan.pre_aggregation_predicate_groups and len(plan.datasets) != 1:
        errors.append("boolean_group_dataset_branch_count_invalid")
    for group in plan.pre_aggregation_predicate_groups:
        if group.operator != "or":
            errors.append(f"boolean_group_operator_not_allowed:{group.operator}")
        if not 2 <= len(group.members) <= MAX_BOOLEAN_GROUP_MEMBERS:
            errors.append("boolean_group_member_count_invalid")
        grouped_item_count += len(group.members)
        for member in group.members:
            if any(key in member for key in ("members", "predicates", "groups")):
                errors.append("boolean_group_depth_invalid")
                continue
            operator = str(member.get("operator", "")).strip().lower()
            if operator not in {"eq", "in"}:
                errors.append(f"boolean_group_member_operator_not_allowed:{operator}")
                continue
            reason = _validate_predicate(member)
            if reason:
                errors.append(f"boolean_group_member_{reason}")
    if len(plan.pre_aggregation_predicates) + grouped_item_count > MAX_PLAN_ITEMS:
        errors.append("pre_aggregation_predicate_count_invalid")
    if not plan.measures and not plan.output_fields:
        errors.append("analysis_requires_measure_or_output")
    for unresolved in plan.unresolved_requirements:
        role = str(unresolved.get("semantic_role", "")).strip()
        reason = str(unresolved.get("reason", "")).strip()
        if not _valid_identifier(role) or not reason or len(reason) > 256:
            errors.append("unresolved_requirement_invalid")
        elif bool(unresolved.get("required", True)):
            errors.append(f"required_semantic_role_unresolved:{role}")
    if plan.time_bin is not None:
        field_name = str(plan.time_bin.get("field", "_time")).strip()
        span = str(plan.time_bin.get("span", "")).strip()
        alias = str(plan.time_bin.get("alias", field_name)).strip()
        if not _valid_identifier(field_name) or not _valid_identifier(alias):
            errors.append("time_bin_field_invalid")
        if not ALLOWED_TIME_SPANS.fullmatch(span):
            errors.append("time_bin_span_invalid")
    derived_names = set(measure_names)
    for intersection in plan.intersections:
        name = str(intersection.get("name", "")).strip()
        fields = _list_of_strings(intersection.get("fields"))
        if (
            not _valid_identifier(name)
            or name in derived_names
            or len(fields) < 2
            or any(not _valid_identifier(item) for item in fields)
        ):
            errors.append(f"intersection_invalid:{name}")
        derived_names.add(name)
    for ratio in plan.ratios:
        name = str(ratio.get("name", "")).strip()
        numerator = str(ratio.get("numerator", "")).strip()
        denominator = str(ratio.get("denominator", "")).strip()
        scale = ratio.get("scale", 1)
        if (
            not _valid_identifier(name)
            or not _valid_identifier(numerator)
            or not _valid_identifier(denominator)
            or numerator not in derived_names
            or denominator not in derived_names
            or name in derived_names
            or str(ratio.get("zero_policy", "null")).lower() not in ALLOWED_RATIO_ZERO_POLICIES
            or isinstance(scale, bool)
            or not isinstance(scale, (int, float))
            or not (0 < float(scale) <= 10000)
        ):
            errors.append(f"ratio_invalid:{name}")
        derived_names.add(name)
    for predicate in plan.post_aggregation_predicates:
        reason = _validate_predicate(predicate, fields_are_measures=True)
        if reason:
            errors.append(f"post_aggregation_{reason}")
        elif str(predicate.get("field", "")).strip() not in derived_names | set(plan.dimensions):
            errors.append("post_aggregation_field_unknown")
    result_fields = derived_names | set(plan.dimensions)
    if plan.time_bin:
        result_fields.add(str(plan.time_bin.get("alias", plan.time_bin.get("field", "_time"))).strip())
    for rank in plan.ranking:
        field_name = str(rank.get("field", "")).strip()
        direction = str(rank.get("direction", "desc")).strip().lower()
        try:
            limit = int(rank.get("limit", plan.execution.row_limit))
        except (TypeError, ValueError):
            limit = 0
        if str(rank.get("comparison", "auto")) not in {"auto", "num", "str", "ip"}:
            errors.append("ranking_comparison_unsupported")
        if not _valid_identifier(field_name) or direction not in ALLOWED_RANK_DIRECTIONS:
            errors.append("ranking_invalid")
        elif plan.measures and field_name not in result_fields:
            errors.append("ranking_field_unknown")
        if limit <= 0 or limit > MAX_ANALYTICAL_ROWS:
            errors.append("ranking_limit_out_of_range")
    if any(not _valid_identifier(item) for item in plan.output_fields):
        errors.append("output_field_invalid")
    if plan.measures and any(item not in result_fields for item in plan.output_fields):
        errors.append("output_field_unknown")
    execution = plan.execution
    if not _valid_time_value(execution.earliest):
        errors.append("earliest_time_invalid")
    if not _valid_time_value(execution.latest):
        errors.append("latest_time_invalid")
    if (re.fullmatch(r'\d+(?:\.\d+)?', execution.earliest)
            and re.fullmatch(r'\d+(?:\.\d+)?', execution.latest)
            and _valid_time_value(execution.earliest) and _valid_time_value(execution.latest)
            and float(execution.earliest) >= float(execution.latest)):
        errors.append('time_range_invalid')
    if (
        re.fullmatch(r"\d{4}-\d{2}-\d{2}", execution.earliest)
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}", execution.latest)
    ):
        try:
            if date.fromisoformat(execution.earliest) >= date.fromisoformat(execution.latest):
                errors.append("time_range_invalid")
        except ValueError:
            pass
    if (
        UTC_ISO_DATETIME.fullmatch(execution.earliest)
        and UTC_ISO_DATETIME.fullmatch(execution.latest)
    ):
        try:
            if datetime.strptime(execution.earliest, "%Y-%m-%dT%H:%M:%SZ") >= datetime.strptime(
                execution.latest,
                "%Y-%m-%dT%H:%M:%SZ",
            ):
                errors.append("time_range_invalid")
        except ValueError:
            pass
    if execution.row_limit <= 0 or execution.row_limit > MAX_ANALYTICAL_ROWS:
        errors.append("row_limit_out_of_range")
    if execution.materialization not in ALLOWED_MATERIALIZATION_PROFILES:
        errors.append("materialization_profile_not_allowed")
    return not errors, errors
