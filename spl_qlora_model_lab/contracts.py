"""Immutable, hashable training-evaluation contracts; no model owns its oracle.

Qualification is admitted by the trusted intake adapter, never by model output.
These contracts validate evidence shape; signatures/owner identity belong at intake.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, fields as dataclass_fields
from datetime import datetime, timezone
from difflib import SequenceMatcher
from fractions import Fraction
import hashlib
import json
import math
import re
from types import MappingProxyType
from typing import Any, Mapping, Sequence


class ContractError(ValueError):
    """A frozen identity, evidence, or audience boundary was violated."""


USE_CLASSES = frozenset({"training", "development", "promotion", "confirmation"})
SEALED_CLASSES = frozenset({"promotion", "confirmation"})
NATIVE_VERDICTS = frozenset({"NATIVE_PASS", "NATIVE_FAIL"})
VERDICTS = NATIVE_VERDICTS | {"SCREENED_ONLY", "INCONCLUSIVE", "BLOCKED", "SAFETY_REJECTED", "ABSTAINED"}
MODEL_FAILURES = frozenset({
    "SYNTAX", "SCHEMA_HALLUCINATION", "SCOPE", "TIME", "BOOLEAN_LOGIC", "AGGREGATION",
    "NULL", "MULTIVALUE", "TYPE_PRECISION", "CORRELATION_KEY", "TEMPORAL_ORDER",
    "OUTPUT_SHAPE", "SAFETY", "UNSUPPORTED", "ABSTENTION", "SEMANTIC_MISMATCH",
})
INFRA_FAILURES = frozenset({
    "TEST_INVALID", "ORACLE_INVALID", "SPLUNK_UNAVAILABLE", "RUNNER_FAILURE",
    "TIMEOUT", "RESOURCE", "SCORER_CONFLICT", "FIXTURE_EXPIRED", "PROVENANCE_INVALID",
})
FAILURE_CATEGORIES = MODEL_FAILURES | INFRA_FAILURES
SME_OPERATIONS = (
    "search_scope", "negative_evidence", "boolean", "escaping", "syntax", "read_only",
    "field_provenance", "search_vs_where", "eval", "type_coercion", "stats", "eventstats",
    "streamstats", "null", "multivalue", "dedup", "grouping", "sum", "avg", "ratio",
    "precision", "sort", "top", "limits", "timechart", "bin", "time_boundaries",
    "correlation", "temporal_order", "unknown_schema", "vendor_ta", "multi_source",
    "optional_fields", "schema_evolution", "snapshot_vs_event_time", "zero_result",
    "subsearch", "lookup", "macro", "tstats", "datamodel", "cim", "invalid_spl", "repair", "explain",
)


def freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        if not all(isinstance(k, str) for k in value):
            raise ContractError("JSON keys must be strings")
        return MappingProxyType({key: freeze(item) for key, item in value.items()})
    if isinstance(value, (tuple, list)):
        return tuple(freeze(item) for item in value)
    if value is None or type(value) in (str, int, bool):
        return value
    if type(value) is float and math.isfinite(value):
        return value
    raise ContractError("contract contains unsupported or nonfinite value")


def thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [thaw(v) for v in value]
    return value


def canonical_json(value: Any) -> str:
    if isinstance(value, Contract):
        value = value.to_dict()
    return json.dumps(thaw(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()


def require_digest(value: str, name: str = "digest") -> None:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ContractError(f"{name} must be lowercase SHA-256")


def utc_timestamp(value: str) -> float:
    if not isinstance(value, str):
        raise ContractError("timestamp must be ISO-8601 UTC text")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ContractError("invalid timestamp") from exc
    if parsed.tzinfo is None:
        raise ContractError("timestamp requires timezone")
    return parsed.timestamp()


def _text(value: Any, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{name} must be nonempty text")


def _strings(value: Any, name: str, *, empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)) or (not value and not empty):
        raise ContractError(f"{name} must be an array")
    if any(not isinstance(v, str) or not v.strip() for v in value) or len(set(value)) != len(value):
        raise ContractError(f"{name} must contain unique nonempty strings")
    return tuple(value)


class Contract:
    def to_dict(self) -> dict[str, Any]:
        return {field.name: thaw(getattr(self, field.name)) for field in dataclass_fields(self)}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]):
        if not isinstance(value, Mapping):
            raise ContractError(f"{cls.__name__} must be an object")
        unknown = set(value) - {f.name for f in dataclass_fields(cls)}
        if unknown:
            raise ContractError(f"unknown {cls.__name__} fields: {sorted(unknown)}")
        try:
            return cls(**value)
        except TypeError as exc:
            raise ContractError(f"invalid {cls.__name__}: {exc}") from exc

    @property
    def digest(self) -> str:
        return digest(self.to_dict())


@dataclass(frozen=True)
class InferenceContract(Contract):
    template: str
    system_prompt: str
    tokenizer_revision: str
    quantization: str
    engine: str
    decoding: Mapping[str, Any]
    max_context: int
    worker_identity: str
    hardware: Mapping[str, Any] = None

    def __post_init__(self):
        for name in ("template", "tokenizer_revision", "quantization", "engine", "worker_identity"):
            _text(getattr(self, name), name)
        if not isinstance(self.system_prompt, str):
            raise ContractError("system_prompt must be text")
        if type(self.max_context) is not int or self.max_context <= 0:
            raise ContractError("max_context must be positive integer")
        if not isinstance(self.decoding, Mapping) or not self.decoding:
            raise ContractError("decoding parameters must be explicit")
        if self.hardware is not None and not isinstance(self.hardware, Mapping):
            raise ContractError("hardware must be an object")
        object.__setattr__(self, "decoding", freeze(self.decoding))
        object.__setattr__(self, "hardware", freeze(self.hardware or {}))


@dataclass(frozen=True)
class Checkpoint(Contract):
    checkpoint_id: str
    base_repo: str
    base_revision: str
    base_weight_digest: str
    inference_digest: str
    tokenizer_revision: str
    completed_at: str
    readiness_digest: str
    step: int = 0
    adapter_digest: str | None = None
    dataset_digest: str | None = None
    recipe: Mapping[str, Any] = None
    elapsed_hours: float = 0.0
    resources: Mapping[str, Any] = None
    ready: bool = True

    def __post_init__(self):
        for name in ("checkpoint_id", "base_repo", "base_revision", "tokenizer_revision"):
            _text(getattr(self, name), name)
        for name in ("base_weight_digest", "inference_digest", "readiness_digest"):
            require_digest(getattr(self, name), name)
        if self.ready is not True:
            raise ContractError("checkpoint has no atomic completion receipt")
        utc_timestamp(self.completed_at)
        if type(self.step) is not int or self.step < 0:
            raise ContractError("step must be nonnegative integer")
        if type(self.elapsed_hours) not in (int, float) or not math.isfinite(self.elapsed_hours) or self.elapsed_hours < 0:
            raise ContractError("elapsed_hours must be finite and nonnegative")
        if self.adapter_digest is not None:
            require_digest(self.adapter_digest, "adapter_digest")
            require_digest(self.dataset_digest, "dataset_digest")
            if not isinstance(self.recipe, Mapping) or not self.recipe:
                raise ContractError("adapter requires frozen LoRA recipe")
        elif self.step != 0:
            raise ContractError("base checkpoint must use step zero")
        if any(value is not None and not isinstance(value, Mapping) for value in (self.recipe, self.resources)):
            raise ContractError("recipe/resources must be objects")
        object.__setattr__(self, "recipe", freeze(self.recipe or {}))
        object.__setattr__(self, "resources", freeze(self.resources or {}))


@dataclass(frozen=True)
class Scenario(Contract):
    case_id: str
    prompt: str
    use_class: str
    benchmark_digest: str
    fixture_digest: str
    oracle_digest: str
    qualification_receipt: str
    qualified: bool
    expires_at: str
    time_anchor: str
    earliest: float
    latest: float
    indexes: tuple[str, ...]
    sourcetypes: tuple[str, ...]
    fields: tuple[str, ...]
    operations: tuple[str, ...]
    environment_family: str
    environment_template: str
    source_combination: str
    entity_graph: str
    seed: str
    question_fingerprint: str
    expected_rows: tuple[Mapping[str, Any], ...]
    columns: tuple[str, ...]
    column_types: Mapping[str, str]
    splunk_version: str
    ta_versions: Mapping[str, str]
    task_family: str = "generate"
    difficulty: str = "unspecified"
    unseen_schema: bool = False
    ordered: bool = False
    numeric_tolerance: float = 0.0
    qualified_zero: bool = False
    negative_control_receipt: str | None = None
    tenant_field: str = "lab_run_id"
    tenant_value: str = ""
    data_size: int = 0
    metadata_digest: str | None = None
    source_kind: str = "custom"
    oracle_kind: str = "native_rows"
    field_schema: Mapping[str, Any] = None
    source_provenance: Mapping[str, Any] = None

    def __post_init__(self):
        for name in ("case_id", "prompt", "qualification_receipt", "environment_family", "environment_template",
                     "source_combination", "entity_graph", "seed", "question_fingerprint", "splunk_version", "task_family", "tenant_field", "tenant_value"):
            _text(getattr(self, name), name)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.tenant_field) is None:
            raise ContractError("tenant field must be an exact field identifier")
        if self.use_class not in USE_CLASSES:
            raise ContractError("unknown use_class")
        for name in ("benchmark_digest", "fixture_digest", "oracle_digest"):
            require_digest(getattr(self, name), name)
        if self.metadata_digest is not None:
            require_digest(self.metadata_digest, "metadata_digest")
        if self.qualified is not True:
            raise ContractError("case must be independently qualified")
        if utc_timestamp(self.expires_at) <= utc_timestamp(self.time_anchor):
            raise ContractError("fixture expiry precedes anchor")
        if any(type(v) not in (int, float) or not math.isfinite(v) for v in (self.earliest, self.latest)) or self.earliest >= self.latest:
            raise ContractError("absolute finite time bounds required")
        for name in ("indexes", "sourcetypes", "fields", "operations", "columns"):
            object.__setattr__(self, name, _strings(getattr(self, name), name))
        if any(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", i) is None for i in self.indexes):
            raise ContractError("indexes must be exact, with no wildcards")
        if not isinstance(self.column_types, Mapping) or set(self.column_types) != set(self.columns):
            raise ContractError("every result column requires a declared type")
        if any(t not in {"string", "number", "integer", "boolean", "null", "multivalue"} for t in self.column_types.values()):
            raise ContractError("unsupported result column type")
        if type(self.numeric_tolerance) not in (int, float) or not math.isfinite(self.numeric_tolerance) or self.numeric_tolerance < 0:
            raise ContractError("numeric tolerance must be finite and nonnegative")
        for name in ("unseen_schema", "ordered", "qualified_zero"):
            if type(getattr(self, name)) is not bool:
                raise ContractError(f"{name} must be boolean")
        if not isinstance(self.expected_rows, (tuple, list)) or any(not isinstance(row, Mapping) for row in self.expected_rows):
            raise ContractError("expected_rows must be array of row objects")
        if not self.expected_rows and (self.qualified_zero is not True or not self.negative_control_receipt):
            raise ContractError("empty oracle requires qualified negative control")
        if self.qualified_zero and self.expected_rows:
            raise ContractError("qualified_zero conflicts with nonempty oracle")
        if self.task_family != "generate" and self.oracle_kind == "native_rows":
            raise ContractError("non-generation tasks require their own reviewed oracle")
        if self.task_family == "generate" and set(self.operations) & {"explain", "repair", "invalid_spl"}:
            raise ContractError("generation native rows cannot qualify explanation/repair/invalid-SPL skills")
        if not isinstance(self.ta_versions, Mapping) or any(not isinstance(key, str) or not isinstance(value, str) or not key or not value for key, value in self.ta_versions.items()):
            raise ContractError("TA provenance must map names to explicit versions")
        if type(self.data_size) is not int or self.data_size < 0:
            raise ContractError("data_size must be a nonnegative integer")
        object.__setattr__(self, "expected_rows", freeze(self.expected_rows))
        object.__setattr__(self, "column_types", freeze(self.column_types))
        object.__setattr__(self, "ta_versions", freeze(self.ta_versions))
        schema = self.field_schema or {}
        provenance = self.source_provenance or {}
        if not isinstance(schema, Mapping) or not isinstance(provenance, Mapping):
            raise ContractError("field/source provenance must be objects")
        if set(schema) - set(self.fields) or set(provenance) - set(self.sourcetypes):
            raise ContractError("grounding schema references undeclared fields/sources")
        for definition in schema.values():
            if (not isinstance(definition, Mapping) or set(definition) != {"type", "nullable", "extraction_origin", "evidence_receipt"} or
                definition["type"] not in {"string", "number", "integer", "boolean", "multivalue", "unknown"} or
                type(definition["nullable"]) is not bool or
                definition["extraction_origin"] not in {"indexed", "search_time_ta", "alias", "calculated", "builtin", "unknown"} or
                not isinstance(definition["evidence_receipt"], str)):
                raise ContractError("invalid field schema/extraction provenance")
        for definition in provenance.values():
            if not isinstance(definition, Mapping) or not definition:
                raise ContractError("source provenance requires owner-supplied evidence")
        object.__setattr__(self, "field_schema", freeze(schema))
        object.__setattr__(self, "source_provenance", freeze(provenance))
        for row in self.expected_rows:
            if set(row) != set(self.columns) or any(not _typed(row[col], self.column_types[col]) for col in self.columns):
                raise ContractError("oracle rows violate declared shape or types")

    def ensure_live(self, now: float | None = None) -> None:
        now = datetime.now(timezone.utc).timestamp() if now is None else now
        if now >= utc_timestamp(self.expires_at):
            raise ContractError("FIXTURE_EXPIRED")
        if now < utc_timestamp(self.time_anchor):
            raise ContractError("fixture clock is ahead of controller")

    def worker_prompt(self) -> dict[str, Any]:
        """Only prompt and grounding; oracle/qualification answers never cross to a worker."""
        return {"case_id": self.case_id, "prompt": self.prompt, "indexes": list(self.indexes),
                "sourcetypes": list(self.sourcetypes), "fields": list(self.fields),
                "earliest": self.earliest, "latest": self.latest,
                "tenant_field": self.tenant_field, "tenant_value": self.tenant_value,
                "field_schema": thaw(self.field_schema), "source_provenance": thaw(self.source_provenance)}


@dataclass(frozen=True)
class Receipt(Contract):
    receipt_id: str
    checkpoint_id: str
    case_id: str
    benchmark_digest: str
    inference_digest: str
    fixture_digest: str
    scenario_digest: str
    oracle_digest: str
    use_class: str
    verdict: str
    evidence_source: str
    completed_at: str
    failure_category: str | None = None
    native_job_id: str | None = None
    query_hash: str | None = None
    response_hash: str | None = None
    screen_verdict: str | None = None
    details: Mapping[str, Any] = None
    costs: Mapping[str, Any] = None
    grader_digest: str | None = None

    def __post_init__(self):
        for name in ("receipt_id", "checkpoint_id", "case_id"):
            _text(getattr(self, name), name)
        for name in ("benchmark_digest", "inference_digest", "fixture_digest", "scenario_digest", "oracle_digest"):
            require_digest(getattr(self, name), name)
        for name in ("query_hash", "response_hash"):
            if getattr(self, name) is not None:
                require_digest(getattr(self, name), name)
        if self.grader_digest is not None:
            require_digest(self.grader_digest, "grader_digest")
        if self.use_class not in USE_CLASSES or self.verdict not in VERDICTS:
            raise ContractError("unknown verdict or use_class")
        if self.evidence_source not in {"native", "mock", "simulation", "screen", "controller"}:
            raise ContractError("unknown evidence source")
        utc_timestamp(self.completed_at)
        if self.failure_category is not None and self.failure_category not in FAILURE_CATEGORIES:
            raise ContractError("unknown failure category")
        if self.verdict in NATIVE_VERDICTS:
            if self.evidence_source not in {"native", "mock", "simulation"} or not self.native_job_id or not self.query_hash:
                raise ContractError("native verdict requires owned job and query hash")
            if self.failure_category in INFRA_FAILURES:
                raise ContractError("infrastructure faults are never native model errors")
            if self.evidence_source == "native" and self.grader_digest is None:
                raise ContractError("native evidence requires frozen grader fingerprint")
        if self.verdict == "NATIVE_PASS" and self.failure_category is not None:
            raise ContractError("native pass cannot have failure category")
        if self.verdict in {"BLOCKED", "INCONCLUSIVE"} and self.failure_category in MODEL_FAILURES:
            raise ContractError("inconclusive/blocked cases cannot blame the model")
        if any(value is not None and not isinstance(value, Mapping) for value in (self.details, self.costs)):
            raise ContractError("details/costs must be objects")
        object.__setattr__(self, "details", freeze(self.details or {}))
        object.__setattr__(self, "costs", freeze(self.costs or {}))
        for value in self.costs.values():
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ContractError("cost values must be finite nonnegative numbers")

    def public_dict(self) -> dict[str, Any]:
        if self.use_class in SEALED_CLASSES:
            return {"checkpoint_id": self.checkpoint_id, "use_class": self.use_class,
                    "verdict": self.verdict, "evidence_source": self.evidence_source, "costs": thaw(self.costs)}
        return self.to_dict()


@dataclass(frozen=True)
class TrainingHealth(Contract):
    """A trusted immutable health snapshot for one frozen checkpoint window."""
    checkpoint_id: str
    observed_at: str
    diverged: bool = False
    nan_loss: bool = False
    repeated_oom: bool = False
    disk_critical: bool = False
    checkpoint_integrity_failed: bool = False
    holdout_leakage: bool = False
    checkpoint_integrity_verified: bool = False
    compute_budget_exhausted: bool = False

    def __post_init__(self):
        _text(self.checkpoint_id, "checkpoint_id")
        utc_timestamp(self.observed_at)
        for field in dataclass_fields(self):
            if field.name not in ("checkpoint_id", "observed_at") and type(getattr(self, field.name)) is not bool:
                raise ContractError(f"{field.name} must be boolean")
        if self.checkpoint_integrity_failed and self.checkpoint_integrity_verified:
            raise ContractError("contradictory checkpoint integrity telemetry")


@dataclass(frozen=True)
class CoveragePolicy(Contract):
    """CLI-only independent review of a deliberately narrower study scope."""
    campaign_id: str
    required_operations: tuple[str, ...]
    reviewed_by: str
    review_reference: str

    def __post_init__(self):
        for name in ("campaign_id", "reviewed_by", "review_reference"):
            _text(getattr(self, name), name)
        object.__setattr__(self, "required_operations", _strings(self.required_operations, "required_operations"))
        if not set(self.required_operations) <= set(SME_OPERATIONS):
            raise ContractError("coverage policy contains unknown SME operations")


def _typed(value: Any, kind: str) -> bool:
    if value is None:
        return True  # Explicit nulls are valid values of nullable result columns.
    if kind == "string":
        return type(value) is str
    if kind == "number":
        return type(value) in (int, float) and math.isfinite(value)
    if kind == "integer":
        return type(value) is int
    if kind == "boolean":
        return type(value) is bool
    if kind == "null":
        return False
    if kind == "multivalue":
        return isinstance(value, (tuple, list)) and all(type(v) in (str, int, float, bool) or v is None for v in value)
    return False


@dataclass(frozen=True)
class Comparison(Contract):
    matched: bool
    category: str | None
    reason: str


def compare_rows(actual: Sequence[Mapping[str, Any]], expected: Sequence[Mapping[str, Any]], *,
                 columns: Sequence[str], column_types: Mapping[str, str], ordered: bool = False,
                 numeric_tolerance: float = 0.0, qualified_zero: bool = False) -> Comparison:
    """Typed relational comparison with duplicates and declared order preserved.

    Tolerance uses maximum bipartite matching rather than greedy row matching,
    avoiding false failures where more than one numeric row is within tolerance.
    """
    if type(numeric_tolerance) not in (int, float) or not math.isfinite(numeric_tolerance) or numeric_tolerance < 0:
        return Comparison(False, "ORACLE_INVALID", "numeric tolerance must be finite and nonnegative")
    if not isinstance(expected, (list, tuple)) or any(not isinstance(row, Mapping) for row in expected):
        return Comparison(False, "ORACLE_INVALID", "oracle rows must be row objects")
    if not isinstance(actual, (list, tuple)):
        return Comparison(False, "SPLUNK_UNAVAILABLE", "result rows must be an array")
    if not expected and not qualified_zero:
        return Comparison(False, "ORACLE_INVALID", "zero expectation lacks qualified negative control")
    if set(column_types) != set(columns):
        return Comparison(False, "ORACLE_INVALID", "oracle columns/types disagree")
    if any(set(row) != set(columns) or any(not _typed(row[col], column_types[col]) for col in columns) for row in expected):
        return Comparison(False, "ORACLE_INVALID", "oracle rows violate declared shape/types")
    if len(actual) != len(expected):
        return Comparison(False, "OUTPUT_SHAPE", f"row cardinality {len(actual)} != {len(expected)}")
    for row in actual:
        if not isinstance(row, Mapping) or set(row) != set(columns):
            return Comparison(False, "OUTPUT_SHAPE", "result columns differ")
        if any(not _typed(row[col], column_types[col]) for col in columns):
            return Comparison(False, "TYPE_PRECISION", "result types differ")

    def equal(left: Any, right: Any) -> bool:
        if left is None or right is None:
            return left is right
        if type(left) in (int, float) and type(right) in (int, float):
            if numeric_tolerance == 0:
                # Python equality compares int/float exactly; subtraction can
                # first round a large integer to float and erase a difference.
                return left == right
            return abs(Fraction(str(left)) - Fraction(str(right))) <= Fraction(str(numeric_tolerance))
        if isinstance(left, (tuple, list)) and isinstance(right, (tuple, list)):
            return len(left) == len(right) and all(equal(l, r) for l, r in zip(left, right))
        return type(left) is type(right) and left == right

    def row_equal(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
        return all(equal(left[col], right[col]) for col in columns)

    if ordered:
        matched = all(row_equal(a, e) for a, e in zip(actual, expected))
    elif numeric_tolerance == 0:
        matched = Counter(canonical_json(row) for row in actual) == Counter(canonical_json(row) for row in expected)
        # JSON distinguishes integer/float encodings but a declared numeric column doesn't.
        if not matched:
            matched = _match_rows(actual, expected, row_equal)
    else:
        matched = _match_rows(actual, expected, row_equal)
    return Comparison(matched, None if matched else "SEMANTIC_MISMATCH", "rows match independent oracle" if matched else "result values/order/multiplicities differ")


def _match_rows(actual, expected, row_equal):
    matches: dict[int, int] = {}
    def augment(index, seen):
        for candidate, expected_row in enumerate(expected):
            if candidate not in seen and row_equal(actual[index], expected_row):
                seen.add(candidate)
                if candidate not in matches or augment(matches[candidate], seen):
                    matches[candidate] = index
                    return True
        return False
    return all(augment(index, set()) for index in range(len(actual)))


def validate_pool(cases: Sequence[Scenario]) -> None:
    """Reject duplicate/near-duplicate and lineage overlap between split audiences.

    The intake owner supplies stable fingerprints/template identities. Exact and
    token-normalized question overlaps are checked here independently of flags.
    """
    seen_ids: set[str] = set()
    lineage: dict[tuple[str, str], str] = {}
    question_tokens: list[tuple[str, tuple[str, ...]]] = []
    for case in cases:
        if case.case_id in seen_ids:
            raise ContractError("duplicate case_id")
        seen_ids.add(case.case_id)
        normalized = " ".join(re.findall(r"[a-z0-9_]+", case.prompt.lower()))
        # Changing only fixture IDs/numeric seeds does not create a new holdout.
        numeric_normalized = re.sub(r"\d+", "#", normalized)
        tokens = tuple(numeric_normalized.split())
        for audience, previous_tokens in question_tokens:
            if audience != case.use_class and len(tokens) >= 6 and len(previous_tokens) >= 6:
                if SequenceMatcher(None, tokens, previous_tokens, autojunk=False).ratio() >= 0.92:
                    raise ContractError("cross-split near-duplicate question leakage")
        question_tokens.append((case.use_class, tokens))
        keys = [("question", normalized), ("fingerprint", case.question_fingerprint),
                ("numeric_question", numeric_normalized),
                ("template", case.environment_template), ("sources", case.source_combination),
                ("entity_graph", case.entity_graph), ("seed", case.seed)]
        for key in keys:
            previous = lineage.get(key)
            if previous is not None and previous != case.use_class:
                raise ContractError(f"cross-split {key[0]} leakage")
            lineage[key] = case.use_class
