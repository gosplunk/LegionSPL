#!/usr/bin/env python3
"""Immutable analyst requirements captured before semantic planning.

The contract in this module is the question-owned semantic authority.  Models
may bind its semantic roles to evidence-backed fields, but they do not recreate
or delete requirements derived from the original analyst text.
"""

from __future__ import annotations

import re
import ipaddress
from dataclasses import asdict, dataclass
from typing import Any, Iterable
from intent_scope import PopulationAuthority, build_population_authority
from analyst_derivations import RequiredDerivation, capture_derivations, proves_derivation, pre_aggregate_lineage, query_epoch_bucket_proof, requested_time_bin_span


ANALYST_REQUIREMENT_VERSION = "1.0"
BOOLEAN_ANALYST_REQUIREMENT_VERSION = "1.1"
SUPPORTED_ANALYST_REQUIREMENT_VERSIONS = {
    ANALYST_REQUIREMENT_VERSION,
    BOOLEAN_ANALYST_REQUIREMENT_VERSION,
}
ANALYST_TEXT = "analyst_text"
MULTI_DATASET_SCOPE_UNRESOLVED = "MULTI_DATASET_SCOPE_UNRESOLVED"
OUTPUT_PROJECTION_SEMANTIC_ROLES = frozenset(
    {
        "http_method", "http_status", "src_ip", "dest_ip", "src_port", "dest_port",
        "user", "authentication_outcome", "process_name", "process_path",
    }
)
HTTP_METHODS = (
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
)
HTTP_STATUS_MIN = 100
HTTP_STATUS_MAX = 599
HTTP_STATUS_CLASSES: dict[str, tuple[int, int]] = {
    f"{prefix}xx": (prefix * 100, prefix * 100 + 100)
    for prefix in range(1, 6)
}
_HTTP_METHOD_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])(" + "|".join(HTTP_METHODS) + r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_HTTP_CONTEXT_PATTERN = re.compile(
    r"\b(?:apache|http|web|request|requests|method|methods|verb|verbs|access[ _-]?log|logs)\b",
    re.IGNORECASE,
)
_HTTP_STATUS_CONTEXT_PATTERN = re.compile(
    r"\b(?:apache|nginx|http|https|http[_ -]?status|web(?:[ _-]?access)?|response(?:s)?|"
    r"status(?:[ _-]?code)?|response[ _-]?code|access[ _-]?log|logs)\b",
    re.IGNORECASE,
)
_HTTP_STATUS_CLASS_PATTERN = re.compile(r"(?<![A-Za-z0-9_])([1-5])xx(?![A-Za-z0-9_])", re.IGNORECASE)
_HTTP_STATUS_CODE_PATTERN = re.compile(r"(?<![A-Za-z0-9_])([1-5]\d{2})(s)?(?![A-Za-z0-9_])", re.IGNORECASE)
_HTTP_STATUS_METHOD_REQUEST_PATTERN = re.compile(
    r"\s+(" + "|".join(HTTP_METHODS) + r")\s+(?:requests?|responses?)\b",
    re.IGNORECASE,
)
_NON_STATUS_NUMERIC_CONTEXT_PATTERN = re.compile(
    r"\b(?:top|first|last|head|limit|port|days?|hours?|minutes?|events?|hosts?)\s*$",
    re.IGNORECASE,
)
# The literal must end in an address character, so sentence punctuation is
# not accidentally consumed as part of an IPv4/CIDR token.
_IP_LITERAL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_:-])([0-9A-Fa-f:](?:[0-9A-Fa-f:.]*[0-9A-Fa-f:])?(?:/[0-9]{1,3})?)(?![A-Za-z0-9_:-])"
)
_SRC_IP_CONTEXT = re.compile(r"\b(?:from|source(?:\s+ip|\s+network)?|src(?:_?ip)?|client\s+ip|originating\s+ip)\s*(?:=|:)?\s*$", re.I)
_DEST_IP_CONTEXT = re.compile(r"\b(?:to|destination(?:\s+ip|\s+network|\s+cidr)?|dest(?:_?ip)?|dst|target\s+ip)\s*(?:=|:)?\s*$", re.I)
_PORT_VALUE_SEQUENCE = r"([0-9]+(?:\s*(?:or|and|,)\s*[0-9]+)*)"
_SRC_PORT_PATTERN = re.compile(
    rf"\b(?:source(?:_|\s|-)+ports?|src(?:_|\s|-)?ports?|sport|traffic\s+from\s+source\s+ports?|connections?\s+with\s+source\s+ports?)\s*(?:=|:)?\s*{_PORT_VALUE_SEQUENCE}(?!\s*(?:-|through\b|to\b)|\.\d|\d)",
    re.IGNORECASE,
)
_DEST_PORT_PATTERN = re.compile(
    rf"\b(?:destination(?:_|\s|-)+ports?|dest(?:_|\s|-)?ports?|dst(?:_|\s|-)+ports?|dport|traffic\s+to\s+ports?|connections?\s+to\s+destination\s+ports?)\s*(?:=|:)?\s*{_PORT_VALUE_SEQUENCE}(?!\s*(?:-|through\b|to\b)|\.\d|\d)",
    re.IGNORECASE,
)
_USER_IDENTITY_PATTERN = re.compile(
    r"\b(?:for\s+)?(?:users?|username|account|principal)\s*(?:=|:|\s+)\s*"
    r"(?:\"([^\"]+)\"|'([^']+)'|([^\s,;!?]+))",
    re.IGNORECASE,
)
_NON_LITERAL_USER_WORDS = frozenset(
    {
        "activity", "activities", "users", "events", "event", "logins", "login",
        "by", "count", "counts", "host", "hosts", "process", "processes", "status",
        "exclude", "excluding", "except", "other", "last", "this", "previous",
        "today", "yesterday", "week", "month", "day", "hour",
    }
)
_USER_CONTINUATION_PATTERN = re.compile(
    r"\s*(?:,\s*(?:\b(?:or|and)\b\s*)?|\b(?:or|and)\b\s*)"
    r"(?:(?:user(?:name)?|account|principal)\s*(?:=|:)?\s*)?"
    r"(?:\"([^\"]+)\"|'([^']+)'|([^\s,;!?]+))",
    re.IGNORECASE,
)
_USER_CONTINUATION_CLAUSE_PATTERN = re.compile(
    r"\s*(?:,\s*(?:\b(?:or|and)\b\s*)?|\b(?:or|and)\b\s*)"
    r"(?:with|where|for|during|between|since|before|until|today|yesterday)\b",
    re.IGNORECASE,
)
_USER_GRAMMATICAL_WITH_PATTERN = re.compile(r"\busers?\s+with\b", re.IGNORECASE)
_PROCESS_LITERAL = r'(?:"([^"\r\n]+)"|\'([^\'\r\n]+)\'|([^\s,;!?]+))'
_PROCESS_ASSIGNMENT_PATTERN = re.compile(
    rf"\b(?:process(?:_name|\s+name)?|executable)\s*(?:=|:)\s*{_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_DIRECT_PATTERN = re.compile(
    rf"(?:^|(?<=[.!?])\s+)(?:events?\s+for\s+)?"
    rf"(?:process(?:\s+name)?|executable)\s+{_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_COMMAND_PATTERN = re.compile(
    rf"\b(?:show|count)\s+(?:process(?:\s+name)?|executable)\s+"
    rf"(?!(?:and|or|for|where|with)\b){_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_AFTER_CONNECTOR_PATTERN = re.compile(
    rf"\b(?:and|or|but)\s+(?:process(?:\s+name)?|executable)\s+{_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_FOR_PATTERN = re.compile(
    rf"\b(?:events?\s+)?for\s+process(?:\s+name)?\s+"
    rf"(?!(?:and|or|for|where|with)\b){_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_EXECUTION_PATTERN = re.compile(
    rf"\b(?:show|count)\s+{_PROCESS_LITERAL}\s+executions?\b|"
    rf"\bfind\s+{_PROCESS_LITERAL}\s+processes?\b",
    re.IGNORECASE,
)
_PROCESS_BINARY_ACTIVITY_PATTERN = re.compile(
    r"\b([A-Za-z0-9_.-]+\.exe)\s+"
    r"(?:run|ran|execute(?:d|s)?|launch(?:ed|es)?|start(?:ed|s)?)\b|"
    r"\b(?:run|ran|execute(?:d|s)?|launch(?:ed|es)?|start(?:ed|s)?)\s+"
    r"([A-Za-z0-9_.-]+\.exe)\b",
    re.IGNORECASE,
)
_PROCESS_EXCLUSION_PATTERN = re.compile(
    rf"(?:\bprocess(?:es)?\s+(?:other\s+than|excluding|except)\s+{_PROCESS_LITERAL}|"
    rf"\b(?:exclude|excluding|except)\s+(?:process(?:\s+name)?|executable)\s+{_PROCESS_LITERAL})",
    re.IGNORECASE,
)
_PROCESS_CONTINUATION_PATTERN = re.compile(
    rf"\s*(?:,|\bor\b|\band\b)\s*(?:(?:process|executable)\s*)?{_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_CONTINUATION_CLAUSE_PATTERN = re.compile(
    r"\s*(?:,|\bor\b|\band\b)\s*"
    r"(?:with|where|for|from|to|during|between|since|before|until|on|today|yesterday|last|past)\b",
    re.IGNORECASE,
)
_PROCESS_PATH_ASSIGNMENT_PATTERN = re.compile(
    rf"\b(?:process_path|process\s+path|executable\s+path)\s*(?:=|:)\s*{_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_PATH_DIRECT_PATTERN = re.compile(
    rf"(?:^|(?<=[.!?])\s+)(?:process(?:\s+path)?|executable\s+path)\s+{_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_PATH_COMMAND_PATTERN = re.compile(
    rf"\b(?:show|count)\s+(?:process\s+path|executable\s+path)\s+"
    rf"(?!(?:and|or|for|where|with)\b){_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_PATH_CLAUSE_PATTERN = re.compile(
    rf"\b(?:for|with|where)\s+(?:process\s+path|executable\s+path)\s+"
    rf"(?!(?:and|or|for|where|with)\b){_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_PROCESS_PATH_CONTEXT_PATTERN = re.compile(
    rf"\b(?:process\s+at|executions?\s+of|run\s+from|involving\s+process\s+path)\s+{_PROCESS_LITERAL}",
    re.IGNORECASE,
)
_NON_LITERAL_PROCESS_WORDS = frozenset(
    {
        "activity", "activities", "cardinality", "count", "counts", "events", "event", "creation", "execution", "start",
        "at", "field", "fields", "name", "path", "process", "processes", "unique", "value", "values",
    }
)

_NEGATION_CUE_PATTERN = re.compile(
    r"\b(?:exclude|excluding|except|without|not)\b|\bother\s+than\b",
    re.IGNORECASE,
)
_UNSUPPORTED_USER_CATEGORY_EXCLUSION = re.compile(
    r"\busers?\s+(?:excluding|except(?:\s+for)?|other\s+than)\s+"
    r"(?:service|machine|system|human|privileged)\s+(?:accounts?|users?)\b",
    re.IGNORECASE,
)


def _process_literal_value(match: re.Match[str]) -> str:
    groups = [item for item in match.groups() if item is not None]
    if not groups:
        return ""
    value = groups[-1].strip()
    if '"' not in match.group(0) and "'" not in match.group(0):
        value = value.rstrip(".,;!?")
    return value


def _looks_process_path(value: str) -> bool:
    """Recognize explicit absolute executable-path syntax without host-OS parsing."""
    text = str(value or "").strip()
    return bool(
        re.match(r"^[A-Za-z]:[\\/]", text)
        or text.startswith("\\\\")
        or text.startswith("/")
        or text.startswith("./")
        or text.startswith("../")
    )


def _is_relative_process_path(value: str) -> bool:
    text = str(value or "").strip()
    return text.startswith("./") or text.startswith("../")


def _unique(values: Iterable[str], *, casefold: bool = False) -> tuple[str, ...]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in values:
        value = str(raw or "").strip()
        if not value:
            continue
        key = value.casefold() if casefold else value
        if key not in seen:
            result.append(value)
            seen.add(key)
    return tuple(result)


def _literal_spans(text: str, value: Any) -> list[tuple[int, int]]:
    """Locate one captured literal without interpreting its syntax."""
    literal = str(value or "").strip()
    if not literal:
        return []
    return [match.span() for match in re.finditer(re.escape(literal), text, re.IGNORECASE)]


def _local_negation_before(text: str, start: int) -> bool:
    """Return whether the current flat clause explicitly negates its literal."""
    before = text[max(0, start - 96):start]
    boundaries = list(re.finditer(r"(?:[.;!?]|\b(?:and|or|but)\b)", before, re.IGNORECASE))
    clause = before[boundaries[-1].end():] if boundaries else before
    return bool(_NEGATION_CUE_PATTERN.search(clause))


def _predicate_value_negations(text: str, predicate: RequiredPredicate) -> list[bool]:
    values = predicate.value if isinstance(predicate.value, list) else [predicate.value]
    results: list[bool] = []
    previous_end = -1
    for value in values:
        if predicate.semantic_role.casefold() == "authentication_outcome":
            vocabulary = (
                r"\b(?:success|successful|succeeded)\b"
                if str(value).casefold() == "success"
                else r"\b(?:fail(?:ed|ure|ures)?|unsuccessful)\b"
            )
            spans = [match.span() for match in re.finditer(vocabulary, text, re.IGNORECASE)]
        elif predicate.operator == "cidr":
            spans = []
            for match in _IP_LITERAL_PATTERN.finditer(text):
                try:
                    normalized = str(ipaddress.ip_network(match.group(1), strict=False))
                except ValueError:
                    continue
                if normalized == str(value):
                    spans.append(match.span(1))
        else:
            spans = _literal_spans(text, value)
        spans = [span for span in spans if span[0] >= previous_end]
        if not spans:
            results.append(False)
            continue
        start, end = spans[0]
        previous_end = end
        results.append(_local_negation_before(text, start))
    # A leading exclusion governs a simple list (`except status 200 or 404`)
    # unless a later member introduces its own polarity cue.
    if results and results[0] and not any(results[1:]):
        results = [True] * len(results)
    return results


def _list_connector_present(text: str, values: list[Any]) -> bool:
    """Require explicit flat-list punctuation between separate literals."""
    if len(values) < 2:
        return False
    positions: list[tuple[int, int]] = []
    cursor = 0
    for value in values:
        spans = [span for span in _literal_spans(text[cursor:], value)]
        if not spans:
            return False
        start, end = spans[0]
        absolute = (cursor + start, cursor + end)
        positions.append(absolute)
        cursor = absolute[1]
    return all(
        bool(re.search(r"(?:,|\b(?:and|or)\b)", text[left[1]:right[0]], re.IGNORECASE))
        for left, right in zip(positions, positions[1:])
    )


def _normalize_explicit_predicates(
    question: str,
    predicates: Iterable[RequiredPredicate],
) -> tuple[tuple[RequiredPredicate, ...], tuple[str, ...]]:
    """Apply explicit flat-list and polarity semantics without inventing a Boolean AST."""
    by_role: dict[str, list[RequiredPredicate]] = {}
    role_order: list[str] = []
    for predicate in predicates:
        role = predicate.semantic_role.casefold()
        if role not in by_role:
            by_role[role] = []
            role_order.append(role)
        by_role[role].append(predicate)

    normalized: list[RequiredPredicate] = []
    unsupported: list[str] = []
    for role in role_order:
        items = by_role[role]
        # Range and CIDR negation requires disjunction or a dedicated operator;
        # neither may be approximated by silently dropping `not`.
        if any(item.operator in {"gte", "gt", "lte", "lt", "cidr"} for item in items):
            if any(any(_predicate_value_negations(question, item)) for item in items):
                unsupported.append(f"negated_non_scalar:{role}")
            normalized.extend(items)
            continue

        flattened: list[Any] = []
        polarities: list[bool] = []
        sources: list[RequiredPredicate] = []
        for item in items:
            values = item.value if isinstance(item.value, list) else [item.value]
            item_negations = _predicate_value_negations(question, item)
            declared_negative = item.operator in {"neq", "not_in"}
            for index, value in enumerate(values):
                if value not in flattened:
                    flattened.append(value)
                    polarities.append(declared_negative or item_negations[index])
                    sources.append(item)
        if not flattened:
            continue

        flat_list = _list_connector_present(question, flattened)
        if flat_list and polarities[0] and not any(polarities[1:]):
            polarities = [True] * len(polarities)

        if len(flattened) > 1 and not flat_list:
            # Preserve historical independent requirements when the analyst did
            # not express a flat set. They remain conjunctive and fully typed.
            for value, negative, source in zip(flattened, polarities, sources):
                normalized.append(
                    RequiredPredicate(
                        source.semantic_role,
                        "neq" if negative else "eq",
                        value,
                        source.source,
                        source.required,
                    )
                )
            continue

        if len(set(polarities)) > 1:
            unsupported.append(f"mixed_polarity_set:{role}")
            continue
        negative = polarities[0]
        source = sources[0]
        normalized.append(
            RequiredPredicate(
                source.semantic_role,
                ("not_in" if negative else "in") if len(flattened) > 1 else ("neq" if negative else "eq"),
                flattened if len(flattened) > 1 else flattened[0],
                source.source,
                source.required,
            )
        )

    # Flat predicates are conjunctive. An explicit OR between distinct roles
    # cannot be represented without a Boolean tree and must fail closed.
    if len({item.semantic_role.casefold() for item in normalized}) > 1 and re.search(r"\bor\b", question, re.IGNORECASE):
        unsupported.append("cross_role_or")
    if _UNSUPPORTED_USER_CATEGORY_EXCLUSION.search(question):
        unsupported.append("user_category_exclusion")
    return tuple(normalized), _unique(unsupported, casefold=True)


def _clean_dataset_name(value: Any) -> str:
    # Dataset identity is already delimited by the shared question producer.
    # Consumers must not strip punctuation from a quoted/structured identity.
    return str(value or "").strip()


@dataclass(frozen=True)
class RequiredLiteral:
    value: str
    kind: str
    source: str = ANALYST_TEXT
    required: bool = True


@dataclass(frozen=True)
class RequiredPredicate:
    semantic_role: str
    operator: str
    value: Any
    source: str = ANALYST_TEXT
    required: bool = True


@dataclass(frozen=True)
class RequiredPredicateGroup:
    operator: str
    members: tuple[RequiredPredicate, ...]
    source: str = ANALYST_TEXT
    required: bool = True


@dataclass(frozen=True)
class RequiredMeasure:
    function: str
    name: str
    field: str = ""
    field_is_literal: bool = False
    source: str = ANALYST_TEXT
    required: bool = True


@dataclass(frozen=True)
class RequiredRatioIntent:
    """An explicit derived percentage whose numerator is not yet provable.

    V1 deliberately records only the unsafe boundary discovered by the public
    challenge: generic failed-event language without an authoritative semantic
    definition.  It does not guess a field, predicate, or denominator.
    """

    kind: str
    numerator_subset: str
    numerator_status: str
    reason: str
    scale: int = 100
    source: str = ANALYST_TEXT
    required: bool = True


@dataclass(frozen=True)
class RequiredMultiDatasetIntent:
    """An analyst-owned operation whose logical dataset branches are distinct.

    V1 records two-branch user set intersection and parallel event-count
    comparison. Branch identity remains deliberately separate from operation
    identity so an unresolved scope can never be approximated by duplicating,
    unioning, or merging the available dataset.
    """

    kind: str
    branch_count: int
    branch_identity_status: str
    branch_measures: tuple[str, ...]
    semantic_role: str
    derived_operation: str
    output_mode: str
    reason: str


def _required_measure_dict(item: RequiredMeasure) -> dict[str, Any]:
    payload = asdict(item)
    if not item.field:
        payload.pop("field", None)
    if not item.field_is_literal:
        payload.pop("field_is_literal", None)
        from question_intelligence import is_known_semantic_role, canonical_semantic_role
        if item.field and is_known_semantic_role(item.field):
            # A conceptual role must never be presented to inference as an
            # authoritative native field. Actual names come from verified bindings.
            payload["semantic_role"] = canonical_semantic_role(item.field)
            payload.pop("field", None)
    return payload


def _required_multi_dataset_intent_dict(
    item: RequiredMultiDatasetIntent,
) -> dict[str, Any]:
    payload = asdict(item)
    payload["branch_measures"] = list(item.branch_measures)
    return payload


@dataclass(frozen=True)
class RequiredTime:
    earliest: str = "-7d"
    latest: str = "now"
    source: str = "default"
    time_bin: str = ""
    semantics_version: str = "2.0"
    semantic_kind: str = "default"
    original_phrase: str = ""
    normalized_phrase: str = ""
    source_span: tuple[int, int] = ()
    explanation: str = ""
    timezone: str = ""
    week_start: str = ""
    fiscal_year_start_month: int = 1
    normalizations: tuple[str, ...] = ()
    supported: bool = True
    reason: str = ""
    windows: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class DatasetLocks:
    indexes: tuple[str, ...] = ()
    sourcetypes: tuple[str, ...] = ()


@dataclass(frozen=True)
class AnalystRequirementContract:
    version: str = ANALYST_REQUIREMENT_VERSION
    domain_hints: tuple[str, ...] = ()
    required_literals: tuple[RequiredLiteral, ...] = ()
    predicates: tuple[RequiredPredicate, ...] = ()
    predicate_groups: tuple[RequiredPredicateGroup, ...] = ()
    measures: tuple[RequiredMeasure, ...] = ()
    ratio_intents: tuple[RequiredRatioIntent, ...] = ()
    multi_dataset_intents: tuple[RequiredMultiDatasetIntent, ...] = ()
    dimensions: tuple[str, ...] = ()
    dimensions_exact: bool = False
    derivations: tuple[RequiredDerivation, ...] = ()
    ranking: tuple[tuple[str, Any], ...] = ()
    thresholds: tuple[tuple[tuple[str, Any], ...], ...] = ()
    time: RequiredTime = RequiredTime()
    dataset_locks: DatasetLocks = DatasetLocks()
    required_outputs: tuple[str, ...] = ()
    output_projection: tuple[str, ...] = ()
    population_authority: PopulationAuthority = PopulationAuthority()
    authentication_sequence: tuple[tuple[str, int | str], ...] = ()
    coverage_request: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        if self.derivations:
            payload["derivations"] = [item.to_dict() for item in self.derivations]
        else:
            payload.pop("derivations", None)
        if self.authentication_sequence:
            payload['authentication_sequence'] = dict(self.authentication_sequence)
        else:
            payload.pop('authentication_sequence', None)
        if self.coverage_request:
            payload["coverage_request"] = dict(self.coverage_request)
        else:
            payload.pop("coverage_request", None)
        # Public serialization must round-trip through JSON without tuple/list drift.
        payload["population_authority"]["predicates"] = [asdict(p) for p in self.population_authority.predicates]
        payload["population_authority"]["unresolved_population_terms"] = list(self.population_authority.unresolved_population_terms)
        # This optional proof must not change historical non-native contracts.
        # Absence means false; an actual completeness grant remains explicit.
        if not self.population_authority.native_event_population_complete:
            payload["population_authority"].pop("native_event_population_complete", None)
        payload["domain_hints"] = list(self.domain_hints)
        if self.time.windows:
            payload["time"]["windows"] = [{"earliest": a, "latest": b} for a, b in self.time.windows]
        else:
            payload["time"].pop("windows")
        payload["time"]["source_span"] = list(self.time.source_span)
        payload["time"]["normalizations"] = list(self.time.normalizations)
        payload["required_literals"] = [asdict(item) for item in self.required_literals]
        payload["predicates"] = [asdict(item) for item in self.predicates]
        if self.predicate_groups:
            payload["predicate_groups"] = [
                {
                    "operator": item.operator,
                    "members": [asdict(member) for member in item.members],
                    "source": item.source,
                    "required": item.required,
                }
                for item in self.predicate_groups
            ]
        else:
            payload.pop("predicate_groups", None)
        payload["measures"] = [_required_measure_dict(item) for item in self.measures]
        if self.ratio_intents:
            payload["ratio_intents"] = [asdict(item) for item in self.ratio_intents]
        else:
            payload.pop("ratio_intents", None)
        if self.multi_dataset_intents:
            payload["multi_dataset_intents"] = [
                _required_multi_dataset_intent_dict(item)
                for item in self.multi_dataset_intents
            ]
        else:
            payload.pop("multi_dataset_intents", None)
        payload["dimensions"] = list(self.dimensions)
        if not self.dimensions_exact:
            payload.pop("dimensions_exact", None)
        payload["ranking"] = dict(self.ranking) if self.ranking else None
        payload["thresholds"] = [dict(item) for item in self.thresholds]
        payload["dataset_locks"] = {
            "indexes": list(self.dataset_locks.indexes),
            "sourcetypes": list(self.dataset_locks.sourcetypes),
        }
        payload["output_projection"] = list(self.output_projection)
        payload["required_outputs"] = list(self.required_outputs)
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AnalystRequirementContract":
        data = data if isinstance(data, dict) else {}
        time_data = data.get("time", {}) if isinstance(data.get("time"), dict) else {}
        locks = data.get("dataset_locks", {}) if isinstance(data.get("dataset_locks"), dict) else {}
        ranking = data.get("ranking") if isinstance(data.get("ranking"), dict) else {}
        thresholds = data.get("thresholds", []) if isinstance(data.get("thresholds"), list) else []
        return cls(
            version=str(data.get("version", ANALYST_REQUIREMENT_VERSION)).strip(),
            derivations=tuple(RequiredDerivation(**item) for item in data.get("derivations", []) if isinstance(item, dict)),
            population_authority=PopulationAuthority.from_dict(data.get("population_authority")),
            authentication_sequence=tuple(sorted((data.get('authentication_sequence') or {}).items())),
            coverage_request=tuple(sorted((str(k), str(v)) for k,v in data.get("coverage_request", {}).items())) if isinstance(data.get("coverage_request"), dict) else (),
            domain_hints=_unique(data.get("domain_hints", []), casefold=True),
            required_literals=tuple(
                RequiredLiteral(
                    value=str(item.get("value", "")).strip(),
                    kind=str(item.get("kind", "literal")).strip(),
                    source=str(item.get("source", ANALYST_TEXT)).strip() or ANALYST_TEXT,
                    required=bool(item.get("required", True)),
                )
                for item in data.get("required_literals", [])
                if isinstance(item, dict) and str(item.get("value", "")).strip()
            ),
            predicates=tuple(
                RequiredPredicate(
                    semantic_role=str(item.get("semantic_role", "")).strip(),
                    operator=str(item.get("operator", "eq")).strip().lower(),
                    value=item.get("value"),
                    source=str(item.get("source", ANALYST_TEXT)).strip() or ANALYST_TEXT,
                    required=bool(item.get("required", True)),
                )
                for item in data.get("predicates", [])
                if isinstance(item, dict) and str(item.get("semantic_role", "")).strip()
            ),
            predicate_groups=tuple(
                RequiredPredicateGroup(
                    operator=str(item.get("operator", "or")).strip().lower(),
                    members=tuple(
                        RequiredPredicate(
                            semantic_role=str(member.get("semantic_role", "")).strip(),
                            operator=str(member.get("operator", "eq")).strip().lower(),
                            value=member.get("value"),
                            source=str(member.get("source", ANALYST_TEXT)).strip() or ANALYST_TEXT,
                            required=bool(member.get("required", True)),
                        )
                        for member in item.get("members", [])
                        if isinstance(member, dict)
                        and str(member.get("semantic_role", "")).strip()
                    ),
                    source=str(item.get("source", ANALYST_TEXT)).strip() or ANALYST_TEXT,
                    required=bool(item.get("required", True)),
                )
                for item in data.get("predicate_groups", [])
                if isinstance(item, dict)
            ),
            measures=tuple(
                RequiredMeasure(
                    function=str(item.get("function", "")).strip().lower(),
                    name=str(item.get("name", item.get("name_hint", "measure"))).strip(),
                    field=str(item.get("semantic_role", item.get("field", item.get("field_hint", "")))).strip(),
                    field_is_literal=item.get("field_is_literal") is True,
                    source=str(item.get("source", ANALYST_TEXT)).strip() or ANALYST_TEXT,
                    required=bool(item.get("required", True)),
                )
                for item in data.get("measures", [])
                if isinstance(item, dict) and str(item.get("function", "")).strip()
            ),
            ratio_intents=tuple(
                RequiredRatioIntent(
                    kind=str(item.get("kind", "")).strip().casefold(),
                    numerator_subset=str(item.get("numerator_subset", "")).strip(),
                    numerator_status=str(item.get("numerator_status", "")).strip().casefold(),
                    reason=str(item.get("reason", "")).strip(),
                    scale=(
                        item.get("scale", 100)
                        if isinstance(item.get("scale", 100), int)
                        and not isinstance(item.get("scale", 100), bool)
                        else 0
                    ),
                    source=str(item.get("source", ANALYST_TEXT)).strip() or ANALYST_TEXT,
                    required=bool(item.get("required", True)),
                )
                for item in data.get("ratio_intents", [])
                if isinstance(item, dict)
                and str(item.get("kind", "")).strip()
                and str(item.get("numerator_subset", "")).strip()
            ),
            multi_dataset_intents=tuple(
                RequiredMultiDatasetIntent(
                    kind=str(item.get("kind", "")).strip().casefold(),
                    branch_count=(
                        item.get("branch_count", 0)
                        if isinstance(item.get("branch_count", 0), int)
                        and not isinstance(item.get("branch_count", 0), bool)
                        else 0
                    ),
                    branch_identity_status=str(
                        item.get("branch_identity_status", "")
                    ).strip().casefold(),
                    branch_measures=tuple(
                        str(value).strip().casefold()
                        for value in item.get("branch_measures", [])
                        if str(value).strip()
                    ),
                    semantic_role=str(item.get("semantic_role", "")).strip().casefold(),
                    derived_operation=str(
                        item.get("derived_operation", "")
                    ).strip().casefold(),
                    output_mode=str(item.get("output_mode", "")).strip().casefold(),
                    reason=str(item.get("reason", "")).strip(),
                )
                for item in data.get("multi_dataset_intents", [])
                if isinstance(item, dict) and str(item.get("kind", "")).strip()
            ),
            dimensions=_unique(data.get("dimensions", []), casefold=True),
            dimensions_exact=bool(data.get("dimensions_exact", False)),
            ranking=tuple(sorted((str(key), value) for key, value in ranking.items())),
            thresholds=tuple(
                tuple(sorted((str(key), value) for key, value in item.items()))
                for item in thresholds if isinstance(item, dict)
            ),
            time=RequiredTime(
                earliest=str(time_data.get("earliest", "-7d")).strip(),
                latest=str(time_data.get("latest", "now")).strip(),
                source=str(time_data.get("source", "default")).strip() or "default",
                time_bin=str(time_data.get("time_bin", "")).strip(),
                semantics_version=str(
                    time_data.get("semantics_version", "2.0")
                ).strip() or "2.0",
                semantic_kind=str(
                    time_data.get("semantic_kind", "default")
                ).strip() or "default",
                original_phrase=str(
                    time_data.get("original_phrase", "")
                ).strip(),
                normalized_phrase=str(
                    time_data.get("normalized_phrase", "")
                ).strip(),
                source_span=tuple(
                    int(item)
                    for item in time_data.get("source_span", [])
                    if isinstance(item, int)
                )[:2],
                explanation=str(time_data.get("explanation", "")).strip(),
                timezone=str(time_data.get("timezone", "")).strip(),
                week_start=str(time_data.get("week_start", "")).strip(),
                fiscal_year_start_month=int(
                    time_data.get("fiscal_year_start_month", 1) or 1
                ),
                normalizations=tuple(
                    str(item).strip()
                    for item in time_data.get("normalizations", [])
                    if str(item).strip()
                ),
                supported=bool(time_data.get("supported", True)),
                reason=str(time_data.get("reason", "")).strip(),
                windows=tuple((item["earliest"], item["latest"]) for item in time_data.get("windows", [])),
            ),
            dataset_locks=DatasetLocks(
                indexes=_unique((_clean_dataset_name(v) for v in locks.get("indexes", [])), casefold=True),
                sourcetypes=_unique((_clean_dataset_name(v) for v in locks.get("sourcetypes", [])), casefold=True),
            ),
            required_outputs=_unique(data.get("required_outputs", [])),
            output_projection=_unique(data.get("output_projection", [])),
        )


def parse_analyst_requirement_contract(raw: Any) -> AnalystRequirementContract | None:
    contract = (
        raw
        if isinstance(raw, AnalystRequirementContract)
        else AnalystRequirementContract.from_dict(raw)
        if isinstance(raw, dict)
        else None
    )
    if contract is None or contract.version not in SUPPORTED_ANALYST_REQUIREMENT_VERSIONS:
        return None
    if contract.predicate_groups and contract.version != BOOLEAN_ANALYST_REQUIREMENT_VERSION:
        return None
    if any(
        group.operator != "or"
        or not 2 <= len(group.members) <= 8
        or any(member.operator not in {"eq", "in"} for member in group.members)
        or any(
            member.operator == "in"
            and (not isinstance(member.value, list) or not member.value)
            for member in group.members
        )
        or len({member.semantic_role.casefold() for member in group.members}) < 2
        for group in contract.predicate_groups
    ) or sum(len(group.members) for group in contract.predicate_groups) > 32:
        return None
    if any(
        item.kind != "percentage"
        or item.numerator_status != "unresolved"
        or item.reason != "RATIO_NUMERATOR_SEMANTICS_UNRESOLVED"
        or item.scale != 100
        for item in contract.ratio_intents
    ):
        return None
    def valid_multi_dataset_intent(item: RequiredMultiDatasetIntent) -> bool:
        common = (
            item.branch_count == 2
            and item.branch_identity_status == "unresolved"
            and item.reason == MULTI_DATASET_SCOPE_UNRESOLVED
        )
        if not common:
            return False
        if item.kind == "set_intersection":
            return (
                item.branch_measures == ("values", "values")
                and item.semantic_role == "user"
                and item.derived_operation == "intersection"
                and item.output_mode == "set_membership"
            )
        if item.kind == "parallel_aggregate_comparison":
            return (
                item.branch_measures == ("count", "count")
                and item.semantic_role == ""
                and item.derived_operation == "none"
                and item.output_mode == "paired_counts"
            )
        return False

    if (
        any(not valid_multi_dataset_intent(item) for item in contract.multi_dataset_intents)
        or len(contract.multi_dataset_intents) > 1
    ):
        return None
    return contract


def extract_http_methods(question: str) -> tuple[str, ...]:
    """Capture lexical HTTP methods without accepting arbitrary substrings."""
    text = str(question or "")
    visible = _unquoted_text(text)
    methods: list[str] = []
    for match in _HTTP_METHOD_PATTERN.finditer(text):
        if visible[match.start()] == " " and not re.search(
            r"\b(?:http[_ -]?method|method|verb)\s*=\s*['\"]\s*$",
            text[:match.start()],
            flags=re.IGNORECASE,
        ):
            continue
        token = match.group(1)
        nearby = text[max(0, match.start() - 80) : min(len(text), match.end() + 80)]
        if token != token.upper() and not _HTTP_CONTEXT_PATTERN.search(nearby):
            continue
        canonical = token.upper()
        if canonical == "CONNECT" and token != token.upper():
            local = text[max(0, match.start() - 32) : min(len(text), match.end() + 32)]
            if not re.search(
                r"(?:\b(?:http|method|verb)\s*(?:is|=|:)?\s*connect\b|"
                r"\bconnect\s+(?:requests?|method|verb)\b)",
                local,
                flags=re.IGNORECASE,
            ):
                continue
        if canonical not in methods:
            methods.append(canonical)
    return tuple(methods)


def _has_http_status_context(text: str, start: int, end: int, *, suffix_plural: bool) -> bool:
    """Keep numeric literals out of the status contract unless context proves intent."""
    nearby = text[max(0, start - 72) : min(len(text), end + 72)]
    before = text[max(0, start - 28) : start]
    after = text[end : min(len(text), end + 32)]
    # This vertical slice owns explicit codes, disjunctions, and x00 classes.
    # Preserve pre-existing generic numeric-threshold planning for expressions
    # such as `status>=500` instead of incorrectly narrowing them to `=500`.
    if re.search(r"(?:>=|<=|>|<)\s*$", before):
        return False
    if _NON_STATUS_NUMERIC_CONTEXT_PATTERN.search(before):
        return False
    if re.match(r"\s*(?:events?|hosts?|days?|hours?|minutes?)\b", after, flags=re.IGNORECASE):
        return False
    if _HTTP_STATUS_CONTEXT_PATTERN.search(nearby):
        return True
    method_request = _HTTP_STATUS_METHOD_REQUEST_PATTERN.match(text, end)
    if method_request is not None:
        method = method_request.group(1)
        # Preserve the existing CONNECT safeguard: lower-case prose `connect`
        # does not establish HTTP context without an independent HTTP marker.
        if method.upper() != "CONNECT" or method == method.upper() or _HTTP_STATUS_CONTEXT_PATTERN.search(nearby):
            return True
    # `count 500s`/`show 404s` is an established compact HTTP-status form;
    # plain `head 500 events` is intentionally excluded above.
    return bool(
        suffix_plural
        and re.search(r"\b(?:count|show|how\s+many|number\s+of)\b", nearby, flags=re.IGNORECASE)
    )


def extract_http_status_codes(question: str) -> tuple[int, ...]:
    """Capture explicit HTTP response codes, not arbitrary three-digit numbers."""
    text = str(question or "")
    visible = _unquoted_text(text)
    codes: list[int] = []
    for match in _HTTP_STATUS_CODE_PATTERN.finditer(text):
        if (
            (
                match.start() > 1
                and text[match.start() - 1] == "."
                and text[match.start() - 2].isdigit()
            )
            or (
                match.end() + 1 < len(text)
                and text[match.end()] == "."
                and text[match.end() + 1].isdigit()
            )
        ):
            continue
        if visible[match.start()] == " " and not re.search(
            r"\b(?:http[_ -]?status|status(?:[_ -]?code)?|response[_ -]?code)\s*=\s*['\"]\s*$",
            text[:match.start()],
            flags=re.IGNORECASE,
        ):
            continue
        code = int(match.group(1))
        if not (HTTP_STATUS_MIN <= code <= HTTP_STATUS_MAX):
            continue
        if not _has_http_status_context(
            text,
            match.start(),
            match.end(),
            suffix_plural=bool(match.group(2)),
        ):
            continue
        if code not in codes:
            codes.append(code)
    return tuple(codes)


def extract_http_status_classes(question: str) -> tuple[str, ...]:
    """Capture explicit HTTP status classes such as 4xx and 5xx."""
    text = str(question or "")
    visible = _unquoted_text(text)
    classes: list[str] = []
    for match in _HTTP_STATUS_CLASS_PATTERN.finditer(text):
        if visible[match.start()] == " " and not re.search(
            r"\b(?:http[_ -]?status|status(?:[_ -]?code)?|response[_ -]?code)\s*=\s*['\"]\s*$",
            text[:match.start()],
            flags=re.IGNORECASE,
        ):
            continue
        value = f"{match.group(1)}xx".lower()
        if value not in classes:
            classes.append(value)
    return tuple(classes)


def extract_directional_ip_predicates(question: str) -> tuple[RequiredPredicate, ...]:
    """Capture only explicitly directional IP/CIDR literals with stdlib parsing."""
    text = str(question or "")
    found: list[RequiredPredicate] = []
    for match in _IP_LITERAL_PATTERN.finditer(text):
        literal = match.group(1)
        try:
            value = str(ipaddress.ip_network(literal, strict=False)) if "/" in literal else str(ipaddress.ip_address(literal))
        except ValueError:
            continue
        before = text[max(0, match.start() - 72):match.start()]
        role = "src_ip" if _SRC_IP_CONTEXT.search(before) else "dest_ip" if _DEST_IP_CONTEXT.search(before) else ""
        if not role:
            continue
        predicate = RequiredPredicate(role, "cidr" if "/" in literal else "eq", value, ANALYST_TEXT, True)
        if predicate not in found:
            found.append(predicate)
        cursor = match.end()
        while True:
            connector = re.match(r"\s*(?:,|\bor\b|\band\b)\s*", text[cursor:], re.IGNORECASE)
            if connector is None:
                break
            candidate_start = cursor + connector.end()
            continuation = _IP_LITERAL_PATTERN.match(text, candidate_start)
            if continuation is None:
                break
            continuation_literal = continuation.group(1)
            try:
                continuation_value = (
                    str(ipaddress.ip_network(continuation_literal, strict=False))
                    if "/" in continuation_literal
                    else str(ipaddress.ip_address(continuation_literal))
                )
            except ValueError:
                break
            continuation_predicate = RequiredPredicate(
                role,
                "cidr" if "/" in continuation_literal else "eq",
                continuation_value,
                ANALYST_TEXT,
                True,
            )
            if continuation_predicate not in found:
                found.append(continuation_predicate)
            cursor = continuation.end()
    return tuple(found)


def extract_directional_port_predicates(question: str) -> tuple[RequiredPredicate, ...]:
    """Capture only explicit directional transport-port literals.

    Bare ``port`` language intentionally remains unresolved: numeric validity
    cannot establish source versus destination semantics.
    """
    text = str(question or "")
    found: list[RequiredPredicate] = []
    for role, pattern in (("src_port", _SRC_PORT_PATTERN), ("dest_port", _DEST_PORT_PATTERN)):
        for match in pattern.finditer(text):
            values = [int(item) for item in re.findall(r"\d+", match.group(1))]
            if not values or any(value < 0 or value > 65535 for value in values):
                continue
            value: int | list[int] = values[0] if len(values) == 1 else values
            predicate = RequiredPredicate(
                role,
                "eq" if len(values) == 1 else "in",
                value,
                ANALYST_TEXT,
                True,
            )
            if predicate not in found:
                found.append(predicate)
    return tuple(found)


def extract_user_identity_predicates(question: str) -> tuple[RequiredPredicate, ...]:
    """Capture explicit account literals, without treating a user dimension as one."""
    text = str(question or "")
    found: list[RequiredPredicate] = []
    for match in _USER_IDENTITY_PATTERN.finditer(text):
        matched = match.group(0)
        prefix = text[:match.start()]
        # A noun followed by another noun is common generated prose (for
        # example, "observed user and host values").  Literal capture is
        # deliberately limited to an assignment, an explicit "for user"
        # phrase, or a direct request at a sentence boundary.
        explicit_assignment = "=" in matched or ":" in matched
        explicit_for = bool(re.search(r"\bfor\s+(?:users?|username|account|principal)\b", matched, re.I))
        sentence_start = not prefix.strip() or bool(re.search(r"[.;!?]\s*$", prefix))
        explicit_exclusion = bool(_NEGATION_CUE_PATTERN.search(prefix[-48:]))
        explicit_connector = bool(re.search(r"\b(?:and|or|but)\s*$", prefix, re.I))
        if not (explicit_assignment or explicit_for or sentence_start or explicit_exclusion or explicit_connector):
            continue
        quoted_double, quoted_single, bare = match.groups()
        value = (quoted_double if quoted_double is not None else quoted_single if quoted_single is not None else bare or "").strip()
        # Only bare tokens may absorb sentence punctuation; preserve quoted
        # identity spelling verbatim (including meaningful dots or spaces).
        if bare is not None:
            value = value.rstrip(".,;!?")
        implicit_grammatical_with = (
            bare is not None
            and value.casefold() == "with"
            and not explicit_assignment
            and not explicit_for
            and sentence_start
            and bool(_USER_GRAMMATICAL_WITH_PATTERN.search(matched))
        )
        if implicit_grammatical_with:
            continue
        if not value or value.casefold() in _NON_LITERAL_USER_WORDS:
            continue
        predicate = RequiredPredicate("user", "eq", value, ANALYST_TEXT, True)
        if predicate not in found:
            found.append(predicate)
        cursor = match.end()
        while True:
            if _USER_CONTINUATION_CLAUSE_PATTERN.match(text, cursor):
                break
            continuation = _USER_CONTINUATION_PATTERN.match(text, cursor)
            if continuation is None:
                break
            quoted_double, quoted_single, bare = continuation.groups()
            next_value = (
                quoted_double
                if quoted_double is not None
                else quoted_single
                if quoted_single is not None
                else bare or ""
            ).strip()
            if bare is not None:
                next_value = next_value.rstrip(".,;!?")
            if not next_value or next_value.casefold() in _NON_LITERAL_USER_WORDS:
                break
            next_predicate = RequiredPredicate("user", "eq", next_value, ANALYST_TEXT, True)
            if next_predicate not in found:
                found.append(next_predicate)
            cursor = continuation.end()
    return tuple(found)


def extract_authentication_outcomes(question: str) -> tuple[str, ...]:
    """Capture only explicit success/failure authentication semantics."""
    from question_intelligence import infer_authentication_outcomes

    return infer_authentication_outcomes(question)


def extract_process_name_predicates(question: str) -> tuple[RequiredPredicate, ...]:
    """Capture explicit process identity without confusing process dimensions or files."""
    text = str(question or "")
    matches: list[tuple[int, str]] = []
    patterns = (
        _PROCESS_ASSIGNMENT_PATTERN,
        _PROCESS_DIRECT_PATTERN,
        _PROCESS_COMMAND_PATTERN,
        _PROCESS_AFTER_CONNECTOR_PATTERN,
        _PROCESS_FOR_PATTERN,
        _PROCESS_EXECUTION_PATTERN,
        _PROCESS_BINARY_ACTIVITY_PATTERN,
        _PROCESS_EXCLUSION_PATTERN,
        re.compile(rf'\b(?:show|find|list|return)\s+(?:up\s+to\s+\d+\s+)?{_PROCESS_LITERAL}\s+process\s+(?:creation|execution|start)\b', re.I),
    )
    for pattern in patterns:
        for match in pattern.finditer(text):
            value = _process_literal_value(match)
            if (
                not value
                or value.casefold() in _NON_LITERAL_PROCESS_WORDS
                or value.casefold() in {'windows', 'sysmon', 'all', 'recent'}
                or _looks_process_path(value)
            ):
                continue
            matches.append((match.start(), value))
            cursor = match.end()
            while True:
                if _PROCESS_CONTINUATION_CLAUSE_PATTERN.match(text, cursor):
                    break
                continuation = _PROCESS_CONTINUATION_PATTERN.match(text, cursor)
                if continuation is None:
                    break
                next_value = _process_literal_value(continuation)
                if (
                    not next_value
                    or next_value.casefold() in _NON_LITERAL_PROCESS_WORDS
                    or _looks_process_path(next_value)
                ):
                    break
                matches.append((continuation.start(), next_value))
                cursor = continuation.end()
    predicates: list[RequiredPredicate] = []
    seen: set[str] = set()
    for _position, value in sorted(matches, key=lambda item: item[0]):
        key = value.casefold()
        if key in seen:
            continue
        seen.add(key)
        predicates.append(
            RequiredPredicate("process_name", "eq", value, ANALYST_TEXT, True)
        )
    return tuple(predicates)


def extract_process_path_predicates(question: str) -> tuple[RequiredPredicate, ...]:
    """Capture explicit executable-path intent without broad file-path inference."""
    text = str(question or "")
    matches: list[tuple[int, str]] = []
    patterns = (
        _PROCESS_PATH_ASSIGNMENT_PATTERN,
        _PROCESS_PATH_DIRECT_PATTERN,
        _PROCESS_PATH_COMMAND_PATTERN,
        _PROCESS_PATH_CLAUSE_PATTERN,
        _PROCESS_PATH_CONTEXT_PATTERN,
        _PROCESS_ASSIGNMENT_PATTERN,
        _PROCESS_DIRECT_PATTERN,
        _PROCESS_COMMAND_PATTERN,
        _PROCESS_AFTER_CONNECTOR_PATTERN,
        _PROCESS_FOR_PATTERN,
        _PROCESS_EXECUTION_PATTERN,
        _PROCESS_EXCLUSION_PATTERN,
    )
    for pattern in patterns:
        for match in pattern.finditer(text):
            if re.search(r"\bparent\s+$", text[max(0, match.start() - 16):match.start()], re.IGNORECASE):
                continue
            value = _process_literal_value(match)
            if value and _looks_process_path(value):
                matches.append((match.start(), value))
                cursor = match.end()
                while True:
                    if _PROCESS_CONTINUATION_CLAUSE_PATTERN.match(text, cursor):
                        break
                    continuation = _PROCESS_CONTINUATION_PATTERN.match(text, cursor)
                    if continuation is None:
                        break
                    next_value = _process_literal_value(continuation)
                    if not next_value or not _looks_process_path(next_value):
                        break
                    matches.append((continuation.start(), next_value))
                    cursor = continuation.end()
    predicates: list[RequiredPredicate] = []
    seen: set[str] = set()
    for _position, value in sorted(matches, key=lambda item: item[0]):
        key = value.casefold()
        if key in seen:
            continue
        seen.add(key)
        predicates.append(
            RequiredPredicate("process_path", "eq", value, ANALYST_TEXT, True)
        )
    return tuple(predicates)


def _extract_atomic_predicates(question: str) -> tuple[RequiredPredicate, ...]:
    """Reuse the bounded role extractors for one Boolean clause."""
    text = str(question or "").strip()
    predicates: list[RequiredPredicate] = [
        RequiredPredicate("http_method", "eq", method, ANALYST_TEXT, True)
        for method in extract_http_methods(text)
    ]
    predicates.extend(extract_directional_ip_predicates(text))
    predicates.extend(extract_directional_port_predicates(text))
    predicates.extend(extract_user_identity_predicates(text))
    predicates.extend(extract_process_name_predicates(text))
    predicates.extend(extract_process_path_predicates(text))
    outcomes = extract_authentication_outcomes(text)
    if len(outcomes) == 1:
        predicates.append(RequiredPredicate("authentication_outcome", "eq", outcomes[0]))
    elif outcomes:
        predicates.append(RequiredPredicate("authentication_outcome", "in", list(outcomes)))
    status_codes = extract_http_status_codes(text)
    if len(status_codes) == 1:
        predicates.append(RequiredPredicate("http_status", "eq", status_codes[0]))
    elif status_codes:
        predicates.append(RequiredPredicate("http_status", "in", list(status_codes)))
    for status_class in extract_http_status_classes(text):
        lower_bound, upper_bound = HTTP_STATUS_CLASSES[status_class]
        predicates.extend(
            (
                RequiredPredicate("http_status", "gte", lower_bound),
                RequiredPredicate("http_status", "lt", upper_bound),
            )
        )
    normalized, _unsupported = _normalize_explicit_predicates(text, predicates)
    return normalized


def _split_unquoted_or(text: str) -> list[str]:
    clauses: list[str] = []
    start = 0
    quote = ""
    escaped = False
    index = 0
    while index < len(text):
        character = text[index]
        if escaped:
            escaped = False
            index += 1
            continue
        if character == "\\" and quote:
            escaped = True
            index += 1
            continue
        if character in {'"', "'"}:
            quote = "" if quote == character else character if not quote else quote
            index += 1
            continue
        if not quote and text[index:index + 2].casefold() == "or":
            before = text[index - 1] if index else " "
            after = text[index + 2] if index + 2 < len(text) else " "
            if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
                clauses.append(text[start:index].strip())
                start = index + 2
                index += 2
                continue
        index += 1
    clauses.append(text[start:].strip())
    return clauses if len(clauses) > 1 and all(clauses) else []


def _unquoted_text(text: str) -> str:
    """Preserve positions while hiding quoted literal content from Boolean grammar."""
    visible = list(str(text or ""))
    quote = ""
    escaped = False
    for index, character in enumerate(visible):
        if escaped:
            visible[index] = " "
            escaped = False
            continue
        if quote and character == "\\":
            visible[index] = " "
            escaped = True
            continue
        if character in {'"', "'"}:
            visible[index] = " "
            quote = "" if quote == character else character if not quote else quote
            continue
        if quote:
            visible[index] = " "
    return "".join(visible)


_OUTPUT_PROJECTION_PREFIX = re.compile(
    r"(?:^|(?<=[.!?])\s+)(?:show|return|display|output)(?:\s+me)?\s+(?P<fields>.+?)"
    r"(?=\s+\b(?:for|where|from|to|during|between|since|before|until|on)\b|"
    r"\s+\b(?:today|yesterday)\b|[.!?]|$)",
    re.IGNORECASE,
)
_OUTPUT_PROJECTION_SEPARATOR = re.compile(r"\s*(?:,|\band\b)\s*", re.IGNORECASE)


def _extract_explicit_output_projection(text: str) -> tuple[str, ...]:
    """Keep literal identifiers exact; canonicalize only conceptual phrases.

    A bounded comma/and list supplies explicit output identifiers even when its
    columns are aggregate aliases. Single free-form imperatives remain prose.
    """
    from question_intelligence import canonical_semantic_role, semantic_role_aliases

    visible = _unquoted_text(text)
    from request_output_contract import explicit_output_columns
    columns = explicit_output_columns(visible)
    if columns:
        return columns
    match = _OUTPUT_PROJECTION_PREFIX.search(visible)
    if match is None:
        return ()
    labels = [
        re.sub(r"^the\s+", "", item.strip(), flags=re.IGNORECASE)
        for item in _OUTPUT_PROJECTION_SEPARATOR.split(match.group("fields"))
        if item.strip()
    ]
    if not labels:
        return ()
    known_labels: set[str] = set()
    for role in OUTPUT_PROJECTION_SEMANTIC_ROLES:
        known_labels.add(role)
        known_labels.update(str(alias).casefold() for alias in semantic_role_aliases(role))
    outputs: list[str] = []
    for label in labels:
        normalized = re.sub(r"\s+", " ", label.casefold()).strip()
        compact = normalized.replace(" ", "_")
        if normalized not in known_labels and compact not in known_labels:
            return ()
        role = canonical_semantic_role(label)
        if role not in OUTPUT_PROJECTION_SEMANTIC_ROLES:
            return ()
        outputs.append(role)
    return _unique(outputs, casefold=True)


def _mask_explicit_output_projection(text: str) -> str:
    """Remove a recognized projection prefix from predicate extraction only."""
    visible = _unquoted_text(text)
    match = _OUTPUT_PROJECTION_PREFIX.search(visible)
    if match is None or not _extract_explicit_output_projection(text):
        return text
    masked = list(text)
    for index in range(match.start(), match.end()):
        masked[index] = " "
    return "".join(masked)


_UNRESOLVED_FAILED_EVENT_PERCENTAGE_PATTERNS = (
    re.compile(
        r"(?:^|[.!?]\s+)(?:what\s+)?(?:percentage|percent)\s+of\s+"
        r"(?:the\s+)?(?P<subset>failed[- ]events?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[.!?]\s+)(?:show|calculate|return|report)\s+(?:the\s+)?"
        r"(?:percentage|percent)\s+of\s+(?:the\s+)?(?P<subset>failed[- ]events?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|[.!?]\s+)(?P<subset>failed[- ]events?|failure)\s+"
        r"(?:percentage|percent)\b",
        re.IGNORECASE,
    ),
)

_DATASET_INTERSECTION_PATTERN = re.compile(
    r"\busers?\s+(?:present|seen|found)\s+in\s+both"
    r"(?:\s+[A-Za-z][A-Za-z0-9_-]*)?\s+datasets?\b",
    re.IGNORECASE,
)

_PARALLEL_DATASET_COUNT_COMPARISON_PATTERN = re.compile(
    r"\bcompare\s+event\s+counts\s+across\s+two\s+independent\s+datasets?\b",
    re.IGNORECASE,
)


def _extract_dataset_intersection_intents(
    text: str,
) -> tuple[RequiredMultiDatasetIntent, ...]:
    """Capture explicit two-dataset user membership intersection only."""

    visible = _unquoted_text(text)
    if _DATASET_INTERSECTION_PATTERN.search(visible) is None:
        return ()
    return (
        RequiredMultiDatasetIntent(
            kind="set_intersection",
            branch_count=2,
            branch_identity_status="unresolved",
            branch_measures=("values", "values"),
            semantic_role="user",
            derived_operation="intersection",
            output_mode="set_membership",
            reason=MULTI_DATASET_SCOPE_UNRESOLVED,
        ),
    )


def _extract_parallel_dataset_count_comparison_intents(
    text: str,
) -> tuple[RequiredMultiDatasetIntent, ...]:
    """Capture only explicit two-branch event-count comparison intent."""

    visible = _unquoted_text(text)
    if _PARALLEL_DATASET_COUNT_COMPARISON_PATTERN.search(visible) is None:
        return ()
    return (
        RequiredMultiDatasetIntent(
            kind="parallel_aggregate_comparison",
            branch_count=2,
            branch_identity_status="unresolved",
            branch_measures=("count", "count"),
            semantic_role="",
            derived_operation="none",
            output_mode="paired_counts",
            reason=MULTI_DATASET_SCOPE_UNRESOLVED,
        ),
    )


def _extract_multi_dataset_intents(text: str) -> tuple[RequiredMultiDatasetIntent, ...]:
    """Capture one bounded multi-dataset operation without cross-operation mixing."""

    intersection = _extract_dataset_intersection_intents(text)
    comparison = _extract_parallel_dataset_count_comparison_intents(text)
    if intersection and comparison:
        return ()
    return intersection or comparison


def _extract_unresolved_ratio_intents(text: str) -> tuple[RequiredRatioIntent, ...]:
    """Capture only explicit generic failed-event percentage intent.

    Quoted values are hidden before matching, and the grammar is anchored to a
    sentence boundary or an explicit analytical verb.  This prevents ordinary
    field values and incidental percentage prose from becoming execution
    requirements.  Resolving the subset is intentionally outside this slice.
    """

    visible = _unquoted_text(text)
    intents: list[RequiredRatioIntent] = []
    for pattern in _UNRESOLVED_FAILED_EVENT_PERCENTAGE_PATTERNS:
        for match in pattern.finditer(visible):
            subset = re.sub(r"[-\s]+", "_", match.group("subset").casefold()).strip("_")
            item = RequiredRatioIntent(
                kind="percentage",
                numerator_subset=subset,
                numerator_status="unresolved",
                reason="RATIO_NUMERATOR_SEMANTICS_UNRESOLVED",
            )
            if item not in intents:
                intents.append(item)
    return tuple(intents)


_NEGATED_BOOLEAN_GROUP_PREFIX = re.compile(
    r"(?:\b(?:not|exclude|excluding|without)\b|\bexcept(?:\s+for)?\b)\s*$",
    re.IGNORECASE,
)


def _canonical_or_members(
    clauses: list[str],
) -> tuple[tuple[RequiredPredicate, ...], str]:
    """Return one positive flat OR group, or a deterministic rejection reason."""
    members: list[RequiredPredicate] = []
    for clause in clauses:
        unquoted_clause = _unquoted_text(clause)
        if re.search(
            r"\b(?:and|not|except|excluding|without)\b|!=|<>",
            unquoted_clause,
            re.IGNORECASE,
        ):
            return (), "mixed_or_clause"
        extracted = _extract_atomic_predicates(clause)
        if len(extracted) != 1:
            return (), "or_member_not_atomic"
        predicate = extracted[0]
        if predicate.operator not in {"eq", "in"}:
            return (), f"or_member_operator:{predicate.operator}"
        members.append(predicate)

    by_role: dict[str, list[Any]] = {}
    role_order: list[str] = []
    source_by_role: dict[str, RequiredPredicate] = {}
    for member in members:
        role = member.semantic_role.casefold()
        if role not in by_role:
            by_role[role] = []
            role_order.append(role)
            source_by_role[role] = member
        values = member.value if isinstance(member.value, list) else [member.value]
        for value in values:
            if value not in by_role[role]:
                by_role[role].append(value)

    canonical: list[RequiredPredicate] = []
    for role in role_order:
        source = source_by_role[role]
        values = by_role[role]
        canonical.append(
            RequiredPredicate(
                semantic_role=source.semantic_role,
                operator="in" if len(values) > 1 else "eq",
                value=values if len(values) > 1 else values[0],
                source=source.source,
                required=source.required,
            )
        )
    if not 1 <= len(canonical) <= 8:
        return tuple(canonical), "or_group_member_count"
    return tuple(canonical), ""


def _extract_boolean_v1(
    question: str,
) -> tuple[
    str,
    tuple[RequiredPredicate, ...],
    tuple[RequiredPredicateGroup, ...],
    tuple[str, ...],
]:
    """Extract only flat positive OR groups and mask them from flat extraction."""
    from request_interpretation import mask_conversational_choices
    text = mask_conversational_choices(question)
    masked = list(text)
    groups: list[RequiredPredicateGroup] = []
    promoted: list[RequiredPredicate] = []
    unsupported: list[str] = []
    unquoted_text = _unquoted_text(text)

    # Symbolic negative atoms are outside positive Boolean V1. Detect them
    # before role extractors can misread the field token as a list value.
    if re.search(r"\bor\b", unquoted_text, re.IGNORECASE) and re.search(
        r"!=|<>", unquoted_text
    ):
        return " " * len(text), (), (), ("mixed_polarity_or",)

    depth = 0
    maximum_depth = 0
    quoted = ""
    escaped = False
    for character in text:
        if escaped:
            escaped = False
            continue
        if character == "\\" and quoted:
            escaped = True
            continue
        if character in {'"', "'"}:
            quoted = "" if quoted == character else character if not quoted else quoted
            continue
        if quoted:
            continue
        if character == "(":
            depth += 1
            maximum_depth = max(maximum_depth, depth)
        elif character == ")":
            depth -= 1
            if depth < 0:
                unsupported.append("unbalanced_boolean_parentheses")
                depth = 0
    if depth:
        unsupported.append("unbalanced_boolean_parentheses")
    if maximum_depth > 1 and re.search(r"\bor\b", text, re.IGNORECASE):
        return " " * len(text), (), (), ("nested_boolean_group",)
    if unsupported and re.search(r"\bor\b", unquoted_text, re.IGNORECASE):
        return " " * len(text), (), (), _unique(unsupported, casefold=True)

    accepted_spans: list[tuple[int, int]] = []
    for match in re.finditer(r"\(([^()]*)\)", text):
        inner = match.group(1)
        clauses = _split_unquoted_or(inner)
        if not clauses:
            continue
        negated_prefix = _NEGATED_BOOLEAN_GROUP_PREFIX.search(
            unquoted_text[:match.start()]
        )
        if negated_prefix:
            unsupported.append("negated_or_group")
            continue
        members, reason = _canonical_or_members(clauses)
        if reason:
            unsupported.append(reason)
            continue
        if len({item.semantic_role.casefold() for item in members}) < 2:
            # Existing same-role list extraction remains the canonical owner.
            promoted.extend(members)
            accepted_spans.append(match.span())
            continue
        groups.append(RequiredPredicateGroup("or", members))
        accepted_spans.append(match.span())

    if unsupported:
        return " " * len(text), (), (), _unique(unsupported, casefold=True)

    for start, end in accepted_spans:
        masked[start:end] = " " * (end - start)

    remaining = "".join(masked)
    if accepted_spans and re.search(
        r"\bor\b", _unquoted_text(remaining), re.IGNORECASE
    ):
        # A parenthesized expression that Boolean V1 can represent is still
        # only one branch of a larger OR here.  Parsing the residual branch as
        # ordinary predicates would turn the unsupported topology into an
        # authoritative positive approximation.  Fail the complete predicate
        # expression atomically before any residual extractor can commit it.
        unsupported.append("compound_or_expression")

    flat_clauses = _split_unquoted_or(remaining)
    if not groups and flat_clauses and _extract_atomic_predicates(remaining):
        # Preserve the existing same-role IN/NOT IN grammar before considering
        # a generic cross-role OR group.
        full_predicates = _extract_atomic_predicates(remaining)
        preserve_same_role_set = bool(
            len(full_predicates) == 1
            and full_predicates[0].operator in {"in", "not_in"}
            and (
                full_predicates[0].operator == "not_in"
                or not any(
                    re.search(r"\b(?:not|except|excluding|without)\b", clause, re.IGNORECASE)
                    for clause in flat_clauses
                )
            )
        )
        if not preserve_same_role_set:
            if re.search(r"\band\b", remaining, re.IGNORECASE):
                if len(full_predicates) > 1:
                    unsupported.append("ambiguous_boolean_precedence")
            else:
                members, reason = _canonical_or_members(flat_clauses)
                if not reason and len({item.semantic_role.casefold() for item in members}) >= 2:
                    groups.append(RequiredPredicateGroup("or", members))
                    masked = [" "] * len(text)
                    remaining = "".join(masked)
                elif reason:
                    unsupported.append(reason)
                elif len(full_predicates) > 1:
                    unsupported.append(reason or "cross_role_or")

    if unsupported:
        # The contract must never retain a positive approximation of Boolean
        # structure it has declared unsupported. Runtime will stop on the
        # authoritative marker without writer or repair fallback.
        return " " * len(text), (), (), _unique(unsupported, casefold=True)

    return remaining, tuple(promoted), tuple(groups), _unique(unsupported, casefold=True)


def build_analyst_requirement_contract(question: str, *, clarification_context=None) -> AnalystRequirementContract:
    """Create the authoritative contract once, directly from analyst text."""
    from question_intelligence import (
        extract_explicit_dataset_locks,
        infer_analytical_shape_hints,
        infer_time_window_details,
    )

    text = str(question or "").strip()
    from intent_scope import raw_record_request
    raw_records = raw_record_request(text)
    if raw_records:
        start, end = raw_records['literal_span']
        # Quoted event content is data, including field-like words and time
        # phrases. Preserve offsets, but do not infer criteria from its bytes.
        text = text[:start] + ' ' * (end - start) + text[end:]
    from request_output_contract import requested_rex
    extraction_text = text
    rex = requested_rex(text)
    if rex:
        text = rex.prose(text)
    lower = text.casefold()
    (
        predicate_text,
        promoted_boolean_predicates,
        predicate_groups,
        boolean_v1_unsupported,
    ) = _extract_boolean_v1(text)
    predicate_text = _mask_explicit_output_projection(predicate_text)
    # Native field comparisons already have exact, immutable population
    # authority. Their values must not also invent a conceptual role predicate.
    # Separate prose criteria remain visible to the semantic extractors.
    semantic_predicate_text = re.sub(
        r"\b[A-Za-z_][A-Za-z0-9_.:]*\s*(?:==|!=|>=|<=|=|>|<)\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;()]+)",
        lambda match: " " * len(match.group(0)), predicate_text)
    # Ratio language needs its conditional HTTP numerator hints as well as
    # the exact native-field population authority. Scalar comparisons retain
    # their native identity without adding a second conceptual field filter.
    if re.search(r"\b(?:percentages?|percents?|ratios?|shares?)\b|%", lower):
        semantic_predicate_text = predicate_text
    from request_interpretation import mask_contact_addresses
    semantic_predicate_text = mask_contact_addresses(semantic_predicate_text)
    from intent_scope import numeric_population_ranges
    semantic_view = list(semantic_predicate_text)
    for (start, end), _bounds in numeric_population_ranges(semantic_predicate_text):
        semantic_view[start:end] = ' ' * (end - start)
    semantic_predicate_text = ''.join(semantic_view)
    methods = extract_http_methods(semantic_predicate_text)
    status_codes = extract_http_status_codes(semantic_predicate_text)
    status_classes = extract_http_status_classes(semantic_predicate_text)
    from semantic_coverage_concepts import http_request_intent, http_request
    http_intent = http_request_intent(question)
    parsed_http = http_request(question, clarification_context=clarification_context) if http_intent else None
    if http_intent and parsed_http is None:
        # An unconsumed HTTP semantic request retains its unresolved scope.
        # Neither a keyword nor a negated class can mint a positive fallback.
        methods, status_codes, status_classes = (), (), ()
    negative_status_classes = {
        f"{match.group(1)}xx".lower()
        for match in _HTTP_STATUS_CLASS_PATTERN.finditer(predicate_text)
        if _local_negation_before(predicate_text, match.start())
    }
    positive_status_classes = tuple(
        value for value in status_classes if value not in negative_status_classes
    )
    # A disjoint excluded class is already excluded by the positive range.
    # Other range negation remains unsupported rather than approximated.
    redundant_status_exclusions = bool(positive_status_classes) and all(
        all(HTTP_STATUS_CLASSES[negative][1] <= HTTP_STATUS_CLASSES[positive][0]
            or HTTP_STATUS_CLASSES[negative][0] >= HTTP_STATUS_CLASSES[positive][1]
            for positive in positive_status_classes)
        for negative in negative_status_classes
    )
    if redundant_status_exclusions:
        status_classes = positive_status_classes
    http_error_status = bool(
        not http_intent
        and
        not status_codes
        and not status_classes
        and re.search(
            r"\b(?:http|web|apache)\b[^.!?]*\b(?:errors?|failures?)\b|"
            r"\b(?:errors?|failures?)\b[^.!?]*\b(?:http|web|apache)\b",
            _unquoted_text(semantic_predicate_text).casefold(),
        )
    )
    directional_ips = extract_directional_ip_predicates(predicate_text)
    directional_ports = extract_directional_port_predicates(predicate_text)
    network_context = mask_contact_addresses(lower)
    network_scope = bool(
        re.search(
            r"\b(?:network|firewalls?|flows?|connections?|traffic|"
            r"(?:source|src|destination|dest|dst)\s+ports?)\b",
            network_context,
        )
        or (
            _IP_LITERAL_PATTERN.search(network_context)
            and re.search(r"\b(?:talk(?:ed|s|ing)?|connect(?:ed|s|ing)?)\b", network_context)
            and re.search(r"\b(?:https?|ssh|rdp|dns)\b", network_context)
        )
    )
    if not directional_ports and network_scope:
        contextual_port = re.search(
            r"\b(?:on|to|using)\s+(?:the\s+)?port\s+(\d{1,5})\b",
            network_context,
        )
        if contextual_port:
            port = int(contextual_port.group(1))
            if 0 <= port <= 65535:
                directional_ports = (
                    RequiredPredicate(
                        "dest_port",
                        "eq",
                        port,
                        ANALYST_TEXT,
                        True,
                    ),
                )
    if not directional_ports and network_scope:
        service_ports = (
            ("rdp", 3389),
            ("ssh", 22),
            ("https", 443),
            ("http", 80),
            ("dns", 53),
        )
        directional_ports = tuple(
            RequiredPredicate("dest_port", "eq", port, ANALYST_TEXT, True)
            for service, port in service_ports
            if re.search(rf"\b{service}\b", network_context)
        )
    # Presence of an explicitly named source field is not an account identity
    # whose value happens to be the prose word "present" or "nonempty".
    from intent_scope import explicit_population_predicates
    presence_rows, _ = explicit_population_predicates(text)
    identity_text = predicate_text
    for presence in presence_rows:
        if presence.operator == "=" and presence.value == "*":
            identity_text = re.sub(
                rf"\b{re.escape(presence.field)}\s+(?:(?:is|to\s+be)\s+)?(?:present|non[- ]?empty)\b",
                lambda match: " " * len(match.group(0)), identity_text, flags=re.I)
    user_identities = extract_user_identity_predicates(identity_text)
    authentication_outcomes = extract_authentication_outcomes(predicate_text)
    process_paths = extract_process_path_predicates(predicate_text)
    process_names = extract_process_name_predicates(predicate_text)
    ratio_intents = _extract_unresolved_ratio_intents(text)
    multi_dataset_intents = _extract_multi_dataset_intents(text)
    grouped_roles = {
        member.semantic_role
        for group in predicate_groups
        for member in group.members
    }
    grouped_roles.update(item.semantic_role for item in promoted_boolean_predicates)
    domain_role_hints = set(grouped_roles)
    if boolean_v1_unsupported:
        # Unsupported Boolean members are non-authoritative and stay masked
        # from contract predicates.  Their role names remain useful only for
        # domain classification, which cannot restore them into planning or
        # execution state.
        domain_role_hints.update(
            item.semantic_role for item in _extract_atomic_predicates(text)
        )
    hints = infer_analytical_shape_hints(extraction_text)
    locks = extract_explicit_dataset_locks(text)
    indexes = _unique((_clean_dataset_name(v) for v in locks.get("indexes", [])), casefold=True)
    sourcetypes = _unique((_clean_dataset_name(v) for v in locks.get("sourcetypes", [])), casefold=True)

    domain_hints: list[str] = []
    if "apache" in lower:
        domain_hints.extend(("web_access", "apache"))
    elif methods or status_codes or status_classes or "http_method" in domain_role_hints or "http_status" in domain_role_hints or re.search(r"\b(?:http|web|requests?)\b", lower):
        domain_hints.append("web_access")
    if authentication_outcomes or "authentication_outcome" in domain_role_hints:
        domain_hints.append("authentication")
    if directional_ports or {"src_port", "dest_port", "src_ip", "dest_ip"}.intersection(domain_role_hints):
        domain_hints.append("network")
    if process_names or process_paths or {"process_name", "process_path"}.intersection(domain_role_hints) or {"process_name", "process_path"}.intersection({
        str(item).strip().casefold() for item in hints.get("dimensions", [])
    }) or any(
        isinstance(item, dict)
        and str(item.get("field_hint", "")).strip().casefold() in {"process_name", "process_path"}
        for item in hints.get("measures", [])
    ):
        domain_hints.append("endpoint_process")

    measures: list[RequiredMeasure] = []
    for item in hints.get("measures", []):
        if not isinstance(item, dict):
            continue
        function = str(item.get("function", "")).strip().lower()
        if not function:
            continue
        name = str(item.get("name", item.get("name_hint", "measure"))).strip()
        explicit_scalar_field = (
            function in {
                "values", "list", "min", "max", "earliest", "latest",
                "first", "last",
            }
            and item.get("explicit_scalar_aggregate") is True
        )
        explicit_sum_avg_field = (
            function in {"sum", "avg"}
            and item.get("explicit_measure_field") is True
        )
        field_name = (
            str(item.get("field", item.get("field_hint", ""))).strip()
            if explicit_scalar_field or explicit_sum_avg_field or item.get("explicit_count_field") is True
            else ""
        )
        if (methods or status_codes or status_classes) and function == "count" and not field_name:
            name = "request_count"
        measures.append(
            RequiredMeasure(
                function=function,
                name=name,
                field=field_name,
                field_is_literal=item.get("field_is_literal") is True,
                required=True,
            )
        )
    from report_language import count_language
    if (methods or status_codes or status_classes or {"http_method", "http_status"}.intersection(grouped_roles)) and not measures and re.search(r"\b(?:count|how many|number of|volume)\b", count_language(lower)):
        measures.append(RequiredMeasure(function="count", name="request_count", required=True))

    from question_intelligence import canonical_semantic_role

    declared_outputs = {item.output.casefold() for item in capture_derivations(extraction_text, "", [])}
    from request_output_contract import explicit_output_columns
    projected_identifiers = {value.casefold() for value in explicit_output_columns(text)}
    literal_dimensions = {str(value).casefold() for value in hints.get('literal_dimensions', [])} & projected_identifiers
    dimensions = _unique(
        (str(item).casefold() if str(item).casefold() in declared_outputs | literal_dimensions
         else canonical_semantic_role(item) for item in hints.get("dimensions", [])),
        casefold=True,
    )
    if (
        "operation" in dimensions
        and re.search(r"\b(?:http|apache|web|requests?)\b", lower)
        and re.search(r"\bmethods?\b", lower)
    ):
        dimensions = _unique(
            (
                "http_method" if item == "operation" else item
                for item in dimensions
            ),
            casefold=True,
        )
    time_inference = infer_time_window_details(text)
    earliest, latest = time_inference.earliest, time_inference.latest
    time_bin = str(hints.get("time_bin", "")).strip()
    invalid_time_bin = bool(hints.get("invalid_time_bin"))
    # The bin is authoritative through ``time_bin`` itself; it does not make the
    # otherwise default lookback an analyst-specified boundary.
    explicit_time = time_inference.explicit
    # Explicit projection is not aggregation grouping.  Preserve the output
    # request separately, then retain existing derived output conventions.
    from request_output_contract import explicit_output_columns
    explicit_projection = explicit_output_columns(_unquoted_text(text))
    outputs: list[str] = list(_extract_explicit_output_projection(text))
    outputs.extend(
        item.semantic_role
        for item in multi_dataset_intents
        if item.output_mode == "set_membership"
    )
    if not explicit_projection:
        outputs.extend(dimensions)
        if time_bin:
            outputs.append("bucket")
        if not any(item.output_mode == "paired_counts" for item in multi_dataset_intents):
            outputs.extend(item.name for item in measures)
    derivations = capture_derivations(extraction_text, time_bin, outputs)
    if derivations:
        dimensions = tuple(value for value in dimensions if not ("bucket" in value and any(d.kind == "epoch_bucket" for d in derivations)))
    ranking = hints.get("ranking") if isinstance(hints.get("ranking"), dict) else {}
    thresholds = hints.get("thresholds", []) if isinstance(hints.get("thresholds"), list) else []

    required_literals: list[RequiredLiteral] = [
        RequiredLiteral(value=method, kind="http_method", source=ANALYST_TEXT, required=True)
        for method in methods
    ]
    if average := hints.get("scalar_average"):
        required_literals.append(RequiredLiteral(value=average["source"], kind="scalar_average_source"))
        if average.get("output_unit"):
            required_literals.append(RequiredLiteral(value=average["output_unit"], kind="average_output_unit"))
        if average.get("temporal"):
            required_literals.append(RequiredLiteral(value=average["temporal"], kind="average_time_grouping"))
            if average["temporal"] == "comparison":
                outputs.append("change")
        if average.get("population"):
            required_literals.append(RequiredLiteral(value=average["population"], kind="scalar_average_population"))
    frequency = hints.get("event_frequency")
    if frequency:
        legacy_dimension = frequency["population"] != "windows_event_log" or frequency["dimension"] != "event_id"
        kind = "event_frequency_population" if frequency["consumed"] and legacy_dimension else "unresolved_frequency_scope"
        required_literals.append(RequiredLiteral(value=frequency["population"], kind=kind))
    required_literals.extend(RequiredLiteral(value=field, kind="literal_dimension") for field in hints.get("literal_dimensions", []))
    for measure in measures:
        if measure.name and re.search(r"(?i:\bas\s+)" + re.escape(measure.name) + r"\b", text):
            required_literals.append(RequiredLiteral(value=measure.name, kind="required_output_alias"))
    if re.search(r"\breturn\s+exactly\s+(?:these\s+)?columns\s*:", text, re.IGNORECASE):
        required_literals.extend(RequiredLiteral(value=column, kind="exact_output_field")
                                 for column in _extract_explicit_output_projection(text))
    from request_output_contract import requested_ordering, unsupported_ordering_clauses
    event_measures = [item for item in measures if item.function == "count" and not item.field]
    ordering_bindings = {"event count": event_measures[0].name} if len(event_measures) == 1 else {}
    if rex and rex.output_field in hints.get("literal_dimensions", ()):
        if len(event_measures) == 1 and "count" not in projected_identifiers and "count" != rex.output_field.casefold():
            ordering_bindings["count"] = event_measures[0].name
        ordering_bindings.update({phrase: rex.output_field for phrase in rex.field_phrases() if " " in phrase})
    required_literals.extend(RequiredLiteral(value=clause, kind="unsupported_ordering_expression") for clause in unsupported_ordering_clauses(_unquoted_text(text), field_bindings=ordering_bindings))
    ordering = requested_ordering(_unquoted_text(text), field_bindings=ordering_bindings)
    for position, (field, direction, mode) in enumerate(ordering):
        field = ordering_bindings.get(field.casefold(), field)
        if re.fullmatch(r"event\s+count", field, re.I):
            event_measures = [item for item in measures if item.function == "count" and not item.field]
            if len(event_measures) == 1:
                field = event_measures[0].name
            else:
                required_literals.append(RequiredLiteral(value=field, kind="unsupported_ordering_expression"))
        required_literals.append(RequiredLiteral(
            value=field + ":" + direction,
            kind="required_primary_sort" if position == 0 else "required_tie_sort",
        ))
        if mode in {"num", "str"}:
            required_literals.append(RequiredLiteral(value=field, kind="required_numeric_sort" if mode == "num" else "required_lexical_sort"))
    # An explicit tie clause can follow an implicit top-N aggregate ordering.
    if not ordering:
        for field, direction, mode in requested_ordering(text, ties_only=True):
            required_literals.append(RequiredLiteral(value=field + ":" + direction, kind="required_tie_sort"))
            if mode in {"num", "str"}:
                required_literals.append(RequiredLiteral(value=field, kind="required_numeric_sort" if mode == "num" else "required_lexical_sort"))
    predicates: list[RequiredPredicate] = [
        RequiredPredicate(
            semantic_role="http_method",
            operator="eq",
            value=method,
            source=ANALYST_TEXT,
            required=True,
        )
        for method in methods
    ]
    predicates.extend(directional_ips)
    predicates.extend(directional_ports)
    predicates.extend(user_identities)
    predicates.extend(process_names)
    predicates.extend(process_paths)
    if len(authentication_outcomes) == 1:
        predicates.append(
            RequiredPredicate(
                "authentication_outcome",
                "eq",
                authentication_outcomes[0],
                ANALYST_TEXT,
                True,
            )
        )
    elif authentication_outcomes:
        predicates.append(
            RequiredPredicate(
                "authentication_outcome",
                "in",
                list(authentication_outcomes),
                ANALYST_TEXT,
                True,
            )
        )
    vpc_action = ""
    if re.search(r"\b(?:aws\s+)?vpc\b.*\bflows?\b|\bvpcflow\b", lower):
        has_accept = bool(
            re.search(
                r"\b(?:accept(?:ed|s)?|allow(?:ed|s)?|permit(?:ted|s)?)\b",
                semantic_predicate_text.casefold(),
            )
        )
        has_reject = bool(
            re.search(
                r"\b(?:reject(?:ed|s)?|den(?:y|ied|ies)|block(?:ed|s)?)\b",
                semantic_predicate_text.casefold(),
            )
        )
        if has_accept != has_reject:
            vpc_action = "ACCEPT" if has_accept else "REJECT"
            predicates.append(
                RequiredPredicate(
                    "action",
                    "eq",
                    vpc_action,
                    ANALYST_TEXT,
                    True,
                )
            )
    elif re.search(
        r"\b(?:flows?|connections?|traffic|firewalls?|"
        r"(?:source|src|destination|dest|dst)\s+ports?)\b",
        lower,
    ):
        has_allow = bool(
            re.search(r"\b(?:accept(?:ed|s)?|allow(?:ed|s)?|permit(?:ted|s)?)\b", lower)
        )
        has_deny = bool(
            re.search(r"\b(?:reject(?:ed|s)?|den(?:y|ied|ies)|block(?:ed|s)?)\b", lower)
        )
        if has_allow != has_deny:
            predicates.append(
                RequiredPredicate(
                    "network_action_outcome",
                    "eq",
                    "allowed" if has_allow else "denied",
                    ANALYST_TEXT,
                    True,
                )
            )
    cloud_api_outcome = ""
    cloud_error_code = ""
    if re.search(
        r"\b(?:aws\s+)?cloudtrail\b|\baws\s+(?:api\s+)?calls?\b",
        lower,
    ):
        has_failure = bool(
            re.search(
                r"\b(?:fail(?:ed|ure)?|unsuccessful|unsucceeded|non[- ]?good|bad|denied|errors?)\b",
                lower,
            )
        )
        has_success = bool(
            re.search(r"\b(?:successful|succeeded|allowed|good)\b", lower)
        )
        if has_failure != has_success:
            cloud_api_outcome = "failure" if has_failure else "success"
            predicates.append(
                RequiredPredicate(
                    "cloud_api_outcome",
                    "eq",
                    cloud_api_outcome,
                    ANALYST_TEXT,
                    True,
                )
            )
        cloud_error_match = re.search(
            r"\berror[_ -]?code(?:\s+(?:is|equals?))?\s*[:=]?\s*"
            r"([A-Za-z][A-Za-z0-9_.:-]{1,127})\b",
            question,
            flags=re.IGNORECASE,
        )
        cloud_error_code = cloud_error_match.group(1) if cloud_error_match else ""
        if cloud_error_code.casefold() in {"present", "nonempty", "missing", "absent", "null", "not"} and cloud_error_match and not re.search(r"[=:]", cloud_error_match.group(0)):
            cloud_error_code = ""
        if not cloud_error_code:
            implicit_cloud_error = re.search(
                r"\b(?:with|return(?:ed|ing)|show(?:ed|ing))\s+"
                r"([A-Z][A-Za-z0-9_.:-]{2,127})\b",
                question,
            )
            candidate = implicit_cloud_error.group(1) if implicit_cloud_error else ""
            if re.search(
                r"(?:denied|unauthori[sz]ed|exception|error|failure|throttl)",
                candidate,
                re.IGNORECASE,
            ):
                cloud_error_code = candidate
        if cloud_error_code:
            predicates.append(
                RequiredPredicate(
                    "cloud_error_code",
                    "eq",
                    cloud_error_code,
                    ANALYST_TEXT,
                    True,
                )
            )
    splunk_log_severity = ""
    if (
        re.search(r"\bsplunkd\b", lower)
        and re.search(r"\b(?:errors?|erroring|failures?)\b", lower)
    ):
        splunk_log_severity = "error"
        predicates.append(
            RequiredPredicate(
                "log_severity",
                "eq",
                splunk_log_severity,
                ANALYST_TEXT,
                True,
            )
        )
    required_literals.extend(
        RequiredLiteral(value=str(item.value), kind=item.semantic_role, source=ANALYST_TEXT, required=True)
        for item in directional_ips
    )
    required_literals.extend(
        RequiredLiteral(value=str(item.value), kind=item.semantic_role, source=ANALYST_TEXT, required=True)
        for item in directional_ports
    )
    required_literals.extend(
        RequiredLiteral(value=str(item.value), kind="user", source=ANALYST_TEXT, required=True)
        for item in user_identities
    )
    required_literals.extend(
        RequiredLiteral(value=str(item.value), kind="process_name", source=ANALYST_TEXT, required=True)
        for item in process_names
    )
    required_literals.extend(
        RequiredLiteral(
            value=str(item.value),
            kind=("process_path_relative_unsupported" if _is_relative_process_path(str(item.value)) else "process_path"),
            source=ANALYST_TEXT,
            required=True,
        )
        for item in process_paths
    )
    required_literals.extend(
        RequiredLiteral(
            value=value,
            kind="authentication_outcome",
            source=ANALYST_TEXT,
            required=True,
        )
        for value in authentication_outcomes
    )
    if vpc_action:
        required_literals.append(
            RequiredLiteral(
                value=vpc_action,
                kind="action",
                source=ANALYST_TEXT,
                required=True,
            )
        )
    if cloud_api_outcome:
        required_literals.append(
            RequiredLiteral(
                value=cloud_api_outcome,
                kind="cloud_api_outcome",
                source=ANALYST_TEXT,
                required=True,
            )
        )
    if cloud_error_code:
        required_literals.append(
            RequiredLiteral(
                value=cloud_error_code,
                kind="cloud_error_code",
                source=ANALYST_TEXT,
                required=True,
            )
        )
    if splunk_log_severity:
        required_literals.append(
            RequiredLiteral(
                value=splunk_log_severity,
                kind="log_severity",
                source=ANALYST_TEXT,
                required=True,
            )
        )
    required_literals.extend(
        RequiredLiteral(value=str(code), kind="http_status", source=ANALYST_TEXT, required=True)
        for code in status_codes
    )
    required_literals.extend(
        RequiredLiteral(value=value, kind="http_status_class", source=ANALYST_TEXT, required=True)
        for value in status_classes
    )
    if not time_inference.supported or invalid_time_bin:
        required_literals.append(
            RequiredLiteral(
                value=(
                    "invalid_time_series_interval"
                    if invalid_time_bin
                    else time_inference.reason or "unsupported_time_expression"
                ),
                kind="unsupported_time_expression",
                source=ANALYST_TEXT,
                required=True,
            )
        )
    required_literals.extend(
        RequiredLiteral(
            value=item.reason,
            kind="unsupported_multi_dataset_scope",
            source=ANALYST_TEXT,
            required=True,
        )
        for item in multi_dataset_intents
        if item.branch_identity_status == "unresolved"
    )
    boolean_members = list(promoted_boolean_predicates)
    boolean_members.extend(
        member for group in predicate_groups for member in group.members
    )
    for member in boolean_members:
        values = member.value if isinstance(member.value, list) else [member.value]
        required_literals.extend(
            RequiredLiteral(
                value=str(value),
                kind=member.semantic_role,
                source=member.source,
                required=member.required,
            )
            for value in values
        )
    if len(status_codes) == 1:
        predicates.append(
            RequiredPredicate("http_status", "eq", status_codes[0], ANALYST_TEXT, True)
        )
    elif status_codes:
        predicates.append(
            RequiredPredicate("http_status", "in", list(status_codes), ANALYST_TEXT, True)
        )
    for value in status_classes:
        lower_bound, upper_bound = HTTP_STATUS_CLASSES[value]
        predicates.extend(
            (
                RequiredPredicate("http_status", "gte", lower_bound, ANALYST_TEXT, True),
                RequiredPredicate("http_status", "lt", upper_bound, ANALYST_TEXT, True),
            )
        )
    if http_error_status:
        predicates.append(
            RequiredPredicate("http_status", "gte", 400, ANALYST_TEXT, True)
        )

    normalized_predicates, unsupported_boolean = _normalize_explicit_predicates(
        predicate_text,
        predicates,
    )
    normalized_predicates = tuple((*normalized_predicates, *promoted_boolean_predicates))
    unsupported_boolean = _unique(
        (*unsupported_boolean, *boolean_v1_unsupported),
        casefold=True,
    )
    if negative_status_classes and not redundant_status_exclusions:
        unsupported_boolean = _unique(
            (*unsupported_boolean, "negated_http_status_class"),
            casefold=True,
        )
    required_literals.extend(
        RequiredLiteral(
            value=reason,
            kind="unsupported_boolean_expression",
            source=ANALYST_TEXT,
            required=True,
        )
        for reason in unsupported_boolean
    )

    # A bounded activity inventory asks for the populated index dimension.
    # Recognize the entire request; extra qualifiers/filters cannot acquire
    # authority through a substring match on "indexes".
    from intent_scope import index_activity_ranking, raw_record_request
    raw_records = raw_record_request(question)
    if raw_records and raw_records['supported']:
        required_literals.append(RequiredLiteral(value=raw_records['literal'], kind='raw_search_term'))
        if raw_records['limit'] is not None:
            required_literals.append(RequiredLiteral(value=str(raw_records['limit']), kind='record_limit'))
    index_rank = index_activity_ranking(question)
    if index_rank is not None:
        ranking = index_rank
        dimensions = ("index",)
        hints["dimensions_exact"] = True
        measures = [RequiredMeasure(function="count", name="count", source=ANALYST_TEXT, required=True)]
        outputs = ["index", "count"]

    from semantic_coverage_concepts import requested_concept, clarified_concept
    concept_request = clarified_concept(question, clarification_context) or requested_concept(question)
    from native_event_discovery import requested_event_activity
    activity = requested_event_activity(question)
    if activity:
        required_literals.append(RequiredLiteral(value=activity, kind='event_activity'))
        if (not any((measures, dimensions, ranking, thresholds))
                and not any(item.kind == 'result_shape' for item in required_literals)):
            required_literals.append(RequiredLiteral(value='records', kind='result_shape'))
        cap = re.search(r'\b(?:show|find|list|return)\s+up\s+to\s+(\d+)\b', question, re.I)
        if cap and not any(item.kind == 'record_limit' for item in required_literals):
            required_literals.append(RequiredLiteral(value=cap[1], kind='record_limit'))
    if (concept_request and concept_request.concept_id == 'HTTP_ACTIVITY'
            and concept_request.qualifier == 'server_error'):
        # HTTP server errors have the documented 5xx class. Generic HTTP error
        # recognition (4xx+) must not silently broaden the original request.
        normalized_predicates = tuple(p for p in normalized_predicates if p.semantic_role != 'http_status') + (
            RequiredPredicate('http_status', 'gte', 500, ANALYST_TEXT, True),
            RequiredPredicate('http_status', 'lt', 600, ANALYST_TEXT, True))
        if 'web_access' not in domain_hints:
            domain_hints.append('web_access')
        if parsed_http and parsed_http['result_shape'] == 'records':
            if not any(item.kind == 'result_shape' for item in required_literals):
                required_literals.append(RequiredLiteral(value='records', kind='result_shape'))
            if parsed_http['record_limit'] and not any(item.kind == 'record_limit' for item in required_literals):
                required_literals.append(RequiredLiteral(value=str(parsed_http['record_limit']), kind='record_limit'))
    if concept_request and concept_request.operation == 'count':
        measures = [RequiredMeasure(function='count', name='events', source=ANALYST_TEXT, required=True)]
        outputs = ['events']

    # A direct activity/record retrieval is not an implicit event count merely
    # because it has no grouping. Existence questions and requested summaries
    # retain their existing analytical interpretation.
    from investigation_progress import _is_event_record_request, is_inventory_question
    retrieval = bool(re.match(r'^\s*(?:please\s+)?(?:show|find|list|return)\b', question, re.I))
    from intent_scope import _LITERAL as population_literal
    shape_text = _unquoted_text(population_literal.sub(' ', text))
    summary_requested = bool(re.search(r'\b(?:counts?|totals?|number|summar(?:y|ies|i[sz](?:e[sd]?|ing))|statistic\w*|'
                                      r'distribution|rates?|ratios?|percentages?|group(?:ed|ing)?|'
                                      r'breakdown|broken\s+down|trend|aggregat\w*|averages?|avg|'
                                      r'minimum|maximum|median|percentiles?|histograms?|distinct|unique|cardinality|sums?)\b', shape_text, re.I))
    if (retrieval and not summary_requested and not is_inventory_question(question)
            and not (raw_records and raw_records['supported'])
            and not any(item.kind == 'result_shape' for item in required_literals)
            and (_is_event_record_request(question) or concept_request and concept_request.operation in {'show','find'})
            and not any((measures, dimensions, derivations, ranking, thresholds, outputs,
                         explicit_projection, ratio_intents, multi_dataset_intents))):
        required_literals.append(RequiredLiteral(value='records', kind='result_shape'))

    # Generic record previews need the same immutable first-N authority as
    # native activity and literal searches. A transport row_limit alone is not
    # a complete bounded result when the source contains more records.
    generic_cap = re.search(r'\b(?:show|find|list|return)\s+(?:the\s+)?(?:up\s+to|first)\s+([+-]?\d+)\s+(?:raw\s+)?(?:event\s+)?(?:records|events)\b', _unquoted_text(question), re.I)
    if generic_cap and not any(item.kind == 'record_limit' for item in required_literals):
        value = generic_cap[1]
        if not (len(value) <= 3 and value.isdigit() and 1 <= int(value) <= 200):
            required_literals.append(RequiredLiteral(value='record_preview_limit_out_of_bounds', kind='unsupported_boolean_expression'))
        elif any(item.kind == 'result_shape' and item.value == 'records' for item in required_literals):
            required_literals.append(RequiredLiteral(value=str(int(value)), kind='record_limit'))

    from authentication_sequence import requested_sequence
    sequence = requested_sequence(question, time_window=time_inference)
    request_time = RequiredTime(
        earliest=earliest,
        latest=latest,
        source="structured_api" if time_inference.semantic_kind == "structured_api" else ANALYST_TEXT if explicit_time else "default",
        time_bin=time_bin,
        semantics_version=str(time_inference.to_dict().get("version", "2.0")),
        semantic_kind=time_inference.semantic_kind,
        # Match the wire parser's canonical diagnostic strings. Masking an
        # explicit quoted dataset can leave trailing spaces; those must not
        # make an unchanged ingest-owned contract fail its round trip.
        original_phrase=time_inference.original_phrase.strip(),
        normalized_phrase=time_inference.normalized_phrase.strip(),
        source_span=time_inference.source_span,
        explanation=time_inference.explanation,
        timezone=time_inference.timezone_name,
        week_start=time_inference.week_start,
        fiscal_year_start_month=time_inference.fiscal_year_start_month,
        normalizations=time_inference.normalizations,
        supported=time_inference.supported,
        reason=time_inference.reason,
        windows=time_inference.windows,
    )
    if sequence:
        from authentication_sequence import bind_observation_cutoff
        sequence = bind_observation_cutoff(sequence, request_time)
        # Success and failure belong to different events. Generic equality
        # predicates and the lexical "or" in "three or more" would change the
        # population. The sequence parser consumed the full scoped objective.
        return AnalystRequirementContract(
            authentication_sequence=tuple(sorted(sequence.items())),
            domain_hints=('authentication',), time=request_time,
            population_authority=build_population_authority(question, indexes, sourcetypes,
                                                             clarification_context=clarification_context),
            dataset_locks=DatasetLocks(indexes=indexes, sourcetypes=sourcetypes))
    from windows_event_request import KEY, provider_ranking_requested, shape as windows_event_shape
    windows = windows_event_shape(question, clarification_context)
    if windows and request_time.supported and not request_time.time_bin:
        import json
        groups = {"rank": ("provider", "event_id"), "meaning": ("provider", "event_id")}.get(windows["kind"], ())
        rank = (("direction", windows["direction"]), ("limit", windows["limit"])) if windows["kind"] == "rank" else ()
        return AnalystRequirementContract(
            domain_hints=("windows_event_log",), time=request_time,
            required_literals=(RequiredLiteral(value=json.dumps(windows, sort_keys=True), kind=KEY),),
            measures=(RequiredMeasure(function="count", name="events"),),
            dimensions=groups, dimensions_exact=True, ranking=rank,
            required_outputs=(*groups, *(("meaning",) if windows["kind"] == "meaning" else ()), "events"),
            population_authority=build_population_authority(question, indexes, sourcetypes,
                                                             clarification_context=clarification_context),
            dataset_locks=DatasetLocks(indexes=indexes, sourcetypes=sourcetypes))
    if provider_ranking_requested(question) and not any(v.kind == "unresolved_frequency_scope" for v in required_literals):
        required_literals.append(RequiredLiteral(value="windows_event_log", kind="unresolved_frequency_scope"))
    from previous_event_proof import requested_history
    previous = requested_history(question)
    if previous:
        import json
        required_literals.append(RequiredLiteral(value=json.dumps(previous, sort_keys=True), kind="verified_previous_event_request"))
    return AnalystRequirementContract(
        version=(
            BOOLEAN_ANALYST_REQUIREMENT_VERSION
            if predicate_groups
            else ANALYST_REQUIREMENT_VERSION
        ),
        domain_hints=_unique(domain_hints, casefold=True),
        required_literals=tuple(required_literals),
        predicates=normalized_predicates,
        predicate_groups=predicate_groups,
        measures=tuple(measures),
        ratio_intents=ratio_intents,
        multi_dataset_intents=multi_dataset_intents,
        dimensions=dimensions,
        dimensions_exact=bool(hints.get("dimensions_exact", False)),
        ranking=tuple(sorted((str(key), value) for key, value in ranking.items())),
        thresholds=tuple(
            tuple(sorted((str(key), value) for key, value in item.items()))
            for item in thresholds if isinstance(item, dict)
        ),
        time=request_time,
        dataset_locks=DatasetLocks(indexes=indexes, sourcetypes=sourcetypes),
        population_authority=build_population_authority(question, indexes, sourcetypes,
                                                       clarification_context=clarification_context),
        derivations=derivations,
        coverage_request=tuple(sorted(concept_request.to_dict().items())) if concept_request else (),
        required_outputs=_unique(outputs),
        output_projection=explicit_projection,
    )


def compact_contract(raw: Any) -> dict[str, Any]:
    contract = parse_analyst_requirement_contract(raw)
    if contract is None:
        return {}
    payload = {
        "version": contract.version,
        "domain_hints": list(contract.domain_hints),
        "required_literals": [asdict(item) for item in contract.required_literals if item.required],
        "predicates": [asdict(item) for item in contract.predicates if item.required],
        "measures": [_required_measure_dict(item) for item in contract.measures if item.required],
        "dimensions": list(contract.dimensions),
        "ranking": dict(contract.ranking) if contract.ranking else None,
        "thresholds": [dict(item) for item in contract.thresholds],
        "time": asdict(contract.time),
        "dataset_locks": asdict(contract.dataset_locks),
        "population_authority": contract.to_dict()["population_authority"],
        "required_outputs": list(contract.required_outputs),
        "output_projection": list(contract.output_projection),
    }
    if contract.authentication_sequence:
        payload["authentication_sequence"] = dict(contract.authentication_sequence)
    if contract.derivations:
        payload["derivations"] = [item.to_dict() for item in contract.derivations]
    if contract.dimensions_exact:
        payload["dimensions_exact"] = True
    if contract.ratio_intents:
        payload["ratio_intents"] = [
            asdict(item) for item in contract.ratio_intents if item.required
        ]
    if contract.multi_dataset_intents:
        payload["multi_dataset_intents"] = [
            _required_multi_dataset_intent_dict(item)
            for item in contract.multi_dataset_intents
        ]
    if contract.predicate_groups:
        payload["predicate_groups"] = [
            {
                "operator": group.operator,
                "members": [asdict(member) for member in group.members if member.required],
                "source": group.source,
                "required": group.required,
            }
            for group in contract.predicate_groups
            if group.required
        ]
    return payload


def _unsupported_requirement_failures(contract: AnalystRequirementContract) -> list[str]:
    failures: list[str] = []
    if any(item.kind == "unresolved_frequency_scope" for item in contract.required_literals):
        failures.append("request_incomplete:frequency_scope_unresolved")
    if 'http_request_unconsumed' in contract.population_authority.unresolved_population_terms:
        failures.append('request_incomplete:http_request_unconsumed')
    if any(
        item.required and item.kind == "unsupported_boolean_expression"
        for item in contract.required_literals
    ):
        failures.append("BOOLEAN_EXPRESSION_UNSUPPORTED")
    if any(
        item.required and item.kind == "unsupported_time_expression"
        for item in contract.required_literals
    ):
        failures.append("TIME_EXPRESSION_UNSUPPORTED")
    if any(item.required and item.kind == "unsupported_ordering_expression" for item in contract.required_literals):
        failures.append("ORDERING_EXPRESSION_UNSUPPORTED")
    failures.extend(
        item.reason
        for item in contract.ratio_intents
        if item.required and item.numerator_status == "unresolved"
    )
    failures.extend(
        item.reason
        for item in contract.multi_dataset_intents
        if item.branch_identity_status == "unresolved"
    )
    return list(dict.fromkeys(failures))


def authoritative_requirement_preflight(raw_contract: Any) -> list[str]:
    """Intent blockers owned by ingest, before any source or model work.

    Planner validity is deliberately absent: malformed proposals for a clear
    request still use the ordinary bounded correction path.
    """
    contract=parse_analyst_requirement_contract(raw_contract)
    return _unsupported_requirement_failures(contract) if contract is not None else []


def unresolved_multi_dataset_scope_reason(raw_contract: Any) -> str:
    """Return the canonical blocker without initiating branch-local binding."""

    contract = parse_analyst_requirement_contract(raw_contract)
    if contract is None:
        return ""
    return next(
        (
            item.reason
            for item in contract.multi_dataset_intents
            if item.branch_identity_status == "unresolved"
        ),
        "",
    )


def _role_aliases(role: str) -> tuple[str, ...]:
    from question_intelligence import semantic_role_aliases

    return semantic_role_aliases(role)


def _normalization_role_outputs(
    plan: Any,
    role: str,
    *,
    allow_unverified_semantic_aliases: bool = False,
) -> set[str]:
    from question_intelligence import canonical_semantic_role

    required_role = canonical_semantic_role(role)
    outputs: set[str] = set()
    for item in getattr(plan, "normalizations", []):
        fields = {
            canonical_semantic_role(value)
            for value in getattr(item, "fields", [])
            if str(value).strip()
        }
        output = canonical_semantic_role(getattr(item, "output", ""))
        if output == required_role or required_role in fields:
            outputs.add(output)
        elif (
            allow_unverified_semantic_aliases
            and required_role == "http_status"
            and fields
            & {"status", "status_code", "sc_status", "response_status", "response_code", "http_status"}
        ):
            # Static reference-plan migration only. Runtime field binding must
            # still establish this relationship with scoped live evidence.
            outputs.add(output)
    return outputs


def _field_matches_role(
    field: Any,
    role: str,
    plan: Any = None,
    *,
    allow_unverified_semantic_aliases: bool = False,
) -> bool:
    from question_intelligence import canonical_semantic_role

    value = canonical_semantic_role(field)
    required = canonical_semantic_role(role)
    if value == required or value in _normalization_role_outputs(
        plan,
        required,
        allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
    ):
        return True
    # Static benchmark coverage can prove that a historical typed reference
    # retained a status predicate, but cannot fabricate live Phase 3 evidence.
    # This compatibility bridge is deliberately opt-in and is never used by
    # runtime execution gates, which always require a verified binding.
    return bool(
        allow_unverified_semantic_aliases
        and required == "http_status"
        and str(field or "").strip().casefold()
        in {"status", "status_code", "sc_status", "response_status", "response_code", "http_status"}
    )


def _source_authentication_specs(contract, field_strategy, required):
    """Keep each outcome/context projection attached to its exact source."""
    from coverage_runtime import verified_source_authentication_bindings
    if (required.semantic_role!='authentication_outcome' or required.operator!='eq'
            or not isinstance(required.value,str) or required.value not in {'failure','success'}):
        return []
    try:rows=verified_source_authentication_bindings(field_strategy,contract=contract,outcome=required.value)
    except (ValueError,TypeError):return []
    return [{'dataset':row['dataset'],
             'predicates':[row['binding']['predicate_projection'][required.value],*row['context_predicates']]}
            for row in rows]


def _source_authentication_branch_spec(branch, specs):
    selected={field:{str(value) for key,op,value in branch if key==field and op=='='}
              for field in ('index','sourcetype')}
    matches=[row for row in specs if all(selected[field]=={row['dataset'][field]} for field in selected)]
    return matches[0] if len(matches)==1 else None


def source_authentication_branch_predicates(branch, contract, field_strategy):
    """Native predicates authorized for this source, never another branch."""
    predicates=[]
    for required in contract.predicates:
        if not required.required:continue
        row=_source_authentication_branch_spec(branch,_source_authentication_specs(contract,field_strategy,required))
        if row:predicates.extend(row['predicates'])
    return predicates


def source_authentication_branch_matches(branch, contract, field_strategy, required):
    row=_source_authentication_branch_spec(branch,_source_authentication_specs(contract,field_strategy,required))
    if not row:return False
    for predicate in row['predicates']:
        values=predicate['value'] if predicate['operator']=='in' else [predicate['value']]
        observed={str(value) for field,op,value in branch if field==predicate['field'].casefold() and op=='='}
        if len(observed)!=1 or not observed<={str(value) for value in values}:return False
    return True


def source_authentication_query_proof(query, required, field_strategy, contract):
    """Prove all observed source/context/outcome regions without losing pairing."""
    from itertools import product
    from selection_ast import parse_selection, SelectionSyntaxError
    from spl_semantic_coverage import _predicate_stages
    from coverage_runtime import _request_scoped_presentation
    specs=_source_authentication_specs(contract,field_strategy,required)
    if not specs:return False
    branches=[[]]
    presentation=False
    try:
        for number,stage in enumerate(_predicate_stages(query)):
            parts=stage.split(None,1)
            if not parts:continue
            command=parts[0].casefold()
            if _request_scoped_presentation(stage):
                presentation=True
                continue
            if (not presentation and dict(contract.coverage_request).get('operation') == 'count'
                    and dict(contract.coverage_request).get('measure_unit') == 'records'
                    and re.fullmatch(r'stats\s+count(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?', stage, re.I)):
                # Prove the source population before the scalar aggregation.
                # Measure/output validation remains a separate requirement;
                # predicates after aggregation cannot establish event meaning.
                presentation=True
                continue
            if presentation:return False
            if command not in {'search','where'}:
                if number:return False
                command,expression='search',stage
            else:expression=parts[1] if len(parts)>1 else ''
            added=parse_selection(expression,where=command=='where').branches(casefold_fields=False)
            if len(branches)*len(added)>16:return False
            branches=[a+b for a in branches for b in added]
    except (SelectionSyntaxError,ValueError,TypeError):return False
    expected=set()
    for row in specs:
        alternatives=[]
        for predicate in row['predicates']:
            values=predicate['value'] if predicate['operator']=='in' else [predicate['value']]
            alternatives.append([(predicate['field'].casefold(),str(value)) for value in values])
        for combination in product(*alternatives):
            expected.add((row['dataset']['index'],row['dataset']['sourcetype'],tuple(sorted(combination))))
            if len(expected)>16:return False
    actual=set()
    for exact_branch in branches:
        branch=[(field.casefold(),op,value) for field,op,value in exact_branch]
        row=_source_authentication_branch_spec(branch,specs)
        if not row or not source_authentication_branch_matches(branch,contract,field_strategy,required):return False
        for predicate in row['predicates']:
            if any(field.casefold()==predicate['field'].casefold() and field!=predicate['field'] for field,op,value in exact_branch):
                return False
        fields={predicate['field'].casefold() for predicate in row['predicates']}
        actual.add((row['dataset']['index'],row['dataset']['sourcetype'],tuple(sorted(
            {(field,str(value)) for field,op,value in branch if field in fields and op=='='}))))
    return bool(expected) and actual==expected


def source_authentication_plan_proof(plan, required, field_strategy, contract):
    """Preserve source/context/outcome pairing through typed-plan lowering."""
    from spl_plan_compiler import analytical_plan_to_tool_args
    try:
        candidate = analytical_plan_to_tool_args(plan)
        return source_authentication_query_proof(
            candidate['tool_args']['query'], required, field_strategy, contract)
    except (ValueError, TypeError, KeyError):
        return False


def _project_required_authentication_predicate(
    required: RequiredPredicate,
    field_strategy: dict[str, Any] | None,
) -> RequiredPredicate | None:
    from spl_field_strategy import semantic_binding_for_role

    # A multi-source receipt has no single globally valid outcome alias.
    if isinstance(field_strategy,dict) and field_strategy.get('source_bindings') is not None:
        return None
    binding = semantic_binding_for_role(field_strategy, "authentication_outcome")
    if binding.get("binding_status") != "verified":
        return None
    projection = binding.get("predicate_projection", {})
    if not isinstance(projection, dict):
        return None
    required_operator = required.operator.casefold()
    canonical_values = (
        required.value
        if required_operator in {"in", "not_in"} and isinstance(required.value, list)
        else [required.value]
    )
    mapped = [projection.get(str(value).strip().casefold()) for value in canonical_values]
    if not mapped or any(not isinstance(item, dict) for item in mapped):
        return None
    fields = {str(item.get("field", "")).strip() for item in mapped}
    if len(fields) != 1 or not next(iter(fields), ""):
        return None
    values: list[Any] = []
    for item in mapped:
        operator = str(item.get("operator", "")).strip().casefold()
        raw = item.get("value")
        source_values = raw if operator == "in" and isinstance(raw, list) else [raw] if operator == "eq" else []
        if not source_values:
            return None
        for value in source_values:
            if value not in values:
                values.append(value)
    negative = required_operator in {"neq", "not_in"}
    return RequiredPredicate(
        semantic_role=next(iter(fields)),
        operator=("neq" if negative else "eq") if len(values) == 1 else ("not_in" if negative else "in"),
        value=values[0] if len(values) == 1 else values,
        source=required.source,
        required=required.required,
    )


def _measure_condition_is_authorized(
    expression: str | dict[str, Any],
    contract: AnalystRequirementContract,
    *,
    plan: Any = None,
    field_strategy: dict[str, Any] | None = None,
) -> bool:
    """A conditional count may narrow events only by an analyst predicate."""
    from spl_plan_compiler import _predicate
    if isinstance(expression, dict):
        try:
            expression = _predicate(expression, eval_context=True)
        except (KeyError, TypeError, ValueError):
            return False

    # Generic literal predicates (for example status>=500 without HTTP
    # wording) are ingested by population authority, not semantic-role NLP.
    from intent_scope import UnprovenScope, selection_atoms
    try:
        atoms = selection_atoms(expression)
    except UnprovenScope:
        atoms = []
    if len(atoms) == 1 and any(
        atoms[0] == (predicate.field.casefold(), predicate.operator, predicate.value)
        for predicate in contract.population_authority.predicates
    ):
        return True

    def compact(value: str) -> str:
        tokens = re.findall(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s]''', value)
        return "".join(token if token.startswith('"') else token.casefold() for token in tokens)

    observed = compact(expression)
    for required in contract.predicates:
        if not required.required:
            continue
        projected = _project_required_authentication_predicate(required, field_strategy)
        predicate = projected if projected is not None else required
        fields = set(_role_aliases(predicate.semantic_role))
        if plan is not None:
            fields.update(_normalization_role_outputs(plan, predicate.semantic_role))
        for field in fields:
            try:
                expected = _predicate({"field": field, "operator": predicate.operator, "value": predicate.value}, eval_context=True)
            except (KeyError, TypeError, ValueError):
                continue
            if observed == compact(expected):
                return True
    return False


def _count_argument_requirement_matches(
    argument: str,
    required: RequiredMeasure,
    fields: set[str],
    contract: AnalystRequirementContract,
    *,
    plan: Any = None,
    field_strategy: dict[str, Any] | None = None,
    query: str = "",
    allow_unverified_semantic_aliases: bool = False,
) -> bool:
    from spl_semantic_coverage import _matching_parenthesis, _split_top_level_args

    from spl_field_expressions import literal_field_operand

    def field_matches(value, *, context):
        selected = literal_field_operand(value, context=context)
        if selected is None:
            return False
        if required.field_is_literal:
            return selected in fields
        from spl_field_strategy import semantic_binding_for_role
        binding = semantic_binding_for_role(field_strategy, required.field)
        if binding.get("binding_status") == "verified":
            from analyst_derivations import verified_measure_fields
            exact = verified_measure_fields(query, binding.get("trusted_fields", []))
            return selected in exact
        from question_intelligence import is_known_semantic_role
        if is_known_semantic_role(required.field) and not (allow_unverified_semantic_aliases and field_strategy is None):
            # Canonical role synonyms are not evidence that a source field exists.
            return selected in _deterministic_semantic_fields(query, required.field)
        return selected.casefold() in fields

    argument = argument.strip()
    if not argument:
        return not required.field
    if not argument.casefold().startswith("eval("):
        return bool(required.field) and field_matches(argument, context="stats")
    opening = argument.find("(")
    if _matching_parenthesis(argument, opening) != len(argument) - 1:
        return False
    inner = argument[opening + 1:-1].strip()
    if required.field and literal_field_operand(inner, context="eval") is not None:
        return field_matches(inner, context="eval")
    condition = inner
    if inner.casefold().startswith("if(") and _matching_parenthesis(inner, inner.find("(")) == len(inner) - 1:
        args = _split_top_level_args(inner[inner.find("(") + 1:-1])
        if len(args) != 3 or args[2].strip().casefold() != "null()":
            return False
        selected_field = args[1].strip()
        if not required.field or not field_matches(selected_field, context="eval"):
            return False
        condition = args[0]
    elif required.field:
        return False
    return _measure_condition_is_authorized(condition, contract, plan=plan, field_strategy=field_strategy)


def validate_plan_requirements(
    raw_contract: Any,
    analytical_plan: Any,
    *,
    allow_unverified_semantic_aliases: bool = False,
    field_strategy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a proposed typed plan against the original question contract."""
    from spl_query_schema import parse_analytical_plan

    contract = parse_analyst_requirement_contract(raw_contract)
    plan = parse_analytical_plan(analytical_plan)
    if contract is None:
        return {"passed": False, "failures": ["ANALYST_REQUIREMENT_CONTRACT_INVALID"]}
    if plan is None:
        return {"passed": False, "failures": ["ANALYTICAL_PLAN_MISSING"]}
    failures: list[str] = _unsupported_requirement_failures(contract)
    plan_indexes = {branch.index.casefold() for branch in plan.datasets}
    plan_sourcetypes = {branch.sourcetype.casefold() for branch in plan.datasets if branch.sourcetype}
    locked_indexes = {item.casefold() for item in contract.dataset_locks.indexes}
    locked_sourcetypes = {item.casefold() for item in contract.dataset_locks.sourcetypes}
    if locked_indexes and plan_indexes != locked_indexes:
        failures.append("EXPLICIT_INDEX_LOCK_VIOLATED")
    if locked_sourcetypes and plan_sourcetypes != locked_sourcetypes:
        failures.append("EXPLICIT_SOURCETYPE_LOCK_VIOLATED")
    unsupported_time = any(
        item.required and item.kind == "unsupported_time_expression"
        for item in contract.required_literals
    )
    if contract.time.source in {ANALYST_TEXT, "structured_api"} and not unsupported_time:
        from question_intelligence import spl_time_values_equivalent

        if not (
            spl_time_values_equivalent(plan.execution.earliest, contract.time.earliest)
            and spl_time_values_equivalent(plan.execution.latest, contract.time.latest)
        ):
            failures.append("REQUIRED_TIME_WINDOW_MISMATCH")

    predicates = [item for branch in plan.datasets for item in branch.filters]
    predicates.extend(
        item.get("condition") for item in plan.measures if isinstance(item.get("condition"), dict)
    )
    predicates.extend(plan.pre_aggregation_predicates)
    predicates.extend(plan.post_aggregation_predicates)
    for required in contract.predicates:
        if not required.required:
            continue
        present = any(
            _plan_predicate_matches_required(
                item,
                required,
                plan,
                allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                field_strategy=field_strategy,
            )
            for item in predicates
            if isinstance(item, dict)
        )
        if (required.semantic_role == 'authentication_outcome'
                and isinstance(field_strategy, dict)
                and field_strategy.get('source_bindings') is not None):
            # A source-specific outcome has no globally interchangeable field.
            # Lower the typed plan and prove every paired source/context/outcome
            # region with the same verifier used for final SPL.
            present = source_authentication_plan_proof(plan, required, field_strategy, contract)
        if not present:
            unresolved = any(
                isinstance(item, dict)
                and str(item.get("semantic_role", "")).casefold() == required.semantic_role.casefold()
                for item in plan.unresolved_requirements
            )
            failures.append(
                f"SEMANTIC_ROLE_UNRESOLVED:{required.semantic_role}"
                if unresolved
                else f"REQUIRED_PREDICATE_MISSING:{required.semantic_role}:{required.value}"
            )
    unmatched_plan_groups = list(plan.pre_aggregation_predicate_groups)
    for required_group in contract.predicate_groups:
        if not required_group.required:
            continue
        match_index = next(
            (
                index
                for index, plan_group in enumerate(unmatched_plan_groups)
                if _plan_group_matches_required(
                    plan_group,
                    required_group,
                    plan,
                    allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                    field_strategy=field_strategy,
                )
            ),
            None,
        )
        if match_index is None:
            failures.append("REQUIRED_PREDICATE_GROUP_MISSING")
        else:
            unmatched_plan_groups.pop(match_index)
    if unmatched_plan_groups:
        failures.append("UNEXPECTED_PREDICATE_GROUP")
    for required in contract.measures:
        if not required.required:
            continue
        literal_fields = {required.field}
        if required.field_is_literal:
            for normalization in plan.normalizations:
                copied = normalization.kind in {"native", "coalesce"} and bool(normalization.fields) and all(field in literal_fields for field in normalization.fields)
                literal_fields.discard(normalization.output)
                if copied:
                    literal_fields.add(normalization.output)
        present = any(
            str(item.get("function", "")).casefold() == required.function.casefold()
            and not (required.function == "count" and not required.field and item.get("field"))
            and (
                not required.field
                or (required.field_is_literal and str(item.get("field", "")) in literal_fields)
                or (not required.field_is_literal and _field_matches_role(
                    item.get("field", ""),
                    required.field,
                    plan,
                    allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                ))
            )
            and (
                required.function not in {"count", "dc"}
                or not isinstance(item.get("condition"), dict)
                or _measure_condition_is_authorized(
                    item["condition"], contract, plan=plan, field_strategy=field_strategy,
                )
            )
            for item in plan.measures
        )
        if not present:
            suffix = f":{required.field}" if required.field else ""
            failures.append(f"REQUIRED_MEASURE_MISSING:{required.function}{suffix}")
    for dimension in contract.dimensions:
        if not any(
            _field_matches_role(
                item,
                dimension,
                plan,
                allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
            )
            for item in plan.dimensions
        ):
            failures.append(f"REQUIRED_DIMENSION_MISSING:{dimension}")
    if contract.dimensions_exact:
        allowed_time_dimensions: set[str] = set()
        if contract.time.time_bin:
            allowed_time_dimensions.update({"_time", "bucket"})
            if isinstance(plan.time_bin, dict):
                allowed_time_dimensions.update(
                    str(plan.time_bin.get(key, "")).strip().casefold()
                    for key in ("field", "alias")
                    if str(plan.time_bin.get(key, "")).strip()
                )
        for dimension in plan.dimensions:
            if dimension.casefold() not in allowed_time_dimensions and not any(
                _field_matches_role(
                    dimension,
                    required_dimension,
                    plan,
                    allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                )
                for required_dimension in contract.dimensions
            ):
                failures.append(f"UNAUTHORIZED_DIMENSION:{dimension}")
    if contract.ranking:
        requested_ranking = dict(contract.ranking)
        plan_rankings = list(plan.ranking)
        if not plan_rankings:
            failures.append("REQUIRED_RANKING_MISSING")
        else:
            requested_limit = requested_ranking.get("limit")
            requested_direction = str(requested_ranking.get("direction", "")).casefold()
            if requested_limit is not None and not any(
                int(item.get("limit", 0) or 0) == int(requested_limit)
                for item in plan_rankings
            ):
                failures.append(f"REQUIRED_RANKING_LIMIT_MISSING:{requested_limit}")
            if requested_direction and not any(
                str(item.get("direction", "")).casefold() == requested_direction
                for item in plan_rankings
            ):
                failures.append(f"REQUIRED_RANKING_DIRECTION_MISSING:{requested_direction}")
    required_primary, required_ties = _required_ordering(contract)
    if required_primary is not None or required_ties:
        ordering = [(str(item.get("field", "")), str(item.get("direction", "desc")).casefold())
                    for item in plan.ranking]
        if not _ordering_satisfies(contract, ordering):
            failures.append("REQUIRED_SORT_PRECEDENCE_MISSING")
    required_thresholds = _structured_post_aggregation_thresholds(contract)
    if required_thresholds:
        unmatched_thresholds = list(plan.post_aggregation_predicates)
        for required_threshold in required_thresholds:
            match_index = next(
                (
                    index
                    for index, predicate in enumerate(unmatched_thresholds)
                    if _plan_threshold_matches_requirement(
                        plan, predicate, required_threshold
                    )
                ),
                None,
            )
            if match_index is None:
                failures.append(
                    "REQUIRED_POST_AGGREGATION_THRESHOLD_MISSING:"
                    f"{required_threshold['measure_function']}:"
                    f"{required_threshold['operator']}:"
                    f"{required_threshold['value']}"
                )
            else:
                unmatched_thresholds.pop(match_index)
        if unmatched_thresholds:
            failures.append("UNAUTHORIZED_POST_AGGREGATION_THRESHOLD")
    for item in contract.required_literals:
        if item.required and item.kind == "required_output_alias" and item.value not in plan.output_fields:
            failures.append("REQUIRED_OUTPUT_MISSING:" + item.value)
    exact_outputs = {item.value for item in contract.required_literals
                     if item.kind == "exact_output_field" and item.required}
    if exact_outputs and {str(item) for item in plan.output_fields} != exact_outputs:
        failures.append("EXACT_OUTPUT_SCHEMA_MISMATCH")
    if contract.output_projection and tuple(plan.output_fields) != contract.output_projection:
        failures.append("EXACT_OUTPUT_SCHEMA_MISMATCH")
    for output in contract.required_outputs:
        if output not in OUTPUT_PROJECTION_SEMANTIC_ROLES:
            continue
        if not any(
            _field_matches_role(
                item,
                output,
                plan,
                allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
            )
            for item in plan.output_fields
        ):
            failures.append(f"REQUIRED_OUTPUT_MISSING:{output}")
    if contract.time.time_bin:
        plan_span = str((plan.time_bin or {}).get("span", "")).strip().casefold()
        required_span = contract.time.time_bin.strip().casefold()
        if not plan_span:
            failures.append("REQUIRED_TIME_BIN_MISSING")
        elif plan_span != required_span:
            failures.append(f"REQUIRED_TIME_BIN_MISMATCH:{contract.time.time_bin}")
    for item in plan.unresolved_requirements:
        if isinstance(item, dict) and bool(item.get("required", True)):
            role = str(item.get("semantic_role", "unknown")).strip()
            failures.append(f"SEMANTIC_ROLE_UNRESOLVED:{role}")
    return {
        "passed": not failures,
        "failures": list(dict.fromkeys(failures)),
        "required": compact_contract(contract),
    }


def _query_values(query: str, key: str) -> set[str]:
    # Consume complete quoted data before looking for another field clause.
    # A raw search phrase containing index=... is not a dataset selector.
    quoted_double = r'"(?:\\.|[^"\\])*"'
    quoted_single = r"'(?:\\.|[^'\\])*'"
    pattern = re.compile(rf'\b{re.escape(key)}\s*=\s*(?:"((?:\\.|[^"\\])*)"|'
        rf"'((?:\\.|[^'\\])*)'|([A-Za-z0-9_*.:/-]+))|{quoted_double}|{quoted_single}", re.I)
    return {
        next((part for part in match.groups() if part), '').strip().casefold()
        for match in pattern.finditer(str(query or '')) if any(match.groups())
    }


def _predicate_values_equal(actual: Any, required: Any) -> bool:
    if isinstance(actual, list) or isinstance(required, list):
        actual_values = sorted({str(item).casefold() for item in actual}) if isinstance(actual, list) else [str(actual).casefold()]
        required_values = sorted({str(item).casefold() for item in required}) if isinstance(required, list) else [str(required).casefold()]
        return actual_values == required_values
    return str(actual).casefold() == str(required).casefold()


def _structured_post_aggregation_thresholds(
    contract: AnalystRequirementContract,
) -> list[dict[str, Any]]:
    """Return analyst-owned aggregate thresholds, excluding legacy hints.

    Older generic threshold hints intentionally have no measure identity and
    remain non-authoritative.  A grouped threshold requirement supplies both a
    measure function and an explicit post-aggregation marker.
    """
    thresholds: list[dict[str, Any]] = []
    for raw in contract.thresholds:
        item = dict(raw)
        if (
            item.get("post_aggregation") is True
            and str(item.get("measure_function", "")).strip()
            and str(item.get("operator", "")).strip()
            and "value" in item
        ):
            thresholds.append(item)
    return thresholds


def _plan_threshold_matches_requirement(
    plan: Any,
    predicate: dict[str, Any],
    required: dict[str, Any],
) -> bool:
    """Match a post-aggregate predicate to its aggregate identity, not alias."""
    function = str(required.get("measure_function", "")).strip().casefold()
    permitted_fields = {
        str(measure.get("name", "")).strip().casefold()
        for measure in plan.measures
        if str(measure.get("function", "")).strip().casefold() == function
        and not isinstance(measure.get("condition"), dict)
        and str(measure.get("name", "")).strip()
    }
    return bool(
        permitted_fields
        and str(predicate.get("field", "")).strip().casefold() in permitted_fields
        and str(predicate.get("operator", "")).strip().casefold()
        == str(required.get("operator", "")).strip().casefold()
        and _predicate_values_equal(predicate.get("value"), required.get("value"))
    )


def verified_native_http_plan_fields(plan, field_strategy) -> set[str]:
    """One source/time witness shared by typed-plan and SPL semantic scoring."""
    from coverage_runtime import verified_source_http_bindings
    from question_intelligence import spl_time_values_equivalent
    try:
        sources = verified_source_http_bindings(field_strategy)
        actual = {(branch.index, branch.sourcetype) for branch in plan.datasets}
        expected = {(source['dataset']['index'], source['dataset']['sourcetype']) for source in sources}
        native_fields = {source['binding']['trusted_fields'][0] for source in sources}
        fields_unchanged = not any(
            normalization.output in native_fields and not (
                normalization.kind == 'native' and normalization.fields == [normalization.output])
            for normalization in plan.normalizations)
        if (actual == expected and len(plan.datasets) == len(sources)
                and len(native_fields) == 1 and fields_unchanged
                and all(spl_time_values_equivalent(source['binding']['scope'].get('earliest'), plan.execution.earliest)
                        and spl_time_values_equivalent(source['binding']['scope'].get('latest'), plan.execution.latest)
                        for source in sources)):
            return native_fields
    except (ValueError, TypeError, KeyError):
        pass
    return set()


def _plan_predicate_matches_required(
    item: dict[str, Any],
    required: RequiredPredicate,
    plan: Any,
    *,
    allow_unverified_semantic_aliases: bool,
    field_strategy: dict[str, Any] | None,
) -> bool:
    projected_auth = (
        _project_required_authentication_predicate(required, field_strategy)
        if required.semantic_role == "authentication_outcome"
        else None
    )
    projected_http = False
    if required.semantic_role == 'http_status':
        # A source-owned native HTTP field is usable without inventing a
        # canonical alias/eval stage. The typed predicate must retain the
        # exact independently verified source, window, operator and value.
        projected_http = bool(item.get('field') in verified_native_http_plan_fields(plan, field_strategy)
            and str(item.get('operator','')).casefold() == required.operator.casefold()
            and _predicate_values_equal(item.get('value'), required.value))
    return bool(
        projected_http or
        (
            projected_auth is not None
            and str(item.get("field", "")).casefold()
            == projected_auth.semantic_role.casefold()
            and str(item.get("operator", "")).casefold()
            == projected_auth.operator.casefold()
            and _predicate_values_equal(item.get("value"), projected_auth.value)
        )
        or (
            _field_matches_role(
                item.get("field"),
                required.semantic_role,
                plan,
                allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
            )
            and str(item.get("operator", "")).casefold()
            == required.operator.casefold()
            and _predicate_values_equal(item.get("value"), required.value)
        )
    )


def _plan_group_matches_required(
    plan_group: Any,
    required_group: RequiredPredicateGroup,
    plan: Any,
    *,
    allow_unverified_semantic_aliases: bool,
    field_strategy: dict[str, Any] | None,
) -> bool:
    if str(getattr(plan_group, "operator", "")).casefold() != required_group.operator.casefold():
        return False
    members = list(getattr(plan_group, "members", []))
    required_members = [member for member in required_group.members if member.required]
    if len(members) != len(required_members):
        return False
    unmatched = list(members)
    for required in required_members:
        match_index = next(
            (
                index
                for index, item in enumerate(unmatched)
                if isinstance(item, dict)
                and _plan_predicate_matches_required(
                    item,
                    required,
                    plan,
                    allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                    field_strategy=field_strategy,
                )
            ),
            None,
        )
        if match_index is None:
            return False
        unmatched.pop(match_index)
    return not unmatched


def _semantic_role_bindings(
    query: str,
    field_strategy: dict[str, Any] | None,
    analytical_plan: Any,
    semantic_role: str,
) -> tuple[set[str], str]:
    from spl_field_strategy import semantic_binding_for_role

    role = semantic_binding_for_role(field_strategy, semantic_role)
    if role.get("binding_status") != "verified":
        return set(), f"{semantic_role}_binding_unproven"
    normalization = role.get("normalization", {})
    normalization = normalization if isinstance(normalization, dict) else {}
    bindings = {
        str(item).strip().casefold()
        for item in role.get("trusted_fields", [])
        if str(item).strip()
    }
    output = str(normalization.get("output", "")).strip().casefold()
    if output:
        bindings.add(output)
    source = str(role.get("evidence_level", f"live_verified_{semantic_role}"))

    plan = None
    try:
        from spl_query_schema import parse_analytical_plan
        plan = parse_analytical_plan(analytical_plan)
    except Exception:
        plan = None
    if plan is not None:
        for item in plan.normalizations:
            output = str(item.output).casefold()
            fields = {str(value).casefold() for value in item.fields}
            if fields & bindings or output in bindings:
                bindings.add(output)
    # Support compiler/writer coalesce aliases without treating arbitrary names
    # as method fields.
    for match in re.finditer(
        r"\|\s*eval\s+([A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*coalesce\(([^)]*)\)",
        query,
        flags=re.IGNORECASE,
    ):
        sources = {item.strip().casefold() for item in match.group(2).split(",") if item.strip()}
        if sources & bindings:
            bindings.add(match.group(1).casefold())
    return bindings, source or f"{semantic_role}_binding_unproven"


def _query_has_positive_set(query: str, fields: set[str], expected: set[str]) -> bool:
    """Prove same-field equality OR branches equivalent to an explicit IN set."""
    from intent_scope import UnprovenScope, selection_atoms
    from spl_semantic_coverage import _predicate_stages

    for number, stage in enumerate(_predicate_stages(query)):
        match = re.match(r"^(search|where)\s+(.*)$", stage, re.I | re.S)
        if match:
            command, expression = match.group(1).casefold(), match.group(2)
        elif number == 0 and stage:
            command, expression = "search", stage
        else:
            continue
        try:
            branches = selection_atoms(expression, where=command == "where", branches=True)
        except UnprovenScope:
            continue
        observed: set[str] = set()
        for branch in branches:
            if any(field in fields and operator != "=" for field, operator, _ in branch):
                break
            members = {
                value.casefold()
                for field, operator, value in branch
                if field in fields and operator == "="
            }
            # Each disjunct must retain this required field. Contradictory
            # same-field conjunctions are not an alternative-value set.
            if len(members) != 1:
                break
            observed.update(members)
        else:
            if observed == expected:
                return True
    return False


def _query_has_required_predicate(query: str, fields: set[str], predicate: RequiredPredicate) -> bool:
    operator = str(predicate.operator).casefold()
    if operator == "cidr":
        from spl_semantic_coverage import _spl_has_predicate

        return any(
            _spl_has_predicate(query, f"{field.casefold()}:cidr:{str(predicate.value).casefold()}")
            for field in fields
        )
    if operator == "eq":
        raw_literal = str(predicate.value)
        # The compiler safely doubles SPL backslashes inside quoted strings;
        # accept that rendered representation without changing the immutable
        # analyst literal used for semantic comparison.
        literals = {raw_literal, raw_literal.replace("\\", "\\\\")}
        return any(
            re.search(
                rf"(?<![A-Za-z0-9_.:-])(?:'{re.escape(field)}'|{re.escape(field)})\s*=\s*[\"']?{re.escape(literal)}[\"']?(?![A-Za-z0-9_])",
                query,
                flags=re.IGNORECASE,
            )
            for field in fields
            for literal in literals
        )
    if operator in {"gte", "gt", "lte", "lt", "neq"}:
        spl_operator = {"gte": ">=", "gt": ">", "lte": "<=", "lt": "<", "neq": "!="}[operator]
        raw_literal = str(predicate.value)
        literals = {raw_literal, raw_literal.replace("\\", "\\\\")}
        return any(
            re.search(
                rf"(?<![A-Za-z0-9_.:-])(?:'{re.escape(field)}'|{re.escape(field)})\s*{re.escape(spl_operator)}\s*[\"']?{re.escape(literal)}[\"']?(?![A-Za-z0-9_])",
                query,
                flags=re.IGNORECASE,
            )
            for field in fields
            for literal in literals
        )
    if operator in {"in", "not_in"} and isinstance(predicate.value, list):
        expected = {str(item).casefold() for item in predicate.value}
        for field in fields:
            prefix = r"NOT\s*\(\s*" if operator == "not_in" else r""
            suffix = r"\s*\)" if operator == "not_in" else r""
            match = re.search(
                rf"{prefix}(?<![A-Za-z0-9_.:-]){re.escape(field)}\s+IN\s*\(([^)]*)\){suffix}",
                query,
                flags=re.IGNORECASE,
            )
            if not match:
                continue
            values = {
                item.strip().strip("\"'").casefold()
                for item in match.group(1).split(",")
                if item.strip()
            }
            if values == expected:
                return True
        if operator == "in":
            return _query_has_positive_set(query, {field.casefold() for field in fields}, expected)
    return False


_AUTHENTICATION_EVENT_PREDICATES: dict[str, tuple[re.Pattern[str], ...]] = {
    "failure": (
        re.compile(r"\b(?:EventCode|EventID)\s*=\s*4625\b", re.IGNORECASE),
        re.compile(
            r"[\"'](?:Failed password|authentication failure|Invalid user|"
            r"Connection closed by invalid user|FAILED SU|"
            r"An account failed to log on)[\"']",
            re.IGNORECASE,
        ),
    ),
    "success": (
        re.compile(r"\b(?:EventCode|EventID)\s*=\s*4624\b", re.IGNORECASE),
        re.compile(
            r"[\"'](?:Accepted password|Accepted publickey|"
            r"session opened for user|An account was successfully logged on)[\"']",
            re.IGNORECASE,
        ),
    ),
}


def _query_has_deterministic_authentication_outcome(
    query: str,
    predicate: RequiredPredicate,
) -> bool:
    """Recognize exact native authentication event predicates without a field map."""
    if str(predicate.operator).casefold() != "eq":
        return False
    outcome = str(predicate.value).casefold()
    query_l = query.casefold()
    has_audittrail = bool(re.search(
        r"\bsourcetype\s*=\s*[\"']?audittrail[\"']?(?=\s|\)|\||$)",
        query_l,
    ))
    if (
        outcome == "failure"
        and "index=_audit" in query_l
        and has_audittrail
        and re.search(r"\binfo\s*=\s*[\"']?failed\b", query, re.IGNORECASE)
    ):
        return True
    if (
        "path=status.errorcode" in query_l
        and "output=status_error_code" in query_l
    ):
        if outcome == "failure" and re.search(
            r"\bstatus_error_code\s*!=\s*0\b",
            query,
            re.IGNORECASE,
        ):
            return True
        if outcome == "success" and re.search(
            r"\bstatus_error_code\s*(?<![!<>])=\s*0\b",
            query,
            re.IGNORECASE,
        ):
            return True
    patterns = _AUTHENTICATION_EVENT_PREDICATES.get(
        outcome,
        (),
    )
    for pattern in patterns:
        for match in pattern.finditer(query):
            prefix = query[max(0, match.start() - 12):match.start()]
            if not re.search(r"\bNOT\s*$", prefix, flags=re.IGNORECASE):
                return True
    return False


def _deterministic_semantic_fields(
    query: str,
    semantic_role: str,
) -> set[str]:
    role = str(semantic_role).casefold()
    query_l = query.casefold()
    def has_sourcetype(value: str) -> bool:
        return bool(re.search(
            rf"\bsourcetype\s*=\s*[\"']?{re.escape(value.casefold())}[\"']?(?=\s|\)|\||$)",
            query_l,
        ))
    deterministic_auth_query = bool(
        re.search(
            r"\b(?:EventCode|EventID)\s*=\s*462[45]\b",
            query,
            re.IGNORECASE,
        )
        or any(
            marker in query_l
            for marker in (
                '"failed password"',
                '"accepted password"',
                '"accepted publickey"',
                '"an account failed to log on"',
                '"an account was successfully logged on"',
                "info=failed",
            )
        )
    )
    if (
        role == "user"
        and deterministic_auth_query
        and "eval user_name=coalesce(" in query_l
    ):
        return {"user_name"}
    if (
        role == "user"
        and deterministic_auth_query
        and re.search(r"\|\s*eval\s+user\s*=\s*coalesce\(", query_l)
    ):
        return {"user"}
    if role == "user" and re.search(
        r"(?:\|\s*eval|,)\s*user_name\s*=\s*(?:coalesce\(|userid\b)",
        query_l,
    ):
        return {"user_name"}
    if role == "user" and "path=userprincipalname output=userprincipalname" in query_l:
        return {"userprincipalname"}
    if (
        role == "user"
        and has_sourcetype("aws:cloudtrail")
        and "eval principal=coalesce(" in query_l
        and re.search(r"\|\s*(?:stats|table)\b[^|]*\bprincipal\b", query_l)
    ):
        return {"principal"}
    if role == "user" and re.search(
        r"\|\s*eval\s+actor\s*=\s*(?:coalesce\(|session_user\b)",
        query_l,
    ):
        return {"actor"}
    if (
        role == "src_ip"
        and deterministic_auth_query
        and re.search(
            r"(?:\|\s*eval|,)\s*src_ip\s*=\s*coalesce\(",
            query_l,
        )
    ):
        return {"src_ip"}
    if role == "src_ip" and "path=ipaddress output=ipaddress" in query_l:
        return {"ipaddress"}
    if (
        role == "src_ip"
        and has_sourcetype("aws:cloudtrail")
        and re.search(r"\|\s*(?:stats|table)\b[^|]*\bsourceipaddress\b", query_l)
    ):
        return {"sourceipaddress"}
    if (
        role == "src_ip"
        and "path=clientip output=clientip" in query_l
        and re.search(r"(?:\|\s*eval|,)\s*src_ip\s*=\s*clientip\b", query_l)
    ):
        return {"src_ip"}
    if (
        role == "src_ip"
        and "name=[\\\"']sourceip[\\\"']" in query_l
    ):
        return {"sourceip"}
    known_network_scope = any(has_sourcetype(value) for value in (
        "stream:ip", "aws:cloudwatchlogs:vpcflow", "cisco:asa"
    ))
    if (
        known_network_scope
        and role in {"src_ip", "dest_ip", "src_port", "dest_port"}
        and re.search(
            rf"\b{re.escape(role)}\s*(?:=|!=|>=|<=|>|<|\bIN\s*\()",
            query_l,
        )
    ):
        return {role}
    if known_network_scope and re.search(
        rf"(?:\|\s*eval|,)\s*{re.escape(role)}\s*=\s*coalesce\(",
        query_l,
    ):
        return {role}
    if (
        role == "network_action_outcome"
        and known_network_scope
        and "eval action_outcome=case(" in query_l
    ):
        return {"action_outcome"}
    if (
        known_network_scope
        and role in {"src_ip", "dest_ip", "src_port", "dest_port"}
        and re.search(
            rf"\|\s*(?:stats|table)\b[^|]*\b{re.escape(role)}\b",
            query_l,
        )
    ):
        return {role}
    if role == "src_ip" and "(?<src_ip>\\s+)" in query_l:
        return {"src_ip"}
    if (
        role == "dest_ip"
        and "name=[\\\"']destinationip[\\\"']" in query_l
    ):
        return {"destinationip"}
    if (
        role == "dest_port"
        and "name=[\\\"']destinationport[\\\"']" in query_l
    ):
        return {"destinationport"}
    if role == "http_method" and "path=http_method output=http_method" in query_l:
        return {"http_method"}
    if role == "process_name" and "path=columns.name output=process_name" in query_l:
        return {"process_name"}
    if (
        role == "process_name"
        and re.search(r"\|\s*eval\s+process_name\s*=\s*coalesce\(", query_l)
    ):
        return {"process_name"}
    if role == "process_path" and "eval process_path=path" in query_l:
        return {"process_path"}
    if (
        role == "query_name"
        and "name=[\\\"']queryname[\\\"']" in query_l
    ):
        return {"queryname"}
    if (
        role == "cloud_error_code"
        and has_sourcetype("aws:cloudtrail")
        and "coalesce(errorcode,errormessage" in query_l
    ):
        return {"errorcode"}
    if (
        role == "log_severity"
        and has_sourcetype("splunkd")
        and re.search(r"\b(?:stats|table)\b[^|]*\blog_level\b", query_l)
    ):
        return {"log_level"}
    evidence_fields: dict[str, tuple[str, tuple[str, ...]]] = {
        "http_method": (
            "method",
            (
                "(?<method>[A-Z]+)",
                "path=http_method output=http_method",
            ),
        ),
        "http_status": (
            "status",
            (
                "(?<status>\\d{3})",
                "path=status output=status",
            ),
        ),
        "src_ip": (
            "clientip",
            ("(?<clientip>\\S+)",),
        ),
        "dest_ip": (
            "dest_ip",
            ("(?<dest_ip>\\S+)",),
        ),
        "dest_port": (
            "dest_port",
            ("(?<dest_port>\\S+)",),
        ),
        "process_path": (
            "Image",
            ("Name=[\\\"']Image[\\\"']",),
        ),
        "process_name": (
            "Image",
            ("Name=[\\\"']Image[\\\"']",),
        ),
    }
    evidence = evidence_fields.get(role)
    if evidence is None:
        return set()
    field, markers = evidence
    # Command and eval spath forms establish the same approved raw JSON
    # path, while output aliases remain distinct from semantic role names.
    # Use the shared expression recognizer rather than a substring heuristic.
    from query_templates import _split_pipeline
    for marker in markers:
        path_match = re.match(r"path=([^ ]+) output=", marker)
        if not path_match:
            continue
        for position, stage in enumerate(_split_pipeline(query)):
            output = re.match(r"(?i:eval)\s+([A-Za-z_][\w.:]*)\s*=", stage)
            if output and proves_derivation(stage, RequiredDerivation(
                    kind="json_path", source=path_match.group(1), output=output.group(1)),
                    preceding_stages=_split_pipeline(query)[:position]):
                return {output.group(1).casefold()}
    if not any(marker.casefold() in query_l for marker in markers):
        return set()
    return {field.casefold()}


def _query_has_deterministic_semantic_predicate(
    query: str,
    predicate: RequiredPredicate,
) -> bool:
    role = str(predicate.semantic_role).casefold()
    query_l = query.casefold()
    def has_sourcetype(value: str) -> bool:
        return bool(re.search(
            rf"\bsourcetype\s*=\s*[\"']?{re.escape(value.casefold())}[\"']?(?=\s|\)|\||$)",
            query_l,
        ))
    if role == "authentication_outcome":
        return _query_has_deterministic_authentication_outcome(query, predicate)
    if (
        role == "log_severity"
        and str(predicate.operator).casefold() == "eq"
        and str(predicate.value).casefold() == "error"
        and has_sourcetype("splunkd")
    ):
        return bool(
            re.search(
                r"\blog_level\s*=\s*[\"']?error[\"']?",
                query,
                re.IGNORECASE,
            )
        )
    if (
        role == "cloud_api_outcome"
        and str(predicate.operator).casefold() == "eq"
        and has_sourcetype("aws:cloudtrail")
    ):
        outcome = str(predicate.value).casefold()
        if outcome == "failure":
            return bool(re.search(r"\berrorCode\s*=\s*\*", query))
        if outcome == "success":
            return bool(re.search(r"\bNOT\s+errorCode\s*=\s*\*", query, re.IGNORECASE))
    fields = _deterministic_semantic_fields(query, role)
    if not fields:
        return False
    return _query_has_required_predicate(
        query,
        fields,
        predicate,
    )


def _split_top_level_or(expression: str) -> list[str]:
    members: list[str] = []
    start = 0
    depth = 0
    quote = ""
    escaped = False
    index = 0
    while index < len(expression):
        character = expression[index]
        if escaped:
            escaped = False
            index += 1
            continue
        if character == "\\" and quote:
            escaped = True
            index += 1
            continue
        if character in {'"', "'"}:
            quote = "" if quote == character else character if not quote else quote
            index += 1
            continue
        if quote:
            index += 1
            continue
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        elif depth == 0 and expression[index:index + 2].casefold() == "or":
            before = expression[index - 1] if index else " "
            after = expression[index + 2] if index + 2 < len(expression) else " "
            if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
                members.append(expression[start:index].strip())
                start = index + 2
                index += 2
                continue
        index += 1
    members.append(expression[start:].strip())
    return members if len(members) > 1 and all(members) else []


def _extract_compiled_or_groups(query: str) -> tuple[str, list[list[str]]]:
    """Mask compiler-style ``where (...)`` groups and return their flat members."""
    text = str(query or "")
    masked = list(text)
    groups: list[list[str]] = []
    for match in re.finditer(r"\|\s*where\s*\(", text, flags=re.IGNORECASE):
        open_index = text.find("(", match.start(), match.end())
        depth = 0
        quote = ""
        escaped = False
        close_index = -1
        for index in range(open_index, len(text)):
            character = text[index]
            if escaped:
                escaped = False
                continue
            if character == "\\" and quote:
                escaped = True
                continue
            if character in {'"', "'"}:
                quote = "" if quote == character else character if not quote else quote
                continue
            if quote:
                continue
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
                if depth == 0:
                    close_index = index
                    break
        if close_index < 0:
            continue
        members = _split_top_level_or(text[open_index + 1:close_index])
        if not members:
            continue
        groups.append(members)
        masked[match.start():close_index + 1] = " " * (close_index + 1 - match.start())
    return "".join(masked), groups


def _query_group_matches_required(
    member_expressions: list[str],
    required_group: RequiredPredicateGroup,
    *,
    field_strategy: dict[str, Any] | None,
    analytical_plan: Any,
    allow_unverified_semantic_aliases: bool,
) -> bool:
    required_members = [member for member in required_group.members if member.required]
    if len(member_expressions) != len(required_members):
        return False
    for expression in member_expressions:
        unquoted = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', "", expression)
        if re.search(r"\b(?:and|or|not)\b", unquoted, re.IGNORECASE):
            return False
    unmatched = list(member_expressions)
    for required in required_members:
        if allow_unverified_semantic_aliases and field_strategy is None:
            fields = set(_role_aliases(required.semantic_role))
        else:
            fields, _source = _semantic_role_bindings(
                " ".join(member_expressions),
                field_strategy,
                analytical_plan,
                required.semantic_role,
            )
        projected = (
            _project_required_authentication_predicate(required, field_strategy)
            if required.semantic_role == "authentication_outcome"
            else None
        )
        target = projected or required
        target_fields = {projected.semantic_role.casefold()} if projected is not None else fields
        match_index = next(
            (
                index
                for index, expression in enumerate(unmatched)
                if target_fields
                and _query_has_required_predicate(expression, target_fields, target)
            ),
            None,
        )
        if match_index is None:
            return False
        unmatched.pop(match_index)
    return not unmatched


def _required_ordering(contract: AnalystRequirementContract) -> tuple[tuple[str, str] | None, list[tuple[str, str]]]:
    primary = None
    ties: list[tuple[str, str]] = []
    for item in contract.required_literals:
        if item.required and item.kind in {"required_primary_sort", "required_tie_sort"}:
            field, direction = item.value.rsplit(":", 1)
            pair = (field, direction.casefold())
            if item.kind == "required_primary_sort":
                primary = pair
            else:
                ties.append(pair)
    return primary, ties


def _ordering_satisfies(contract: AnalystRequirementContract, ordering: list[tuple[str, str]]) -> bool:
    primary, ties = _required_ordering(contract)
    if not ties and primary is None:
        return True
    if not ordering:
        return False
    if primary is not None and ordering[0] != primary:
        # Conceptual phrases keep role semantics; explicit output/source names
        # keep their literal spelling. Roles resolve only through aliases here.
        if contract.output_projection or ordering[0][1] != primary[1] or ordering[0][0].casefold() not in _role_aliases(primary[0]):
            return False
    if primary is None:
        direction = str(dict(contract.ranking).get("direction", "desc")).casefold()
        measures = {item.name.casefold() for item in contract.measures}
        measures.update(item.function.casefold() for item in contract.measures)
        if ordering[0][1] != direction or ordering[0][0].casefold() not in measures:
            return False
    return ordering[1:1+len(ties)] == ties


def _closed_fields_before_stage(stages: list[str]) -> set[str] | None:
    """Prove a closed field set from a bounded stats pipeline, or return unknown.

    A field absent from every row is a constant sort key and cannot affect
    precedence. Never infer absence from sampled schema or an open event stream.
    """
    field = r"[A-Za-z_][A-Za-z0-9_.:]*"
    operand = rf'(?:"{field}"|{field})'
    aggregate = rf"(?i:count)(?:\(\s*{operand}\s*\))?|(?i:dc|distinct_count|sum|avg|min|max|values|list|latest|earliest|median|stdev)\(\s*{operand}\s*\)"
    measure = rf"(?:{aggregate})(?:\s+(?i:as)\s+{field})?"
    stats = rf"(?i:stats)\s+{measure}(?:[\s,]+{measure})*(?:\s+(?i:by)\s+{field}(?:[\s,]+{field})*)?"
    known = None
    for stage in stages:
        if re.fullmatch(stats, stage.strip()):
            bindings = _query_aggregate_output_bindings('search index=* | '+stage)
            known = {output for _, _, output in bindings}
            grouped = re.search(r"(?i:\sby\s)(.*)$", stage)
            if grouped: known.update(re.findall(field, grouped.group(1)))
            continue
        if known is None:
            continue
        if re.match(r"(?:search|where|head|sort)\b", stage, re.I):
            continue
        projection = re.fullmatch(rf"(?i:fields|table)\s+([-+]?)\s*({field}(?:[\s,]+{field})*)", stage)
        if projection:
            mode, names = projection.groups(); projected = set(re.findall(field, names))
            retained_internal = known & {'_time', '_raw'} if stage.split(None, 1)[0].casefold() == 'fields' else set()
            known = known-projected if mode == '-' else (known & projected) | retained_internal
            continue
        if re.match(r"(?i:rename)\s+", stage):
            from intent_proof_transforms import rename_outputs
            from intent_scope import UnprovenScope
            try:
                known, _ = rename_outputs(stage.split(None, 1)[1], known, set())
            except UnprovenScope:
                return None
            continue
        # Eval can create an additional sort key. Parse every assignment rather
        # than presume that a bare word such as asc is always absent.
        if re.match(r"eval\s",stage,re.I):
            from spl_semantic_coverage import _split_top_level_args
            assignments=_split_top_level_args(re.sub(r"^eval\s+","",stage,flags=re.I))
            matches=[re.fullmatch(rf"({field})\s*=\s*.+",part,re.S) for part in assignments]
            if matches and all(matches):
                known.update(match.group(1) for match in matches)
                continue
        return None
    return known


def _query_sort_specs(query: str) -> list[tuple[str, str, str]]:
    from query_templates import _split_pipeline
    stages = _split_pipeline(query)
    sorts = [(i, stage) for i, stage in enumerate(stages) if re.match(r"sort\b", stage, re.I)]
    if not sorts:
        return []
    position, stage = sorts[-1]
    if any(re.match(r"(?:head|tail|sample)\b", part, re.I) for part in stages[:position]):
        return []
    if any(re.match(r"(?:reverse|stats|timechart|tstats|sort)\b", part, re.I) for part in stages[position+1:]):
        return []
    body = re.sub(r"^sort\s+(?:[0-9]+\s+)?", "", stage, flags=re.I).strip()
    # Splunk's terminal desc/d reverses all key directions; unlike a bare
    # ordinary field it must not disappear as an absent closed-schema key.
    reverse = re.search(r"(?:^|\s)(?:desc|d)$", body, re.I)
    if reverse:
        body = body[:reverse.start()].rstrip()
    # A separated direction token applies to the full field list. Attached
    # signs belong to individual keys. Do not invent semantics for mixtures.
    global_sign = re.match(r"^([+-])\s+", body)
    default_direction = "asc"
    if global_sign:
        if reverse:
            return []  # Combined global direction forms need their own proof.
        default_direction = "desc" if global_sign.group(1) == "-" else "asc"
        body = body[global_sign.end():]
    token = re.compile(r"([+-]?)\s*(?:(num|str|ip|auto)\(\s*([A-Za-z_][A-Za-z0-9_.:]*)\s*\)|([A-Za-z_][A-Za-z0-9_.:]*))", re.I)
    result = []
    while body:
        match = token.match(body)
        if not match:
            return []
        sign, mode, wrapped, plain = match.groups()
        if global_sign and sign:
            return []
        result.append(((wrapped or plain), "desc" if sign == "-" else "asc" if sign == "+" else default_direction, (mode or "auto").casefold()))
        body = body[match.end():]
        if body and not re.match(r"[\s,+-]", body):
            return []
        body = body.lstrip(" ,\t\r\n")
    if reverse:
        result = [(field, "asc" if direction == "desc" else "desc", mode) for field, direction, mode in result]
    closed_fields = _closed_fields_before_stage(stages[:position])
    if closed_fields is not None:
        result = [spec for spec in result if spec[0] in closed_fields]
    return result


def _query_ordering(query: str) -> list[tuple[str, str]]:
    return [(field, direction) for field, direction, mode in _query_sort_specs(query)]


def _query_preserves_ranking_limit(query: str, row_limit: Any, required: int) -> bool:
    """A matching head cannot restore rows discarded by an earlier command.

    Keep the existing head/request-limit proof forms, but require every
    explicit truncation to preserve the requested ordered prefix. More complex
    head expressions remain unsupported rather than gaining regex credit.
    """
    try:
        execution_limit = int(row_limit or 0)
    except (TypeError, ValueError):
        execution_limit = 0
    if 0 < execution_limit < required:
        return False
    exact_limit = execution_limit == required
    from query_templates import _split_pipeline
    commands = [(position, match) for position, stage in enumerate(_split_pipeline(query))
                if (match := re.match(r"(head|sort|tail|sample)\b(.*)", stage, re.I | re.S))]
    last_sort = max((position for position, m in commands if m.group(1).casefold() == "sort"), default=-1)
    for position, match in commands:
        command, body = match.group(1).casefold(), match.group(2).strip()
        if command in {"tail", "sample"}:
            return False
        if command == "head":
            if not body.isdigit() or position < last_sort:
                return False
            limit = int(body)
            if limit < required:
                return False
            exact_limit = exact_limit or limit == required
        else:
            explicit_limit = re.match(r"(\d+)(?:\s|$)", body)
            # A sort without an explicit limit is also bounded by Splunk's
            # default. Do not treat an earlier sort as a lossless operation.
            if position < last_sort and (not explicit_limit or int(explicit_limit.group(1)) != 0):
                return False
            effective_limit = int(explicit_limit.group(1)) if explicit_limit else 10000
            if 0 < effective_limit < required:
                return False
            if position == last_sort and effective_limit == required:
                exact_limit = True
    return exact_limit


def _requested_numeric_aggregate_matches(function, argument, required, contract):
    """Prove the same exact numeric source for measure and ranking consumers."""
    if function != required.function or function not in {"sum", "avg", "min", "max"} or not required.field_is_literal:
        return False
    if not any(p.field == required.field and p.operator == "isnum" for p in contract.population_authority.predicates):
        return False
    from analyst_derivations import _function_arguments
    from spl_field_expressions import literal_field_operand
    outer = _function_arguments(argument, "eval")
    converted = _function_arguments(outer[0], "tonumber") if outer and len(outer) == 1 else None
    return bool(converted and len(converted) == 1 and literal_field_operand(converted[0], context="eval") == required.field)


def _query_aggregate_output_bindings(query: str) -> list[tuple[str, str, str]]:
    """Read function, source argument and output name as one aggregate unit."""
    from query_templates import _split_pipeline
    from spl_semantic_coverage import _matching_parenthesis, canonical_aggregate_function
    bindings = []
    # Reuse the existing count-only indexed tstats structural proof for output
    # identity. Population authorization remains an independent scope check.
    from intent_proof_transforms import lower_indexed_tstats
    query, _ = lower_indexed_tstats(query, allow_non_internal=True)
    for stage in _split_pipeline(query):
        match = re.match(r"(?:stats|timechart)\s+(.+)", stage, re.I | re.S)
        if not match:
            continue
        body = re.sub(r"^span=\S+\s+", "", match.group(1), flags=re.I)
        while body.strip():
            body = body.lstrip(" ,\t\r\n")
            if re.match(r"by\b", body, re.I):
                break
            function = re.match(r"(count|dc|distinct_count|sum|avg|min|max|values|list|latest|earliest|median|stdev|perc\d+)\b", body, re.I)
            if not function:
                break
            end = function.end()
            after = end + len(body[end:])-len(body[end:].lstrip())
            argument = ""
            if body[after:after+1] == "(":
                close = _matching_parenthesis(body, after)
                if close < 0:
                    break
                argument = body[after+1:close]
                end = close+1
            output = body[:end]
            alias = re.match(r"\s+(?i:as)\s+([A-Za-z_][A-Za-z0-9_.:]*)", body[end:])
            if alias:
                output = alias.group(1)
                end += alias.end()
            bindings.append((canonical_aggregate_function(function.group(1)), argument, output))
            body = body[end:]
    return bindings


def _literal_query_output_fields(query: str) -> set[str]:
    """Track names of bounded aggregate/projection outputs without alias inference."""
    fields: set[str] = set()
    closed = False
    from intent_proof_transforms import lower_indexed_tstats
    query, _ = lower_indexed_tstats(query, allow_non_internal=True)
    token = r"[A-Za-z_][A-Za-z0-9_.:]*"
    for segment in str(query or "").split("|")[1:]:
        command = segment.strip()
        aggregate = re.match(r"(?:stats|timechart)\b(.*)", command, re.I)
        if aggregate:
            closed = True
            body = aggregate.group(1)
            fields = {output for _, _, output in _query_aggregate_output_bindings("search index=* | " + command)}
            if re.search(r"\bcount\b(?!\s*(?:\(|as\b))", body, re.I):
                fields.add("count")
            grouping = re.search(r"\bby\s+(.+)$", body, re.I)
            if grouping:
                fields.update(value for value in re.findall(token, grouping.group(1)))
            if command.casefold().startswith("timechart"):
                fields.add("_time")
        projection = re.match(r"(fields|table)\s+([-+]?)\s*([^|]+)$", command, re.I)
        if projection:
            projection_command, mode, names = projection.groups()
            requested = {value for value in re.findall(token, names)}
            if mode == "-":
                fields.difference_update(requested)
            else:
                # fields retains internal event fields unless explicitly
                # excluded. table is an exact projection. Preserve this
                # distinction in the output contract, not a query rewrite.
                retained_internal = fields & {"_time", "_raw"} if projection_command.casefold() == "fields" else set()
                fields = (fields.intersection(requested) if closed else requested) | retained_internal
                closed = True
        if re.match(r"rename\b", command, re.I):
            from intent_proof_transforms import identity_rename, rename_outputs
            from intent_scope import UnprovenScope
            try:
                expression = command.split(None, 1)[1]
                if identity_rename(expression):
                    continue
                if not closed:
                    from intent_proof_transforms import literal_rename_pairs
                    fields.update(source for source, _ in literal_rename_pairs(expression))
                fields, _ = rename_outputs(expression, fields, set())
            except (UnprovenScope, IndexError):
                return set()
        assignment = re.match(r"eval\s+("+token+r")\s*=", command, re.I)
        if assignment:
            fields.add(assignment.group(1))
    return fields


def _query_output_projection(query: str) -> tuple[str, ...] | None:
    """Return a bounded final positive table/fields projection, or unknown."""
    from query_templates import _split_pipeline
    order = None
    for stage in _split_pipeline(query):
        match = re.fullmatch(r"(?:table|fields)\s+(?:\+\s*)?([A-Za-z_][A-Za-z0-9_.:]*(?:[\s,]+[A-Za-z_][A-Za-z0-9_.:]*)*)", stage, re.I)
        if match:
            order = tuple(re.split(r"[\s,]+", match.group(1)))
        elif re.match(r"(?:stats|timechart|rename|eval|fields)\b", stage, re.I):
            order = None
    return order


def evaluate_candidate_requirements(
    raw_contract: Any,
    query_args: dict[str, Any] | None,
    *,
    analytical_plan: Any = None,
    field_strategy: dict[str, Any] | None = None,
    allow_unverified_semantic_aliases: bool = False,
) -> dict[str, Any]:
    """Evaluate immutable requirements and classify gaps separately from safety."""
    contract = parse_analyst_requirement_contract(raw_contract)
    if contract is None:
        from semantic_disposition import classify_semantic_disposition

        failures = ["ANALYST_REQUIREMENT_CONTRACT_INVALID"]
        disposition = classify_semantic_disposition(failures)
        return {
            "passed": False,
            "failures": failures,
            "hard_blocks": disposition["hard_blocks"],
            "recoverable_gaps": disposition["recoverable_gaps"],
            "clarification_reasons": disposition["clarification_reasons"],
            "semantic_disposition": disposition,
        }
    args = query_args if isinstance(query_args, dict) else {}
    runtime_proof_args = args
    from native_event_discovery import native_event_query_proof
    native_proof = native_event_query_proof(contract, args, field_strategy)
    if not native_proof:
        from evidence_source_plan import source_plan_proof
        native_proof = source_plan_proof(contract, args, field_strategy)
    if native_proof:
        from semantic_disposition import classify_semantic_disposition
        disposition = classify_semantic_disposition([], field_strategy=field_strategy)
        return {'version': contract.version, 'passed': True, 'failures': [],
            'hard_blocks': [], 'recoverable_gaps': [], 'clarification_reasons': [],
            'semantic_disposition': disposition, 'captured': compact_contract(contract),
            'satisfied': [{'kind': 'native_definition_query', 'proof': native_proof}],
            'unresolved': [], 'plan': None, 'dataset_scope_normalized': True}
    from lossless_numeric_cast_proof import proven_query
    projected = proven_query(contract, args, field_strategy)
    if projected is None:
        from event_count_proof import proven_query as proven_event_count_query
        projected = proven_event_count_query(contract, args, field_strategy)
    if projected is not None:
        args = {**args, "query": projected}
    query = str(args.get("query", "")).strip()
    flat_query, query_groups = _extract_compiled_or_groups(query)
    failures: list[str] = _unsupported_requirement_failures(contract)
    satisfied: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []

    if any(item.required and item.kind == 'result_shape' and item.value == 'records'
           for item in contract.required_literals):
        from query_templates import _split_pipeline
        if any(re.match(r'^(?:stats|tstats|chart|timechart|top|rare|mstats|geostats|contingency)\b', stage.strip(), re.I)
               for stage in _split_pipeline(query)):
            failures.append('REQUIRED_RESULT_SHAPE_MISMATCH:records')

    indexes = _query_values(query, "index")
    sourcetypes = _query_values(query, "sourcetype")
    if not query:
        explicit_index_arg = _clean_dataset_name(args.get("index", ""))
        explicit_sourcetype_arg = _clean_dataset_name(args.get("sourcetype", ""))
        if explicit_index_arg:
            indexes.add(explicit_index_arg.casefold())
        if explicit_sourcetype_arg:
            sourcetypes.add(explicit_sourcetype_arg.casefold())
    locked_indexes = {item.casefold() for item in contract.dataset_locks.indexes}
    locked_sourcetypes = {item.casefold() for item in contract.dataset_locks.sourcetypes}
    if locked_indexes and indexes != locked_indexes:
        failures.append("EXPLICIT_INDEX_LOCK_VIOLATED")
    if locked_sourcetypes and sourcetypes != locked_sourcetypes:
        failures.append("EXPLICIT_SOURCETYPE_LOCK_VIOLATED")
    unsupported_time = any(
        item.required and item.kind == "unsupported_time_expression"
        for item in contract.required_literals
    )
    if contract.time.source in {ANALYST_TEXT, "structured_api"} and not unsupported_time:
        from question_intelligence import spl_time_values_equivalent

        if not (
            spl_time_values_equivalent(args.get("earliest_time", ""), contract.time.earliest)
            and spl_time_values_equivalent(args.get("latest_time", ""), contract.time.latest)
        ):
            failures.append("REQUIRED_TIME_WINDOW_MISMATCH")

    for required in contract.predicates:
        if not required.required:
            continue
        if (required.semantic_role=='authentication_outcome' and isinstance(field_strategy,dict)
                and field_strategy.get('source_bindings') is not None):
            specs=_source_authentication_specs(contract,field_strategy,required)
            fields={item['predicates'][0]['field'] for item in specs}
            if not fields:
                code='SEMANTIC_ROLE_UNRESOLVED:authentication_outcome'
                failures.append(code)
                unresolved.append({'semantic_role':required.semantic_role,'code':code,
                                   'reason':'source_authentication_binding_unproven'})
            elif not source_authentication_query_proof(query,required,field_strategy,contract):
                code=f'REQUIRED_PREDICATE_MISSING:authentication_outcome:{required.value}'
                failures.append(code)
                unresolved.append({'semantic_role':required.semantic_role,'code':code,'bindings':sorted(fields)})
            else:
                satisfied.append({'kind':'predicate','semantic_role':required.semantic_role,'value':required.value,
                                  'binding_source':'source_scoped_live_authentication','bindings':sorted(fields)})
            continue
        deterministic_semantic_predicate = bool(
            _query_has_deterministic_semantic_predicate(
                flat_query,
                required,
            )
        )
        if required.semantic_role in {"http_method", "http_status", "src_ip", "dest_ip", "src_port", "dest_port", "user", "authentication_outcome", "process_name", "process_path"}:
            if allow_unverified_semantic_aliases and field_strategy is None:
                fields = set(_role_aliases(required.semantic_role))
                if required.semantic_role == "http_status":
                    fields.update(
                        {"status", "status_code", "sc_status", "response_status", "response_code"}
                    )
                    try:
                        from spl_query_schema import parse_analytical_plan

                        parsed = parse_analytical_plan(analytical_plan)
                    except Exception:
                        parsed = None
                    fields.update(
                        _normalization_role_outputs(
                            parsed,
                            required.semantic_role,
                            allow_unverified_semantic_aliases=True,
                        )
                    )
                binding_source = "static_unverified_semantic_alias"
            else:
                fields, binding_source = _semantic_role_bindings(
                    flat_query,
                    field_strategy,
                    analytical_plan,
                    required.semantic_role,
                )
        else:
            fields, binding_source = set(_role_aliases(required.semantic_role)), "semantic_role_alias"
        if not fields and deterministic_semantic_predicate:
            fields = {"native_semantic_event_predicate"}
            binding_source = "deterministic_semantic_event_predicate"
        if not fields:
            code = f"SEMANTIC_ROLE_UNRESOLVED:{required.semantic_role}"
            failures.append(code)
            unresolved.append({"semantic_role": required.semantic_role, "code": code, "reason": binding_source})
        else:
            projected_required = (
                _project_required_authentication_predicate(required, field_strategy)
                if required.semantic_role == "authentication_outcome"
                else None
            )
            predicate_present = deterministic_semantic_predicate or (
                _query_has_required_predicate(
                    flat_query,
                    {projected_required.semantic_role.casefold()},
                    projected_required,
                )
                if projected_required is not None
                else _query_has_required_predicate(flat_query, fields, required)
            )
        if fields and not predicate_present:
            code = f"REQUIRED_PREDICATE_MISSING:{required.semantic_role}:{required.value}"
            failures.append(code)
            unresolved.append({"semantic_role": required.semantic_role, "code": code, "bindings": sorted(fields)})
        elif fields:
            satisfied.append(
                {
                    "kind": "predicate",
                    "semantic_role": required.semantic_role,
                    "value": required.value,
                    "binding_source": binding_source,
                    "bindings": sorted(fields),
                }
            )

    unmatched_query_groups = list(query_groups)
    if isinstance(field_strategy,dict) and field_strategy.get('source_bindings') is not None:
        # Full source clauses may be emitted in a where OR-group. Only remove
        # groups that independently prove the entire source-specific semantic
        # union; all other group and added-scope checks remain in force.
        unmatched_query_groups=[members for members in unmatched_query_groups if not any(
            required.required and required.semantic_role=='authentication_outcome'
            and source_authentication_query_proof('search ('+' OR '.join(members)+')',required,field_strategy,contract)
            for required in contract.predicates)]
    for required_group in contract.predicate_groups:
        if not required_group.required:
            continue
        match_index = next(
            (
                index
                for index, members in enumerate(unmatched_query_groups)
                if _query_group_matches_required(
                    members,
                    required_group,
                    field_strategy=field_strategy,
                    analytical_plan=analytical_plan,
                    allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                )
            ),
            None,
        )
        if match_index is None:
            failures.append("REQUIRED_PREDICATE_GROUP_MISSING")
        else:
            unmatched_query_groups.pop(match_index)
            satisfied.append(
                {
                    "kind": "predicate_group",
                    "operator": required_group.operator,
                    "members": len(required_group.members),
                }
            )
    if unmatched_query_groups:
        failures.append("UNEXPECTED_PREDICATE_GROUP")

    from query_templates import _split_pipeline
    stages = _split_pipeline(query)
    for derivation in contract.derivations:
        proofs = [i for i, stage in enumerate(stages) if proves_derivation(stage, derivation, time_bounds=contract.time, preceding_stages=stages[:i])]
        aggregations = [i for i, stage in enumerate(stages) if re.match(r"(?:stats|timechart|chart)\b", stage, re.I)]
        aggregate_derivation = derivation.kind == "aggregate_sum_divide"
        placement_ok = bool(aggregations and len(proofs) == 1 and
                            (proofs[0] > max(aggregations) if aggregate_derivation else proofs[0] < min(aggregations)))
        if not query_epoch_bucket_proof(stages, derivation, time_bounds=contract.time) and not placement_ok:
            failures.append(f"REQUIRED_DERIVATION_MISSING:{derivation.output}:{derivation.kind}")
    query_l = query.casefold()
    field_lineage = pre_aggregate_lineage(query, contract.derivations, time_bounds=contract.time)
    for required in contract.measures:
        if not required.required:
            continue
        aggregate_segments = re.findall(
            r"\|\s*(?:stats|timechart)\b([^|]*)",
            query_l,
        )
        role_fields: set[str] = set()
        parsed_measure_plan = None
        if analytical_plan is not None:
            from spl_query_schema import parse_analytical_plan

            parsed_measure_plan = parse_analytical_plan(analytical_plan)
        if required.field:
            role_fields = ({required.field} if required.field_is_literal else {item.casefold() for item in _role_aliases(required.field)})
            if required.field_is_literal:
                role_fields = {name for name in {required.field, *field_lineage} if field_lineage.get(name, name) == required.field}
            from question_intelligence import is_known_semantic_role
            grounded_role = not required.field_is_literal and is_known_semantic_role(required.field)
            if grounded_role and not (allow_unverified_semantic_aliases and field_strategy is None):
                bound_fields, _ = _semantic_role_bindings(
                    query, field_strategy, analytical_plan, required.field
                )
                role_fields = bound_fields
                if not role_fields:
                    role_fields = _deterministic_semantic_fields(
                        query,
                        required.field,
                    )
            if analytical_plan is not None and not required.field_is_literal:
                try:
                    from spl_query_schema import parse_analytical_plan

                    parsed_plan = parse_analytical_plan(analytical_plan)
                except Exception:
                    parsed_plan = None
                if parsed_plan is not None:
                    role_fields.update(_normalization_role_outputs(parsed_plan, required.field))
            # Parse calls from the original text: lowercasing the whole SPL
            # turns literal Amount into amount and loses requested JSON aliases.
            # Command/function names are normalized by the call parser; field
            # operands retain their identity and use the shared match boundary.
            from spl_semantic_coverage import _spl_aggregate_calls
            present = any(
                function == required.function
                and _count_argument_requirement_matches(
                    argument, required, role_fields, contract,
                    plan=parsed_measure_plan, field_strategy=field_strategy, query=query,
                    allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                )
                for function, argument in _spl_aggregate_calls(query)
            )
        else:
            present = any(
                re.search(
                    rf"\b{re.escape(required.function)}(?:\s|\(|$)",
                    segment,
                )
                for segment in aggregate_segments
            )
        if not present:
            present = any(_requested_numeric_aggregate_matches(function, argument, required, contract)
                          for function, argument, _ in _query_aggregate_output_bindings(query))
        if required.function == "count" or (required.function == "dc" and required.field):
            from spl_semantic_coverage import _spl_aggregate_calls

            present = any(
                function == required.function
                and _count_argument_requirement_matches(
                    argument, required, role_fields, contract,
                    plan=parsed_measure_plan, field_strategy=field_strategy, query=query,
                    allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
                )
                for function, argument in _spl_aggregate_calls(query)
            )
            if required.function == "count" and not required.field:
                present = present or bool(re.search(r"^\s*\|\s*tstats\s+count\b", query, re.I))
        if not present:
            suffix = f":{required.field}" if required.field else ""
            failures.append(f"REQUIRED_MEASURE_MISSING:{required.function}{suffix}")
    evidence_backed_dimensions = {
        "http_method", "http_status", "src_ip", "dest_ip", "src_port", "dest_port", "user",
        "authentication_outcome", "process_name", "process_path",
    }
    # Field identifiers retain case even when a semantic role is normalized.
    raw_group_fields = set()
    for match in re.finditer(r"\|\s*(?:stats|timechart|tstats)\b[^|]*\bby\s+([^|]+)", query, re.I):
        import shlex
        try:
            raw_group_fields.update(shlex.split(match.group(1).replace(",", " ")))
        except ValueError:
            pass
    for item in contract.required_literals:
        if item.kind == "literal_dimension" and not any(field_lineage.get(field, field) == item.value for field in raw_group_fields):
            if item.value in raw_group_fields and any(d.output == item.value for d in contract.derivations):
                failures.append(f"INTENT_SCOPE_UNPROVEN:derived_dimension:{item.value}")
            else:
                failures.append(f"REQUIRED_DIMENSION_MISSING:{item.value}")
    resolved_dimension_fields: set[str] = set()
    parsed_dimension_plan = None
    if analytical_plan is not None:
        try:
            from spl_query_schema import parse_analytical_plan

            parsed_dimension_plan = parse_analytical_plan(analytical_plan)
        except Exception:
            parsed_dimension_plan = None
    from question_intelligence import canonical_semantic_role
    derived_names = {item.output.casefold() for item in contract.derivations}
    literal_dimensions = {(item.value.casefold() if item.value.casefold() in derived_names else canonical_semantic_role(item.value)): item.value for item in contract.required_literals if item.kind == "literal_dimension"}
    for dimension in contract.dimensions:
        if dimension in literal_dimensions:
            original_field = literal_dimensions[dimension]
            role_fields = {name.casefold() for name in {original_field, *field_lineage} if field_lineage.get(name, name) == original_field}
        elif dimension in evidence_backed_dimensions and field_strategy is not None:
            role_fields, binding_source = _semantic_role_bindings(
                query, field_strategy, analytical_plan, dimension
            )
            if not role_fields:
                role_fields = _deterministic_semantic_fields(query, dimension)
                if not role_fields:
                    failures.append(f"SEMANTIC_ROLE_UNRESOLVED:{dimension}")
                    continue
                binding_source = "deterministic_semantic_extraction"
        else:
            role_fields = set(_role_aliases(dimension))
        if parsed_dimension_plan is not None and dimension not in derived_names:
            role_fields.update(_normalization_role_outputs(parsed_dimension_plan, dimension))
        resolved_dimension_fields.update(item.casefold() for item in role_fields)
        aliases = "|".join(re.escape(item) for item in sorted(role_fields))
        if not (
            re.search(
                rf"\|\s*(?:stats|timechart|tstats)\b[^|]*\bby\b[^|]*\b(?:{aliases})\b",
                query_l,
            )
            or re.search(
                rf"\|\s*table\b[^|]*\b(?:{aliases})\b",
                query_l,
            )
        ):
            failures.append(f"REQUIRED_DIMENSION_MISSING:{dimension}")
    if contract.dimensions_exact:
        actual_groups: set[str] = set()
        for group_match in re.finditer(
            r"\|\s*(?:stats|timechart|tstats)\b[^|]*\bby\s+([^|]+)",
            query_l,
        ):
            actual_groups.update(
                token.strip().strip(",")
                for token in re.split(r"\s+", group_match.group(1).strip())
                if token.strip().strip(",")
                and not token.casefold().startswith("span=")
            )
        allowed_groups = {
            alias.casefold()
            for dimension in contract.dimensions
            for alias in _role_aliases(dimension)
        }
        allowed_groups.update(resolved_dimension_fields)
        allowed_groups.update(item.output.casefold() for item in contract.derivations if item.kind == "epoch_bucket")
        if (
            re.search(r"\|\s*append\s*\[", query_l)
            and re.search(r"\beval\s+platform\s*=", query_l)
        ):
            allowed_groups.update({"platform", "index", "host"})
        if contract.time.time_bin:
            allowed_groups.update({"_time", "bucket"})
            allowed_groups.update(
                str(item).casefold()
                for item in contract.required_outputs
                if str(item).casefold() in {"bucket", "_time"}
            )
            if parsed_dimension_plan is not None and parsed_dimension_plan.time_bin:
                allowed_groups.update(
                    str(parsed_dimension_plan.time_bin.get(key, "")).strip().casefold()
                    for key in ("field", "alias")
                    if str(parsed_dimension_plan.time_bin.get(key, "")).strip()
                )
        for actual_group in actual_groups:
            if actual_group.casefold() not in allowed_groups:
                failures.append(f"UNAUTHORIZED_DIMENSION:{actual_group}")
    if contract.ranking:
        requested_ranking = dict(contract.ranking)
        try:
            requested_limit = int(requested_ranking.get("limit"))
        except (TypeError, ValueError):
            requested_limit = 0
        if requested_limit and not _query_preserves_ranking_limit(
            query, args.get("row_limit"), requested_limit
        ):
            failures.append(f"REQUIRED_RANKING_LIMIT_MISSING:{requested_limit}")
    required_primary, required_ties = _required_ordering(contract)
    if contract.ranking:
        ordering = _query_ordering(query)
        requested_direction = str(dict(contract.ranking).get("direction", "desc"))
        if not ordering or ordering[0][1] != requested_direction:
            failures.append("REQUIRED_RANKING_DIRECTION_MISSING")
        # A bounded top-N aggregate request identifies the ranked measure.
        # Unbounded derived-ratio rankings are checked by their expression
        # coverage; an auxiliary count is not authority for the ratio metric.
        if ordering and required_primary is None and dict(contract.ranking).get("limit"):
            authorized_metrics = set()
            for function, argument, output in _query_aggregate_output_bindings(query):
                for required in contract.measures:
                    if required.function != function:
                        continue
                    fields = ({name for name in {required.field, *field_lineage} if field_lineage.get(name, name) == required.field}
                              if required.field_is_literal else {item.casefold() for item in _role_aliases(required.field)})
                    if function in {"count", "dc"}:
                        matches = _count_argument_requirement_matches(argument, required, fields, contract, field_strategy=field_strategy, query=query, allow_unverified_semantic_aliases=allow_unverified_semantic_aliases)
                    else:
                        from spl_field_expressions import literal_field_operand
                        source = literal_field_operand(argument, context="stats")
                        matches = not required.field or bool(source and (
                            source in fields if required.field_is_literal else source.casefold() in fields
                        )) or _requested_numeric_aggregate_matches(function, argument, required, contract)
                    if matches:
                        authorized_metrics.add(output.casefold())
            if ordering[0][0].casefold() not in authorized_metrics:
                failures.append("REQUIRED_RANKING_MEASURE_MISMATCH")
    visible_sort_fields = _literal_query_output_fields(query)
    if contract.ranking or required_primary is not None or required_ties:
        for field, _, _ in _query_sort_specs(query):
            if field not in visible_sort_fields:
                failures.append(f"REQUIRED_SORT_FIELD_MISSING:{field}")
    if (required_primary is not None or required_ties) and not _ordering_satisfies(contract, _query_ordering(query)):
        failures.append("REQUIRED_SORT_PRECEDENCE_MISSING")
    numeric_fields = {field.casefold() for field, _, mode in _query_sort_specs(query) if mode == "num"}
    from numeric_sort_proof import proven_numeric_fields, proven_lexical_fields
    numeric_fields.update(field.casefold() for field in proven_numeric_fields(contract, runtime_proof_args, field_strategy))
    sort_modes = {field: mode for field, _, mode in _query_sort_specs(query)}
    lexical_fields = proven_lexical_fields(contract, runtime_proof_args, field_strategy)
    for item in contract.required_literals:
        if item.kind == "required_lexical_sort":
            mode = sort_modes.get(item.value)
            if mode in {"num", "ip"}:
                failures.append(f"REQUIRED_SORT_PRECEDENCE_MISSING:lexical:{item.value}")
            elif mode != "str" and item.value not in lexical_fields:
                failures.append(f"INTENT_SCOPE_UNPROVEN:lexical_sort:{item.value}")
    for item in contract.required_literals:
        if item.kind == "required_numeric_sort" and item.value.casefold() not in numeric_fields:
            failures.append(f"REQUIRED_NUMERIC_SORT_MISSING:{item.value}")
    for required_threshold in _structured_post_aggregation_thresholds(contract):
        function = re.escape(str(required_threshold["measure_function"]).strip())
        operator = re.escape(str(required_threshold["operator"]).strip())
        operator_symbol = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}.get(
            str(required_threshold["operator"]).strip().casefold(),
            operator,
        )
        value = re.escape(str(required_threshold["value"]))
        allowed_names = {
            str(measure.name).strip()
            for measure in contract.measures
            if str(measure.function).strip().casefold()
            == str(required_threshold["measure_function"]).strip().casefold()
            and str(measure.name).strip()
        }
        parsed_plan = None
        if analytical_plan is not None:
            try:
                from spl_query_schema import parse_analytical_plan

                parsed_plan = parse_analytical_plan(analytical_plan)
            except Exception:
                parsed_plan = None
        if parsed_plan is not None:
            allowed_names.update({
            str(measure.get("name", "")).strip()
            for measure in parsed_plan.measures
            if str(measure.get("function", "")).strip().casefold()
            == str(required_threshold["measure_function"]).strip().casefold()
            and not isinstance(measure.get("condition"), dict)
            and str(measure.get("name", "")).strip()
            })
        threshold_present = any(
            re.search(
                rf"\|\s*stats\b[^|]*\b{function}\b[^|]*\bas\s+{re.escape(name.casefold())}\b[^|]*"
                rf"\|\s*where\s+\(?\s*{re.escape(name.casefold())}\s*{re.escape(operator_symbol)}\s*{value}\b",
                query_l,
            )
            for name in allowed_names
        )
        if not threshold_present:
            if analytical_plan is None:
                failures.append("REQUIRED_POST_AGGREGATION_THRESHOLD_PLAN_MISSING")
            else:
                failures.append(
                    "REQUIRED_POST_AGGREGATION_THRESHOLD_MISSING:"
                    f"{required_threshold['measure_function']}:"
                    f"{required_threshold['operator']}:"
                    f"{required_threshold['value']}"
                )
    for item in contract.required_literals:
        if item.required and item.kind == "required_output_alias" and item.value not in _literal_query_output_fields(query):
            failures.append("REQUIRED_OUTPUT_MISSING:" + item.value)
    exact_outputs = {item.value for item in contract.required_literals
                     if item.kind == "exact_output_field" and item.required}
    if exact_outputs and _literal_query_output_fields(query) != exact_outputs:
        failures.append("EXACT_OUTPUT_SCHEMA_MISMATCH")
    if contract.output_projection:
        actual_outputs = _literal_query_output_fields(query)
        if actual_outputs != set(contract.output_projection):
            failures.append("EXACT_OUTPUT_SCHEMA_MISMATCH")
        # A final table/fields declaration specifies column order. Aggregate
        # output declaration order alone is not a transport schema guarantee.
        declared_order = _query_output_projection(query)
        if declared_order is not None and declared_order != contract.output_projection:
            failures.append("EXACT_OUTPUT_SCHEMA_MISMATCH:order")
    for output in contract.required_outputs:
        if output not in OUTPUT_PROJECTION_SEMANTIC_ROLES:
            continue
        if output in literal_dimensions:
            original_field = literal_dimensions[output]
            role_fields = {name.casefold() for name in {original_field, *field_lineage} if field_lineage.get(name, name) == original_field}
        elif output in evidence_backed_dimensions and field_strategy is not None:
            role_fields, _binding_source = _semantic_role_bindings(
                query, field_strategy, analytical_plan, output
            )
            if not role_fields:
                role_fields = _deterministic_semantic_fields(query, output)
                if not role_fields:
                    failures.append(f"SEMANTIC_ROLE_UNRESOLVED:{output}")
                    continue
        else:
            role_fields = set(_role_aliases(output))
        if analytical_plan is not None:
            try:
                from spl_query_schema import parse_analytical_plan

                parsed_plan = parse_analytical_plan(analytical_plan)
            except Exception:
                parsed_plan = None
            if parsed_plan is not None:
                role_fields.update(_normalization_role_outputs(parsed_plan, output))
        aliases = "|".join(re.escape(item) for item in sorted(role_fields))
        output_present = bool(
            re.search(rf"\|\s*(?:fields|table)\s+[^|]*\b(?:{aliases})\b", query_l)
            or re.search(rf"\|\s*(?:stats|timechart)\b[^|]*\bby\b[^|]*\b(?:{aliases})\b", query_l)
        )
        if not output_present:
            failures.append(f"REQUIRED_OUTPUT_MISSING:{output}")
    if contract.time.time_bin:
        spans = {
            match.casefold()
            for match in re.findall(
                r"\|\s*bin\s+\S+\s+span\s*=\s*([0-9]+[smhdwmonqy]+)",
                query_l,
            )
        }
        spans.update(
            match.casefold()
            for match in re.findall(
                r"\|\s*timechart\b[^|]*\bspan\s*=\s*([0-9]+[smhdwmonqy]+)",
                query_l,
            )
        )
        required_span = contract.time.time_bin.casefold()
        if any(requested_time_bin_span(stage, required_span) for stage in stages):
            spans.add(required_span)
        if any(item.kind == "epoch_bucket" and (query_epoch_bucket_proof(stages, item, time_bounds=contract.time) or any(proves_derivation(stage, item, time_bounds=contract.time, preceding_stages=stages[:i]) for i, stage in enumerate(stages))) for item in contract.derivations):
            spans.add(required_span)
        if not spans:
            failures.append("INTENT_SCOPE_UNPROVEN:requested_epoch_bucket" if any(
                item.kind == "epoch_bucket" for item in contract.derivations) else "REQUIRED_TIME_BIN_MISSING")
        elif required_span not in spans:
            failures.append(f"REQUIRED_TIME_BIN_MISMATCH:{contract.time.time_bin}")

    plan_report = None
    if analytical_plan is not None:
        plan_report = validate_plan_requirements(
            contract,
            analytical_plan,
            allow_unverified_semantic_aliases=allow_unverified_semantic_aliases,
            field_strategy=field_strategy,
        )
        deterministic_semantic_requirements = {
            (
                str(required.semantic_role).casefold(),
                str(required.value).casefold(),
            )
            for required in contract.predicates
            if required.required
            and _query_has_deterministic_semantic_predicate(query, required)
        }
        deterministic_semantic_roles = {
            role
            for role in (*contract.dimensions, *contract.required_outputs)
            if _deterministic_semantic_fields(query, role)
        }
        if deterministic_semantic_requirements or deterministic_semantic_roles:
            deterministic_failures = {
                failure
                for role, value in deterministic_semantic_requirements
                for failure in (
                    f"SEMANTIC_ROLE_UNRESOLVED:{role}",
                    f"REQUIRED_PREDICATE_MISSING:{role}:{value}",
                )
            }
            deterministic_failures.update(
                failure
                for role in deterministic_semantic_roles
                for failure in (
                    f"SEMANTIC_ROLE_UNRESOLVED:{role}",
                    f"REQUIRED_DIMENSION_MISSING:{role}",
                    f"REQUIRED_OUTPUT_MISSING:{role}",
                )
            )
            plan_failures = [
                failure
                for failure in plan_report.get("failures", [])
                if str(failure).casefold()
                not in {item.casefold() for item in deterministic_failures}
            ]
            plan_report = {
                **plan_report,
                "passed": not plan_failures,
                "failures": plan_failures,
            }
        failures.extend(plan_report.get("failures", []))
    failures = list(dict.fromkeys(failures))
    from recovery_contract import public_projection_correction
    projection_correction = public_projection_correction(contract, query, failures)
    if projection_correction:
        failures = [f for f in failures if f != 'EXACT_OUTPUT_SCHEMA_MISMATCH']
    from semantic_disposition import classify_semantic_disposition

    disposition = classify_semantic_disposition(
        failures,
        field_strategy=field_strategy,
    )
    return {
        "version": contract.version,
        "passed": not failures,
        "failures": failures,
        "hard_blocks": disposition["hard_blocks"],
        "recoverable_gaps": disposition["recoverable_gaps"],
        "clarification_reasons": disposition["clarification_reasons"],
        "semantic_disposition": disposition,
        "captured": compact_contract(contract),
        "satisfied": satisfied,
        "unresolved": unresolved,
        "plan": plan_report,
        "dataset_scope_normalized": len(indexes) == len(set(indexes)) and len(sourcetypes) == len(set(sourcetypes)),
        "public_projection_correction": projection_correction,
    }
