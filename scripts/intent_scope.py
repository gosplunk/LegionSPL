"""Ingest-owned population authority and bounded, fail-closed SPL scope proofs.

Evidence that a field/dataset exists is deliberately not evidence that it covers
an analyst's population. Model and binder proposals cannot mint authority here.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import re
from typing import Any


@dataclass(frozen=True)
class ScopePredicate:
    field: str
    operator: str
    value: str
    authority: str = "USER_EXPLICIT"


@dataclass(frozen=True)
class PopulationAuthority:
    version: str = "1.0"
    question_sha256: str = ""
    predicates: tuple[ScopePredicate, ...] = ()
    policy: str = "closed_population"
    scalar_population_complete: bool = False
    native_event_population_complete: bool = False
    unresolved_population_terms: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, value):
        if not isinstance(value, dict):
            return cls()
        return cls(question_sha256=str(value.get("question_sha256", "")),
                   scalar_population_complete=value.get('scalar_population_complete') is True,
                   native_event_population_complete=value.get('native_event_population_complete') is True,
                   unresolved_population_terms=tuple(str(v) for v in value.get('unresolved_population_terms', [])),
                   predicates=tuple(ScopePredicate(**{k: str(p.get(k, "")) for k in
                       ("field", "operator", "value", "authority")})
                       for p in value.get("predicates", []) if isinstance(p, dict)))


# Only literal field comparisons are extracted here. Analytical semantic roles
# and time remain owned by the existing requirement contract.
_LITERAL = re.compile(r'''\b([A-Za-z_][\w.:-]*)\s*(<=|>=|!=|=|<|>)\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([^\s,;()]+))''')
_OPS = {"eq": "=", "ne": "!=", "neq": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}


# Explicit field syntax is distinct from semantic roles and output aliases.
_FIELD = r"[A-Za-z_][A-Za-z0-9_:-]*(?:\.[A-Za-z0-9_:-]+)*"
_NATURAL_COMPARISON = re.compile(
    rf"\b({_FIELD})\s+(is\s+not|is|equal\s+to|equals?)\s+(?:\"([^\"]*)\"|'([^']*)'|([A-Za-z0-9_][\w.:-]*))", re.I)
_PRESENCE = re.compile(
    rf"\b({_FIELD})\s+(?:is|to\s+be)\s+(present(?:\s+and\s+non[- ]?empty)?|non[- ]?empty)\b|"
    rf"\b(present\s+nonempty|present|nonempty)\s+({_FIELD})\b", re.I)
_EVENT_IDENTIFIER = re.compile(r"\b(EventCode|EventID)\s+(\d+)\b", re.I)

# Numeric field ranges are one conjunction, not two equality alternatives.
# Require an analytical selection verb and a single literal field operand;
# temporal date phrases and conceptual multiword roles are not captured.
_NUMERIC = r"[+-]?\d+(?:\.\d+)?"
_NUMERIC_RANGE = re.compile(
    rf"\b(?:keep|retain|where|whose)\s+({_FIELD})\s+from\s+"
    rf"({_NUMERIC})(?!\d|\.\d|-)(?:\s+(inclusive|exclusive))?\s+(through|to)\s+"
    rf"({_NUMERIC})(?!\d|\.\d|-)(?:\s+(inclusive|exclusive))?", re.I)

def numeric_population_ranges(question):
    from decimal import Decimal
    for match in _NUMERIC_RANGE.finditer(question):
        field, lower, lower_kind, connector, upper, upper_kind = match.groups()
        invalid = (Decimal(lower) > Decimal(upper) or
                   connector.casefold() == 'to' and not upper_kind or
                   re.search(r"\b(?:not|never)\s*$", question[:match.start()], re.I) or
                   re.match(r"\s+or\b", question[match.end():], re.I))
        if invalid:
            rows = (ScopePredicate(field, 'UNPROVEN_NUMERIC_RANGE', match.group(0)),)
        else:
            rows = (ScopePredicate(field, '>' if lower_kind and lower_kind.casefold() == 'exclusive' else '>=', lower),
                    ScopePredicate(field, '<' if upper_kind and upper_kind.casefold() == 'exclusive' else '<=', upper))
        yield match.span(), rows



def _inventory_metadata_comparison_span(question, match):
    """Recognize reported resource availability, not an event-field condition.

    The reporting clause is required: an explicit ``dataset=unavailable`` or
    ``events whose dataset is unavailable`` remains ordinary event authority.
    The original question retains the inventory assertion; this projection only
    prevents it from becoming a fabricated event field.
    """
    field, _operator, double, single, bare = match.groups()
    value = next(value for value in (double, single, bare) if value is not None).rstrip(".?!")
    if field.casefold() not in {"dataset", "index", "sourcetype"} or value.casefold() not in {
        "available", "unavailable", "unknown", "accessible", "inaccessible",
    }:
        return None
    boundaries = list(re.finditer(r"[.!?;]\s+|\n", question[:match.start()]))
    start = boundaries[-1].end() if boundaries else 0
    prefix = question[start:match.start()]
    if re.fullmatch(
        r"\s*(?:the\s+)?(?:(?:verified|current|cached|available)\s+)*"
        r"(?:inventory|environment\s+profile|schema)\s+"
        r"(?:says|reports|shows|confirms|indicates)\s+"
        r"(?:(?:this|the|requested|selected)\s+)*", prefix, re.I,
    ):
        return start, match.end()
    return None


def mask_inventory_metadata(question: str) -> str:
    """Preserve offsets while excluding resource-report prose from dataset locks."""
    masked = list(question)
    for match in _NATURAL_COMPARISON.finditer(question):
        span = _inventory_metadata_comparison_span(question, match)
        if span is not None:
            start, end = span
            masked[start:end] = " " * (end - start)
    return "".join(masked)


def explicit_population_predicates(question):
    """Capture bounded literal/presence syntax with analyst-owned field identity."""
    rows = []
    reserved = {"present", "nonempty", "missing", "absent", "null", "not"}
    presence_prose = reserved | {"during", "in", "on", "for", "within", "over", "and", "or", "both", "all", "the", "with", "at", "is", "are", "was", "were", "to", "be", "where", "when", "before", "after", "until", "from"}
    spans = []
    for span, predicates in numeric_population_ranges(question):
        rows.extend(predicates)
        spans.append(span)
    for match in _PRESENCE.finditer(question):
        field = match.group(1) or match.group(4)
        description = match.group(2) or match.group(3)
        if field.casefold() in presence_prose:
            continue
        if re.search(r"\b(?:not|never)\s+require\s*$", question[:match.start()], re.I):
            rows.append(ScopePredicate(field, "UNPROVEN_PRESENCE", description))
            continue
        if "present" in description.casefold():
            rows.append(ScopePredicate(field, "=", "*"))
        if "nonempty" in re.sub(r"[- ]", "", description.casefold()):
            rows.extend((ScopePredicate(field, "=", "*"), ScopePredicate(field, "!=", "")))
        spans.append(match.span())
    for match in re.finditer(rf"\bwith\s+({_FIELD})\s+(present(?:\s+and\s+non[- ]?empty)?|non[- ]?empty)\b", question, re.I):
        field, description = match.groups()
        if field.casefold() in presence_prose:
            continue
        if re.search(r"\b(?:not|never)\s*$", question[:match.start()], re.I):
            rows.append(ScopePredicate(field, "UNPROVEN_PRESENCE", description))
            continue
        rows.append(ScopePredicate(field, "=", "*"))
        if "nonempty" in re.sub(r"[- ]", "", description.casefold()):
            rows.append(ScopePredicate(field, "!=", ""))
        spans.append(match.span())
    # An explicit coordinated field list shares its presence qualifier. Stop
    # at the end of the identifier list rather than absorbing following prose.
    for match in re.finditer(rf"\b(present(?:\s+and\s+non[- ]?empty)?|non[- ]?empty)\s+({_FIELD}(?:\s*,\s*(?:and\s+)?{_FIELD}|\s+and\s+{_FIELD})*)", question, re.I):
        description, field_list = match.groups()
        fields = re.split(r"\s*,\s*(?:and\s+)?|\s+and\s+", field_list)
        negated = re.search(r"\b(?:not|never)(?:\s+require)?\s*$", question[:match.start()], re.I)
        for field in fields:
            if field.casefold() in presence_prose | {"a", "an"}:
                continue
            if negated:
                rows.append(ScopePredicate(field, "UNPROVEN_PRESENCE", description))
            else:
                rows.append(ScopePredicate(field, "=", "*"))
                if "nonempty" in re.sub(r"[- ]", "", description.casefold()):
                    rows.append(ScopePredicate(field, "!=", ""))
        spans.append(match.span())
    for match in re.finditer(rf"\b({_FIELD})\s+present\b", question, re.I):
        field = match.group(1)
        if re.search(r"\b(?:not|never)(?:\s+require)?\s*$", question[:match.start()], re.I):
            rows.append(ScopePredicate(field, "UNPROVEN_PRESENCE", "present"))
        elif field.casefold() not in presence_prose:
            rows.append(ScopePredicate(field, "=", "*"))
        spans.append(match.span())
    for match in re.finditer(rf"\b({_FIELD})\s+has\s+(?:the\s+)?(?:exact\s+)?value\s+(?:\"([^\"]*)\"|'([^']*)'|([A-Za-z0-9_][\w.:-]*))", question, re.I):
        field, double, single, bare = match.groups()
        value = next(v for v in (double, single, bare) if v is not None)
        if bare is not None:
            value = value.rstrip(".?!")
        negated = re.search(r"\b(?:not|never)\s*$", question[:match.start()], re.I)
        rows.append(ScopePredicate(field, "UNPROVEN_MEMBERSHIP" if negated else "=", value))
        spans.append(match.span())
    for match in re.finditer(rf"\b({_FIELD})\s+values?\s+that\s+are\s+numeric\b", question, re.I):
        negated = re.search(r"\b(?:not|never)(?:\s+require)?\s*$", question[:match.start()], re.I)
        rows.append(ScopePredicate(match.group(1), "UNPROVEN_NUMERIC" if negated else "isnum", "true"))
        spans.append(match.span())
    from report_language import membership
    for span, field, values in membership(question):
        rows.extend(ScopePredicate(field, "=", value) for value in values)
        spans.append(span)
    presence_spans = tuple(spans)
    for match in _NATURAL_COMPARISON.finditer(question):
        if any(start <= match.start() < end for start, end in presence_spans):
            continue
        metadata_span = _inventory_metadata_comparison_span(question, match)
        if metadata_span is not None:
            spans.append(metadata_span)
            continue
        field, operator, double, single, bare = match.groups()
        value = next(v for v in (double, single, bare) if v is not None)
        if bare is not None:
            value = value.rstrip(".?!")
        if operator.casefold().startswith("equal ") and bare and re.search(
                rf"\b(?:as|called|named|same\s+{_FIELD})\s+{re.escape(value)}\b", question[:match.start()], re.I):
            # A previously declared derived field is not a literal value.
            continue
        # Prose grammatical subjects are not field identifiers. Dataset names
        # and presence have their own authoritative captures.
        if match.start() == 0 and field.casefold() in {"what", "which", "who"} and operator.casefold() == "is":
            continue
        if field.casefold() in {"field", "fields", "this", "that", "there", "it"} or (bare is not None and value.casefold() in reserved):
            continue
        exclusion = re.search(r"\b(?:exclude|omit)\s+(?:events|records)\s+(?:whose|where)\s*$", question[:match.start()], re.I)
        if exclusion:
            # Preserve exclusion itself, including multivalue semantics.
            # Presence does not authorize lowering NOT equality to inequality.
            positive_exclusion = not re.search(r"\b(?:not|never)\s*$", question[:exclusion.start()], re.I)
            op = "not_eq" if positive_exclusion and operator.casefold() in {"is", "equal", "equals"} else "UNPROVEN_EXCLUSION"
        else:
            op = "!=" if "not" in operator.casefold() else "="
        if op != "=" and re.match(r"\s+or\s+", question[match.end():], re.I):
            op = "UNPROVEN_ALTERNATIVES"
        rows.append(ScopePredicate(field, op, value))
        spans.append(match.span())
        # A same-field explicit alternative list is a set, not a second filter.
        end = match.end()
        while bare is not None and op == "=":
            continuation = re.match(r"\s+or\s+(\d+)\b", question[end:], re.I)
            if not continuation:
                break
            rows.append(ScopePredicate(field, "=", continuation.group(1)))
            end += continuation.end()
        spans.append((match.start(), end))
    # An imperative scalar list is one same-field alternative set. Restrict
    # values to quoted literals/numbers so prose concepts never become data.
    scalar = r'(?:"[^"\\]*"|\'[^\'\\]*\'|[+-]?\d+(?:\.\d+)?)'
    for match in re.finditer(rf"\bkeep\s+({_FIELD})\s+({scalar}(?:\s+or\s+{scalar})*)", question, re.I):
        if re.search(r"\b(?:not|never)\s*$", question[:match.start()], re.I):
            rows.append(ScopePredicate(match.group(1), "UNPROVEN_EXCLUSION", match.group(2)))
            continue
        tail = question[match.end():]
        if re.match(r"\s+(?:or|and)\s+(?:" + scalar + r"|" + _FIELD + r"\s*(?:=|is\b))", tail, re.I):
            rows.append(ScopePredicate(match.group(1), "UNPROVEN_ALTERNATIVES", match.group(2)))
            continue
        for value in re.findall(scalar, match.group(2)):
            rows.append(ScopePredicate(match.group(1), "=", value[1:-1] if value[0] in {'"', "'"} else value))
        spans.append(match.span())
    for match in _EVENT_IDENTIFIER.finditer(question):
        rows.append(ScopePredicate(match.group(1), "=", match.group(2)))
        spans.append(match.span())
    return tuple(dict.fromkeys(rows)), spans


def index_activity_ranking(question: str):
    """Return the requested rank, {} for enumeration, or None for other populations."""
    if not re.search(r"\b(?:indexes|indices)\b", question, re.I):
        return None
    from question_intelligence import _parse_cardinal_words, remove_outer_time_phrases

    # The time resolver owns the period. Any remaining population qualifier
    # must still be accounted for before authorizing non-internal index scope.
    objective = remove_outer_time_phrases(question).strip(" ,.!?")
    indexes = r"(?:splunk\s+)?(?:indexes|indices)"
    if re.fullmatch(r"(?:which|what)\s+" + indexes + r"\s+(?:(?:have|had|contain|contained|received)"
                    r"\s+(?:data|events)|(?:are|were)\s+active)", objective, re.I):
        return {}
    match = re.fullmatch(r"(?:show|list|rank|return|which are|what are)\s+(?:the\s+)?"
                         r"(?:top\s+(?P<top>[\w-]+)|(?P<busiest>[\w-]+)\s+busiest)\s+"
                         + indexes + r"(?:\s+by\s+(?:event count|number of events))?", objective, re.I)
    if match:
        cardinal = match["top"] or match["busiest"]
        limit = int(cardinal) if re.fullmatch(r"[0-9]{1,3}", cardinal) else _parse_cardinal_words(cardinal)
        if limit and 1 <= limit <= 200:
            return {"limit": limit, "direction": "desc"}
    return None


def is_index_activity_inventory_question(question: str) -> bool:
    return index_activity_ranking(question) == {}


def raw_record_request(question: str):
    """Capture a bounded quoted event-search request, not a semantic field alias."""
    match = re.match(r'^\s*(?:please\s+)?(?:show|return|find|list)\s+'
        r'(?:(?:the\s+)?first\s+(-?\d+)\s+)?(?:records|events)\s+'
        r'(?:containing|that\s+contain)\s+"((?:\\.|[^"\\])*)"(.*)$',
        str(question).rstrip().rstrip('.?!'), re.I | re.S)
    if not match:return None
    limit, literal, suffix = match.groups()
    limit_value = int(limit) if limit is not None and len(limit) <= 3 else 0
    suffix = re.sub(r'\s+and\s+(?:explain|interpret|assess)\s+(?:its|their|the)\s+'
                    r'(?:security|operational)\s+(?:significance|implications|meaning)'
                    r'(?=\s*$|\s+(?:where|in)\s+[A-Za-z_][\w.:-]*\s*=)', '', suffix, flags=re.I)
    suffix = _LITERAL.sub(' ', suffix)
    suffix = re.sub(r'\b(?:last|past|previous)\s+(?:(?:\d+|one|a|an)\s+)?(?:minutes?|hours?|days?|weeks?)\b', ' ', suffix, flags=re.I)
    suffix = re.sub(r'\b(?:in|from|with|where|the|over|during|for|and)\b', ' ', suffix, flags=re.I)
    supported = (bool(literal) and not any(c in literal for c in '*?')
                 and not any(ord(c) < 32 for c in literal)
                 and not suffix.strip(' ,') and (limit is None or 0 < limit_value <= 200))
    return {'literal': literal, 'limit': limit_value if limit is not None else None, 'supported': supported,
            'literal_span': match.span(2)}


def build_population_authority(question: str, indexes=(), sourcetypes=(), *, clarification_context=None) -> PopulationAuthority:
    raw_request = raw_record_request(question)
    predicate_question = question
    if raw_request:
        start, end = raw_request['literal_span']
        predicate_question = question[:start] + ' ' * (end - start) + question[end:]
    from request_output_contract import requested_rex
    rex = requested_rex(predicate_question)
    if rex:
        predicate_question = rex.prose(predicate_question)
    predicates = [ScopePredicate(field, "=", str(value))
                  for field, values in (("index", indexes), ("sourcetype", sourcetypes))
                  for value in values]
    for match in _LITERAL.finditer(predicate_question):
        field, op, quoted, single, bare = match.groups()
        # Dispatch bounds are validated by the time contract. They need not be
        # repeated in SPL. An apparent selector inside a quoted value is data.
        if op == "=" and field.casefold() in {"earliest", "latest", "earliest_time", "latest_time"}:
            continue
        value = next(v for v in (quoted, single, bare) if v is not None)
        if bare is not None:
            value = value.rstrip(".?!")
        predicates.append(ScopePredicate(field, op, value))
    if rex and rex.excludes_unmatched_values(predicate_question):
        predicates.append(ScopePredicate(rex.output_field, "=", "*", "USER_EXPLICIT_EXTRACTED_PRESENCE"))
    explicit_rows, explicit_spans = explicit_population_predicates(predicate_question)
    predicates.extend(explicit_rows)
    if raw_request and raw_request['supported']:
        predicates.append(ScopePredicate('_raw', 'search_term', raw_request['literal'], 'USER_EXPLICIT_RAW_SEARCH'))
    # Product vocabulary maps named populations, never a retrieved favorite
    # sourcetype. Both mappings cover their entire named index.
    if not indexes:
        for phrase, index in (("splunk internal", "_internal"), ("splunk audit", "_audit")):
            if re.search(r"\b" + phrase + r"\b", question, re.I):
                predicates.append(ScopePredicate("index", "=", index, "REQUIREMENT_DERIVED"))
        if (
            re.search(r"\b(?:all\s+)?non[- ]internal\s+index(?:es)?\b", question, re.I)
            or index_activity_ranking(question) is not None
        ):
            # The compiler's wildcard branch is the established representation
            # for the complete non-internal population (index=* NOT index=_*).
            predicates.append(ScopePredicate("index", "=", "*", "REQUIREMENT_DERIVED"))
    scalar_prefix = re.match(r'\s*(?:count|how many|number of)\s+(?:all\s+)?(?:(?:splunk\s+)?(?:internal|non[- ]internal)(?:\s+index(?:es)?)?\s+)?events\b', question, re.I)
    field_prefix = re.match(r'\s*(?:count|how many|number of)\s+(?:(?:non-null|nonnull)\s+)?(?:values of\s+[A-Za-z_][\w.:-]*|[A-Za-z_][\w.:-]*\s+values)\b', question, re.I)
    distinct_prefix = re.match(r'\s*(?:count|how many|number of)\s+(?:distinct|unique)\s+[A-Za-z_][\w.:-]*\b', question, re.I)
    qualifiers = re.match(r'\s*(?:count|how many|number of)\s+(?:all\s+)?(.*?)\s+events\b', question, re.I)
    unresolved = ()
    if qualifiers and not scalar_prefix:
        unresolved = (qualifiers.group(1),)
    if unresolved and qualifiers:
        # A syntactically explicit field condition is already captured source
        # authority, not an unknown activity concept merely because it precedes
        # the noun "events". Only complete supported literal coverage resolves
        # this qualifier; preserve unknown words, negation and Boolean ambiguity.
        qualifier = qualifiers.group(1).strip()
        captured = {(p.field, p.operator, p.value) for p in predicates}
        resolved_literal = False
        from selection_ast import parse_selection, SelectionSyntaxError
        try:
            branches = parse_selection(qualifier).branches()
            resolved_literal = len(branches) == 1 and bool(branches[0]) and set(branches[0]) <= captured
        except SelectionSyntaxError:
            pass
        natural, spans = explicit_population_predicates(qualifier)
        if len(natural) == 1 and (natural[0].field, natural[0].operator, natural[0].value) in captured:
            masked_qualifier = list(qualifier)
            for start, end in spans:
                masked_qualifier[start:end] = " " * (end-start)
            resolved_literal = resolved_literal or not "".join(masked_qualifier).strip()
        if resolved_literal:
            unresolved = ()
    prefix = scalar_prefix or field_prefix or distinct_prefix
    complete = bool(prefix)
    if prefix:
        masked = list(question)
        for start, end in explicit_spans:
            masked[start:end] = " " * (end-start)
        remainder = "".join(masked)[prefix.end():]
        remainder = re.sub(r'\b(?:all\s+)?non[- ]internal\s+index(?:es)?\b', ' ', remainder, flags=re.I)
        remainder = re.sub(r'''\b(?:index|sourcetype)\s*=?\s*(?:"[^"\\]*"|'[^'\\]*'|[A-Za-z0-9_.:*-]+)''', ' ', remainder, flags=re.I)
        remainder = re.sub(r'\b_[A-Za-z0-9_.:-]+(?:\s+index)?\b', ' ', remainder, flags=re.I)
        remainder = _LITERAL.sub(' ', remainder)
        remainder = re.sub(r'\b(?:last|past|previous)\s+(?:(?:\d+|a|an|one)\s+)?(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\b', ' ', remainder, flags=re.I)
        # The time parser's diagnostic source_span may cover the whole
        # sentence. Mask only its independently accepted datetime clause,
        # preserving any other population qualifier before or after it.
        from question_intelligence import (_match_utc_datetime_range,
            _DATETIME_RANGE_INTENT_RE, _DATETIME_ONE_SIDED_INTENT_RE)
        temporal_remainder = re.sub(r'\b(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+UTC\b',
            lambda m: m[1] + 'T' + m[2] + 'Z', remainder, flags=re.I).casefold()
        datetime_range, datetime_error = _match_utc_datetime_range(temporal_remainder)
        if datetime_range is not None and not datetime_error:
            remainder = _DATETIME_ONE_SIDED_INTENT_RE.sub(' ',
                _DATETIME_RANGE_INTENT_RE.sub(' ', temporal_remainder))
        remainder = re.sub(r'\b(?:today|yesterday|all time)\b', ' ', remainder, flags=re.I)
        remainder = re.sub(r'\b(?:and\s+)?return\s+(?:a\s+)?single\s+(?:number|value)\b', ' ', remainder, flags=re.I)
        remainder = re.sub(r'\b(?:appear|appears|occur|occurs|are|is|in|from|with|the|where|and|or|over|during|for)\b', ' ', remainder, flags=re.I)
        complete = not remainder.strip(' \t\r\n.,!?()')
        if not complete and not re.search(r'\b(?:by|per|time)\b', remainder, re.I):
            unresolved = (*unresolved, remainder.strip())
    # When the analyst names both sides of a concrete Splunk dataset, a known
    # activity noun describes that chosen subset; it is not a claim that the
    # subset completely covers the activity across the environment.  Keep
    # unknown qualifiers fail-closed because they may require an unextracted
    # predicate.
    explicit_subset_qualifier = (
        qualifiers.group(1).strip().casefold() if qualifiers else ""
    )
    if indexes and sourcetypes and explicit_subset_qualifier in {
        "authentication", "http", "web", "process execution"
    }:
        complete = True
        unresolved = ()
    from population_boolean_context import original_population_boolean_clauses
    _, boolean_unresolved = original_population_boolean_clauses(predicate_question)
    # Existing typed predicate groups own cross-role Boolean proof. Only the
    # demonstrated unrepresentable same-field conjunction (or bounded capture
    # exhaustion) adds a new population stop; never flatten it into OR.
    boolean_stops = [reason for reason in boolean_unresolved
                     if reason.startswith('original_same_field_conjunction_unproven:')
                     or reason == 'original_boolean_context_budget']
    unresolved = (*unresolved, *boolean_stops,
                  *(f"{p.field}:{p.operator}" for p in predicates if p.operator.startswith("UNPROVEN_")))
    if raw_request and not raw_request['supported']:
        unresolved = (*unresolved, 'raw_search_population_qualifier')
    from semantic_coverage_concepts import http_request_intent, http_request
    http_diagnostics = {}
    if http_request_intent(question):
        http = http_request(question, diagnostics=http_diagnostics, clarification_context=clarification_context)
        if http is None:
            unresolved = (*unresolved, 'http_request_unconsumed',
                          'unconsumed_request:' + http_diagnostics.get('unconsumed_request', question))
        elif qualifiers and not scalar_prefix:
            # The shared whole-request parser resolved this precise semantic
            # qualifier; unrelated Boolean/literal stops remain authoritative.
            unresolved = tuple(term for term in unresolved if term != qualifiers.group(1))
    from native_event_discovery import native_process_population_complete
    native_complete=native_process_population_complete(question, indexes=indexes, sourcetypes=sourcetypes)
    return PopulationAuthority(question_sha256=hashlib.sha256(question.encode()).hexdigest(),
                               predicates=tuple(dict.fromkeys(predicates)),
                               scalar_population_complete=complete,
                               native_event_population_complete=native_complete,
                               unresolved_population_terms=unresolved)


from selection_ast import SelectionSyntaxError as UnprovenScope


def _tokens(expression, *, preserve_quote_kind=False):
    from selection_ast import tokens
    return [(token.value, token.quote if preserve_quote_kind else bool(token.quote))
            for token in tokens(expression)]


def selection_atoms(expression, *, where=False, branches=False, authorized_negations=frozenset()):
    """Compatibility projection of the shared, exact-field Boolean AST.

    Existing role matching uses casefolded atoms; the AST retains source case
    and quote kinds for evidence binding. NOT remains unproven by default.
    """
    from selection_ast import parse_selection
    result = parse_selection(expression, where=where).branches(casefold_fields=True, authorized_negations=authorized_negations)
    return result if branches else list(dict.fromkeys(atom for branch in result for atom in branch))


def _authorities(contract, query, field_strategy):
    scope = contract.population_authority
    rows = list(scope.predicates)
    from analyst_requirements import _semantic_role_bindings, _project_required_authentication_predicate
    for predicate in (*contract.predicates, *(p for g in contract.predicate_groups for p in g.members)):
        if (predicate.semantic_role=='authentication_outcome' and field_strategy.get('source_bindings') is not None
                or predicate.semantic_role=='http_status' and field_strategy.get('http_source_bindings') is not None):
            continue  # Source-specific outcome authority is applied per branch.
        # A field strategy must establish an alias; merely appearing in a plan
        # cannot upgrade a selected field to semantic authority.
        fields, _ = _semantic_role_bindings(query, field_strategy, None, predicate.semantic_role)
        fields.add(predicate.semantic_role.casefold())
        projected = (_project_required_authentication_predicate(predicate, field_strategy)
                     if predicate.semantic_role == 'authentication_outcome' else None)
        if projected is not None:
            projected_values = projected.value if isinstance(projected.value, (tuple, list)) else [projected.value]
            projected_op = '=' if projected.operator == 'in' else _OPS.get(projected.operator, projected.operator)
            rows.extend(ScopePredicate(projected.semantic_role, projected_op, str(value), 'SEMANTIC_FIELD_BINDING') for value in projected_values)
        op = _OPS.get(predicate.operator, predicate.operator)
        values = predicate.value if isinstance(predicate.value, (tuple, list)) else [predicate.value]
        if predicate.operator == "in":
            op = "="
        if predicate.operator == "cidr":
            op = "="
        for field in fields:
            for value in values:
                rows.append(ScopePredicate(field, op, str(value), "REQUIREMENT_DERIVED"))
    rows += [ScopePredicate("earliest", "=", contract.time.earliest, "REQUIREMENT_DERIVED"),
             ScopePredicate("latest", "=", contract.time.latest, "REQUIREMENT_DERIVED")]
    return rows


def evaluate_intent_scope(raw_contract, query_args, *, analytical_plan=None, field_strategy=None):
    """Prove supported selections against authority, never against model intent.

    Unsupported population-changing SPL is blocked with explicit proof gaps.
    Existing validators still prove required predicates, measures and grouping.
    """
    from analyst_requirements import parse_analyst_requirement_contract
    from spl_semantic_coverage import _predicate_stages, _spl_dimensions
    contract = parse_analyst_requirement_contract(raw_contract)
    if contract is None or not contract.population_authority.question_sha256:
        return {"passed": False, "failures": ["INTENT_SCOPE_AUTHORITY_MISSING"], "restrictions": []}
    from previous_event_proof import previous_event_proof
    history = previous_event_proof(contract, query_args or {})
    if history:
        return {'version': '1.0', 'passed': True, 'failures': [], 'selection_proof_complete': True,
                'restrictions': [], 'transformations': [history],
                'authority_sha256': contract.population_authority.question_sha256}
    from native_event_discovery import native_event_query_proof
    native_proof = native_event_query_proof(contract, query_args or {}, field_strategy)
    if not native_proof:
        from evidence_source_plan import source_plan_proof
        native_proof = source_plan_proof(contract, query_args or {}, field_strategy)
    if native_proof:
        return {'version': '1.0', 'passed': True, 'failures': [], 'selection_proof_complete': True,
            'restrictions': [], 'transformations': [{'kind': 'native_definition_query',
                'effect': 'exact_source_event_entity_and_record_limit_proven'}],
            'coverage_authority': native_proof, 'authority_sha256': contract.population_authority.question_sha256}
    coverage_resolution = None
    if contract.coverage_request:
        from coverage_runtime import resolve_coverage
        coverage_resolution = resolve_coverage(contract, field_strategy=field_strategy, query_args=query_args)
        if not coverage_resolution['proof']['authorized']:
            return {'passed':False,'failures':['COVERAGE_AUTHORITY_REQUIRED'],
                    'restrictions':[], 'coverage_authority':coverage_resolution['proof']}
        contract = coverage_resolution['effective_contract']
    args = query_args if isinstance(query_args, dict) else {}
    query = str(args.get("query", ""))
    from lossless_numeric_cast_proof import proven_query
    projected = proven_query(contract, args, field_strategy)
    if projected is None:
        from event_count_proof import proven_query as proven_event_count_query
        projected = proven_event_count_query(contract, args, field_strategy)
    if projected is not None:
        query = projected  # Evidence-backed proof view; never executable SPL.
    from conditional_negation_proof import proven_negation_query
    conditional_proof = proven_negation_query(contract, args, field_strategy)
    if conditional_proof:
        query = conditional_proof[0]  # Proof projection only; executable args stay intact.
        from conditional_negation_proof import projected_exclusion_contract
        contract = projected_exclusion_contract(contract)
    from intent_proof_transforms import lower_indexed_tstats, lower_non_internal_search
    # Grouping by index does not authorize excluding internal indexes.
    # Only the original request's derived non-internal population may do so.
    non_internal_authorized = any(
        predicate.field == "index"
        and predicate.value == "*"
        and predicate.authority == "REQUIREMENT_DERIVED"
        for predicate in contract.population_authority.predicates
    )
    unauthorized_non_internal_exclusion = bool(
        not non_internal_authorized
        and re.search(
            r"(?:\btstats\b[^|]*\bwhere\b|\bsearch\b)[^|]*\bindex\s*=\s*\*\s+NOT\s+index\s*=\s*_\*",
            query,
            re.IGNORECASE,
        )
    )
    query, transformations = lower_indexed_tstats(
        query,
        allow_non_internal=non_internal_authorized,
    )
    query, search_transformations = lower_non_internal_search(
        query,
        allow_non_internal=non_internal_authorized,
    )
    transformations.extend(search_transformations)
    if conditional_proof:
        transformations.append(conditional_proof[1])
    from stats_group_presence_proof import proven_group_presence_fields, structural_spec as group_presence_spec
    group_presence_fields = proven_group_presence_fields(contract, args, field_strategy)
    group_opportunity = group_presence_spec(contract, args)
    group_presence_pending = set(group_opportunity['missing']) if group_opportunity else set()
    if group_presence_fields:
        transformations.append({'kind': 'stats_group_presence', 'effect': 'complete_population_group_exclusion_proven',
            'fields': sorted(group_presence_fields),
            'fingerprint': (field_strategy or {}).get('group_presence_witness', {}).get('fingerprint')})
    authority = _authorities(contract, query, field_strategy or {})
    source_authentication=(isinstance(field_strategy,dict) and field_strategy.get('source_bindings') is not None)
    source_receipts=[]
    if source_authentication:
        from coverage_runtime import verified_source_authentication_bindings
        try:source_receipts=verified_source_authentication_bindings(field_strategy,contract=contract)
        except (ValueError,TypeError):pass
    source_http = (isinstance(field_strategy, dict) and field_strategy.get('http_source_bindings') is not None)
    http_receipts = []
    if source_http:
        from coverage_runtime import verified_source_http_bindings
        try:
            http_receipts = verified_source_http_bindings(field_strategy)
        except (ValueError, TypeError):
            pass
    def http_branch_predicates(branch):
        # Match both physical selectors before granting a source's field role.
        # A role verified in one branch never authorizes the same field elsewhere.
        selected = {field: {str(value) for key, op, value in branch if key == field and op == '='}
                    for field in ('index', 'sourcetype')}
        matches = [row for row in http_receipts if all(selected[field] == {row['dataset'][field]}
                                                     for field in selected)]
        if len(matches) != 1:
            return []
        field = matches[0]['binding']['trusted_fields'][0]
        return [ScopePredicate(field, _OPS.get(p.operator, p.operator), str(p.value),
                               'SOURCE_SEMANTIC_FIELD_BINDING')
                for p in contract.predicates if p.required and p.semantic_role == 'http_status'
                and p.operator in {'eq', 'gt', 'gte', 'lt', 'lte'}]
    restrictions, failures = [], []
    selection_proof_incomplete = False
    if unauthorized_non_internal_exclusion:
        failures.append(
            "INTENT_SCOPE_UNAUTHORIZED:spl_stage_0:index:non_internal_exclusion"
        )
    derived_classification_proven = False
    request_scoped_rows = False
    if coverage_resolution:
        from coverage_runtime import prove_dataset_union
        union_failures = prove_dataset_union(query, coverage_resolution)
        failures.extend(union_failures)
        request_scoped_rows = (not union_failures
            and coverage_resolution['proof'].get('status') == 'REQUEST_SCOPED'
            and coverage_resolution['proof'].get('authority') == 'REQUEST_LOCAL_VERIFIED'
            and not (contract.measures or contract.dimensions or contract.derivations or contract.ranking))
    if contract.population_authority.unresolved_population_terms:
        failures.append('INTENT_SCOPE_UNPROVEN:population_concept')
    from question_intelligence import canonical_semantic_role
    from spl_semantic_coverage import _canonical_role
    allowed_dimensions = {canonical_semantic_role(value) for value in contract.dimensions}
    # Grouping discovery uses the legacy Apache role vocabulary. Compare both
    # sides through that same producer rather than disagreeing on method roles.
    allowed_dimensions.update(_canonical_role(value) for value in contract.dimensions)
    allowed_dimensions.update(item.output.casefold() for item in contract.derivations if item.kind == "epoch_bucket")
    if contract.time.time_bin:
        allowed_dimensions.add('_time')
    literal_derived_groups = {item.output.casefold() for item in contract.derivations
                              if item.output.casefold() in contract.dimensions}
    allowed_dimensions.update(literal_derived_groups)
    for dimension in _spl_dimensions(query, literal_fields=literal_derived_groups):
        if dimension not in allowed_dimensions:
            failures.append(f'INTENT_SCOPE_UNAUTHORIZED_GROUPING:{dimension}')
    if re.search(r'\|\s*(?:timechart|bin)\b', query, re.I) and not contract.time.time_bin:
        failures.append('INTENT_SCOPE_UNAUTHORIZED_TIME_SERIES')
    def check(field, op, value, origin, *, search_modifier=False, source_authority=()):
        from question_intelligence import spl_time_values_equivalent
        is_time_modifier = search_modifier and field.casefold() in {"earliest", "latest"}
        # Date-only and ISO timestamps in API transport do not establish the
        # backend meaning of textual inline SPL modifiers. Retained date-only
        # candidates can return a different population with the same API
        # bounds. Equivalent explicit instants must first be lowered to native
        # epoch selectors; retained textual forms never gain execution proof.
        if is_time_modifier and re.match(r"^\d{4}-\d{2}-\d{2}(?:[Tt ]|$)", str(value)):
            failures.append("INTENT_SCOPE_INVALID_TIME_SELECTOR:" + field)
            restrictions.append({"field": field, "operator": op, "value": value,
                "origin": origin, "authority": "UNPROVEN", "population_preserved": False})
            return
        matches = [p for p in (*authority,*source_authority) if p.field.casefold() == field.casefold()
                   and p.operator == op and (
                       spl_time_values_equivalent(p.value, str(value)) if is_time_modifier
                       else p.value == str(value))]
        # index=* adds no dataset narrowing. It never satisfies a required lock.
        technical = field == "index" and op == "=" and value == "*"
        conditional_exclusion = op == "!=" and any(
            p.field.casefold() == field.casefold() and p.operator == "not_eq" and p.value == str(value)
            for p in authority)
        permitted = bool(matches) or technical
        restrictions.append({"field": field, "operator": op, "value": value,
            "origin": origin, "authority": matches[0].authority if matches else
            "SYSTEM_TECHNICAL" if technical else "UNAUTHORIZED", "population_preserved": permitted})
        if conditional_exclusion:
            failures.append(f"INTENT_SCOPE_UNPROVEN:conditional_exclusion_scalar_domain:{field}")
        elif not permitted:
            failures.append(f"INTENT_SCOPE_UNAUTHORIZED:{origin}:{field}:{op}")
    aggregate = False
    aggregate_outputs = set()
    visible_outputs = set()
    selection_branches = [[]]
    copied_fields = {}
    from analyst_derivations import query_epoch_bucket_proof, requested_time_bin_span
    stages = list(_predicate_stages(query))
    record_limits = [int(item.value) for item in contract.required_literals
                     if item.required and item.kind == 'record_limit' and str(item.value).isdigit()]
    record_limit = record_limits[0] if len(record_limits) == 1 else None
    raw_record_search = any(item.required and item.kind == 'raw_search_term' for item in contract.required_literals)
    record_result_request = raw_record_search or any(item.required and item.kind == 'result_shape'
                                                    and item.value == 'records' for item in contract.required_literals)
    pending_captures = {p.field for p in contract.population_authority.predicates
                        if p.authority == "USER_EXPLICIT_EXTRACTED_PRESENCE"}
    requested_head_proven = False
    bucket_proofs = {position: item for item in contract.derivations
                     for position in query_epoch_bucket_proof(stages, item, time_bounds=contract.time)}
    for number, stage in enumerate(_predicate_stages(query)):
        stage = stage.strip()
        if not stage:
            continue
        parts = stage.split(None, 1)
        command = parts[0].casefold()
        expression = parts[1] if len(parts) > 1 else ""
        if number == 0 and command not in {"search", "tstats", "datamodel", "makeresults", "inputlookup", "metadata", "rest"}:
            command, expression = "search", stage
        if request_scoped_rows and command in {'table', 'fields', 'sort', 'head'}:
            # Exact source/failure selection was proved above for this request.
            # The union verifier permits only a terminal presentation chain,
            # never later filters, expressions or source-changing commands.
            from coverage_runtime import _request_scoped_presentation
            if _request_scoped_presentation(stage):
                if command == 'head' and record_limit:
                    if (int(expression) == record_limit and number == len(stages) - 1
                            and type(args.get('row_limit')) is int and args['row_limit'] >= record_limit):
                        requested_head_proven = True
                        transformations.append({'kind': 'requested_record_limit', 'limit': record_limit,
                                                'effect': 'requested_first_record_prefix'})
                    else:
                        failures.append('INTENT_SCOPE_REQUIRED_RECORD_LIMIT_MISMATCH')
                elif command == 'head' and int(expression) > int(args.get('row_limit', 0) or 0):
                    failures.append('INTENT_SCOPE_UNPROVEN:head_exceeds_result_limit')
                else:
                    transformations.append({'kind': 'request_scoped_row_' + command,
                        'effect': 'bounded_record_presentation' if command == 'head' else 'record_presentation_only'})
                continue
        from analyst_derivations import proves_derivation, simple_field_copy
        from intent_proof_transforms import identity_rename
        from spl_unused_eval import unused_eval_before_stats
        unused_eval = unused_eval_before_stats(stages, number)
        if unused_eval:
            transformations.append(unused_eval)
            continue
        if command == "rename" and identity_rename(expression):
            transformations.append({"kind": "identity_rename", "effect": "no_change"})
            continue
        copy = simple_field_copy(stage)
        if number in bucket_proofs:
            item = bucket_proofs[number]
            if copy and aggregate:
                visible_outputs.add(copy[0])
            if command == 'rename':
                from intent_proof_transforms import rename_outputs
                try:
                    visible_outputs, aggregate_outputs = rename_outputs(expression, visible_outputs, aggregate_outputs)
                except UnprovenScope as exc:
                    failures.append(f'INTENT_SCOPE_UNPROVEN:{exc}')
            transformations.append({"kind": "epoch_bucket_pipeline", "effect": "requested_field_derivation", "source": item.source, "output": item.output})
            continue
        if copy and not aggregate:
            output, source = copy
            copied_fields[output.casefold()] = copied_fields.get(source.casefold(), source)
            transformations.append({"kind":"lossless_field_copy", "effect":"schema_only", "source":source, "output":output})
            continue
        matching_derivations = [item for item in contract.derivations if proves_derivation(stage, item, time_bounds=contract.time, preceding_stages=stages[:number])]
        if matching_derivations and aggregate and all(item.kind == "aggregate_sum_divide" for item in matching_derivations):
            from analyst_requirements import _query_aggregate_output_bindings
            for item in matching_derivations:
                consumed = {alias for function, argument, alias in _query_aggregate_output_bindings(query)
                            if function == "sum" and argument == item.source}
                aggregate_outputs.difference_update(consumed)
                aggregate_outputs.add(item.output)
                visible_outputs.add(item.output)
                transformations.append({"kind": item.kind, "effect": "requested_aggregate_derivation", "source": item.source, "output": item.output})
            continue
        if matching_derivations and not aggregate:
            pending_captures.difference_update(item.output for item in matching_derivations if item.kind == "rex")
            transformations.extend({"kind": item.kind, "effect": "requested_field_derivation", "source": item.source, "output": item.output} for item in matching_derivations)
            continue
        if command in {"search", "where"}:
            if aggregate:
                failures.append("INTENT_SCOPE_UNPROVEN:post_aggregation_filter")
                continue
            try:
                # Preserve exact field spelling when the request or a verified
                # binding supplies it; case-folding is only for role lookup.
                exact_fields = {p.field for p in contract.population_authority.predicates}
                roles = (field_strategy or {}).get("roles", {})
                for role in roles.values():
                    if isinstance(role, dict) and role.get("binding_status") == "verified":
                        exact_fields.update(role.get("trusted_fields", []))
                for row in [*source_receipts, *http_receipts]:
                    exact_fields.update(row['binding'].get('trusted_fields',[]))
                    exact_fields.update(item['field'] for item in row['context_predicates'])
                tokens = _tokens(expression)
                used_fields = {tokens[i][0] for i in range(len(tokens)-1)
                               if tokens[i+1][0].upper() in {"=", "==", "!=", "<", ">", "<=", ">=", "IN"}}
                used_fields.update(tokens[i+2][0] for i in range(len(tokens)-2)
                                   if tokens[i][0].casefold() in {"isnotnull", "isnum", "in"} and tokens[i+1][0] == "(")
                for field in used_fields:
                    if field in pending_captures:
                        failures.append(f"INTENT_SCOPE_UNPROVEN:filter_before_extraction:{field}")
                    same_role = {known for known in exact_fields if known.casefold() == field.casefold()}
                    if same_role and field not in same_role:
                        failures.append(f"INTENT_SCOPE_FIELD_CASE_MISMATCH:{field}")
                branches = selection_atoms(expression, where=command == "where", branches=True,
                    authorized_negations=frozenset((p.field, p.value) for p in authority if p.operator == "not_eq"))
                branches = [[(copied_fields.get(field, field).casefold(), op, value) for field, op, value in branch] for branch in branches]
                if len(selection_branches) * len(branches) > 16:
                    raise UnprovenScope('boolean_proof_budget')
                selection_branches = [a+b for a in selection_branches for b in branches]
                if source_authentication or source_http:
                    from analyst_requirements import source_authentication_branch_predicates
                    for branch in selection_branches:
                        scoped=http_branch_predicates(branch) if source_http else []
                        for predicate in source_authentication_branch_predicates(branch,contract,field_strategy) if source_authentication else []:
                            values=predicate['value'] if predicate['operator']=='in' else [predicate['value']]
                            scoped.extend(ScopePredicate(predicate['field'],'=',str(value),'SOURCE_SEMANTIC_FIELD_BINDING') for value in values)
                        for field,op,value in dict.fromkeys(branch):
                            check(field,op,value,f'spl_stage_{number}',search_modifier=command=='search',source_authority=scoped)
                else:
                    for field, op, value in dict.fromkeys(atom for branch in branches for atom in branch):
                        check(field, op, value, f"spl_stage_{number}", search_modifier=command == "search")
            except UnprovenScope as exc:
                selection_proof_incomplete = True
                failures.append(f"INTENT_SCOPE_UNPROVEN:{exc}")
        elif command in {"stats", "timechart", "chart"}:
            if record_result_request:
                failures.append('INTENT_SCOPE_UNAUTHORIZED:record_request_aggregation')
            if aggregate:
                failures.append("INTENT_SCOPE_UNPROVEN:multiple_aggregations")
            aggregate = True
            try:
                aggregate_outputs = _aggregate_output_names(stage)
                grouping = re.search(r"\bby\s+(.+)$", stage, re.I)
                visible_outputs = set(aggregate_outputs)
                if grouping:
                    visible_outputs.update(re.findall(_FIELD, grouping.group(1)))
            except UnprovenScope as exc:
                failures.append(f'INTENT_SCOPE_UNPROVEN:{exc}')
            from spl_semantic_coverage import _spl_aggregate_calls
            from analyst_requirements import _count_argument_requirement_matches
            for function, argument in _spl_aggregate_calls('| ' + stage):
                if function == 'count' and argument == '' and re.search(r'\bcount\s*\(\s*\)', stage, re.I):
                    failures.append('SPL_COUNT_EMPTY_ARGUMENT')
                    continue
                if function == 'count' and not any(
                    measure.function == 'count' and _count_argument_requirement_matches(
                        argument, measure, {measure.field.casefold()}, contract,
                        field_strategy=field_strategy) for measure in contract.measures):
                    failures.append('INTENT_SCOPE_UNAUTHORIZED:aggregate_count_condition_or_field')
        elif command in {"head", "tail", "dedup", "sample", "regex", "transaction", "join", "append", "appendpipe", "appendcols", "map", "tstats", "datamodel", "inputlookup", "metadata", "rest", "makeresults", "mvexpand", "mvfilter"}:
            if command == 'head' and not aggregate and record_result_request and record_limit:
                head_limit = re.fullmatch(r'(?:limit\s*=\s*)?([1-9]\d*)', expression, re.I)
                if re.search(r'\b(?:earliest|latest)\s*=', expression, re.I):
                    failures.append('INTENT_SCOPE_INVALID_COMMAND:head')
                    continue
                if (head_limit and int(head_limit[1]) == record_limit and number == len(stages) - 1
                        and type(args.get('row_limit')) is int and args['row_limit'] >= record_limit):
                    requested_head_proven = True
                    transformations.append({'kind': 'requested_record_limit', 'limit': record_limit,
                                            'effect': 'requested_first_record_prefix'})
                    continue
                failures.append('INTENT_SCOPE_REQUIRED_RECORD_LIMIT_MISMATCH')
                continue
            from analyst_requirements import _query_preserves_ranking_limit
            requested_rank = int(dict(contract.ranking).get("limit", 0) or 0)
            ranking_prefix_proven = requested_rank and _query_preserves_ranking_limit(query, args.get("row_limit"), requested_rank)
            if command == "head" and aggregate and expression.isdigit() and int(expression) > 0 and (int(expression) in {int(args.get("row_limit", 0) or 0), requested_rank} or (ranking_prefix_proven and int(expression) >= requested_rank)):
                continue  # bounded result materialization, after aggregation only
            failures.append(f"INTENT_SCOPE_UNPROVEN:{command}")
        elif command == 'rename' and aggregate:
            from intent_proof_transforms import rename_outputs
            try:
                visible_outputs, aggregate_outputs = rename_outputs(expression, visible_outputs, aggregate_outputs)
                transformations.append({'kind':'post_aggregate_rename','effect':'schema_only'})
            except UnprovenScope as exc:
                failures.append(f'INTENT_SCOPE_UNPROVEN:{exc}')
        elif command == "eval" and not aggregate:
            # Bounded proof for an analyst-requested derived classification.
            # Only native/authorized source fields and the required output
            # dimension qualify; arbitrary eval remains unproven.
            normalization_match = re.fullmatch(
                r"\s*([A-Za-z_]\w*)\s*=\s*coalesce\(\s*([^)]*)\)\s*",
                expression, flags=re.IGNORECASE | re.DOTALL,
            )
            normalization_proven = False
            if normalization_match:
                canonical = normalization_match.group(1).casefold()
                inputs = [x.strip().casefold() for x in normalization_match.group(2).split(",") if x.strip()]
                from analyst_requirements import _role_aliases, _semantic_role_bindings as _get_role_bindings, _deterministic_semantic_fields
                approved = set()
                for predicate in contract.predicates:
                    if predicate.required:
                        approved.update(x.casefold() for x in _role_aliases(predicate.semantic_role))
                        try:
                            bound, _ = _get_role_bindings(query, field_strategy, analytical_plan, predicate.semantic_role)
                            approved.update(bound)
                        except Exception:
                            pass
                        approved.update(_deterministic_semantic_fields(query, predicate.semantic_role))
                # A requested grouping dimension may also be normalized from
                # verified same-role aliases without becoming a population
                # predicate. This is the same bounded field-normalization proof,
                # applied to dimension authority rather than predicate authority.
                if canonical in {str(item).casefold() for item in contract.dimensions}:
                    roles = (
                        field_strategy.get("roles", {})
                        if isinstance(field_strategy, dict)
                        and isinstance(field_strategy.get("roles"), dict)
                        else {}
                    )
                    role = roles.get(canonical, {}) if isinstance(roles.get(canonical), dict) else {}
                    if str(role.get("binding_status", "")).casefold() == "verified":
                        approved.update(
                            str(item).casefold()
                            for item in role.get("trusted_fields", [])
                            if str(item).strip()
                        )
                if canonical in approved and canonical in inputs and inputs and set(inputs).issubset(approved):
                    downstream = query[query.casefold().find(expression.casefold()) + len(expression):]
                    if canonical in downstream.casefold():
                        normalization_proven = True
                        dimension_normalization = canonical in {
                            str(item).casefold() for item in contract.dimensions
                        }
                        transformations.append({
                            "kind": (
                                "pre_aggregate_dimension_coalesce"
                                if dimension_normalization
                                else "pre_aggregation_semantic_normalization"
                            ),
                            "effect": (
                                "grouping_schema_only"
                                if dimension_normalization
                                else "field_normalization_only"
                            ),
                            "output": canonical,
                            "fields": inputs,
                        })
            if not normalization_proven and re.search(r"\bcoalesce\s*\(", expression, re.IGNORECASE):
                # A native canonical field may be normalized before its
                # authorized derived transformation even when formatting
                # spans/parentheses prevent the strict expression match.
                m = re.search(r"([A-Za-z_]\w*)\s*=\s*coalesce\(\s*([A-Za-z_]\w*)", expression, re.I | re.S)
                if m and m.group(1).casefold() == m.group(2).casefold() and any(
                    p.required and p.semantic_role == "http_status" for p in contract.predicates
                ):
                    normalization_proven = True
                    transformations.append({"kind": "pre_aggregation_semantic_normalization", "effect": "field_normalization_only", "output": m.group(1).casefold()})
            if normalization_proven:
                continue
            case_match = re.fullmatch(
                r"\s*([A-Za-z_]\w*)\s*=\s*case\((.*)\)\s*", expression,
                flags=re.IGNORECASE | re.DOTALL,
            )
            required_dims = {str(item).casefold() for item in contract.dimensions}
            classes = {
                str(item.value).casefold()
                for item in contract.required_literals
                if item.required and item.kind == "http_status_class"
            }
            if case_match and case_match.group(1).casefold() in required_dims and classes:
                body = case_match.group(2).casefold()
                source_fields = set(re.findall(r"\b([a-z_]\w*)\s*(?:>=|<=|>|<|=)", body))
                allowed_sources = set()
                allowed_sources.update({"status", "status_code", "sc_status", "response_status", "response_code", "http_status"})
                if classes.issubset({m.casefold() for m in re.findall(r"[\"']([^\"']+)[\"']", body)}) and source_fields and source_fields.issubset(allowed_sources):
                    derived_classification_proven = True
                    transformations.append({"kind": "pre_aggregation_derived_dimension_case", "effect": "grouping_schema_only", "output": case_match.group(1), "source_fields": sorted(source_fields)})
                else:
                    failures.append("INTENT_SCOPE_UNPROVEN:pre_aggregation_eval")
            else:
                failures.append("INTENT_SCOPE_UNPROVEN:pre_aggregation_eval")
        elif command in {"eval", "rename", "fields", "table", "fillnull", "rex", "lookup"}:
            safe_dimension_coalesce = False
            if command == "eval" and not aggregate:
                coalesce = re.fullmatch(
                    r"([A-Za-z_][\w.:-]*)\s*=\s*coalesce\(\s*"
                    r"([A-Za-z_][\w.:-]*(?:\s*,\s*[A-Za-z_][\w.:-]*)*)\s*\)",
                    expression,
                    re.IGNORECASE,
                )
                safe_dimension_coalesce = bool(
                    coalesce
                    and coalesce.group(1).casefold()
                    in {value.casefold() for value in contract.dimensions}
                )
                if safe_dimension_coalesce:
                    transformations.append({
                        "kind": "pre_aggregate_dimension_coalesce",
                        "effect": "grouping_schema_only",
                        "output": coalesce.group(1),
                    })
            if not safe_dimension_coalesce and (command not in {"fields", "table"} or not aggregate):
                failures.append(f"INTENT_SCOPE_UNPROVEN:pre_aggregation_{command}")
            elif aggregate:
                import shlex
                import fnmatch
                try:
                    projected = shlex.split(expression.replace(',', ' '))
                    negative = bool(projected and projected[0] == '-')
                    if projected and projected[0] in {'-', '+'}:
                        projected = projected[1:]
                    matched = {name for name in visible_outputs
                        if any(fnmatch.fnmatchcase(name, pattern) for pattern in projected)}
                    visible_outputs = visible_outputs - matched if negative else matched
                except ValueError:
                    failures.append('INTENT_SCOPE_UNPROVEN:projection_syntax')
        elif command in {"sort", "bin", "bucket"}:
            if command == "sort" and not aggregate:
                failures.append("INTENT_SCOPE_UNPROVEN:pre_aggregation_sort")
            if command in {'bin', 'bucket'} and (aggregate or not (
                    requested_time_bin_span(stage, contract.time.time_bin) or
                    (command == 'bin' and re.fullmatch(
                        r'_time\s+span=' + re.escape(contract.time.time_bin), expression, re.I)))):
                failures.append('INTENT_SCOPE_UNPROVEN:bin_changes_unrequested_field')
        else:
            failures.append(f"INTENT_SCOPE_UNPROVEN:command_{command}")
    if not query:
        failures.append("INTENT_SCOPE_UNPROVEN:missing_query")
    if raw_record_search:
        required_terms = {(p.field.casefold(), p.operator, p.value)
                          for p in contract.population_authority.predicates if p.operator == 'search_term'}
        if not required_terms or any(not required_terms <= set(branch) for branch in selection_branches):
            failures.append('INTENT_SCOPE_REQUIRED_RAW_SEARCH_TERM_MISSING')
    if record_limit and (aggregate or (not requested_head_proven and args.get('row_limit') != record_limit)):
        failures.append('INTENT_SCOPE_REQUIRED_RECORD_LIMIT_MISSING')
    if aggregate_outputs - visible_outputs:
        failures.append('INTENT_SCOPE_REQUIRED_AGGREGATE_OUTPUT_REMOVED')
    for predicate in contract.population_authority.predicates:
        if (
            predicate.field == "index"
            and predicate.value == "*"
            and predicate.authority == "REQUIREMENT_DERIVED"
            and not any(
                item.get("effect") == "non_internal_population_preserving"
                for item in transformations
            )
        ):
            failures.append("INTENT_SCOPE_NON_INTERNAL_EXCLUSION_MISSING")
            continue
        # Strict field comparisons require an existing value in SPL search.
        # Establish this on every parsed population branch; a filter on another
        # branch or an unproved NOT expression cannot satisfy presence.
        presence_entailed = predicate.operator == "=" and predicate.value == "*" and (predicate.field in group_presence_fields or bool(selection_branches) and all(
            any(field == predicate.field.casefold() and op in {"=", "!=", "<", "<=", ">", ">="}
                for field, op, value in branch) for branch in selection_branches))
        if not presence_entailed and not any(row['field'].casefold() == predicate.field.casefold()
                   and row['operator'] == predicate.operator and str(row['value']) == predicate.value
                   for row in restrictions):
            if predicate.operator == '=' and predicate.value == '*' and predicate.field in group_presence_pending:
                failures.append(f"INTENT_SCOPE_UNPROVEN:group_field_presence:{predicate.field}")
            else:
                failures.append(f"INTENT_SCOPE_REQUIRED_MISSING:{predicate.field}")
    required_fields = {p.field.casefold() for p in contract.population_authority.predicates}
    for branch in selection_branches:
        from analyst_requirements import _semantic_role_bindings
        def branch_has_requirement(predicate):
            if predicate.semantic_role == 'http_status' and source_http:
                return any(p.operator == _OPS.get(predicate.operator, predicate.operator)
                           and p.value == str(predicate.value)
                           and (p.field.casefold(), p.operator, p.value) in branch
                           for p in http_branch_predicates(branch))
            if predicate.semantic_role == 'authentication_outcome':
                if source_authentication:
                    from analyst_requirements import source_authentication_branch_matches
                    return source_authentication_branch_matches(branch,contract,field_strategy,predicate)
                from analyst_requirements import _project_required_authentication_predicate
                projected = _project_required_authentication_predicate(predicate, field_strategy)
                if projected is not None:
                    values = projected.value if isinstance(projected.value, (tuple, list)) else [projected.value]
                    op = '=' if projected.operator == 'in' else _OPS.get(projected.operator, projected.operator)
                    if any(field == projected.semantic_role.casefold() and operator == op and value in {str(v) for v in values}
                           for field, operator, value in branch):
                        return True
            fields, _ = _semantic_role_bindings(query, field_strategy, None, predicate.semantic_role)
            fields.add(predicate.semantic_role.casefold())
            values = predicate.value if isinstance(predicate.value, (tuple, list)) else [predicate.value]
            operator = '=' if predicate.operator in {'in', 'cidr'} else _OPS.get(predicate.operator, predicate.operator)
            return any(field in fields and op == operator and value in {str(v) for v in values}
                       for field, op, value in branch)
        for predicate in contract.predicates:
            if derived_classification_proven and predicate.semantic_role == "http_status":
                continue
            if predicate.required and not branch_has_requirement(predicate):
                failures.append(f'INTENT_SCOPE_REQUIRED_MISSING_IN_BRANCH:{predicate.semantic_role}')
        for group in contract.predicate_groups:
            if group.required and not any(branch_has_requirement(p) for p in group.members):
                failures.append('INTENT_SCOPE_REQUIRED_GROUP_MISSING_IN_BRANCH')
        for field in required_fields:
            predicates = [p for p in contract.population_authority.predicates if p.field.casefold() == field]
            literal_alternatives = {p.value for p in predicates if p.operator == "=" and p.value != "*"}
            if literal_alternatives and not any(f == field and op == "=" and value in literal_alternatives for f, op, value in branch):
                failures.append(f'INTENT_SCOPE_REQUIRED_MISSING_IN_BRANCH:{field}')
            for predicate in predicates:
                if predicate.operator == "=" and predicate.value != "*":
                    continue  # Same-field literal alternatives form one set.
                if predicate.operator == "=" and predicate.value == "*":
                    satisfied = predicate.field in group_presence_fields or any(f == field and op in {"=", "!=", "<", "<=", ">", ">="} for f, op, value in branch)
                else:
                    satisfied = (field, predicate.operator, predicate.value) in branch
                if not satisfied:
                    if predicate.operator == '=' and predicate.value == '*' and predicate.field in group_presence_pending:
                        failures.append(f'INTENT_SCOPE_UNPROVEN:group_field_presence:{predicate.field}')
                    else:
                        failures.append(f'INTENT_SCOPE_REQUIRED_MISSING_IN_BRANCH:{field}')
        for field in {atom[0] for atom in branch}:
            values = {atom[2] for atom in branch if atom[0] == field and atom[1] == '='}
            if len(values) > 1:
                failures.append(f"INTENT_SCOPE_UNPROVEN:contradictory_conjunction:{field}")
    explicit_dataset_proof = None
    if source_authentication:
        from analyst_requirements import source_authentication_query_proof
        for required in contract.predicates:
            if (required.required and required.semantic_role=='authentication_outcome'
                    and not source_authentication_query_proof(query,required,field_strategy,contract)):
                failures.append('INTENT_SCOPE_REQUIRED_SOURCE_AUTHENTICATION_UNION_MISSING')
    if not coverage_resolution and contract.population_authority.scalar_population_complete:
        explicit = [
            predicate for predicate in contract.population_authority.predicates
            if predicate.field.casefold() in {"index", "sourcetype", "source"}
            and predicate.authority == "USER_EXPLICIT"
        ]
        if explicit:
            explicit_dataset_proof = {
                "version": "1.0",
                "status": "NOT_APPLICABLE",
                "authorized": True,
                "reason": "analyst_explicit_dataset_scope",
                "completeness_claimed": False,
                "explicit_dataset_constraints": [
                    {"field": row.field, "operator": row.operator, "value": row.value}
                    for row in explicit
                ],
            }
    selection_proof_incomplete = selection_proof_incomplete or any(
        reason.startswith("INTENT_SCOPE_UNPROVEN:conditional_exclusion_scalar_domain:") for reason in failures)
    if selection_proof_incomplete:
        # An unread selection may contain a required predicate. Lack of a proof
        # is not proof of absence. Keep independently parsed restrictions and
        # unauthorized-scope contradictions; do not authorize this candidate.
        failures = [
            "INTENT_SCOPE_UNPROVEN:selection_presence:" + reason
            if reason.startswith("INTENT_SCOPE_REQUIRED_MISSING") else reason
            for reason in failures
        ]
    return {"version": "1.0", "passed": not failures, "failures": list(dict.fromkeys(failures)),
            "selection_proof_complete": not selection_proof_incomplete,
            "restrictions": restrictions, "transformations": transformations, "coverage_authority": coverage_resolution["proof"] if coverage_resolution else explicit_dataset_proof, "authority_sha256": contract.population_authority.question_sha256}


def evaluate_candidate_intent(raw_contract, query_args, *, analytical_plan=None, field_strategy=None):
    """Execution-strength validation: required coverage AND no added scope."""
    from analyst_requirements import evaluate_candidate_requirements
    from semantic_disposition import classify_semantic_disposition
    from intent_proof_transforms import lower_indexed_tstats, lower_non_internal_search
    from analyst_requirements import parse_analyst_requirement_contract
    original_contract = parse_analyst_requirement_contract(raw_contract)
    from event_frequency import requirement as frequency_requirement, authorization as frequency_authorization
    from scalar_average_request import average_requirement
    average = average_requirement(original_contract) if original_contract else {}
    strategy = field_strategy or {}
    from windows_event_request import requirement as windows_requirement
    if original_contract and (windows_requirement(original_contract) or "windows_events" in strategy):
        if "windows_events" in strategy and "model_first_writer" in strategy:
            from model_first_writer import authorization
        else:
            from windows_event_binding import authorization
        return authorization(original_contract,query_args,strategy)
    if original_contract and (getattr(original_contract.time, "windows", ()) or average.get("temporal")):
        # Only the bucket-aware verifier proves exclusion of the inter-window gap.
        if (average.get("temporal") and (strategy.get("scalar_average") or {}).get("request") == average
                and not any(k in strategy for k in ("grouped_observations", "index_activity"))):
            from model_first_writer import authorization
            return authorization(original_contract, query_args, strategy)
        failures = ["TIME_AGGREGATE_WRITER_PROOF_REQUIRED"]
        disposition = classify_semantic_disposition(failures, phase="final")
        disposition.update(final_query_allowed=False, candidate_execution_allowed=False)
        return {"passed": False, "failures": failures, "semantic_disposition": disposition}
    if original_contract and any(name in strategy for name in ("grouped_observations", "index_activity")):
        from model_first_writer import authorization
        return authorization(original_contract, query_args, field_strategy)
    if (original_contract and (field_strategy or {}).get("model_first_writer") and
            (average or frequency_requirement(original_contract))):
        from model_first_writer import authorization
        return authorization(original_contract, query_args, field_strategy)
    if average:
        from scalar_average_binding import authorization
        return authorization(original_contract, query_args, field_strategy)
    if original_contract and frequency_requirement(original_contract):
        return frequency_authorization(original_contract, query_args, field_strategy)
    if original_contract and original_contract.authentication_sequence:
        from authentication_sequence import authorization
        return authorization(original_contract, query_args, field_strategy)
    proof_args = dict(query_args or {})
    from conditional_negation_proof import proven_negation_query
    conditional_proof = proven_negation_query(original_contract, proof_args, field_strategy)
    if conditional_proof:
        proof_args["query"] = conditional_proof[0]
    non_internal_authorized = bool(
        original_contract and any(
            predicate.field == "index"
            and predicate.value == "*"
            and predicate.authority == "REQUIREMENT_DERIVED"
            for predicate in original_contract.population_authority.predicates
        )
    )
    proof_args["query"], _ = lower_indexed_tstats(
        str(proof_args.get("query", "")),
        allow_non_internal=non_internal_authorized,
    )
    proof_args["query"], _ = lower_non_internal_search(
        proof_args["query"],
        allow_non_internal=non_internal_authorized,
    )
    coverage_resolution = None
    if original_contract and original_contract.coverage_request:
        from coverage_runtime import resolve_coverage
        coverage_resolution = resolve_coverage(original_contract, field_strategy=field_strategy, query_args=query_args)
    effective_contract = coverage_resolution['effective_contract'] if coverage_resolution else raw_contract
    report = evaluate_candidate_requirements(effective_contract, proof_args,
        analytical_plan=analytical_plan, field_strategy=field_strategy)
    scope = evaluate_intent_scope(raw_contract, query_args,
        analytical_plan=analytical_plan, field_strategy=field_strategy)
    if coverage_resolution:
        report['captured'] = original_contract.to_dict()
        report['coverage_authority'] = coverage_resolution['proof']
    elif scope.get('coverage_authority'):
        report['coverage_authority'] = scope['coverage_authority']
    failures = list(dict.fromkeys(report.get("failures", []) + scope["failures"]))
    from recovery_contract import public_projection_correction
    projection = public_projection_correction(original_contract,
        str((query_args or {}).get('query', '')), failures)
    if projection:
        failures = [f for f in failures if f != 'EXACT_OUTPUT_SCHEMA_MISMATCH']
        report['public_projection_correction'] = projection
    disposition = classify_semantic_disposition(failures, field_strategy=field_strategy)
    report.update(passed=not failures, failures=failures, intent_scope=scope,
        hard_blocks=disposition["hard_blocks"], recoverable_gaps=disposition["recoverable_gaps"],
        clarification_reasons=disposition["clarification_reasons"], semantic_disposition=disposition)
    return report


def reconcile_dataset_scope(contract, plan):
    """Restore an explicit population on a typed plan, recording each correction.

    This is intentionally limited to named datasets without inferred semantic
    domains. Domain selection needs coverage evidence; removing a domain filter
    blindly would broaden a semantic request just as incorrectly as narrowing it.
    """
    from copy import deepcopy
    from analyst_requirements import parse_analyst_requirement_contract
    contract = parse_analyst_requirement_contract(contract)
    result = deepcopy(plan)
    if contract is None or not contract.population_authority.scalar_population_complete or contract.domain_hints or contract.multi_dataset_intents or contract.predicate_groups:
        return result, []
    rows = contract.population_authority.predicates
    if any(p.operator not in set(_OPS.values()) for p in rows):
        return result, []  # Never turn unsupported typed predicates into equality.
    indexes = [p.value for p in rows if p.field == 'index' and p.operator == '=']
    sourcetypes = [p.value for p in rows if p.field == 'sourcetype' and p.operator == '=']
    indexes, sourcetypes = list(dict.fromkeys(indexes)), list(dict.fromkeys(sourcetypes))
    if len(indexes) != 1 or len(sourcetypes) > 1:
        return result, []
    # A semantic predicate without a field binding is not a concrete filter.
    if contract.predicates or contract.predicate_groups:
        return result, []
    filters = [{'field':p.field, 'operator':next((k for k,v in _OPS.items() if v==p.operator),'eq'), 'value':p.value}
               for p in rows if p.field not in {'index','sourcetype','earliest','latest'}]
    datasets = [{'index':indexes[0], **({'sourcetype':sourcetypes[0]} if sourcetypes else {}), 'filters':filters}]
    changes = []
    if result.get('datasets') != datasets:
        changes.append({'stage':'dataset_reconciliation','authority':'REQUIREMENT_DERIVED',
            'reason':'restore_explicit_population','before':deepcopy(result.get('datasets',[])), 'after':deepcopy(datasets)})
        result['datasets'] = datasets
    return result, changes


def authoritative_scalar_plan(raw_contract, *, field_strategy=None):
    """Lower a fully specified scalar requirement to the existing plan schema.

    This bounded request class needs no planner-chosen grouping or field alias.
    Unresolved domain, Boolean, numeric, ranking, and time-series work continues
    through planning; it is never approximated by an event-count fallback.
    """
    from analyst_requirements import parse_analyst_requirement_contract
    contract = parse_analyst_requirement_contract(raw_contract)
    if contract and contract.coverage_request:
        from coverage_runtime import coverage_scalar_plan, resolve_coverage
        return coverage_scalar_plan(contract, resolve_coverage(contract, field_strategy=field_strategy))
    if contract is None or not contract.population_authority.scalar_population_complete or contract.domain_hints or contract.predicates or contract.predicate_groups or contract.ratio_intents or contract.multi_dataset_intents:
        return None
    if contract.dimensions or contract.time.time_bin or contract.ranking or contract.thresholds or len(contract.measures) != 1:
        return None
    measure = contract.measures[0]
    if measure.function not in {'count', 'dc'}:
        return None
    rows = contract.population_authority.predicates
    indexes = list(dict.fromkeys(p.value for p in rows if p.field == 'index' and p.operator == '='))
    sourcetypes = list(dict.fromkeys(p.value for p in rows if p.field == 'sourcetype' and p.operator == '='))
    if len(indexes) != 1 or len(sourcetypes) > 1:
        return None
    # Only literals already represented by dataset locks are handled here.
    # Other filters need full predicate/Boolean intent interpretation.
    if any(p.field not in {'index', 'sourcetype'} for p in rows):
        return None
    payload = {'version':'1.0', 'datasets':[{'index':indexes[0],
        **({'sourcetype':sourcetypes[0]} if sourcetypes else {})}], 'normalizations':[],
        'analysis': {'dimensions':[], 'measures':[{'function':measure.function,
            'name':measure.name, **({'field':measure.field} if measure.field else {})}],
            'output_fields':[measure.name]},
        'execution':{'earliest':contract.time.earliest, 'latest':contract.time.latest,
                     'row_limit':100, 'materialization':'bounded'}}
    return payload


def authoritative_index_inventory_plan(raw_contract):
    """Lower an exact index inventory without template-owned scope.

    ``index=*`` is the contract's non-internal population representation.  The
    compiler owns its lowering to ``NOT index=_*``; no platform/sourcetype
    label proposed by a planner or domain template is allowed to narrow it.
    """
    from analyst_requirements import parse_analyst_requirement_contract

    contract = parse_analyst_requirement_contract(raw_contract)
    if (
        contract is None
        or contract.domain_hints
        or contract.predicates
        or contract.predicate_groups
        or contract.ratio_intents
        or contract.multi_dataset_intents
        or contract.time.time_bin
        or contract.thresholds
        or tuple(contract.dimensions) != ("index",)
        or not contract.dimensions_exact
        or len(contract.measures) != 1
        or contract.measures[0].function != "count"
        or contract.measures[0].field
    ):
        return None
    selectors = [(p.field, p.operator, p.value) for p in contract.population_authority.predicates]
    if (selectors != [("index", "=", "*")] or contract.population_authority.unresolved_population_terms
            or contract.dataset_locks.indexes or contract.dataset_locks.sourcetypes):
        return None
    ranking = dict(contract.ranking)
    limit = ranking.get("limit")
    if ranking and (not isinstance(limit, int) or limit < 1):
        return None
    if not ranking and contract.time.source == "default":
        # Untimed index inventory remains an inventory-tool request; do not
        # silently reinterpret it as activity in a default lookback window.
        return None
    return {
        "version": "1.0",
        "datasets": [{"index": "*"}],
        "normalizations": [],
        "analysis": {
            "dimensions": ["index"],
            "measures": [{"function": "count", "name": contract.measures[0].name}],
            "ranking": [{
                "field": contract.measures[0].name,
                "direction": str(ranking.get("direction", "desc")),
                "limit": limit,
            }] if ranking else [],
            "output_fields": ["index", contract.measures[0].name],
        },
        "execution": {
            "earliest": contract.time.earliest,
            "latest": contract.time.latest,
            "row_limit": limit if ranking else 200,
            "materialization": "bounded",
        },
    }


def scalar_native_field_strategy(contract, field_bind):
    """No alias/discovery decision is needed for count(*) or known raw fields.

    Inventory proves field availability, never authorizes a sourcetype filter.
    Unknown requested fields continue through ordinary bounded discovery.
    """
    from analyst_requirements import parse_analyst_requirement_contract
    parsed=parse_analyst_requirement_contract(contract)
    if (parsed and not parsed.population_authority.unresolved_population_terms
            and any(p.field=='_raw' and p.operator=='search_term' and p.authority=='USER_EXPLICIT_RAW_SEARCH'
                    for p in parsed.population_authority.predicates)
            and any(p.kind=='raw_search_term' for p in parsed.required_literals)):
        return {'roles':{}, 'trusted_fields':['_raw'], 'domain_verifications':[],
                'raw_parse_required':False, 'fallback_extractions':[],
                'indexes':list(parsed.dataset_locks.indexes), 'source':'authoritative_raw_record_fields',
                'scope_status':'explicit_population', 'reason':'literal_record_search_uses_native_raw'}
    inventory=authoritative_index_inventory_plan(contract)
    if inventory is not None:
        return {'roles':{}, 'trusted_fields':['index'], 'domain_verifications':[],
                'indexes':['*'], 'source':'authoritative_index_inventory_fields',
                'scope_status':'explicit_population', 'reason':'index_inventory_uses_native_metadata'}
    plan = authoritative_scalar_plan(contract)
    if plan is None:
        return None
    field = plan['analysis']['measures'][0].get('field', '')
    native = set(field_bind.get('profile_native_fields', []))
    if field and field not in native:
        return None
    return {'roles': {field: {'classification':'native', 'trusted_fields':[field],
                'source':'requested_literal_profile_inventory'}} if field else {},
            'trusted_fields': [field] if field else [], 'domain_verifications':[],
            'indexes':[d['index'] for d in plan['datasets']],
            'source':'authoritative_scalar_fields',
            'scope_status':'explicit_population',
            'reason':'literal_field_already_present' if field else 'event_count_has_no_field_binding'}


def _aggregate_output_names(stage):
    """Track compiler-style aggregate outputs, preserving balanced eval calls."""
    from spl_semantic_coverage import _matching_parenthesis
    body = stage.split(None, 1)[1] if len(stage.split(None, 1)) == 2 else ''
    body = re.sub(r'^span=[A-Za-z0-9]+\s+', '', body, flags=re.I)
    names = set()
    position = 0
    while position < len(body):
        separator = re.match(r'[\s,]*', body[position:])
        position += separator.end()
        if position == len(body) or re.match(r'by\s', body[position:], re.I):
            break
        match = re.match(r'(count|dc|distinct_count|sum|avg|min|max|values|list|latest|earliest|median|stdev|perc\d+)\b', body[position:], re.I)
        if not match:
            raise UnprovenScope('aggregate_output_syntax')
        start = position
        position += match.end()
        gap = re.match(r'\s*', body[position:]).end()
        if body[position+gap:position+gap+1] == '(':
            closing = _matching_parenthesis(body, position+gap)
            if closing < 0:
                raise UnprovenScope('aggregate_output_parentheses')
            position = closing+1
        output = body[start:position].strip()
        alias = re.match(r'''\s+as\s+(?:"([A-Za-z_][\w.:-]*)"|'([A-Za-z_][\w.:-]*)'|([A-Za-z_][\w.:-]*))''', body[position:], re.I)
        if alias:
            output = next(value for value in alias.groups() if value is not None)
            position += alias.end()
        if output in names:
            raise UnprovenScope('duplicate_aggregate_output')
        names.add(output)
    return names
