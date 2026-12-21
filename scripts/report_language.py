"""Bounded analyst-language cues, independent of datasets and model output."""
from __future__ import annotations

import re

_NAME = r"[A-Za-z_]\w*(?:\.\w+)*"
_VALUE = r"[\w-]+(?:[.][\w-]+)*"
_LIST = rf"{_VALUE}(?:\s+or\s+{_VALUE}){{0,7}}"
_END = r"(?=\s*(?:(?:[.,;!?](?=\s|$))|$)|\s+(?:are|counts?|qualify|where|were|grouped|sorted)\b)"
_QUOTE = re.compile(r"""(?<!\w)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60]*\x60)""")


def prose(text):
    return _QUOTE.sub(lambda m: " " * len(m[0]), text)


def count_language(text):
    """Disambiguate occurrences independently. A later tally remains visible."""
    visible = prose(text)
    for m in re.finditer(r"\bcounts?\b", visible, re.I):
        before, after = visible[:m.start()], visible[m.end():]
        if (re.search(r"\b(?:not|never|don't|without|(?:ones?|rows?|records?|events?|entries|items?)\s+(?:that|which)|people\s+who)\s+$", before, re.I)
                or re.search(r"\b(?:can|could|may|cannot|able\s+to)\s+$", before, re.I)
                and re.match(r"\s+on\b", after, re.I)
                or re.match(r"\s+(?:towards?|as\s+(?:a|an|eligible|valid))\b", after, re.I)
                or re.search(r"\b(?:field|column|attribute)(?:\s+(?:named|called))?\s+$|[=<>]\s*$", before, re.I)
                or (re.search(rf"\b(?:(?:where|with|whose)\s+{_NAME}\s+(?:is|equals?|equal\s+to)|"
                              rf"(?:in|with)\s+{_NAME})\s+{_LIST}\s+$", before, re.I)
                    and re.match(r"(?:\s+for\b|\s*[.;!?]|$)", after, re.I)
                    and not re.search(r"\b(?:event|record|the|total|request|row|and|or)\s+$", before, re.I))
                or (re.search(r"\b(?:show(?:ing)?|return|display)\s+only\s+[^.;?!]*(?:and|,)\s+$", before, re.I)
                    and re.search(r"""\b(?:field|column)\s+(?:named|called)\s+['"]?count\b""", text, re.I))):
            visible = before + " " * len(m[0]) + after
    return visible


def membership(text, *, observed=()):
    """Recognize bounded positive clauses. Do not flatten negation or mixed OR."""
    visible = prose(text)
    patterns = (
        rf"\b(?:events?|rows?|records?|entries|items?)\s+(?:marked|tagged|labeled|labelled|flagged)\s+"
        rf"(?P<values>{_LIST})\s+(?:in|under)\s+(?P<field>{_NAME}){_END}",
        rf"\b(?:where|whose|with)\s+(?P<field>{_NAME})\s+(?:is|equals?|equal\s+to)\s+"
        rf"(?P<values>{_VALUE}(?:\s+or\s+{_VALUE}){{1,7}}){_END}",
        rf"\b(?:with|in)\s+(?P<field>{_NAME})\s+(?P<values>{_LIST})"
        rf"(?=\s+(?:are\s+(?:the\s+)?(?:only\s+)?ones|counts?\s+(?:towards?|for))\b)",
        rf"\b(?:include|retain|keep)\s+only\s+\w+\s+with\s+(?P<field>{_NAME})\s+(?P<values>{_LIST}){_END}",
    )
    for pattern in patterns:
        for m in re.finditer(pattern, visible, re.I):
            prefix = re.split(r"[.;?!]", visible[:m.start()])[-1]
            if re.search(r"\b(?:exclud\w*|except|omit\w*|not|never|without|ignore|or|reject\w*)\b", prefix, re.I):
                continue
            values = re.split(r"\s+or\s+", m["values"], flags=re.I)
            if any(v.lower() in {"missing", "present", "null", "not", "is", "a", "the", "only", "no"} for v in values):
                continue
            if m["field"].lower() in {"index", "sourcetype", "source", "earliest", "latest"}:
                continue
            if pattern == patterns[-1]:
                # Bare noun pairs can be ordinary prose. Only make a writer suggestion
                # after field discovery, never add them to ingest-owned authority.
                if m["field"] not in observed or any(v in observed for v in values):
                    continue
            yield m.span(), m["field"], list(dict.fromkeys(values))


def individual_rows(text):
    return bool(re.search(
        r"\b(?:a|one|each)\s+(?:separate\s+)?(?:line|row|entry)\s+(?:per|for\s+(?:each|every))\b|"
        r"\b(?:each|every)\s+(?:\w+\s+)?(?!tracked\b)\w+\s+(?:separately|its\s+own\s+row|individually)\b|"
        r"\b(?:list|show|display|return)\s+(?:each|every)\b|\b(?:list|show)\s+[^.;!?]{1,50}\bindividually\b",
        text, re.I))


def report_shape(text, projection, measures, dimensions, literal, exact):
    """Do not group on row IDs and sort keys. Keep aggregate partitions separate."""
    q = prose(text)
    detail = individual_rows(q)
    if not measures and (detail or projection and re.search(r"\b(?:show|display|return|list|keep)\b", q, re.I)) and not re.search(
            r"\b(?:group(?:ed)?|rank|top|breakdown|distribution|by\s+time|distinct|unique|pivot)\b", q, re.I):
        return measures, [], [], True
    if not measures:
        return measures, dimensions, literal, exact
    group = re.search(
        rf"\b(?:per|for\s+(?:each|every))\s+(?:(?:distinct|unique)\s+combination\s+of\s+)?"
        rf"({_NAME}(?:\s+and\s+{_NAME}){{0,5}})(?=\s*(?:[?.,!;]|$)|\s+(?:I|we|as|in|give|show|compute|calculate)\b)", q, re.I)
    if group and not re.search(r"\b(?:row|line|entry)\s+$", q[:group.start()], re.I):
        fields = re.split(r"\s+and\s+", group[1], flags=re.I)
        if all(f in projection or re.search(r"[_A-Z]", f) for f in fields):
            dimensions, literal, exact = fields, fields, True
    if len(measures) == 1 and measures[0]["function"] in {"dc", "count"}:
        name = re.search(rf"\b(?:(?:call|name)\s+(?:that|the|this)\s+count|(?:the\s+)?count\s+as)\s+({_NAME})\b", q, re.I)
        heading = re.search(rf"\buse\s+({_NAME})\s+as\s+(?:the\s+)?(?:heading|label|column\s+name)\b", q, re.I)
        if not name and not heading and group:
            candidate = re.match(rf"\s+as\s+({_NAME})\b", q[group.end():], re.I)
            if candidate and candidate[1] in projection:
                name = candidate
        if name or heading:
            measures[0] = dict(measures[0], name_hint=(name or heading)[1])
    for func, word in (("sum", "sum"), ("avg", "average|mean")):
        indexes = [i for i, v in enumerate(measures) if v["function"] == func]
        matches = list(re.finditer(rf"\b(?:{word})\s+(?:of\s+)?({_NAME})(?=\s+(?:under|for|by|as|and)\b|[,;!?]|[.]?$)", q, re.I))
        if len(indexes) != 1 or len(matches) != 1:
            continue
        source = matches[0][1]
        rest = re.split(r"[.;!?]|\b(?:sum|mean|average|count|minimum|maximum)\b", q[matches[0].end():], flags=re.I)[0]
        alias = re.search(rf"\b(?:under\s+(?:the\s+)?(?:heading|label)|labell?ed|label\s+the\s+total|as)\s+({_NAME})\b", rest, re.I)
        if alias and alias[1].lower() in {"a", "an", "the", "percentage", "percent", "part"}:
            alias = None
        if (alias and alias[1] in projection) or re.search(r"[_A-Z]", source) or source in projection:
            item = dict(measures[indexes[0]], field_hint=source, explicit_measure_field=True, field_is_literal=True)
            if alias:
                item["name_hint"] = alias[1]
            measures[indexes[0]] = item
    return measures, dimensions, literal, exact


def report_context(question, projection):
    """Writer guidance only. Never grants scope or manufactures executable SPL."""
    q = prose(question)
    clauses = list(membership(question))
    members = [{"field": field, "values": values} for _, field, values in clauses]
    if not members and not (projection and individual_rows(q)):
        return {}
    facts = {}
    if members:
        facts["include_before_calculation"] = members
    event_key = re.search(r"\b(?:each|every|per)\s+(?:(?:eligible|matching|contributing|qualifying)\s+)?"
                          r"(?:event|record|item|entry|row)\b", q, re.I)
    if individual_rows(q) and (event_key or not re.search(r"\b(?:counts?|how\s+many|number\s+of)\b", count_language(q), re.I)):
        facts["output_rows"] = "preserve individual events, including when attaching group totals"
    for m in re.finditer(rf"\b(?:with|only|where)\s+({_NAME})\s+(?:set\s+to|equal\s+to|is)\s+({_VALUE})\b", q, re.I):
        if any(start <= m.start() < end for (start, end), _, _ in clauses):
            continue
        if not any(x["field"] == m[1] and m[2] in x["values"] and len(x["values"]) > 1 for x in members):
            continue
        if re.search(r"\b(?:row|line|list|display|show)\b[^.;!?]*$", q[:m.start()], re.I) or re.match(r"\s+may\s+appear\b", q[m.end():], re.I):
            facts["display_after_calculation"] = {"field": m[1], "value": m[2]}
    source = re.search(
        rf"\b(?:(existing|original|native)\s+field|(?:raw\s+)?(xml|json)\s+(?:value|attribute|element|path)\s+(?:at|from))\s+"
        rf"({_NAME}(?:\{{@\w+\}})?)\s+(?:(?:to\s+)?appear\s+under|as|named|renamed\s+to)\s+({_NAME})\b", q, re.I)
    if source:
        facts["requested_source"] = {"kind": source[2] or "field", "source": source[3], "output": source[4]}
    if projection and members:
        limit = re.search(r"\b(?:keep|return|show|take)\s+(?:the\s+)?first\s+(?:([1-9]\d{0,3})\s+)?rows?\s+overall\b", q, re.I)
        if limit:
            facts["overall_limit_after_sort"] = int(limit[1] or 1)
    return facts


def discovered_filter_hints(question, field_bind_output):
    """A source name can disambiguate prose but cannot prove a value or grant scope."""
    if not isinstance(field_bind_output, dict):
        return []
    discovery = field_bind_output.get("field_discovery")
    if not isinstance(discovery, dict):
        return []
    fields = discovery.get("available_fields")
    if not isinstance(fields, (list, tuple)) or not all(isinstance(v, str) for v in fields):
        return []
    known = {span for span, _, _ in membership(question)}
    return [{"field": field, "values": values, "status": "advisory_only"}
            for span, field, values in membership(question, observed=set(fields)) if span not in known]
