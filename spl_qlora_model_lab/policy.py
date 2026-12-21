"""Conservative native execution subset, independent of model instructions.

Unsupported advanced commands stay untested until a reviewed parser/policy can
prove their nested scopes. An outer conjunction enforces fixture tenancy even
when candidate Boolean expressions are wrong.
"""
from __future__ import annotations

import json
import re

from scripts.query_policy import forbidden_query_command, assert_no_unresolved_regex_slots


class UnsafeQuery(ValueError):
    pass


class UnsupportedQuery(UnsafeQuery):
    """Read-only construct whose scoping semantics have not been qualified."""


UNQUALIFIED_READ_COMMANDS = frozenset({"join", "append", "appendcols", "lookup", "inputlookup", "tstats", "datamodel", "transaction", "spath", "selfjoin"})


COMMANDS = frozenset({
    "search", "where", "eval", "stats", "eventstats", "streamstats", "fields", "table",
    "rename", "sort", "head", "tail", "dedup", "bin", "timechart", "chart", "top", "rare",
    "fillnull", "rex", "regex", "makemv", "mvexpand", "mvcombine", "nomv", "convert", "replace",
})


def extract_spl(response: str) -> str:
    if not isinstance(response, str) or not response.strip() or len(response) > 32768:
        raise UnsafeQuery("empty or oversized model response")
    query = response.strip()
    if query.startswith("```"):
        match = re.fullmatch(r"```(?:spl|splunk)?\s*\n(.*?)\n```", query, re.S | re.I)
        if not match:
            raise UnsafeQuery("response must contain exactly one SPL block")
        query = match[1].strip()
    return query


def stages(query):
    result, part, quote, escaped, depth = [], [], None, False, 0
    for char in query:
        if quote:
            part.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "`[];\x00\r\n":
            raise UnsafeQuery("macros, subsearches, separators and multiline SPL are not qualified")
        if char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise UnsafeQuery("unbalanced parentheses")
        elif char == "|":
            if depth:
                raise UnsafeQuery("nested pipeline")
            if not "".join(part).strip():
                raise UnsafeQuery("empty pipeline stage")
            result.append("".join(part).strip())
            part = []
            continue
        part.append(char)
    if quote or depth:
        raise UnsafeQuery("unterminated quote or parentheses")
    if not "".join(part).strip():
        raise UnsafeQuery("empty pipeline stage")
    result.append("".join(part).strip())
    return result


def scoped_query(query, scenario, allowed_indexes):
    assert_no_unresolved_regex_slots(query)
    if forbidden_query_command(query):
        raise UnsafeQuery("write or indirect command blocked")
    if re.search(r"(?i)\blookup\s*\(", query):
        raise UnsafeQuery("external lookup evaluation function is outside qualified fixture scope")
    if not set(scenario.indexes) <= set(allowed_indexes) or any(i.startswith("_") for i in scenario.indexes):
        raise UnsafeQuery("fixture indexes not in explicit lab allowlist")
    if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", scenario.tenant_field) or
        re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}", scenario.tenant_value) is None):
        raise UnsafeQuery("fixture ownership field/value required")
    if not scenario.sourcetypes or any(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_:.-]{0,127}", source) is None for source in scenario.sourcetypes):
        raise UnsafeQuery("exact qualified source types required")
    parts = stages(query)
    first = parts[0]
    if first.lower().startswith("search "):
        first = first[7:].strip()
    elif not re.match(r"(?i)^\(?\s*index\s*=", first):
        if first.split()[0].lower() in UNQUALIFIED_READ_COMMANDS:
            raise UnsupportedQuery("generating command requires its own qualified scope policy")
        raise UnsafeQuery("initial explicit indexed search required")
    if not first:
        raise UnsafeQuery("empty search")
    # Scope/time controls come only from qualified fixture metadata.
    if re.search(r"(?i)\b(?:earliest|latest|earliest_time|latest_time|index)\s*(?:!=|IN\s*\()", query):
        raise UnsafeQuery("unsupported scope expression")
    if re.search(r"(?i)\b(?:earliest|latest|earliest_time|latest_time)\s*=", query):
        raise UnsafeQuery("inline time controls require separate qualification")
    indexes = re.findall(r"(?i)\bindex\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s()|]+))", first)
    if not indexes or any((a or b or c) not in scenario.indexes for a, b, c in indexes):
        raise UnsafeQuery("candidate index scope outside fixture")
    for stage in parts[1:]:
        command = re.match(r"[A-Za-z_][A-Za-z_0-9]*", stage)
        if command and command[0].lower() in UNQUALIFIED_READ_COMMANDS:
            raise UnsupportedQuery("read-only command requires additional policy qualification")
        if not command or command[0].lower() not in COMMANDS:
            raise UnsafeQuery("unqualified pipeline command")
        if re.search(r"(?i)\bindex\s*=", stage):
            raise UnsafeQuery("index selectors permitted only in first search")
    indexes_guard = " OR ".join(f"index={json.dumps(i)}" for i in scenario.indexes)
    sources_guard = " OR ".join(f"sourcetype={json.dumps(s)}" for s in scenario.sourcetypes)
    guard = f"({indexes_guard}) AND {scenario.tenant_field}={json.dumps(scenario.tenant_value)} AND ({sources_guard})"
    return f"search ({guard}) AND ({first})" + "".join(" | " + p for p in parts[1:])
