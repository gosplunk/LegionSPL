#!/usr/bin/env python3
"""Read-only query policy checks for lab Splunk query arguments."""

from __future__ import annotations

import re
from typing import Any

FORBIDDEN_QUERY_TERMS = (
    "| outputlookup",
    "| collect",
    "| delete",
    "| rest",
    "| script",
)

# Command tokens, rather than pipe formatting, define the read-only boundary.
# Indirect search execution cannot be inspected safely from the outer query.
FORBIDDEN_COMMANDS = frozenset({
    "outputlookup", "outputcsv", "collect", "mcollect", "meventcollect",
    "tscollect", "delete", "rest", "script", "runshell", "sendalert", "sendemail", "map",
})


def assert_no_unresolved_regex_slots(query: str) -> None:
    """A template is never executable, regardless of its source or entry point."""
    if "__LEGION_REX_SLOT" in str(query):
        raise ValueError("execution_blocked:unresolved_regex_slot")


def initial_query_command(query: str) -> tuple[str, bool]:
    """Read one initial command and an optional single pipeline separator.

    The leading separator is legal for an explicit search, but an empty stage,
    a quoted command, or a sequence of separators is not an exemption. The
    query itself is left untouched for all subsequent policy and semantic checks.
    """
    match = re.match(r"^\s*(\|\s*)?([A-Za-z_][A-Za-z_0-9]*)\s+\S", str(query or ""))
    return (match.group(2).casefold(), bool(match.group(1))) if match else ("", False)


def forbidden_query_command(query: str) -> str:
    """Find write/indirect commands, including subsearches, outside literals.

    This is a lexical policy check, not a replacement for Splunk's parser.
    Quoted pipeline text is data; the same text inside map is executable, so
    map itself is prohibited. Unknown custom commands remain a deployment
    capability boundary enforced by the read-only Splunk account.
    """
    quote = ""
    escaped = False
    command_start = True
    offset = 0
    while offset < len(query):
        char = query[offset]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            offset += 1
            continue
        if char == "\\" and offset + 1 < len(query) and query[offset + 1] in ("\\", "\"", "'"):
            # An escaped literal quote does not begin a quoted search value.
            offset += 2
            continue
        if char in ("\"", "'"):
            quote = char
            command_start = False
        elif char in "|[":
            command_start = True
        elif command_start and char.isspace():
            pass
        elif command_start:
            match = re.match(r"[A-Za-z_][A-Za-z_0-9]*", query[offset:])
            command_start = False
            if match:
                command = match.group().casefold()
                if command in FORBIDDEN_COMMANDS:
                    return command
                offset += len(match.group())
                continue
        offset += 1
    return ""

INLINE_CONTROL_PATTERNS = (
    (re.compile(r"\bearliest_time\s*=", flags=re.IGNORECASE), "earliest_time"),
    (re.compile(r"\blatest_time\s*=", flags=re.IGNORECASE), "latest_time"),
    (re.compile(r"\brow_limit\s*=", flags=re.IGNORECASE), "row_limit"),
)

HOST_CONSTRAINT_PATTERN = re.compile(r"\bhost\s+IN\s*\(([^)]*)\)", flags=re.IGNORECASE)
HOST_CONSTRAINT_STOPWORDS = frozenset(
    {
        "a",
        "all",
        "an",
        "any",
        "being",
        "host",
        "is",
        "most",
        "that",
        "the",
        "was",
        "were",
        "which",
    }
)


def _extract_indexes(query: str) -> list[str]:
    matches = re.findall(r"index\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s|()]+))", query, flags=re.IGNORECASE)
    vals: list[str] = []
    for a, b, c in matches:
        v = (a or b or c or "").strip()
        if v:
            vals.append(v)
    out: list[str] = []
    for v in vals:
        if v not in out:
            out.append(v)
    return out


def _question_allows_internal_indexes(question: str) -> bool:
    q = (question or "").lower()
    allow_terms = (
        "splunk internal",
        "internal index",
        "_internal",
        "_audit",
        "splunk auth",
        "splunk login",
        "splunk logins",
        "internal auth",
        "audittrail",
        "splunk platform",
        "platform health",
        # "splunk internal health" is the canonical phrasing, but natural
        # possessive variants like "Splunk's own internal health" break a
        # rigid "splunk internal" substring match. "internal health" alone is
        # specific enough to stand on its own here.
        "internal health",
        "scheduler",
        "saved search",
        "splunkd",
        "forwarder",
        "deployment client",
        "license usage",
        "license quota",
        "heartbeat",
    )
    return any(term in q for term in allow_terms) or bool(
        re.search(
            r"\bsplunk\b.*\b(?:auth(?:entication)?s?|logins?|logons?|sign[ -]?ins?)\b",
            q,
        )
    )


def _validate_host_constraints(query: str, question: str) -> tuple[bool, str]:
    question_lower = str(question or "").lower()
    for match in HOST_CONSTRAINT_PATTERN.finditer(str(query or "")):
        values = [
            item.strip().strip("\"'").lower()
            for item in match.group(1).split(",")
            if item.strip().strip("\"'")
        ]
        for value in values:
            if value in HOST_CONSTRAINT_STOPWORDS:
                return False, f"fabricated_host_constraint:{value}"
            if value != "*" and value not in question_lower:
                return False, f"host_constraint_not_explicit:{value}"
    return True, "host_constraints_ok"


def validate_query_args(
    query_args: dict[str, Any],
    *,
    question: str = "",
    max_row_limit: int = 200,
) -> tuple[bool, str]:
    """Validate planned Splunk query args against a minimal lab safety policy."""
    query = str(query_args.get("query", "")).strip()
    earliest = str(query_args.get("earliest_time", "")).strip()
    latest = str(query_args.get("latest_time", "")).strip()
    row_limit = query_args.get("row_limit")

    if not query:
        return False, "missing_query"
    try:
        assert_no_unresolved_regex_slots(query)
    except ValueError:
        return False, "unresolved_regex_slot"
    forbidden = forbidden_query_command(query)
    if forbidden:
        return False, f"forbidden_query_term:| {forbidden}"
    command, leading_separator = initial_query_command(query)
    if command != "search" and not (command == "tstats" and leading_separator):
        return False, "query_must_start_with_search"
    for pattern, label in INLINE_CONTROL_PATTERNS:
        if pattern.search(query):
            return False, f"query_contains_inline_control:{label}"
    host_constraints_ok, host_constraints_reason = _validate_host_constraints(query, question)
    if not host_constraints_ok:
        return False, host_constraints_reason
    if question:
        from question_intelligence import validate_query_dataset_locks

        dataset_locks_ok, dataset_locks_reason = validate_query_dataset_locks(question, query)
        if not dataset_locks_ok:
            return False, dataset_locks_reason

    if not earliest or not latest:
        return False, "missing_time_bounds"

    if not isinstance(row_limit, int):
        return False, "row_limit_must_be_int"
    if row_limit < 1:
        return False, "row_limit_must_be_positive"
    if row_limit > max_row_limit:
        return False, f"row_limit_exceeds_max:{max_row_limit}"

    # Hard rule: internal indexes are excluded by default unless the question explicitly asks for them.
    allows_internal = _question_allows_internal_indexes(question)
    indexes = _extract_indexes(query)
    if not allows_internal:
        for idx in indexes:
            if idx == "_*":
                continue
            if idx.startswith("_"):
                return False, "internal_index_requires_explicit_question_context"
        lowered_q = query.lower()
        if "index=*" in lowered_q and "not index=_*" not in lowered_q and "index!=_*" not in lowered_q:
            return False, "wildcard_index_requires_internal_exclusion"

    return True, "query_policy_ok"
