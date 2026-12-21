#!/usr/bin/env python3
"""Normalize common SPL writer defects before validation/scoring."""

from __future__ import annotations

import re
from typing import Any

from environment_profile import load_environment_profile


def normalize_search_prefix(query: str) -> str:
    """Make SPL's implicit search command explicit without changing its terms."""
    text = query.strip()
    from query_policy import initial_query_command, FORBIDDEN_COMMANDS
    command, leading_separator = initial_query_command(text)
    if command in FORBIDDEN_COMMANDS:
        return text  # An explicit command must retain its policy identity.
    if command == 'search' and leading_separator:
        # One recognized explicit search separator is syntax-equivalent. Never
        # remove a generating-command separator, empty stage, or quoted pipe.
        explicit = re.match(r"\|\s*(?i:search)\s+", text)
        return 'search ' + text[explicit.end():]
    explicit = re.match(r"(?i:search)\s+", text)
    if explicit:
        return "search " + text[explicit.end():]
    if text and not text.startswith("|"):
        return "search " + text
    return text


def _split_sourcetype_token(token: str) -> tuple[str, str]:
    """Split a raw sourcetype token into (value, trailing_structural_chars).

    A bare regex match for `sourcetype=X` can accidentally swallow trailing SPL
    syntax that isn't part of the value, e.g. the closing paren in
    `(sourcetype=syslog)`. That trailing punctuation must be preserved by the
    caller (re-appended after the quoted value) or the query's parens/lists go
    unbalanced once the sourcetype is normalized or dropped.
    """
    text = str(token or "").strip()
    trailing = ""
    while text and text[-1] in ")]},":
        trailing = text[-1] + trailing
        text = text[:-1]
    text = text.strip('"').strip("'").strip()
    return text, trailing


def _clean_sourcetype_token(token: str) -> str:
    value, _trailing = _split_sourcetype_token(token)
    return value


def normalize_sourcetype_clauses(query: str) -> str:
    """Quote bare dataset tokens without changing literals or identities.

    Quoted strings are copied as complete lexical units. In particular a
    search term containing ``sourcetype=...`` is data, and quoted sourcetype
    punctuation and repeated spaces are meaningful bytes.
    """
    text = str(query or "")
    parts = []
    position = 0
    while position < len(text):
        char = text[position]
        if char in {"\"", "'"}:
            start, quote = position, char
            position += 1
            while position < len(text):
                if text[position] == "\\":
                    position += 2
                elif text[position] == quote:
                    position += 1
                    break
                else:
                    position += 1
            parts.append(text[start:position])
            continue
        match = re.match(r"sourcetype=([^\s|\"']+)", text[position:], re.I)
        if match and (position == 0 or text[position-1] not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-"):
            value, trailing = _split_sourcetype_token(match.group(1))
            parts.append(f'sourcetype="{value}"{trailing}')
            position += match.end()
        else:
            parts.append(char)
            position += 1
    return "".join(parts).strip()


def _known_sourcetypes(profile: dict[str, Any] | None) -> set[str]:
    profile = profile if isinstance(profile, dict) else load_environment_profile()
    st_to_idx = profile.get("sourcetype_to_indexes", {}) if isinstance(profile, dict) else {}
    if not isinstance(st_to_idx, dict):
        return set()
    return {str(k).strip() for k in st_to_idx.keys() if str(k).strip()}


HALLUCINATED_SOURCETYPE_MAP = {
    "auth-too_small": "auth.log",
    "auth-4": "auth.log",
    "auth-too-small": "auth.log",
}


def _remap_hallucinated_sourcetypes(query: str, known: set[str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        value = _clean_sourcetype_token(match.group(1))
        mapped = HALLUCINATED_SOURCETYPE_MAP.get(value.lower())
        matches = {name for name in known if mapped and name.casefold() == mapped.casefold()}
        if len(matches) == 1:
            return f'sourcetype="{next(iter(matches))}"'
        # Inventory may contain case-distinct identities in different indexes.
        # Cleanup must preserve observed literals; only the index-aware
        # environment identity resolver may canonicalize their spelling.
        return match.group(0)

    return re.sub(r'sourcetype="([^"]+)"', _repl, query, flags=re.IGNORECASE)


_OR_CHAIN_RE = re.compile(
    r'sourcetype="[^"]+"(?:\s+OR\s+sourcetype="[^"]+")+',
    re.IGNORECASE,
)
_ST_TOKEN_RE = re.compile(r'sourcetype="([^"]+)"', re.IGNORECASE)


def drop_invented_sourcetypes(query: str, *, profile: dict[str, Any] | None = None) -> str:
    """Gracefully degrade sourcetype `OR` lists that include an unknown value.

    Sourcetypes are commonly written as `OR` lists (e.g.
    `(sourcetype=a OR sourcetype=b)`). If at least one alternative in the list
    is a known sourcetype, the query degrades gracefully by dropping only the
    unknown alternative(s) and deduping the rest, rather than hard-failing the
    whole query -- so a canonical or LLM-written query isn't blocked just
    because one option in a list happens to be absent from this environment's
    observed sourcetype inventory.

    This only touches multi-member `OR` chains. A standalone `sourcetype=X`
    with no `OR` alternative, or a chain where *every* member is unknown, is
    left untouched deliberately -- there is nothing valid to fall back to, so
    the downstream structural validator should still hard-block it as a likely
    wholesale hallucination.
    """
    known = _known_sourcetypes(profile)
    if not known:
        return query
    text = normalize_sourcetype_clauses(query)
    text = _remap_hallucinated_sourcetypes(text, known)

    def _replace_chain(match: re.Match[str]) -> str:
        chain = match.group(0)
        members = _ST_TOKEN_RE.findall(chain)
        known_folded = {name.casefold() for name in known}
        known_members = [m for m in members if m.casefold() in known_folded]
        if not known_members:
            return chain
        seen: set[str] = set()
        deduped: list[str] = []
        for value in known_members:
            if value not in seen:
                seen.add(value)
                deduped.append(value)
        return " OR ".join(f'sourcetype="{value}"' for value in deduped)

    text = _OR_CHAIN_RE.sub(_replace_chain, text)
    return re.sub(r"\s{2,}", " ", text).strip()


def normalize_writer_query(
    query: str,
    *,
    profile: dict[str, Any] | None = None,
    drop_unknown_sourcetypes: bool = False,
) -> str:
    text = normalize_sourcetype_clauses(query)
    if drop_unknown_sourcetypes:
        text = drop_invented_sourcetypes(text, profile=profile)
    return text
