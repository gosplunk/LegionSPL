"""Bounded request-owned output and ordering grammar.

Source identifiers, semantic role names and literal result columns are separate
namespaces. This module captures explicit lexical lists and ordering clauses;
it never binds roles to source fields or infers a dataset from an output name.
"""
from __future__ import annotations
from dataclasses import dataclass
import re

_IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_.:]*"
_BOUNDARY = r"(?=\s+(?:ordered|order\s+by|alphabetically|numerically|in\s+that\s+order|for|where|from)\b|[.;\n]|$)"


@dataclass(frozen=True)
class RequestedRex:
    input_field: str
    output_field: str
    pattern: str | None
    declaration: tuple[int, int]

    def prose(self, question: str) -> str:
        start, end = self.declaration
        return question[:start] + " " * (end - start) + question[end:]

    def field_phrases(self) -> set[str]:
        # Bind descriptive phrases only to the explicitly extracted identifier.
        words = re.sub(r"([A-Z])([A-Z][a-z])", r"\1 \2", self.output_field)
        words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", words)
        words = re.split(r"[_.: ]+", words.casefold())
        return {" ".join(words[i:]) for i in range(len(words))} | {self.output_field.casefold()}

    def excludes_unmatched_values(self, prose: str) -> bool:
        # Bind only descriptions of this extracted field, never another
        # missing value elsewhere in the request.
        names = "|".join(re.escape(name) for name in sorted(self.field_phrases(), key=len, reverse=True))
        return bool(re.search(r"\b(?:exclude|omit)\s+(?:events|records)\s+(?:where\s+the\s+extraction\s+found\s+no|with\s+no\s+extracted)\s+(?:"
                              + names + r")(?=[.,;?!]|\s*(?:$|and\s+(?:return|show|list)\b))", prose, re.I))

    def ranks_values(self, prose: str) -> bool:
        match = re.search(r"\bmost\s+frequent\s+(?:extracted\s+)?([\w ]+?)(?=\s+(?:with|and)\b|[.,;!?]|$)", prose, re.I)
        if not match:
            return False
        target = match[1].strip().casefold()
        return target in self.field_phrases() or target.removesuffix("s") in self.field_phrases()


def requested_rex(question: str) -> RequestedRex | None:
    """Read the declared source, capture and verbatim PCRE before parsing prose."""
    question = str(question or "")
    field = r"[A-Za-z_][A-Za-z0-9_]*"
    literal = r'`(?P<code>[^`\n]+)`|"(?P<quoted>(?:\\.|[^"\\\n])+)"|(?P<bare>\S+?)'
    match = re.search(
        rf"\bextract\s+({field})\s+from\s+({field})\s+using\s+rex\s+with\s+"
        rf"(?:this\s+|the\s+)?exact\s+pattern\s*:\s*(?:{literal})(?=\.(?:\s|$)|\s*$)",
        question, re.I,
    )
    if match:
        pattern = next(value for value in match.groupdict().values() if value is not None)
        return RequestedRex(match[2], match[1], pattern, match.span())
    match = re.search(
        rf"\bextract\s+(?:the\s+)?(?:numeric\s+)?[\w ]+?\s+(?:directly\s+)?from\s+"
        rf"(?:the\s+)?raw\s+(?:XML|text)\s+into\s+(?:a\s+)?(?:new\s+)?field\s+named\s+({field})\b",
        question, re.I,
    )
    if match:
        return RequestedRex("_raw", match[1], None, match.span())
    return None


def _output_item(item: str) -> str | None:
    """Read an output name, never reinterpret a source or semantic role."""
    item = re.sub(r"^(?:the\s+)?(?:existing|original|native)\s+field\s+", "", item.strip(), flags=re.I)
    direct = re.fullmatch(rf"({_IDENTIFIER})(?:\s*\([^()]*\))?", item)
    if direct:
        return direct.group(1)
    alias = re.fullmatch(
        rf"[A-Za-z_][A-Za-z0-9_.:\s()-]*?\s+(?i:as)\s+({_IDENTIFIER})(?:\s*\([^()]*\))?", item)
    return alias.group(1) if alias else None


def _columns(body: str) -> tuple[str, ...]:
    # Commas/and inside a parenthetical description do not separate columns.
    items, start, depth, position = [], 0, 0, 0
    while position < len(body):
        character = body[position]
        if character == "(":
            depth += 1
            if depth > 1:
                return ()
        elif character == ")":
            depth -= 1
            if depth < 0:
                return ()
        if depth == 0:
            separator = re.match(r",\s*(?:and\s+)?|\s+and\s+", body[position:], re.I)
            if separator:
                items.append(body[start:position].strip())
                position += separator.end()
                start = position
                continue
        position += 1
    if depth != 0:
        return ()
    items.append(body[start:].strip())
    names = tuple(_output_item(item) for item in items)
    if 1 < len(names) <= 32 and all(names):
        return tuple(dict.fromkeys(names))
    return ()


def _declaration_body(text: str, start: int) -> str:
    depth = 0
    for position in range(start, len(text)):
        character = text[position]
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        if depth == 0:
            if character in ";!?\n" or character == "." and (position + 1 == len(text) or text[position+1].isspace()):
                return text[start:position]
            if re.match(r"\s+(?:ordered|order\s+by|alphabetically|numerically|in\s+that\s+order|for|where|from)\b", text[position:], re.I):
                body = text[start:position].rstrip()
                # A comma can join a complete list to its ordering/scope clause.
                # Remove that one separator, never malformed empty list members.
                return body[:-1] if body.endswith(",") else body
    return text[start:]


def explicit_output_columns(text: str) -> tuple[str, ...]:
    """Read request-owned output declarations, including described aliases."""
    exact = re.search(r"\breturn\s+exactly\s+(?:these\s+)?columns\s*:\s*", text, re.I)
    if exact:
        body = _declaration_body(text, exact.end()).strip()
        columns = tuple(re.split(r"[\s,]+", body))
        if 0 < len(columns) <= 32 and all(re.fullmatch(_IDENTIFIER, item) for item in columns):
            return tuple(dict.fromkeys(columns))
        return _columns(body)
    candidates = []
    declaration = (
        r"\b(?:(?:the\s+)?(?:only\s+)?(?:headings|headers|columns|output\s+fields)"
        r"(?:,?\s+(?:from\s+left\s+to\s+right|in\s+order),?)?\s*(?:(?:should|must|will)\s+be|are|:)"
        r"|(?:show(?:ing)?|return|display|output)\s+(?:only|just)\s+(?:the\s+)?(?:fields|columns)"
        r"|showing\s+only|with\s+(?:only|just))\s+"
    )
    for match in re.finditer(declaration, text, re.I):
        columns = _columns(_declaration_body(text, match.end()).strip())
        if columns:
            candidates.append((match.start(), columns))
    for match in re.finditer(r"\b(?:show|return|display|output)(?:\s+(?:me|only))?\s+", text, re.I):
        body = _declaration_body(text, match.end()).strip()
        columns = _columns(re.sub(r"\s+followed\s+by\s+", ", ", body, flags=re.I))
        if columns:
            candidates.append((match.start(), columns))
    # Retain the existing explicit 'with ... columns' spelling.
    for match in re.finditer(rf"\bwith\s+(?:columns\s+)?(.+?)(?:\s+columns\b|{_BOUNDARY})", text, re.I):
        columns = _columns(match.group(1))
        if columns:
            candidates.append((match.start(), columns))
    return max(candidates, default=(0, ()))[1]


def _keys(body: str, *, field_bindings=None, inherited_direction: str = "asc", inherited_mode: str = "auto"):
    """Parse all members of an ordering clause; a malformed member declines it."""
    body = re.split(r"[.;\n]", body, 1)[0].strip().strip(",")
    body = re.sub(r"\s+to\s+break\s+ties\s*$", "", body, flags=re.I)
    body = re.split(r",\s*(?:with|(?:(?:break(?:ing)?\s+)?(?:remaining\s+)?ties))\b", body, 1, flags=re.I)[0]
    parts = re.split(r"\s*,\s*(?:then\s+)?|\s+then\s+", body, flags=re.I)
    result = []
    bindings = field_bindings or {}
    bound_phrases = "|".join(re.escape(key) for key in sorted(bindings, key=len, reverse=True))
    field_pattern = f"{bound_phrases}|{_IDENTIFIER}" if bindings else _IDENTIFIER
    for position, part in enumerate(parts):
        part = part.strip().strip(",")
        part = re.sub(r"^(?i:the)\s+(?=(?i:most|greatest|largest|least|fewest|smallest)\b)", "", part)
        direction_match = re.search(r"\s+(ascending|descending)$", part, re.I)
        direction = direction_match.group(1) if direction_match else None
        if direction_match:
            part = part[:direction_match.start()]
        if position:
            part = re.sub(r"^(?i:by)\s+", "", part)
        # Clause-level comparison applies to each member of 'host and Image'.
        match = re.fullmatch(
            rf"(?:(most|greatest|largest|least|fewest|smallest)\s+)?"
            rf"(?:(numeric|numerical|alphabetic|alphabetical)\s+)?"
            rf"((?:event\s+count|{field_pattern})(?:\s+and\s+{_IDENTIFIER})*)"
            rf"(?:\s+(alphabetically|lexicographically|numerically))?", part, re.I)
        if not match:
            return []
        magnitude, prefix, fields, suffix = match.groups()
        if not result and not (magnitude or prefix or suffix or direction or inherited_mode != "auto"):
            return []
        current_direction = ("desc" if magnitude and magnitude.casefold() in {"most", "greatest", "largest"} else
                             "asc" if magnitude else
                             "desc" if direction and direction.casefold() == "descending" else
                             "asc" if direction or suffix else inherited_direction)
        comparison = suffix or prefix or ""
        mode = ("num" if comparison.casefold().startswith("numeric") else
                "str" if comparison else inherited_mode)
        result.extend((field, current_direction, mode) for field in re.split(r"\s+and\s+", fields, flags=re.I))
    return result


def _compatible_keys(candidates, field_bindings):
    """Compare aliases for consistency while preserving the original lexical keys."""
    bindings = field_bindings or {}
    def bound(keys):
        return [(bindings.get(field.casefold(), field), direction, mode) for field, direction, mode in keys]

    longest = max(candidates, key=len)
    return all(bound(keys) == bound(longest[:len(keys)]) for keys in candidates)


def _separate_projection_order(text: str) -> str:
    """Keep explicit report sort keys separate from the order of projected columns."""
    text = re.sub(r"\b(?:use|apply)\s+([^.;!?]{1,256}?\s+(?:ascending|descending))\s+for\s+(?:sorting|ordering)\b",
                  r"Sort by \1", text, flags=re.I)
    text = re.sub(rf"\bin\s+(ascending|descending)\s+order\s+of\s+([A-Za-z_]\w*)(?=\s*(?:$|[.;!?]))",
                  r"Sort by \2 \1", text, flags=re.I)
    return re.sub(r"\bin that order(?:\s*,)?\s+and\s+sort\s+the\s+report\s+by\s+",
                  ". Sort by ", text, flags=re.I)


def requested_ordering(text: str, *, ties_only: bool = False, field_bindings: dict[str, str] | None = None) -> list[tuple[str, str, str]]:
    """Capture explicit primary and secondary keys, in request precedence order."""
    text = _separate_projection_order(text)
    if ties_only:
        patterns = (
            r"\b(?:break(?:ing)?\s+)?(?:remaining\s+)?ties\s+by\s+([^.;\n]+)",
            r"\b(?:remaining\s+)?ties\s+(alphabetically|numerically)\s+by\s+([^.;\n]+)",
        )
    else:
        patterns = (
            r"\b(?:rank(?:ed)?\s+by|sort(?:ed)?\s+by|order(?:ed)?(?:\s+by)?)\s+([^.;\n]+)",
            r"\b(?:ordered\s+)?(alphabetically|numerically)\s+by\s+([^.;\n]+)",
            r"\bwith\s+((?:the\s+)?(?:most|greatest|largest|least|fewest|smallest)\s+[^.;\n]+)",
        )
    candidates = []
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.I):
            if not ties_only and re.search(r"\bties\s*$", text[:match.start()], re.I):
                continue
            if len(match.groups()) == 2:
                mode, body = match.groups()
                keys = _keys(body, field_bindings=field_bindings, inherited_mode="num" if mode.casefold().startswith("numeric") else "str")
            else:
                body = match.group(1)
                # ordered alphabetically by is handled by the second production.
                keys = _keys(body, field_bindings=field_bindings)
            if keys:
                if not ties_only:
                    ties = requested_ordering(text, ties_only=True, field_bindings=field_bindings)
                    if ties and keys[-len(ties):] != ties:
                        keys.extend(ties)
                candidates.append(keys)
    if not candidates:
        return []
    return max(candidates, key=len) if _compatible_keys(candidates, field_bindings) else []


def unsupported_ordering_clauses(text: str, *, field_bindings: dict[str, str] | None = None) -> list[str]:
    """Retain explicitly ordered requirements outside this bounded grammar.

    Absence of an ordering clause and inability to understand one are distinct.
    Ranking selection prose and multivalue cell sorting are not row-order clauses.
    """
    text = _separate_projection_order(text)
    unresolved = []
    primary_keys = []
    patterns = (
        r"\bwith\s+((?:the\s+)?(?:most|greatest|largest|least|fewest|smallest)\s+[^.;\n]+)",
        r"(?<![\w-])(?:rank(?:ed)?\s+by|sort(?:ed)?\s+by|order(?:ed)?(?:\s+by)?)\s+([^.;\n]+)",
        r"(?<![\w-])(?:ordered\s+)?(alphabetically|numerically|lexicographically)\s+by\s+([^.;\n]+)",
        r"(?<![\w-])(?:break(?:ing)?\s+)?(?:remaining\s+)?ties\s+(?:(alphabetically|numerically)\s+)?by\s+([^.;\n]+)",
    )
    for pattern_index, pattern in enumerate(patterns):
        for match in re.finditer(pattern, text, re.I):
            if len(match.groups()) == 2:
                comparison, body = match.groups()
                mode = "num" if comparison and comparison.casefold().startswith("numeric") else "str" if comparison else "auto"
            else:
                body = match.group(1)
                if re.match(r"(?:alphabetically|numerically|lexicographically)\s+by\b", body, re.I):
                    continue  # same clause is parsed by the comparison production
                mode = "auto"
            keys = _keys(body, field_bindings=field_bindings, inherited_mode=mode)
            if not keys:
                if pattern_index == 0:
                    # Aggregation ranking prose is owned by the measure/rank
                    # contract. This bounded literal-key reader may only use
                    # understood magnitude keys to reconcile explicit clauses.
                    continue
                unresolved.append(match.group(0)[:1000])
            elif not re.match(r"(?:break(?:ing)?\s+)?(?:remaining\s+)?ties\b", match.group(0), re.I) and not re.search(r"\bties\s*$", text[:match.start()], re.I):
                primary_keys.append(keys)
    if primary_keys and not _compatible_keys(primary_keys, field_bindings):
        unresolved.append("conflicting_explicit_ordering_clauses")
    return list(dict.fromkeys(unresolved))
