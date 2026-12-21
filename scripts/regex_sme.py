"""Versioned Regex SME contracts and deterministic Splunk-native qualification.

No local regex engine decides extraction correctness. Patterns are compiled and
qualified by bounded synthetic searches through the existing Splunk boundary.
Representative values and model responses are deliberately absent from reports.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Callable

VERSION = "1.0"
SLOT_PREFIX = "__LEGION_REX_SLOT_"
SLOT_RE = re.compile(r"__LEGION_REX_SLOT_(rx[0-9]+)__")
FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
INPUT_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.:-]*\Z")
MAX_SLOTS = 8
MAX_EVENTS = 8
MAX_EVENT_CHARS = 2048
MAX_PATTERN_CHARS = 2048
PCRE_LIMITS = "(*LIMIT_MATCH=100000)(*LIMIT_RECURSION=1000)"
CAPTURE_TYPES = {"string", "number", "integer", "boolean"}
REQUEST_KEYS = {"version", "slot_id", "command", "input_field", "requested_captures", "representative_events", "intent", "missing_policy", "malformed_policy", "row_retention_policy"}
RESPONSE_KEYS = {"version", "slot_id", "pattern", "captures", "confidence", "caveats"}
REGEX_RESPONSE_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": sorted(RESPONSE_KEYS),
    "properties": {
        "version": {"const": VERSION}, "slot_id": {"type": "string", "pattern": "^rx[0-9]+$"},
        # Some deployed Ollama grammar compilers reject maxLength on nullable
        # strings. The deterministic response validator enforces the same
        # pattern bound before any native qualification or assembly.
        "pattern": {"type": ["string", "null"]},
        "captures": {"type": "array", "items": {"type": "object", "additionalProperties": False,
            "required": ["field", "type"], "properties": {"field": {"type": "string"}, "type": {"enum": sorted(CAPTURE_TYPES)}}}},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "caveats": {"type": "array", "items": {"type": "string"}},
    },
}
REGEX_SYSTEM_PROMPT = """You are a regex extraction specialist used by LegionSPL.
Produce only the regex payload requested by the versioned extraction contract. Do not write SPL.
Use only the supplied representative evidence; never invent fields or unsupported formats.
Required named captures must exactly match requested capture names. Use Splunk rex PCRE syntax.
Preserve events with missing or malformed values according to the request. Never invent values.
If evidence is insufficient for reliable extraction, abstain with pattern=null, captures=[], confidence=0,
and explain briefly in caveats. Return strict structured JSON only with exactly these keys:
version, slot_id, pattern, captures, confidence, caveats. version must be "1.0".
A successful pattern is only a regex string, never search/rex/eval/stats/table commands or a full query.
Copy requested_captures unchanged into captures, including each field/type pair.
Capture types are requested semantic output types even though rex captures text; the SPL Writer owns downstream casts and analytics.
"""


class RegexContractError(ValueError):
    """Safe fixed reason codes, without events, patterns, or provider secrets."""


def slot_token(slot_id: str) -> str:
    if not re.fullmatch(r"rx[0-9]+", str(slot_id)):
        raise RegexContractError("REGEX_SLOT_ID_INVALID")
    return f"{SLOT_PREFIX}{slot_id}__"


def _closed(value: Any, keys: set[str], code: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise RegexContractError(code)
    return value


def validate_captures(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or not 1 <= len(value) <= 16:
        raise RegexContractError("REGEX_CAPTURES_INVALID")
    names: set[str] = set()
    for capture in value:
        _closed(capture, {"field", "type"}, "REGEX_CAPTURE_SCHEMA_INVALID")
        if not isinstance(capture["field"], str) or not FIELD_RE.fullmatch(capture["field"]) or capture["field"].startswith("_legion_"):
            raise RegexContractError("REGEX_CAPTURE_NAME_INVALID")
        if capture["field"] in names or not isinstance(capture["type"], str) or capture["type"] not in CAPTURE_TYPES:
            raise RegexContractError("REGEX_CAPTURE_DUPLICATE_OR_TYPE_INVALID")
        names.add(capture["field"])
    return value


def validate_request(value: Any) -> dict[str, Any]:
    request = _closed(value, REQUEST_KEYS, "REGEX_REQUEST_SCHEMA_INVALID")
    if request["version"] != VERSION or request["command"] != "rex":
        raise RegexContractError("REGEX_REQUEST_VERSION_OR_COMMAND_INVALID")
    if not isinstance(request["slot_id"], str):
        raise RegexContractError("REGEX_SLOT_ID_INVALID")
    slot_token(request["slot_id"])
    if not isinstance(request["input_field"], str) or not INPUT_FIELD_RE.fullmatch(request["input_field"]):
        raise RegexContractError("REGEX_INPUT_FIELD_INVALID")
    validate_captures(request["requested_captures"])
    events = request["representative_events"]
    if not isinstance(events, list) or len(events) > MAX_EVENTS or any(not isinstance(event, str) or len(event) > MAX_EVENT_CHARS for event in events):
        raise RegexContractError("REGEX_EVIDENCE_BOUNDS_INVALID")
    if not isinstance(request["intent"], str) or not 1 <= len(request["intent"]) <= 1000:
        raise RegexContractError("REGEX_INTENT_INVALID")
    if request["missing_policy"] != "NULL" or request["malformed_policy"] != "NULL" or request["row_retention_policy"] != "KEEP_EVENT_WITH_NULL":
        raise RegexContractError("REGEX_RETENTION_POLICY_UNSUPPORTED")
    return request


def named_captures(pattern: str) -> list[str]:
    # Inspect group declarations only outside escapes and character classes.
    names: list[str] = []
    in_class = False
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\":
            i += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif not in_class and char == "(":
            match = re.match(r"\(\?(?:P<|<)([A-Za-z_][A-Za-z0-9_]*)>", pattern[i:])
            if match:
                names.append(match.group(1))
        i += 1
    return names


def validate_response(request: dict[str, Any], value: Any) -> dict[str, Any]:
    validate_request(request)
    response = _closed(value, RESPONSE_KEYS, "REGEX_RESPONSE_SCHEMA_INVALID")
    if response["version"] != VERSION or response["slot_id"] != request["slot_id"]:
        raise RegexContractError("REGEX_RESPONSE_IDENTITY_INVALID")
    confidence = response["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not math.isfinite(confidence) or not 0 <= confidence <= 1:
        raise RegexContractError("REGEX_CONFIDENCE_INVALID")
    caveats = response["caveats"]
    if not isinstance(caveats, list) or len(caveats) > 8 or any(not isinstance(item, str) or len(item) > 500 for item in caveats):
        raise RegexContractError("REGEX_CAVEATS_INVALID")
    if response["pattern"] is None:
        if response["captures"] != [] or confidence != 0:
            raise RegexContractError("REGEX_ABSTENTION_INVALID")
        raise RegexContractError("REGEX_INSUFFICIENT_EXTRACTION_GROUNDING")
    pattern = response["pattern"]
    if not isinstance(pattern, str) or not 1 <= len(pattern) <= MAX_PATTERN_CHARS or any(ord(c) < 32 for c in pattern):
        raise RegexContractError("REGEX_PATTERN_BOUNDS_INVALID")
    if SLOT_PREFIX in pattern or re.search(r"(?:^|\|)\s*(?:search|rex|eval|stats|table)\b", pattern, re.I):
        raise RegexContractError("REGEX_PAYLOAD_CONTAINS_SPL_OR_SLOT")
    # Forbid engine controls/subroutines that evade the fixed bounded domain.
    if "(*" in pattern or re.search(r"\(\?(?:R|[0-9]|&|P>|C|\{)", pattern):
        raise RegexContractError("REGEX_ENGINE_CONTROL_UNSUPPORTED")
    validate_captures(response["captures"])
    expected = {item["field"]: item["type"] for item in request["requested_captures"]}
    actual = {item["field"]: item["type"] for item in response["captures"]}
    names = named_captures(pattern)
    if actual != expected or set(names) != set(expected) or len(names) != len(expected):
        raise RegexContractError("REGEX_CAPTURE_CONTRACT_MISMATCH")
    return response


def spl_string(value: str) -> str:
    """Encode exactly one Splunk double-quoted literal; no textual query edits."""
    return json.dumps(value, ensure_ascii=False)


def assemble_slots(template: str, requests: list[dict[str, Any]], responses: list[dict[str, Any]],
                   *, analyst_pattern: str | None = None) -> str:
    # Recheck placement independently of the graph caller. Only rex payload
    # literals can be replaced; a lookalike sentinel in eval/search is invalid.
    checked_template, _ = detect_slots(template, [{k: v for k, v in validate_request(request).items() if k != "representative_events"} for request in requests], {})
    if checked_template != template:
        raise RegexContractError("REGEX_UNDELEGATED_REX")
    ids = SLOT_RE.findall(template)
    if len(ids) != len(set(ids)):
        raise RegexContractError("REGEX_DUPLICATE_SLOT")
    required = [validate_request(request)["slot_id"] for request in requests]
    if len(required) != len(set(required)) or set(required) != set(ids):
        raise RegexContractError("REGEX_MISSING_OR_UNEXPECTED_SLOT")
    if not isinstance(responses, list) or any(not isinstance(item, dict) or not isinstance(item.get("slot_id"), str) for item in responses):
        raise RegexContractError("REGEX_RESULT_SCHEMA_INVALID")
    if len(responses) != len(required) or len({item["slot_id"] for item in responses}) != len(responses):
        raise RegexContractError("REGEX_MISSING_OR_DUPLICATE_RESULT")
    if any(not isinstance(item, dict) or not isinstance(item.get("slot_id"), str) for item in responses):
        raise RegexContractError("REGEX_RESULT_SCHEMA_INVALID")
    by_id = {item["slot_id"]: item for item in responses}
    if set(by_id) != set(required):
        raise RegexContractError("REGEX_UNEXPECTED_RESULT_SLOT")
    query = template
    for request in requests:
        response = validate_response(request, by_id[request["slot_id"]])
        literal = spl_string(slot_token(request["slot_id"]))
        if query.count(literal) != 1:
            raise RegexContractError("REGEX_SLOT_MUST_BE_EXACT_LITERAL")
        if analyst_pattern is not None and (len(required) != 1 or response["pattern"] != analyst_pattern):
            raise RegexContractError("REGEX_ANALYST_PATTERN_MISMATCH")
        payload = analyst_pattern if analyst_pattern is not None else PCRE_LIMITS + response["pattern"]
        query = query.replace(literal, spl_string(payload), 1)
    if SLOT_PREFIX in query:
        raise RegexContractError("REGEX_UNRESOLVED_SLOT")
    return query


def _segments(query: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    start, quote, escaped = 0, "", False
    for offset, char in enumerate(query):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in {"'", '"'}:
            quote = char
        elif char == "|":
            spans.append((start, offset))
            start = offset + 1
    spans.append((start, len(query)))
    return spans


def contains_rex(query: str) -> bool:
    """Recognize command positions while ignoring quoted event/SPL literals."""
    return any(re.match(r"\s*rex\b", query[start:end], re.I) for start, end in _segments(query))


def _evidence(state: dict[str, Any], field: str) -> list[str]:
    discovery = state.get("field_discovery_output") or {}
    if field == "_raw":
        values = discovery.get("raw_events", [])
    else:
        values = (discovery.get("field_samples_exact") or {}).get(field, [])
    if not isinstance(values, list):
        return []
    # Never use legacy raw_sample/raw_sample_snippet/field_samples: those hints
    # normalize whitespace or truncate values and can change regex semantics.
    return [item for item in values if isinstance(item, str) and 0 < len(item) <= MAX_EVENT_CHARS][:MAX_EVENTS]


def parse_rex_stage(segment: str) -> tuple[str, str]:
    """Return the input field and original quoted SPL literal for a scalar rex stage."""
    prefix = r'\s*rex\s+(?:(?:field=(?P<field>[A-Za-z_][A-Za-z0-9_.:-]*)|max_match=(?P<max>[0-9]+))\s+)*'
    match = re.fullmatch(prefix + r'(?P<literal>"(?:\\.|[^"\\])*")\s*', segment, re.I)
    if ((not match and re.match(prefix + '"', segment, re.I))
            or (match and any(ord(char) < 32 for char in match["literal"]))):
        raise RegexContractError("REGEX_REX_LITERAL_MALFORMED")
    if (not match or (match.group("max") not in {None, "1"})
        or len(re.findall(r"\bfield=", segment[:match.start("literal")], re.I)) > 1
        or len(re.findall(r"\bmax_match=", segment[:match.start("literal")], re.I)) > 1):
        raise RegexContractError("REGEX_REX_FORM_UNSUPPORTED")
    return match["field"] or "_raw", match["literal"]


def correct_misplaced_rex_source(query: str, analyst_rex) -> str | None:
    """Accept only a single, verbatim analyst pattern followed by its declared source."""
    if analyst_rex is None or analyst_rex.pattern is None:
        return None
    literal = spl_string(analyst_rex.pattern)
    field = analyst_rex.input_field
    stages = [(start, end) for start, end in _segments(query) if re.match(r"\s*rex\b", query[start:end], re.I)]
    if len(stages) != 1:
        return None
    start, end = stages[0]
    stage = query[start:end]
    operands = rf'(?P<lead>\s*)(?i:rex)\s+{re.escape(literal)}\s+{re.escape(field)}(?P<trail>\s*)'
    match = re.fullmatch(operands, stage)
    if match:
        return query[:start] + f"{match['lead']}rex field={field} {literal}{match['trail']}" + query[end:]
    return None


def detect_slots(query: str, requirements: Any, state: dict[str, Any], *, analyst_rex=None) -> tuple[str, list[dict[str, Any]]]:
    """Delegate every supported rex, including legacy inline writer payloads.

    Existing deterministic native/spath composition is untouched. Inline rex is
    treated only as capture/placement metadata, never as specialist evidence.
    """
    requirements = [] if requirements is None else requirements
    if not isinstance(requirements, list) or len(requirements) > MAX_SLOTS:
        raise RegexContractError("REGEX_REQUIREMENTS_INVALID")
    req_by_id: dict[str, dict[str, Any]] = {}
    for item in requirements:
        required_keys = {"version", "slot_id", "input_field", "requested_captures", "intent"}
        allowed_keys = REQUEST_KEYS - {"representative_events"}
        if not isinstance(item, dict) or not required_keys <= set(item) <= allowed_keys:
            raise RegexContractError("REGEX_REQUIREMENT_SCHEMA_INVALID")
        item = {"command": "rex", "missing_policy": "NULL", "malformed_policy": "NULL",
                "row_retention_policy": "KEEP_EVENT_WITH_NULL", **item}
        if not isinstance(item["slot_id"], str):
            raise RegexContractError("REGEX_SLOT_ID_INVALID")
        if item["slot_id"] in req_by_id:
            raise RegexContractError("REGEX_DUPLICATE_REQUIREMENT")
        req_by_id[item["slot_id"]] = item
    requests: list[dict[str, Any]] = []
    replacements: list[tuple[int, int, str]] = []
    for start, end in _segments(query):
        segment = query[start:end]
        if not re.match(r"\s*rex\b", segment, re.I):
            continue
        if len(requests) >= MAX_SLOTS:
            raise RegexContractError("REGEX_SLOT_LIMIT_EXCEEDED")
        field, literal = parse_rex_stage(segment)
        slot_id = f"rx{len(requests)}"
        if analyst_rex is not None and analyst_rex.pattern is not None:
            if (slot_id != "rx0" or field != analyst_rex.input_field
                    or literal not in (spl_string(analyst_rex.pattern), spl_string(slot_token(slot_id)))):
                raise RegexContractError("REGEX_ANALYST_PATTERN_MISMATCH")
        if SLOT_PREFIX in literal:
            if literal != spl_string(slot_token(slot_id)):
                raise RegexContractError("REGEX_SLOT_ORDER_OR_LITERAL_INVALID")
            requirement = req_by_id.get(slot_id)
            if requirement is None:
                raise RegexContractError("REGEX_SLOT_REQUIREMENT_MISSING")
        else:
            # JSON-compatible string escapes are canonical; historic PCRE SPL
            # escapes may be literal, so inspect declarations without decoding.
            names = named_captures(literal)
            captures = [{"field": name, "type": "number" if re.search(r"tonumber\(\s*" + re.escape(name) + r"\s*\)", query, re.I) else "string"} for name in names]
            requirement = req_by_id.get(slot_id) or {"version": VERSION, "slot_id": slot_id, "command": "rex", "input_field": field,
                "requested_captures": captures, "intent": str(state.get("question") or "Extract requested fields from supplied evidence")[:1000],
                "missing_policy": "NULL", "malformed_policy": "NULL", "row_retention_policy": "KEEP_EVENT_WITH_NULL"}
            literal_end = start + len(segment.rstrip())
            replacements.append((literal_end - len(literal), literal_end, spl_string(slot_token(slot_id))))
        if requirement.get("input_field") != field:
            raise RegexContractError("REGEX_SLOT_INPUT_FIELD_MISMATCH")
        requests.append(validate_request({**requirement, "representative_events": _evidence(state, field)}))
    if analyst_rex is not None and analyst_rex.pattern is not None:
        if len(requests) != 1 or [capture["field"] for capture in requests[0]["requested_captures"]] != [analyst_rex.output_field]:
            raise RegexContractError("REGEX_ANALYST_PATTERN_MISMATCH")
    if set(req_by_id) - {request["slot_id"] for request in requests}:
        raise RegexContractError("REGEX_UNEXPECTED_REQUIREMENT")
    for start, end, replacement in reversed(replacements):
        query = query[:start] + replacement + query[end:]
    ids = SLOT_RE.findall(query)
    if len(ids) != len(set(ids)):
        raise RegexContractError("REGEX_DUPLICATE_SLOT")
    if set(ids) != {request["slot_id"] for request in requests} or (SLOT_PREFIX in query and not requests):
        raise RegexContractError("REGEX_UNRESOLVED_OR_UNEXPECTED_SLOT")
    return query, requests


def qualification_args(request: dict[str, Any], response: dict[str, Any], *, analyst_supplied: bool = False) -> dict[str, Any]:
    validate_response(request, response)
    events = request["representative_events"]
    if not events:
        raise RegexContractError("REGEX_INSUFFICIENT_EXTRACTION_GROUNDING")
    # Synthetic events cannot read analyst data or introduce unsupported search
    # scope. The output contains counts only, never the representative values.
    cases = ",".join(f"_legion_row={i},{spl_string(event)}" for i, event in enumerate(events, 1))
    predicates: list[str] = []
    matches: list[str] = []
    for capture in request["requested_captures"]:
        field, kind = capture["field"], capture["type"]
        matches.append(f"isnotnull({field})")
        valid = f"isnull({field})"
        if kind == "number":
            valid += f" OR isnotnull(tonumber({field}))"
        elif kind == "integer":
            valid += f" OR (isnotnull(tonumber({field})) AND tonumber({field})=floor(tonumber({field})))"
        elif kind == "boolean":
            valid += f' OR in(lower({field}),"true","false","0","1")'
        else:
            valid = "true()"
        predicates.append(f"({valid})")
    payload = response["pattern"] if analyst_supplied else PCRE_LIMITS + response["pattern"]
    query = (f"| makeresults count={len(events)} | streamstats count as _legion_row"
             f" | eval _legion_source=case({cases})"
             f" | rex field=_legion_source {spl_string(payload)}"
             f" | eval _legion_valid=if({' AND '.join(predicates)},1,0), _legion_matched=if({' AND '.join(matches)},1,0)"
             " | stats count as events sum(_legion_valid) as valid sum(_legion_matched) as matched")
    return {"query": query, "earliest_time": "-1m", "latest_time": "now", "row_limit": 1}


def qualify_response(request: dict[str, Any], response: dict[str, Any],
                     runner: Callable[[dict[str, Any], float], dict[str, Any]], *, analyst_supplied: bool = False) -> dict[str, Any]:
    if analyst_supplied and not request["representative_events"]:
        # Compile the exact payload natively even when discovery found no samples.
        request = {**request, "representative_events": [""]}
    args = qualification_args(request, response, analyst_supplied=analyst_supplied)
    data = runner(args, 5.0)
    rows = (data.get("structured") or {}).get("results", [])
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise RegexContractError("REGEX_NATIVE_QUALIFICATION_UNAVAILABLE")
    try:
        count, valid, matched = (int(rows[0][name]) for name in ("events", "valid", "matched"))
    except (KeyError, TypeError, ValueError):
        raise RegexContractError("REGEX_NATIVE_QUALIFICATION_INVALID") from None
    if count != len(request["representative_events"]) or valid != count or not (0 if analyst_supplied else 1) <= matched <= count:
        raise RegexContractError("REGEX_REPRESENTATIVE_QUALIFICATION_FAILED")
    return {"slot_id": request["slot_id"], "passed": True, "engine": "splunk_rex", "events": count, "matched": matched}
