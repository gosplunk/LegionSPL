"""One per-request time authority shared by discovery, plans and execution.

API bounds are explicit inputs, not implicit defaults. Context is scoped to a
single investigation and copied by LangGraph into its worker calls.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import replace
from datetime import date, datetime, time, timezone
import math
import re
import sys
from typing import Any
from zoneinfo import ZoneInfo

# Package and script imports must use the same ContextVar.
if __name__ == "request_time_contract":
    sys.modules.setdefault("scripts.request_time_contract", sys.modules[__name__])
elif __name__ == "scripts.request_time_contract":
    sys.modules.setdefault("request_time_contract", sys.modules[__name__])

_REQUEST_BOUNDS: ContextVar[dict[str, Any] | None] = ContextVar("smith_request_time_bounds", default=None)


def _absolute_instant_seconds(value: Any):
    """Exact explicit instants only; no local-zone or date-only inference."""
    from decimal import Decimal
    text = str(value).strip()
    if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        return Decimal(text)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:[Zz]|[+-]\d{2}:\d{2})", text):
        return None
    offset = re.search(r'([+-])(\d{2}):(\d{2})$', text)
    if offset and (int(offset[2]) > 23 or int(offset[3]) > 59):
        return None
    try:
        parsed = datetime.fromisoformat(text.upper().replace('Z', '+00:00'))
        delta = parsed.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None
    return Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / 1000000


def lower_equivalent_inline_absolute_times(arguments: dict[str, Any]):
    """Lower equivalent RFC3339 search selectors to native epoch literals.

    This is syntax lowering, never time authority: both supplied/API endpoints
    still pass the immutable request validator. Only the leading search scope
    is changed; quoted log text, subsequent commands and subsearches are inert.
    Unknown formats and conflicting endpoints remain visible for validation.
    """
    normalized = dict(arguments)
    query = arguments.get('query')
    if not isinstance(query, str) or not re.match(r'^\s*search\s+', query, re.I):
        return normalized, []
    selector = re.compile(r'''(?P<key>earliest|latest)\s*=\s*(?P<value>"[^"\\\n]*"|'[^'\\\n]*'|[^\s|()\[\]]+)''', re.I)
    position, copied, changes = 0, [], []
    while position < len(query):
        char = query[position]
        if char in {'|', '['}:
            copied.append(query[position:])
            break
        if char in {'"', "'"}:
            start, quote = position, char
            position += 1
            while position < len(query):
                if query[position] == '\\':
                    position += 2
                elif query[position] == quote:
                    position += 1
                    break
                else:
                    position += 1
            copied.append(query[start:position])
            continue
        match = selector.match(query, position) if position == 0 or query[position - 1].isspace() or query[position - 1] == '(' else None
        if match:
            literal = match['value']
            value = literal[1:-1] if literal[0] in {'"', "'"} else literal
            key = match['key'].lower()
            # Numeric/relative native selectors already have their own proof.
            instant = _absolute_instant_seconds(value) if re.match(r'^\d{4}-\d{2}-\d{2}[Tt]', value) else None
            expected = _absolute_instant_seconds(arguments.get(key + '_time', ''))
            if instant is not None and expected is not None and instant == expected:
                epoch = format(instant, 'f')
                copied.append(match['key'] + '=' + epoch)
                changes.append({'selector': key, 'before': literal, 'after': epoch,
                    'equivalent_api_bound': str(arguments[key + '_time'])})
            else:
                copied.append(match[0])
            position = match.end()
        else:
            copied.append(char)
            position += 1
    normalized['query'] = ''.join(copied)
    return normalized, changes


def rolling_offset_seconds(value: Any) -> int | None:
    """Exact fixed-duration offsets only; native calendar/snap forms stay unknown."""
    text = str(value).strip().lower()
    if text == 'now':return 0
    match = re.fullmatch(r'(?:now)?([+-]?\d+)([smhdw])', text)
    if not match:return None
    return int(match[1]) * {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[match[2]]


@contextmanager
def request_time_bounds(bounds: dict[str, Any] | None):
    token = _REQUEST_BOUNDS.set(dict(bounds) if bounds else None)
    try:
        yield
    finally:
        _REQUEST_BOUNDS.reset(token)


def capture_request_time_bounds(data: dict[str, Any]) -> dict[str, Any]:
    """Capture only fields actually supplied by the API caller."""
    from question_intelligence import spl_time_values_equivalent
    captured: dict[str, Any] = {}
    nested = data.get("time_range")
    sources = [data, nested] if isinstance(nested, dict) else [data]
    for source in sources:
        for key in ("earliest_time", "latest_time"):
            aliases = (key, key.removesuffix("_time")) if source is nested else (key,)
            for alias in aliases:
                if alias not in source:
                    continue
                value = source[alias]
                if key in captured and not spl_time_values_equivalent(str(captured[key]), str(value)):
                    captured["conflict"] = True
                captured[key] = value
    return captured


def _canonical_bound(raw: Any, profile: Any) -> tuple[str, str]:
    from question_intelligence import _parse_utc_datetime
    if not isinstance(raw, (str, int, float)) or isinstance(raw, bool):
        return "", "structured_time_bound_invalid"
    value = str(raw).strip()
    if not value:
        return "", "structured_time_bound_invalid"
    if re.fullmatch(r"\d+(?:\.\d+)?", value):
        numeric = float(value)
        if not math.isfinite(numeric):
            return "", "structured_time_bound_invalid"
        if not numeric.is_integer():
            return "", "subsecond_time_precision_unsupported"
        return value, ""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            local = datetime.combine(date.fromisoformat(value), time.min, ZoneInfo(profile.timezone_name))
            return local.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), ""
        except ValueError:
            return "", "structured_time_bound_invalid"
    if re.match(r"\d{4}-\d{2}-\d{2}[Tt]", value):
        parsed, reason = _parse_utc_datetime(value, profile)
        if parsed and parsed.microsecond:
            return "", "subsecond_time_precision_unsupported"
        return (parsed.isoformat().replace("+00:00", "Z"), "") if parsed else ("", reason)
    # Existing native Splunk relative/snap forms; whitespace and prose cannot
    # become a dispatch boundary. Compound adjustments support calendar forms.
    if value.lower() == "now" or re.fullmatch(
        r"(?:now)?(?:[+-]\d+(?:mon|[smhdwqy]))?(?:@(?:mon|[smhdqy]|w[0-6]?))?(?:[+-]\d+(?:mon|[smhdwqy]))?",
        value.lower(),
    ):
        return value.lower(), ""
    return "", "structured_time_bound_invalid"


def resolve_time_inference(question: str, textual: Any, *, structured_bounds: dict[str, Any] | None = None,
                           profile: Any = None, now: datetime | None = None):
    """Reconcile equivalent API/text endpoints; conflicts expose no bounds."""
    from question_intelligence import load_time_semantics_profile, spl_time_values_equivalent, _window_extends_into_future
    bounds = structured_bounds if structured_bounds is not None else _REQUEST_BOUNDS.get()
    if not bounds:
        return textual
    profile = profile or load_time_semantics_profile()

    def unresolved(reason: str, explanation: str):
        return replace(textual, earliest="", latest="", windows=(), explicit=True, supported=False,
                       reason=reason, explanation=explanation,
                       normalizations=(*textual.normalizations, "structured_api_bounds"))

    if bounds.get("conflict"):
        return unresolved("conflicting_structured_time_bounds", "The supplied API time fields disagree. Please provide one consistent time range.")
    if textual.explicit and not textual.supported:
        return textual
    parsed = {}
    for key in ("earliest_time", "latest_time"):
        if key in bounds:
            parsed[key], reason = _canonical_bound(bounds[key], profile)
            if reason:
                explanation = (
                    "This search connection cannot reliably enforce subsecond API time bounds. Please provide whole-second timestamps."
                    if reason == "subsecond_time_precision_unsupported" else
                    "The supplied local API timestamp occurs twice during a timezone transition. Please provide an explicit UTC timestamp or numeric UTC offset."
                    if reason == "local_datetime_ambiguous" else
                    "The supplied local API timestamp does not exist during a timezone transition. Please provide an existing local time or an explicit UTC timestamp."
                    if reason == "local_datetime_nonexistent" else
                    "The supplied API time bound is invalid or has an unrecognized timezone. Please provide a valid whole-second UTC timestamp, numeric UTC offset, or supported relative boundary."
                )
                return unresolved(reason, explanation)
    if textual.explicit:
        for key, expected in (("earliest_time", textual.earliest), ("latest_time", textual.latest)):
            # Date-only textual boundaries have configured-local-midnight
            # semantics, so compare their normalized execution values too.
            expected, reason = _canonical_bound(expected, profile)
            if key not in parsed:
                continue
            equivalent = spl_time_values_equivalent(parsed[key], expected)
            if not reason and not equivalent and now is not None:
                # An anchored relative selector can equal an absolute API
                # endpoint. Check each endpoint independently at request time.
                def instant(value):
                    offset = rolling_offset_seconds(value)
                    if offset is not None:
                        return int(now.timestamp()) + offset
                    return _absolute_instant_seconds(value)
                actual_instant = instant(parsed[key])
                equivalent = actual_instant is not None and actual_instant == instant(expected)
            if reason or not equivalent:
                return unresolved("conflicting_textual_api_time_bounds", "The time range in the question conflicts with the supplied API bounds. Which exact range should be used?")
        return replace(textual, normalizations=(*textual.normalizations, "structured_api_bounds_equivalent"))
    earliest = parsed.get("earliest_time", textual.earliest)
    latest = parsed.get("latest_time", textual.latest)
    try:
        def epoch(value):
            return float(value) if re.fullmatch(r"\d+(?:\.\d+)?", value) else datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        if latest != "now" and epoch(earliest) >= epoch(latest):
            return unresolved("absolute_time_range_invalid", "The supplied API time range is reversed or empty. Please provide an earlier start and a later end.")
    except ValueError:
        pass  # Relative values retain native Splunk resolution.
    if _window_extends_into_future((earliest, latest), now=now or datetime.now(timezone.utc)):
        return unresolved("future_time_window_unsupported", "The supplied API time range extends into the future.")
    return replace(textual, earliest=earliest, latest=latest, explicit=True,
                   semantic_kind="structured_api", normalizations=(*textual.normalizations, "structured_api_bounds"),
                   explanation="The explicitly supplied API bounds define the half-open execution interval.")
