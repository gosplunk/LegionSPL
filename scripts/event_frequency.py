"""Lower ranked event frequencies using request-owned grouping and live source proof."""

from __future__ import annotations

import re

from request_time_contract import _absolute_instant_seconds
import raw_event_xml

# Logical roles describe the event vocabulary. Physical field names and source
# pairs come only from the separate bounded observation of the native records.
_ROLES = {
    "event_id": r"(?:event\s+)?(?:ids?|identifiers?|codes?)",
    "channel": r"(?:event(?:\s+log)?\s+)?channels?",
    "provider": r"(?:event(?:\s+log)?\s+)?providers?",
}
_NUMBERS = dict(zip("one two three four five six seven eight nine ten eleven twelve".split(), range(1, 13)))
_N = r"(?:[1-9]\d*|" + "|".join(_NUMBERS) + ")"
_FREQUENCY = r"(?:most|least)\s+(?:common|frequent(?:ly)?|often)|(?:highest|lowest)\s+(?:event\s+)?(?:frequency|counts?)|\b(?:by\s+)?how\s+often\b|\bfrequency\b|\boccurrences?\b"
_RANK_LIMIT = re.compile(
    r"\b(?:top|first)\s+(?P<prefix>" + _N + r")\b|"
    r"\b(?P<modifier>" + _N + r")\s+(?=(?:most|least|highest|lowest)\b)|"
    r"\b(?:which|what|give|return|show|list|find|rank)\s+(?:the\s+)?(?P<quantity>"
    + _N
    + r")(?=\s+(?:windows|event|ids?|codes?|identifiers?|channels?|providers?|results?|rows?|showed|show|appeared|occurred)\b|[.?!]|$)"
)
_REMAINDER = {
    *"which what were was are is had have has did do the a an in within over during from to between for on of by with and as their".split(),
    *"list find give show return report rank ranked order count counts event events occurrence occurrences number how many times".split(),
    *"record records recorded windows log logs each per every id ids channel channels provider providers appear appears appeared occurred occur occurring they".split(),
    *"come came seen observed happening happened get us me display please often ranks ranked highest frequently common top frequency most".split(),
}


def frequency_shape(question):
    """Separate scope/time, cardinality, count ordering, grouping noun and output wording.

    A recognized but partly consumed request may inform planning. It never
    authorizes the compiler. Other established populations and explicit REX
    have their own meaning and verification contracts.
    """
    q = " ".join(str(question).lower().split())
    raw_xml = raw_event_xml.mentions_raw_xml(q)
    if raw_xml:
        q = re.sub(r"\b(windows events?)(?:['’]s|['’])(?=\s)", r"\1", q)
    if not re.search(r"\bwindows\b", q) or re.search(r"\b(?:rex|regex)\b", q):
        return {}
    if re.search(r"\bextract(?:ed|ion)?\b", q) and not raw_xml:
        return {}
    if not re.search(r"\bevent(?:s|log)?\b", q):
        return {}
    ranked = re.search(_FREQUENCY, q)
    if not ranked and not (
        re.search(r"\btop\s+" + _N + r"\b", q) and re.search(r"\bcounts?|how many\b", q)
    ):
        return {}
    selected = [name for name, pattern in _ROLES.items() if re.search(r"\b" + pattern + r"\b", q)]
    if not selected:
        return {}
    from question_intelligence import remove_outer_time_phrases
    q = remove_outer_time_phrases(q)
    # Explicit transport bounds can accompany a request copied out of Splunk.
    q = re.sub(r"\b(?:earliest|latest)(?:_time)?\s*=\s*\d+\b", " ", q)
    cardinalities = list(_RANK_LIMIT.finditer(q))
    numbers = [m[m.lastgroup] for m in cardinalities]
    limits = {int(v) if v.isdigit() else _NUMBERS[v] for v in numbers}
    if len(limits) != 1:
        return {}
    # Remove only numbers bound to rank syntax. A separate numeric selector
    # or a second population qualifier must not silently become the limit.
    for m in reversed(cardinalities):
        q = q[: m.start()] + " " + q[m.end() :]
    q = re.sub(r"\b(?:showed|show) up\b", "appeared", q)
    direction = "asc" if re.search(r"\b(?:least|lowest)\b", q) else "desc"
    q = re.sub(r"\b" + _ROLES[selected[0]] + r"\b|" + _FREQUENCY, " ", q)
    harmless = _REMAINDER
    if raw_xml:
        # XML is a required physical origin, never an alias for EventCode. Leave
        # predicates, negations, literals and unfamiliar scope words unresolved.
        harmless = harmless | set("some original raw xml can could you read it them there tell extract extracted directly numeric inside using their based show up".split())
    remaining = re.findall(r"[\w-]+|[^\s.,?!;:]", q)
    return {
        "population": raw_event_xml.POPULATION if raw_xml else "windows_event_log",
        "dimension": selected[0],
        "limit": limits.pop(),
        "direction": direction,
        "consumed": len(selected) == 1 and (not raw_xml or selected == ["event_id"]) and all(word in harmless for word in remaining),
    }


def requirement(contract):
    if hasattr(contract, "required_literals") and not any(
        v.kind == "event_frequency_population" for v in contract.required_literals
    ):
        return {}
    raw = contract.to_dict() if hasattr(contract, "to_dict") else contract or {}
    populations = [v.get("value") for v in raw.get("required_literals", []) if v.get("kind") == "event_frequency_population"]
    if len(populations) != 1 or populations[0] not in ("windows_event_log", raw_event_xml.POPULATION):
        return {}
    dimensions, ranking, measures = raw.get("dimensions"), raw.get("ranking"), raw.get("measures")
    if (
        not isinstance(ranking, dict)
        or not dimensions
        or len(dimensions) != 1
        or len(measures or []) != 1
        or measures[0].get("function") != "count"
        or measures[0].get("field")
    ):
        return {}
    return {
        "population": populations[0],
        **({"exclude_missing_id":True} if populations[0]==raw_event_xml.POPULATION and any(
            item.get("kind")=="raw_xml_id_missing_policy" and item.get("value")=="exclude"
            for item in raw.get("required_literals",[])) else {}),
        "dimension": dimensions[0],
        "count_alias": measures[0]["name"],
        "direction": ranking["direction"],
        "limit": ranking["limit"],
    }


def bounds(raw_time):
    from investigation_checkpoint import pin_rolling_time

    args = pin_rolling_time({key + "_time": raw_time[key] for key in ("earliest", "latest")})
    values = [_absolute_instant_seconds(args[key]) for key in ("earliest_time", "latest_time")]
    if None in values or values[0] >= values[1] or any(int(v) != v for v in values):
        raise ValueError("Frequency analysis needs a fixed, request-anchored window")
    return tuple(str(int(v)) for v in values)


def verify_plan(state, runner):
    from frequency_source_binding import verify_frequency_sources
    from query_policy import validate_query_args
    from semantic_candidate_select import new_query_budget, reserve_query

    contract = state["analyst_requirement_contract"]
    request = requirement(contract)
    earliest, latest = bounds(contract["time"])
    budget = state.get("query_budget_output") or new_query_budget()

    def probe(args, **kwargs):
        nonlocal budget
        if budget.get("remaining", 0) <= 1:
            raise PermissionError("The final native search is reserved.")
        if not validate_query_args(args, question=state["question"])[0]:
            raise PermissionError("Frequency source verification query rejected.")
        reserved, budget = reserve_query(budget, purpose=kwargs["intent"])
        if not reserved:
            raise PermissionError("Source verification budget exhausted.")
        return runner(args, **kwargs)

    return verify_frequency_sources(state, request, earliest, latest, probe), budget


def compile_query(proof, request, extractor=None):
    from frequency_source_binding import frequency_search_prefix

    prefix = frequency_search_prefix(proof, request, extractor)
    dimension, alias = request["dimension"], request["count_alias"]
    if dimension not in _ROLES or alias != "events" or request["direction"] not in {"asc", "desc"}:
        raise ValueError("Unsupported frequency aggregation")
    limit = request["limit"]
    from result_collection_budget import POLICY_MAX_ROWS

    if type(limit) is not int or not 1 <= limit <= POLICY_MAX_ROWS:
        raise ValueError("Unsupported frequency limit")
    order = "-" if request["direction"] == "desc" else "+"
    # One native aggregation after the disjoint source union. The second
    # key stabilizes equal counts without changing the requested ordering.
    return (
        f"{prefix} | stats count AS {alias} BY {dimension}"
        f" | sort 0 {order}{alias} +{dimension} | head {limit} | table {dimension} {alias}"
    )


def materialize_plan(state):
    from result_collection_budget import trusted_collection_limit
    from frequency_source_binding import validate_frequency_binding

    contract = state["analyst_requirement_contract"]
    request = requirement(contract)
    proof = state["field_strategy_output"]["event_frequency"]
    earliest, latest = bounds(contract["time"])
    if not validate_frequency_binding(proof, request, earliest, latest) or not proof.get(
        "verified_sources"
    ):
        blocked = {row.get("status") for row in proof.get("coverage", [])}
        if "permission_denied" in blocked:
            return {}, "Native source verification was denied. No event-frequency answer search ran."
        return (
            {},
            "No source has a verified event population and grouping key for this window. No answer search ran.",
        )
    query = compile_query(proof, request, state["field_strategy_output"].get("raw_xml_extractor"))
    return {
        "selected_tool": "splunk_run_query",
        "intent": "event_frequency",
        "source": "verified_event_frequency_compiler",
        "reason": "A grouped native event count uses the verified source definitions and the requested ordering.",
        "tool_args": {
            "query": query,
            "earliest_time": contract["time"]["earliest"],
            "latest_time": contract["time"]["latest"],
            "row_limit": trusted_collection_limit(state.get("result_collection_budget")),
        },
    }, ""


def authorization(contract, args, strategy):
    """Compare the full operation with a fresh lowering from immutable evidence."""
    from frequency_source_binding import validate_frequency_binding
    from semantic_disposition import classify_semantic_disposition

    request = requirement(contract)
    proof = (strategy or {}).get("event_frequency") or {}
    try:
        requested = contract.to_dict()["time"]
        earliest, latest = bounds(requested)
        allowed = (
            bool(request)
            and bool(proof.get("verified_sources"))
            and (args.get("earliest_time"), args.get("latest_time"))
            in {(earliest, latest), (requested["earliest"], requested["latest"])}
            and validate_frequency_binding(proof, request, earliest, latest)
            and args.get("query") == compile_query(proof, request, strategy.get("raw_xml_extractor"))
        )
    except (KeyError, ValueError, TypeError):
        allowed = False
    failures = [] if allowed else ["EVENT_FREQUENCY_EVIDENCE_UNVERIFIED"]
    disposition = classify_semantic_disposition(failures, phase="final")
    if not allowed:
        disposition.update(final_query_allowed=False, candidate_execution_allowed=False)
    return {
        "passed": bool(allowed),
        "captured": contract.to_dict(),
        "failures": failures,
        "authority": "verified_event_frequency_compilation",
        "semantic_disposition": disposition,
        "intent_scope": {"passed": bool(allowed), "operation": "grouped_event_count", "failures": failures},
    }


def public_receipt(state):
    contract = state.get("analyst_requirement_contract") or {}
    request = requirement(contract)
    proof = (state.get("field_strategy_output") or {}).get("event_frequency") or {}
    if not request:
        return {}
    planner = state.get("planner_output") or {}
    original = state.get("raw_planner_proposal") or {}
    # The binder emits a whitelisted projection. Native witnesses stay private.
    from frequency_source_binding import public_frequency_evidence

    result = public_frequency_evidence(proof) if proof else {}
    result.update(
        {
            "requirement": request,
            "planner_model": planner.get("planner_model_used", ""),
            "proposed_tool": original.get("selected_tool", ""),
            "tool_recovery": planner.get("event_tool_recovery", {}),
            "requested_time": {k: contract["time"][k] for k in ("earliest", "latest")},
        }
    )
    extractor = (state.get("field_strategy_output") or {}).get("raw_xml_extractor")
    if extractor:
        result["raw_xml_extractor"] = dict(extractor)
    return result
