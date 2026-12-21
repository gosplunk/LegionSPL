"""Verify and lower a source-scoped, ungrouped arithmetic mean.

Only an ingest-owned measurement request can enter this route. Full-window
field discovery checks competing physical names. The numeric census examines
every event in the selected source. Neither a planner's rank nor field
population alone establishes the requested meaning.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re
import sqlite3
from pathlib import Path

import scalar_average_population as populations
from domain_investigation import DATASET, FIELD
from event_frequency import bounds
from source_selection import digest

_MAX_FIELDS = 512
_MAX_EVENTS = 20_000
_SOURCE_SUFFIXES = {"event", "record", "reading", "report", "telemetry", "log", "data"}
_NUMERIC = r"^[+-]?(?:[0-9]+(?:[.][0-9]*)?|[.][0-9]+)(?:[eE][+-]?[0-9]+)?$"
_FIELD_PURPOSE = "scalar_average_field_inventory"
_CENSUS_PURPOSE = "scalar_average_numeric_census"


class Unbound(ValueError):
    pass


class UnresolvedMeasure(Unbound):
    """The source is known and its measurement needs a local definition."""


def _tokens(value):
    words = re.sub(r"([A-Z])([A-Z][a-z])", r"\1 \2", value)
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", words)
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us")) else w
            for w in re.findall(r"[a-z0-9]+", words.lower())]


def _matches_source(pair, source):
    words = set(_tokens(source))
    available = set(_tokens(pair["index"])) | set(_tokens(pair["sourcetype"]))
    return bool(words and words <= available)


def source_pairs(state, request):
    from domain_catalog_context import _permitted_sources, operator_source_aliases

    profile = state.get("source_environment") or {}
    rec = profile.get("inventory_receipt") or {}
    if (rec.get("status") != "observed" or rec.get("interface") != "search_visible_tstats_metadata"
            or rec.get("authorization_refreshed") is not True or rec.get("truncated") is not False
            or not rec.get("identity") or not rec.get("response_sha256")):
        return set()
    # Preserve request-specific policy and scope locks during both admission and replay.
    question = state["question"]
    try:
        eligible = _permitted_sources(question, profile)
        aliases = operator_source_aliases(question, profile)
    except (TypeError, KeyError, OSError, ValueError):
        return set()
    from scalar_average_mapped import configured_pairs
    mapped = configured_pairs(request)
    source_words = _tokens(request["source"])
    matches = {}
    named_members = set()
    for entry in eligible:
        pair = entry["dataset"]
        key = (pair["index"], pair["sourcetype"])
        if mapped and key not in mapped:
            continue
        physical_overlap = _matches_source(pair, request["source"])
        alias_match = any(_tokens(name) == source_words for name in aliases.get(key, ()))
        if alias_match:
            named_members.add(key)
        if not (physical_overlap or alias_match):
            continue
        terminal = _tokens(pair["sourcetype"].split(":")[-1])
        physical_exact = (physical_overlap and terminal
                          and set(terminal) <= set(source_words) | _SOURCE_SUFFIXES
                          and set(source_words).intersection(_tokens(pair["sourcetype"])))
        # Count a physical overlap even if its terminal record class is narrower:
        # ignoring that competitor would incorrectly make another source unique.
        # A named index can ground a producer when it contains one permitted pair.
        whole_index = source_words == _tokens(pair["index"])
        matches[key] = bool((alias_match or physical_exact or whole_index) and all(DATASET.fullmatch(v) for v in key))
    if not all(matches.values()):
        return set()
    # Only explicit whole-source aliases can establish shared family membership.
    if len(matches) == 1 or named_members == matches.keys():
        return set(matches)
    return set()


def _base(pair):
    if set(pair) != {"index", "sourcetype"} or not all(DATASET.fullmatch(v) for v in pair.values()):
        raise Unbound("Unsafe source selector.")
    return "search index=" + json.dumps(pair["index"]) + " sourcetype=" + json.dumps(pair["sourcetype"])


def _field_args(pair, window, approved=()):
    # Include a sentinel event beyond the allowance so sampling can never
    # become evidence of complete field coverage. Return names only.
    q = f" | head {_MAX_EVENTS + 1} | eval lg_avg_marker=1 | fields * | fieldsummary maxvals=1"
    if approved:
        # Only recognized record-class fields and the approved measure are needed
        # on wide feeds; retain the sentinel proving the event bound.
        keys = {*approved, *populations.approved_dimensions(pair), "lg_avg_marker"}
        names = ",".join(json.dumps(k) for k in sorted(keys))
        pattern = json.dumps(populations.compact_class_regex())
        q += (f" | where in(field,{names}) OR "
              f'match(replace(lower(field),"[^a-z0-9]",""),{pattern})')
    q += (' | stats max(eval(if(field="lg_avg_marker",count,null()))) AS inspected'
          ' count(eval(field!="lg_avg_marker")) AS n'
          ' values(eval(if(field!="lg_avg_marker",field,null()))) AS names')
    query = _base(pair) + q + f" | eval names=mvindex(names,0,{_MAX_FIELDS - 1})"
    return _args(query, window)


def _args(query, window):
    return {"query": query, "earliest_time": window[0], "latest_time": window[1], "row_limit": 1}


def _count(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,18})", value):
        return int(value)
    raise Unbound("A native count was invalid.")


def _names(row, *, allow_sentinel=False):
    n = _count(row["n"])
    if _count(row["inspected"]) > _MAX_EVENTS + int(allow_sentinel):
        raise Unbound("Field discovery exceeded the bounded event allowance; narrow the time window.")
    fields = row.get("names", [])
    if isinstance(fields, str):
        fields = [fields]
    if (not isinstance(fields, list) or n > _MAX_FIELDS or n != len(fields)
            or not all(isinstance(s, str) and s and s.isprintable() and len(s) <= 256 for s in fields)
            or len(set(fields)) != n):
        raise Unbound("The full field list for the selected source could not be verified.")
    return fields


def _display_unit(pair, field, requested=""):
    """Display an explicitly documented unit from the verified physical field."""
    from domain_investigation import load_domain_settings
    for setting in load_domain_settings():
        if (setting.get("enabled") and not setting.get("context") and not setting.get("outcomes")
                and all(setting.get(k) == v for k, v in pair.items())):
            note = (setting.get("field_notes") or {}).get(field, {})
            if requested:
                # A requested output unit is an obligation, never authority to relabel values.
                if re.search(r"(?i:\bin)\s+" + re.escape(requested) + r"\.?\s*$", note.get("description", "")):
                    return requested
                continue
            match = re.search(r"\bin (volts|millivolts|kilovolts|amps|watts|kilowatts|degrees Celsius|degrees Fahrenheit)\.?$", note.get("description", ""), re.I)
            if match:
                return match[1]
    return ""


def _operator_fields(pair, measure, *, include_field_name=False):
    from domain_investigation import load_domain_settings

    matches = set()
    for setting in load_domain_settings():
        if (not setting.get("enabled") or setting.get("context") or setting.get("outcomes")
                or any(setting.get(k) != v for k, v in pair.items())):
            continue
        for field, note in setting.get("field_notes", {}).items():
            if ((include_field_name and _tokens(field) == _tokens(measure))
                    or any(_tokens(alias) == _tokens(measure) for alias in note.get("aliases", []))):
                matches.add(field)
    return matches


def _resolve_field(fields, pair, measure):
    # Exact full concept or exact operator alias. Qualified variants still
    # count as rivals; recency, top-k truncation and hit counts cannot break ties.
    words = _tokens(measure)
    trusted = _operator_fields(pair, measure)
    named = {s for s in fields if set(words) <= set(_tokens(s))}
    approved = set(fields) & trusted
    if len(approved) == 1:
        field = next(iter(approved))
        basis = "operator_source_alias"
    elif not approved and len(named) == 1 and _tokens(next(iter(named))) == words:
        field = next(iter(named))
        basis = "exact_observed_measure_name"
    else:
        raise UnresolvedMeasure("Legion could not identify one field for the requested measurement.")
    if not FIELD.fullmatch(field) or field.startswith("_"):
        raise Unbound("The selected field is outside the supported scalar identifier form.")
    return field, basis


def _inventory_binding(row, dataset, request, window):
    """A sample can nominate a mapped operand. Only a complete census can prove its class and values."""
    wide = _count(row["inspected"]) == _MAX_EVENTS + 1
    fields = _names(row, allow_sentinel=wide)
    if not wide:
        field, basis = _resolve_field(fields, dataset, request["measure"])
        return fields, field, basis, False
    approved = _operator_fields(dataset, request["measure"], include_field_name=True)
    if len(approved) != 1 or int(window[1]) - int(window[0]) > 86400:
        raise Unbound("Field discovery exceeded the bounded event allowance; narrow the time window.")
    field = next(iter(approved))
    if field not in fields or not FIELD.fullmatch(field) or field.startswith("_"):
        raise Unbound("The configured measurement field was not verified in the bounded source observation.")
    # Any competing classification that covers *all* measured observations must
    # occur on the sampled events containing this operand. Keep the complete
    # candidate-field list for that sample and fail on ambiguous class fields.
    if not populations.dimension(fields, dataset):
        raise Unbound("The bounded source observation did not identify a reading-class field.")
    return fields, field, "operator_measure_full_window_census", True


def _formula(field):
    if not FIELD.fullmatch(field) or field.startswith("_"):
        raise Unbound("Invalid scalar identifier.")
    return "'" + field + "'"


def _conditions(field):
    item = _formula(field)
    first = f"mvindex({item},0)"
    cardinality = f"mvcount({item})"
    present = f"isnotnull({item})"
    duplicate = f"{cardinality}>1 AND mvcount(mvdedup({item}))=1"
    # Splunk mvindex extracts one lexical representation only after all
    # populated operands have been shown to be scalar or identical copies.
    finite = (f"match(trim(tostring({first})),{json.dumps(_NUMERIC)}) AND isnum(tonumber({first})) "
              f"AND abs(tonumber({first}))<=1.7976931348623157e308")
    numeric = f"({cardinality}=1 OR ({duplicate})) AND {finite}"
    return first, cardinality, present, duplicate, numeric


def _nomination(state, dataset, measure, fields):
    grounding = (state.get("planner_output") or {}).get("domain_field_grounding") or {}
    if (not isinstance(grounding, dict) or grounding.get("authority") != "advisory"
            or grounding.get("status") != "model_proposed" or not grounding.get("model")):
        return {}
    applicable = [choice for choice in grounding.get("choices", []) if isinstance(choice, dict)
                  and choice.get("status") == "proposed" and choice.get("role") == measure.replace(" ", "_")
                  and all(choice.get(k) == v for k, v in dataset.items())]
    if len(applicable) != 1:
        return {}
    row = applicable[0]
    field, rival = row.get("field"), row.get("rival") or ""
    if (field not in fields or not FIELD.fullmatch(field) or field.startswith("_")
            or (rival and (rival == field or rival not in fields or not FIELD.fullmatch(rival)
                           or rival.startswith("_")))):
        return {}
    return {"field": field, "rival": rival}


def _census_args(pair, field, window, nomination=None, dimension="", *, full_window=False):
    anchor, cardinality, present, duplicate, numeric = _conditions(field)
    prefix = _base(pair) if full_window else _base(pair) + f" | head {_MAX_EVENTS + 1}"
    q = (prefix + f" | stats count AS n count(eval({present})) AS present"
         f" count(eval({cardinality}>1)) AS multi count(eval({duplicate})) AS duplicates"
         f" min(eval({cardinality})) AS min_cardinality max(eval({cardinality})) AS max_cardinality"
         f" count(eval({numeric})) AS numeric")
    for leg, physical in (nomination or {}).items():
        if physical and physical != field:
            if leg not in {"field", "rival"}:
                raise Unbound("Invalid comparison operand.")
            item, _, _, _, usable = _conditions(physical)
            q += (f" count(eval(({numeric}) AND ({usable}))) AS {leg}_comparable"
                  f" count(eval(({numeric}) AND ({usable}) AND tonumber({item})=tonumber({anchor}))) AS {leg}_agrees")
    q += populations.census(dimension, present)
    if dimension:
        q += " | eval class_names=mvindex(class_names,0,7)"
    return _args(q, window)


def _model_observation(nomination, anchor, row, count):
    if not nomination:
        return {}
    result = {"reference_field": anchor, "reference_count": count}
    for leg, field in nomination.items():
        if not field:
            continue
        usable = count if field == anchor else _count(row[leg + "_comparable"])
        equal = count if field == anchor else _count(row[leg + "_agrees"])
        if not 0 <= equal <= usable <= count:
            raise Unbound("The numeric comparison counts are inconsistent.")
        result[leg] = {"field": field, "comparable": usable, "agreed": equal}
    if nomination["field"] == anchor:
        result["disposition"] = "selected_field_matches_reference"
    elif result["field"]["agreed"] == count and count:
        result["disposition"] = "equal_values_only"
    else:
        result["disposition"] = "partial_or_mismatch"
    return result


def _counts(row, *, full_window=False):
    n, present, multi, duplicates, numeric = (
        _count(row[key]) for key in ("n", "present", "multi", "duplicates", "numeric")
    )
    if n > _MAX_EVENTS and not full_window:
        raise Unbound("The numeric census exceeded the bounded event allowance; narrow the time window.")
    if full_window and n <= _MAX_EVENTS:
        raise Unbound("The full source census disagrees with its bounded event observation.")
    low = _count(row["min_cardinality"]) if present else 0
    high = _count(row["max_cardinality"]) if present else 0
    conflicts = multi - duplicates
    if (not 0 <= duplicates <= multi <= present <= n or not 0 <= numeric <= present - conflicts
            or (present and not 1 <= low <= high) or (multi == 0 and high > 1)
            or (multi and high < 2) or (multi < present and low != 1)
            or (multi == present and present and low < 2)):
        raise Unbound("The native numeric population counters are inconsistent.")
    return {"events": n, "present": present, "missing": n - present, "multivalue": multi,
            "numeric": numeric, "malformed": present - conflicts - numeric,
            "duplicate_events": duplicates, "conflicting_multivalue": conflicts,
            "min_cardinality": low, "max_cardinality": high}


def _aggregation_semantics(counts):
    if not counts["present"]:
        raise Unbound("The selected source returned no populated readings for this measurement in the requested window.")
    if counts["conflicting_multivalue"] or counts["min_cardinality"] != counts["max_cardinality"]:
        raise Unbound("The reports contain different readings or different numbers of readings. "
                      "Should the average include every individual reading, or should each report have equal weight?")
    if counts["malformed"] or not counts["numeric"]:
        raise Unbound("The measurement includes malformed or nonfinite readings; a numeric average could not be verified.")
    return ("one_reading_per_event_collapsed_equal_copies" if counts["multivalue"]
            else "one_reading_per_event")


def _answer_args(pair, field, window, expected_cardinality, population=None, include_count=False, *, full_window=False):
    first, cardinality, present, _, numeric = _conditions(field)
    # Repeat all eligibility conditions. Missing fields are ignored; changed
    # multiplicity, conflicting values and partial observation suppress a result.
    prefix = _base(pair) if full_window else _base(pair) + f" | head {_MAX_EVENTS + 1}"
    if population:
        prefix += populations.selection_prefix(population, field, None if full_window else _MAX_EVENTS)
    comparison = bool(population and population["comparison"])
    query = (prefix + " | stats count AS counted_events"
             f" avg(eval(if({numeric},tonumber({first}),null()))) AS average"
             f" count(eval({present})) AS counted_present count(eval({numeric})) AS counted_numeric"
             f" min(eval({cardinality})) AS min_cardinality max(eval({cardinality})) AS max_cardinality"
             + (" BY lg_avg_class" if comparison else "")
             + f" | where counted_numeric>0 AND counted_present=counted_numeric AND min_cardinality=max_cardinality"
             f" AND min_cardinality={_count(expected_cardinality)}"
             + ("" if full_window else f" AND counted_events<={_MAX_EVENTS}"))
    if include_count:
        query += " | rename counted_numeric AS readings"
    if comparison:
        query += " lg_avg_class AS population | sort 0 population"
    query += " | table " + ("population " if comparison else "") + ("average readings" if include_count else "average")
    return {**_args(query, window), "row_limit": len(population["selected"]) if comparison else 1}


def _one_row(response):
    from mcp_result_status import mcp_backend_failure
    from spl_field_discovery import field_inventory_completeness_error
    if mcp_backend_failure(response) or field_inventory_completeness_error(response):
        raise Unbound("Splunk did not return a completed bounded observation.")
    rows = response["structured"]["results"]
    if len(rows) != 1 or not isinstance(rows[0], dict):
        raise Unbound("The native observation was incomplete.")
    return rows[0]


def _call(args, purpose, state, runner):
    from scripts.mcp_dispatch_ledger import dispatch_snapshot
    from query_policy import validate_query_args
    if not validate_query_args(args, question=state["question"])[0]:
        raise Unbound("Native probe was rejected by query policy.")
    from runtime_config import bound_investigation_timeout
    row = _one_row(runner(args, intent=purpose, max_attempts=1,
                          timeout_seconds=bound_investigation_timeout(15)))
    h = hashlib.sha256(args["query"].encode()).hexdigest()
    ledger = dispatch_snapshot()
    calls = ledger.get("calls", [])
    rec = next((c for c in reversed(calls) if c.get("query_sha256") == h and c.get("purpose") == purpose
                and c.get("status") == "completed" and c.get("response_received")), {})
    if not rec:
        from investigation_checkpoint import current_run
        run = current_run()
        rec = next((c for c in (run.receipts("mcp") if run else []) if c.get("query_sha256") == h
                    and c.get("purpose") == purpose and c.get("status") == "completed" and c.get("response_received")), {})
    if not rec or not rec.get("operation_id"):
        raise Unbound("The native probe lacks a completed request receipt.")
    return {"args": args, "purpose": purpose, "row": row, "row_sha256": digest(row), "query_sha256": h,
            "operation_id": rec.get("operation_id")}


def _check_receipt(step, expected, purpose):
    from investigation_checkpoint import current_run
    from scripts.mcp_dispatch_ledger import dispatch_snapshot
    if (step["args"] != expected or step["purpose"] != purpose or step["row_sha256"] != digest(step["row"])
            or step["query_sha256"] != hashlib.sha256(expected["query"].encode()).hexdigest()):
        return False
    run = current_run()
    if run:
        # Confirm the native observation against its saved response, not just a
        # mutable call hash in the graph. Roots without a durable run are unit or local use.
        from investigation_checkpoint import _digest
        ident = _digest(["mcp", {"tool": "splunk_run_query", "arguments": expected, "purpose": purpose}])
        with sqlite3.connect(Path(run.path).resolve().as_uri() + "?mode=ro", uri=True) as conn:
            row = conn.execute("SELECT result_json FROM legion_operations WHERE id=? AND kind='mcp' AND status='completed'", (ident,)).fetchone()
        if not row:
            return False
        stored = json.loads(row[0])
        if _one_row({"structured": stored["value"][1]}) != step["row"]:
            return False
        calls = stored["receipts"]
    else:
        ledger = dispatch_snapshot()
        if not ledger:
            return False
        # A transport-only receipt attests the query, but must also attest
        # returned values to authorize this new semantic path.
        calls = [c for c in ledger.get("calls", []) if c.get("response_row_sha256") == digest(step["row"])]
    return any(c.get("status") == "completed" and c.get("response_received") and c.get("tool") == "splunk_run_query"
               and c.get("operation_id") == step.get("operation_id") and c.get("purpose") == purpose
               and c.get("query_sha256") == step["query_sha256"]
               and all(c.get(k) == expected[k] for k in ("earliest_time","latest_time")) for c in calls)


def verify_plan(state, runner):
    from scalar_average_request import average_requirement
    from semantic_candidate_select import new_query_budget, reserve_query
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout

    contract = state["analyst_requirement_contract"]
    request = average_requirement(contract)
    budget = state.get("query_budget_output") or new_query_budget()
    proof = {"status": "blocked", "request": request}
    try:
        if not request:
            raise Unbound("No supported scalar average request.")
        window = bounds(contract["time"])
        pairs = source_pairs(state, request)
        from scalar_average_mapped import configured_pairs, verify_quiet
        mapped = configured_pairs(request)
        if mapped and not pairs:
            return verify_quiet(state, proof, budget, runner, mapped, window)
        rec = (state.get("source_environment") or {}).get("inventory_receipt") or {}
        if rec.get("truncated") or rec.get("interface") == "bounded_authorized_event_inventory":
            raise Unbound("The bounded inventory could not establish the visible source membership for this measurement.")
        from scalar_average_family import advisory_resolution, incomplete_membership, verify_family
        resolution = advisory_resolution(state, request)
        if (len(pairs) > 1 or (pairs and request.get("unit")) or incomplete_membership(state, request, pairs) or resolution.get("members") or resolution.get("gaps")
                or (state.get("clarification_context") or {}).get("scalar_population", {}).get("family_binding_sha256")):
            return verify_family(state, request, window, pairs, resolution, budget, runner)
        if request.get("unit"):
            raise Unbound("The requested unit needs a source with a verified unit binding.")
        if len(pairs) != 1:
            raise Unbound("The visible source descriptions do not identify one permitted reporting dataset.")
        index, sourcetype = next(iter(pairs))
        dataset = {"index": index, "sourcetype": sourcetype}
        proof.update(dataset=dataset, earliest=window[0], latest=window[1],
                     inventory_sha256=state["source_environment"]["inventory_receipt"]["response_sha256"])
        proof["request_question"] = state["question"]
        if state.get("model_first_intent"):
            proof["model_first_intent"] = state["model_first_intent"]
        approved = _operator_fields(dataset, request["measure"])
        if len(approved) > 1:
            raise UnresolvedMeasure("Several fields in this source have the same local measurement name.")
        population_request = request.get("population", "")
        if budget.get("remaining", 0) < 3:
            raise Unbound("The remaining allowance cannot verify the measure and reserve its answer.")
        reserved, budget = reserve_query(budget, purpose=_FIELD_PURPOSE)
        if not reserved:
            raise Unbound("Field census allowance is unavailable.")
        inventory = _call(_field_args(dataset, window, approved), _FIELD_PURPOSE, state, runner)
        witnesses = [inventory]
        source_fields, field, basis, wide = _inventory_binding(inventory["row"], dataset, request, window)
        nomination = _nomination(state, dataset, request["measure"], source_fields)
        proof.update(field=field, binding_basis=basis)
        if request.get("temporal"):
            requested = request.get("output_unit", "")
            proof["display_unit"] = _display_unit(dataset, field, requested)
            if requested and not proof["display_unit"]:
                raise Unbound("The requested output unit is not verified for this measurement.")
        reserved, budget = reserve_query(budget, purpose=_CENSUS_PURPOSE)
        if not reserved:
            raise Unbound("Numeric census allowance is unavailable.")
        dimension = populations.dimension(source_fields, dataset)
        census = _call(_census_args(dataset, field, window, nomination, dimension, full_window=wide), _CENSUS_PURPOSE, state, runner)
        witnesses.append(census)
        counts = _counts(census["row"], full_window=wide)
        if nomination:
            proof["nomination"] = nomination
            proof["planner_comparison"] = _model_observation(nomination, field, census["row"], counts["numeric"])
        proof.update(counts=counts, receipts=[{k: v for k, v in s.items() if k in
                     {"operation_id","purpose","query_sha256","row_sha256"}} for s in witnesses])
        proof["aggregation_semantics"] = _aggregation_semantics(counts)
        population = populations.observe(dimension, census["row"], counts, population_request or "unspecified",
            analyst_question=state["question"] if state.get("model_first_intent") else "", measure=request["measure"],
            clarify_mixed=bool(request.get("temporal")))
        parent = (state.get("clarification_context") or {}).get("scalar_population")
        if parent is not None:
            expected = {"source":request["source"], "measure":request["measure"], "dataset":dataset,
                        "field":field, "dimension":dimension, "selected":population.get("selected"),
                        "comparison":population.get("comparison")}
            if not population or parent != expected:
                raise Unbound("The current verification no longer matches the previous reading type and source. Start a fresh investigation.")
        if population:
            proof["population"] = population
            if not population["selected"]:
                proof["recovery"] = "choose_population"
                raise Unbound(populations.clarification())
        args = _answer_args(dataset, field, window, counts["min_cardinality"], population, bool(population_request), full_window=wide)
        answer_hash = hashlib.sha256(args["query"].encode()).hexdigest()
        proof.update(status="verified", witness=witnesses, answer_query_sha256=answer_hash)
        proof["projection_sha256"] = digest(proof)
    except (InvestigationCancelled, InvestigationTimeout):
        raise
    except (ValueError, KeyError, PermissionError, TypeError, RuntimeError, OSError) as exc:
        if isinstance(exc, UnresolvedMeasure):
            proof["recovery"] = "review_field_definition"
        proof["reason"] = str(exc) if isinstance(exc, (Unbound, populations.PopulationError)) else "The source or its native verification was unavailable."
    return proof, budget


def _validated(contract, proof, *, profile=None):
    from scalar_average_request import average_requirement
    raw = contract.to_dict() if hasattr(contract, "to_dict") else contract
    try:
        request = average_requirement(raw)
        if not request or proof.get("status") not in {"verified", "verified_empty"} or proof["request"] != request:
            return None
        if proof["projection_sha256"] != digest({k:v for k,v in proof.items() if k != "projection_sha256"}):
            return None
        window = bounds(raw["time"])
        if profile is None:
            from scripts.investigation_context import SOURCE_ENVIRONMENT
            profile = SOURCE_ENVIRONMENT.get()
        if proof["status"] == "verified_empty":
            from scalar_average_mapped import validated_empty
            return validated_empty(request, proof, window, profile)
        if "family" in proof:
            from scalar_average_family import validated_family
            return validated_family(request, window, profile, proof)
        if request.get("unit"):
            return None
        pair = proof["dataset"]
        from model_first_intent import scalar_matches
        question = proof["request_question"]
        if not scalar_matches(question,request,proof):
            return None
        scoped = source_pairs({"question": question, "source_environment": profile}, request)
        if (scoped != {(pair["index"], pair["sourcetype"])}
                or (profile["inventory_receipt"]["response_sha256"] != proof["inventory_sha256"])
                or (proof["earliest"], proof["latest"]) != window):
            return None
        witnesses = proof["witness"]
        second = witnesses[-1]
        approved = _operator_fields(pair, request["measure"])
        if len(witnesses) != 2 or not _check_receipt(witnesses[0],_field_args(pair,window,approved),_FIELD_PURPOSE):
            return None
        fields,field,basis,wide = _inventory_binding(witnesses[0]["row"], pair, request, window)
        if (field,basis) != (proof["field"],proof["binding_basis"]):
            return None
        requested = request.get("output_unit")
        if requested and not (proof.get("display_unit") == requested == _display_unit(pair, field, requested)):
            return None
        nomination = proof.get("nomination") or {}
        if (not isinstance(nomination, dict) or set(nomination) - {"field", "rival"}
                or any(v and v not in fields for v in nomination.values())):
            return None
        selection = request.get("population", "")
        dimension = populations.dimension(fields, pair)
        if not _check_receipt(second,_census_args(pair,field,window,nomination,dimension,full_window=wide),_CENSUS_PURPOSE):
            return None
        counts = _counts(second["row"], full_window=wide)
        if _model_observation(nomination, field, second["row"], counts["numeric"]) != (proof.get("planner_comparison") or {}):
            return None
        if counts != proof["counts"] or _aggregation_semantics(counts) != proof.get("aggregation_semantics"):
            return None
        population = populations.observe(dimension, second["row"], counts, selection or "unspecified",
            analyst_question=question if proof.get("model_first_intent") else "", measure=request["measure"],
            clarify_mixed=bool(request.get("temporal")))
        if population != (proof.get("population") or {}) or (population and not population["selected"]):
            return None
        args = _answer_args(pair, field, window, counts["min_cardinality"], population, bool(selection), full_window=wide)
        return args if proof["answer_query_sha256"] == hashlib.sha256(args["query"].encode()).hexdigest() else None
    except (TypeError, KeyError, IndexError, ValueError, OSError, sqlite3.Error):
        return None


def materialize_plan(state):
    proof = (state.get("field_strategy_output") or {}).get("scalar_average") or {}
    if (proof.get("request") or {}).get("temporal"):
        return {}, (proof.get("reason") or "Time-bucketed measurements require a verified SPL Writer search.")
    args = _validated(state["analyst_requirement_contract"], proof, profile=state.get("source_environment"))
    if args:
        return {"selected_tool": "splunk_run_query", "intent": "scalar_average",
                "source": "verified_scalar_average_compiler",
                "reason": "Native source-scoped per-event mean verification", "tool_args": args}, ""
    return {}, proof.get("reason") or "The requested native mean was not verified."


def authorization(contract, args, strategy):
    from semantic_disposition import classify_semantic_disposition

    proof = (strategy or {}).get("scalar_average") or {}
    expected = _validated(contract, proof)
    passed = expected is not None and expected == args
    failures = [] if passed else ["SCALAR_AVERAGE_EVIDENCE_UNVERIFIED"]
    disposition = classify_semantic_disposition(failures, phase="final")
    if not passed:
        disposition.update(final_query_allowed=False, candidate_execution_allowed=False)
    return {"passed": passed, "captured": contract.to_dict() if hasattr(contract, "to_dict") else contract,
            "failures": failures, "authority": "verified_scalar_average_compilation",
            "semantic_disposition": disposition,
            "intent_scope": {"passed": passed, "operation": "arithmetic_mean", "failures": failures}}


def public_receipt(state):
    proof = (state.get("field_strategy_output") or {}).get("scalar_average") or {}
    return {k:deepcopy(proof[k]) for k in ("status","reason","recovery","request","family","dataset","field","binding_basis",
            "population","earliest","latest","counts","receipts","planner_comparison","answer_query_sha256","aggregation_semantics",
            "mapped_sources","source_basis","display_unit") if k in proof}
