"""Native evidence and deterministic compilation for an arithmetic mean over a source family."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re

import scalar_average_binding as avg
import scalar_average_population as populations
from domain_catalog_context import _permitted_sources
from domain_investigation import DATASET, FIELD
from semantic_candidate_select import reserve_query
from source_selection import digest

FIELD_INVENTORY = "scalar_family_field_inventory"
CENSUS = "scalar_family_numeric_census"
BINDINGS = ("field", "unit_field", "unit", "class_field", "family_field", "family_value", "measure_field", "measure_value")


def advisory_resolution(state, request):
    if (state.get("planner_output") or {}).get("scalar_family_discovery"):
        from scalar_family_discovery import resolve
        return resolve(state, request) or {}
    return {}


def incomplete_membership(state, request, mapped):
    """Indicate uncertainty without returning an unobserved physical identity."""
    if not mapped:
        return False
    from scalar_average_mapped import configured_pairs
    return bool(configured_pairs(request) - mapped)


def _key(member):
    return member["index"], member["sourcetype"]


def _pair(key):
    return dict(zip(("index", "sourcetype"), key))


def _source_search(keys):
    return "search " + " OR ".join("(" + avg._base(_pair(key)).removeprefix("search ") + ")" for key in keys)


def _field_inventory(keys, window):
    query = (_source_search(keys) + f" | head {avg._MAX_EVENTS+1} | eval lg_avg_marker=1 | fields * | fieldsummary maxvals=1"
             ' | stats max(eval(if(field="lg_avg_marker",count,null()))) AS inspected count(eval(field!="lg_avg_marker")) AS n'
             ' values(eval(if(field!="lg_avg_marker",field,null()))) AS names'
             f' | eval names=mvindex(names,0,{avg._MAX_FIELDS-1})')
    return avg._args(query, window)


def _literal(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 96 or not value.isprintable() or any(c in value for c in ('`','\\','"','[',']','|')):
        raise avg.Unbound("The proposed measurement label cannot be checked safely.")
    return json.dumps(value, ensure_ascii=False)


def _identifier(field):
    if not isinstance(field, str) or not FIELD.fullmatch(field) or field.startswith(('_', 'lg_')):
        raise avg.Unbound("The proposed measurement field cannot be checked safely.")
    return avg._formula(field)


def _descriptor(key, nominated, request, fields, mapped):
    pair = _pair(key)
    trusted = avg._operator_fields(pair, request["measure"])
    if len(trusted) > 1:
        raise avg.Unbound("Several mapped fields name the requested measure.")
    if nominated:
        desc = {k: nominated.get(k) or "" for k in BINDINGS}
        if trusted:
            desc["field"] = next(iter(trusted))
    else:
        if trusted:
            field = next(iter(trusted))
        else:
            field, _ = avg._resolve_field(fields, pair, request["measure"])
        units = [f for f in fields if avg._tokens(f) in (["unit"], ["measurement", "unit"], ["reading", "unit"])]
        if len(units) != 1:
            raise avg.Unbound("The unit for this measurement could not be established.")
        desc = dict.fromkeys(BINDINGS, "")
        desc.update(field=field, class_field=populations.dimension(fields, pair), unit_field=units[0])
    for k in ("field", "unit_field", "class_field"):
        _identifier(desc[k])
    if desc["unit"]:
        _literal(desc["unit"])
    for role in ("family", "measure"):
        attr, value = desc[role+"_field"], desc[role+"_value"]
        if attr or value:
            _identifier(attr)
            _literal(value)
        elif not (mapped and (role == "family" or trusted or not nominated)):
            raise avg.Unbound("The proposed source has no verifiable " + role + " evidence.")
    return {**pair, **desc}


def _constraints(desc):
    criteria = []
    for field_key, value_key in (("family_field","family_value"), ("measure_field","measure_value"), ("unit_field","unit")):
        f = desc[field_key]
        if f:
            first, single = populations.terms(f)
            condition = single
            if desc[value_key]:
                condition += f" AND {first}={_literal(desc[value_key])}"
            criteria.append("(" + condition + ")")
    return " AND ".join(criteria)


def _census(desc, window):
    field = desc["field"]
    _, cardinality, present, duplicate, numeric = avg._conditions(field)
    unit, _ = populations.terms(desc["unit_field"])
    q = (avg._base(_pair(_key(desc))) + f" | head {avg._MAX_EVENTS+1} | stats count AS n"
         f" count(eval({present})) AS present count(eval({cardinality}>1)) AS multi"
         f" count(eval({duplicate})) AS duplicates count(eval({numeric})) AS numeric"
         f" min(eval({cardinality})) AS min_cardinality max(eval({cardinality})) AS max_cardinality"
         f" count(eval({_constraints(desc)})) AS grounded dc(eval({unit})) AS unit_count"
         f" values(eval({unit})) AS units" + populations.census(desc["class_field"], present)
         + " | eval units=mvindex(units,0,1), class_names=mvindex(class_names,0,7)")
    return avg._args(q, window)


def _verified(desc, step):
    row = step["row"]
    counts = avg._counts(row)
    if avg._count(row["grounded"]) != counts["events"]:
        raise avg.Unbound("Native records do not consistently support the mapped family, measure and unit.")
    semantics = avg._aggregation_semantics(counts)
    units = row.get("units")
    units = [units] if isinstance(units, str) else units
    if avg._count(row["unit_count"]) != 1 or not isinstance(units,list) or len(units) != 1:
        raise avg.Unbound("The source does not report one consistent measurement unit.")
    _literal(units[0])
    if desc["unit"] and desc["unit"] != units[0]:
        raise avg.Unbound("The proposed unit did not match the native measurement unit.")
    if avg._count(row["class_count"]) > counts["present"]:
        raise avg.Unbound("The source reported inconsistent reading class counts.")
    p = populations.observe(desc["class_field"], row, counts, "unspecified")
    return {**desc, "unit":units[0], "classes":p["choices"], "counts":counts,
            "aggregation_semantics":semantics, "operation_id":step["operation_id"]}


def _population(verified, selection, *, question="", measure=""):
    choices = sorted({c for d in verified for c in d["classes"]})
    # Interpret a natural or quoted selection only against the native class union.
    return populations.select(choices, selection or "unspecified", analyst_question=question, measure=measure)


def _case(branches):
    return "case(" + ",".join(term for condition, value in branches for term in (condition, value)) + ")"


def _answer(verified, pop, window):
    member, operand, category, qualified, class_counts = [], [], [], [], []
    keys = list(map(_key, verified))
    for idx, d in enumerate(verified):
        condition = f'index={json.dumps(d["index"])} AND sourcetype={json.dumps(d["sourcetype"])}'
        member.append((condition, str(idx)))
        class_counts.append((f"lg_member={idx}", str(len(d["classes"]))))
        operand.append((condition, _identifier(d["field"])))
        category.append((condition, f"mvindex({_identifier(d['class_field'])},0)"))
        classv, single = populations.terms(d["class_field"])
        cardinality = d["counts"]["min_cardinality"]
        okay = (_constraints(d) + f" AND (isnull({_identifier(d['field'])}) OR (mvcount({_identifier(d['field'])})={cardinality}"
                f" AND {single} AND in({classv}," + ",".join(_literal(c) for c in d["classes"]) + ")))")
        qualified.append((condition, "if(" + okay + ",1,0)"))
    first, _, present, _, numeric = avg._conditions("lg_operand")
    q = (_source_search(keys) + f" | head {avg._MAX_EVENTS*len(keys)+1}"
         f" | eval lg_member={_case(member)}, lg_operand={_case(operand)}, lg_class={_case(category)}, lg_scope={_case(qualified)}"
         f" | eval lg_valid=if(lg_scope=1 AND (NOT {present} OR ({numeric})),1,0)"
         " | eventstats count AS lg_n count(lg_operand) AS lg_readings"
         " dc(eval(if(isnotnull(lg_operand),lg_class,null()))) AS lg_kinds BY lg_member"
         f" | eval lg_valid=if(lg_kinds={_case(class_counts)},lg_valid,0)"
         " | eventstats dc(lg_member) AS lg_members min(lg_valid) AS lg_valid_all max(lg_n) AS lg_max min(lg_readings) AS lg_min"
         f" | where lg_members={len(keys)} AND lg_valid_all=1 AND lg_max<={avg._MAX_EVENTS} AND lg_min>0 AND {present}"
         " AND in(mvindex(lg_class,0)," + ",".join(_literal(c) for c in pop["selected"]) + ")"
         + f" | stats sum(eval(tonumber({first}))) AS total count AS readings"
         + (" BY lg_class" if pop["comparison"] else "")
         + " | where readings>0 | eval average=total/readings"
         + (" | rename lg_class AS population | sort 0 population | table population average readings"
            if pop["comparison"] else " | table average readings"))
    if len(q) > 5000:
        raise avg.Unbound("The verified family exceeds the native search length allowance.")
    return {**avg._args(q, window), "row_limit":len(pop["selected"]) if pop["comparison"] else 1}


def _gather(state, request, window, mapped, resolution, observe):
    profile = state["source_environment"]
    visible = {_key(c["dataset"]) for c in _permitted_sources(state["question"], profile)}
    nominated = {_key(c):c for c in resolution.get("members", [])}
    reported = {_key(c):c["reason"] for c in resolution.get("gaps", [])}
    allowed = mapped or (nominated.keys() | reported.keys())
    if resolution.get("selected_unit"):
        # An explicit unit reply narrows the family. Other known units must not
        # be added back by the operator-alias fallback.
        allowed = set(allowed) & (nominated.keys() | reported.keys())
    if not allowed or not set(allowed) <= visible or not all(DATASET.fullmatch(v) for k in allowed for v in k):
        raise avg.Unbound("The requested family is no longer available in the current search scope.")
    keys = sorted(allowed)
    gaps = []
    verified = []
    fields = []
    sample = profile.get("family_sample_receipt") or {}
    named_fields = {_key(card):list(card["fields"]) for card in sample.get("samples", [])
                    if sample.get("status") == "observed" and isinstance(card.get("fields"), dict)}
    # The operator already establishes the family. Observed physical field names
    # can supply candidate class/unit dimensions for the full native census.
    fallback_keys = [k for k in keys if k in mapped and k not in nominated and not named_fields.get(k)]
    inventory_error = ""
    if fallback_keys:
        try:
            fields = avg._names(observe(_field_inventory(fallback_keys,window), FIELD_INVENTORY)["row"])
        except avg.Unbound as exc:
            inventory_error = str(exc)
    for key in keys:
        try:
            if key not in mapped and key in reported:
                raise avg.Unbound(reported[key])
            if key in fallback_keys and inventory_error:
                raise avg.Unbound(inventory_error)
            desc = _descriptor(key, nominated.get(key), request, named_fields.get(key) or fields, key in mapped)
            observation = observe(_census(desc,window), CENSUS)
            try:
                verified.append(_verified(desc, observation))
            except (KeyError, TypeError, IndexError) as exc:
                raise avg.Unbound("The source returned an incomplete measurement census.") from exc
        except (avg.Unbound,populations.PopulationError) as exc:
            gaps.append({**_pair(key), "reason":str(exc)})
    family = {"members":list(map(_pair,keys)), "verified":verified, "gaps":gaps, "unit":"",
              "membership_incomplete":incomplete_membership(state, request, mapped),
              "inventory_scope":"Coverage is limited to sources observed in the search-visible inventory window."}
    units = {v["unit"] for v in verified}
    if len(units) == 1:
        family["unit"] = next(iter(units))
    membership = [{k:v for k,v in member.items() if k not in ("counts","operation_id")} for member in verified]
    family["binding_sha256"] = digest([family["members"], membership])
    return for_requested_unit(family, request.get("unit"))


def for_requested_unit(family, unit):
    if not unit:
        return family
    matching = [s for s in family["verified"] if s["unit"] == unit]
    excluded = [{k:s[k] for k in ("index","sourcetype","unit")} for s in family["verified"]
                if s["unit"] != unit]
    return {**family, "verified":matching,"unit":matching[0]["unit"] if matching else "",
            "requested_unit":unit, "excluded_units":excluded}


def _interpret(family, request, parent, window, proof):
    if not family["verified"] and request.get("unit"):
        raise avg.Unbound("No member could be verified in the requested unit.")
    if not family["verified"]:
        raise avg.Unbound("None of the family members supplied a verified numeric measure, unit and reading class.")
    if request.get("unit") and family["unit"] != request["unit"]:
        raise avg.Unbound("The verified units do not match the unit requested by the analyst.")
    if not family["unit"]:
        raise avg.Unbound("The family members report different units. A common measurement unit is required.")
    if request.get("output_unit") and family["unit"] != request["output_unit"]:
        raise avg.Unbound("The requested output unit differs from the verified measurement unit.")
    question = proof.get("request_question", "") if proof.get("model_first_intent") else ""
    pop = _population(family["verified"], request.get("population", ""), question=question, measure=request["measure"])
    proof["population"] = pop
    if parent is not None:
        expected = {"source":request["source"], "measure":request["measure"], "selected":pop["selected"],
                    "comparison":pop["comparison"], "family_binding_sha256":family["binding_sha256"]}
        if parent != expected:
            raise avg.Unbound("The source membership or verified measurement changed since the question. Start a fresh investigation.")
    if not pop["selected"]:
        proof["recovery"] = "choose_population"
        raise avg.Unbound(populations.clarification())
    return _answer(family["verified"], pop, window)


def verify_family(state, request, window, mapped, resolution, budget, runner):
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout
    witnesses = []
    def observe(args,purpose):
        nonlocal budget
        if budget.get("remaining",0) <= 1:
            raise avg.Unbound("The remaining search allowance is reserved for the answer.")
        _,budget = reserve_query(budget,purpose=purpose)
        try:
            step = avg._call(args,purpose,state,runner)
        except (InvestigationCancelled, InvestigationTimeout):
            raise
        except (ValueError, KeyError, PermissionError, TypeError, RuntimeError, OSError) as exc:
            msg = str(exc) if isinstance(exc,avg.Unbound) else "Native verification of this source did not complete."
            witnesses.append({"args":args, "purpose":purpose, "failure":msg})
            raise avg.Unbound(msg) from exc
        witnesses.append(step)
        return step
    proof = {"status":"blocked", "request":request, "request_question":state["question"],
             "earliest":window[0], "latest":window[1], "inventory_sha256":state["source_environment"]["inventory_receipt"]["response_sha256"]}
    if state.get("model_first_intent"):
        proof["model_first_intent"] = state["model_first_intent"]
    try:
        selected_unit = (state.get("clarification_context") or {}).get("scalar_family_unit", "")
        if selected_unit != resolution.get("selected_unit", ""):
            raise avg.Unbound("The selected unit could not be reconciled with the current family.")
        family = _gather(state,request,window,mapped,resolution,observe)
        proof["family"] = family
        if selected_unit:
            proof["family"]["selected_unit"] = selected_unit
        proof["receipts"] = [{k:w[k] for k in ("purpose","operation_id","row_sha256","query_sha256")}
                             for w in witnesses if "operation_id" in w]
        parent = (state.get("clarification_context") or {}).get("scalar_population")
        args = _interpret(family,request,parent,window,proof)
        proof.update(status="verified", witness=witnesses, answer_query_sha256=hashlib.sha256(args["query"].encode()).hexdigest(),
                     discovery=deepcopy((state.get("planner_output") or {}).get("scalar_family_discovery") or {}))
        proof["projection_sha256"] = digest(proof)
    except (avg.Unbound, populations.PopulationError) as exc:
        proof["reason"] = str(exc)
    return proof,budget


def validated_family(request, window, profile, proof):
    from model_first_intent import scalar_matches
    question = proof["request_question"]
    if (not scalar_matches(question,request,proof) or window != (proof["earliest"], proof["latest"])
            or proof["inventory_sha256"] != profile["inventory_receipt"]["response_sha256"]):
        return None
    state = {"source_environment":profile, "question":question, "planner_output":{"scalar_family_discovery":proof["discovery"]}}
    steps = iter(proof["witness"])
    def recorded(args,purpose):
        step = next(steps,None)
        if step is None:
            raise avg.Unbound("The remaining search allowance is reserved for the answer.")
        if args != step.get("args") or purpose != step.get("purpose"):
            raise ValueError("Family witness does not match the required operation.")
        if step.get("failure"):
            raise avg.Unbound(step["failure"])
        if not avg._check_receipt(step,args,purpose):
            raise ValueError("Family source binding has no matching durable native observation.")
        return step
    family = _gather(state,request,window,avg.source_pairs(state,request),advisory_resolution(state,request),recorded)
    if proof["discovery"].get("selected_unit"):
        family["selected_unit"] = proof["discovery"]["selected_unit"]
    observed = {"request_question":question, "model_first_intent":proof.get("model_first_intent")}
    args = _interpret(family,request,None,window,observed)
    if (next(steps,None) is not None or family != proof["family"] or observed["population"] != proof["population"]
            or hashlib.sha256(args["query"].encode()).hexdigest() != proof["answer_query_sha256"]):
        return None
    return args
