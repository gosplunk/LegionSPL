"""Reuse principal- and window-bound Field Insight evidence for source nomination."""
from __future__ import annotations

from evidence_source_plan import _json_object
from event_frequency import bounds
from model_first_intent import mentioned
from observation_evidence import VALUE, _field
from retrieval_eligibility import inference_record_eligible
from scalar_family_discovery import MAX_SOURCES, ROWS_PER_SOURCE


def sampled_source(state, eligible):
    env = state.get("source_environment") or {}
    rec = env.get("interpretation_sample_receipt") or {}
    inventory = env.get("inventory_receipt") or {}
    cards = rec.get("samples") or []
    def gap(reason):
        return {"dataset":None,"reason":reason,"source_evidence":{"status":"insufficient",
                "sampled_sources":len(cards),"eligible_sources":len(eligible),"sample_query":rec.get("query_sha256")}}
    if (not isinstance(cards,list) or rec.get("status")!="observed" or not rec.get("query_sha256") or
            inventory.get("interface")!="search_visible_tstats_metadata" or inventory.get("status")!="observed"
            or inventory.get("truncated") is not False or inventory.get("authorization_refreshed") is not True
            or not rec.get("inventory_sha256") or rec["inventory_sha256"]!=inventory.get("response_sha256")
            or not rec.get("identity") or rec["identity"]!=inventory.get("identity")):
        return gap("I could not verify source samples against the current connection's authorized inventory.")
    try:
        window = bounds(state["analyst_requirement_contract"]["time"])
    except (ValueError,KeyError,TypeError):
        return gap("The source samples lack a matching investigation time window.")
    if tuple(rec.get(k) for k in ("earliest","latest")) != window:
        return gap("The available source samples cover a different time window.")
    if (not 0<len(eligible)<=MAX_SOURCES or rec.get("eligible")!=len(eligible) or
            rec.get("offered")!=len(eligible) or len(cards)!=len(eligible) or
            any(not inference_record_eligible(c) for c in cards) or
            {(c.get("index"),c.get("sourcetype")) for c in cards}!=eligible):
        return gap(f"The bounded source sample does not cover all {len(eligible)} eligible sources.")
    if any(c.get("complete") is not True or type(c.get("rows"))!=int or not 0<c["rows"]<=ROWS_PER_SOURCE
           or not isinstance(c.get("fields"),dict) or not isinstance(c.get("uniform"),dict) for c in cards):
        return gap("The samples do not cover every source's records for the requested window.")
    phrase = ((state.get("observation_objective") or state.get("model_first_intent") or {}).get("proposal") or {}).get("producer")
    if (not isinstance(phrase,str) or not VALUE.fullmatch(phrase) or not any(ch.isalpha() for ch in phrase)
            or not mentioned(phrase,state["question"])):
        return gap("The interpretation did not identify an analyst-named business source that the field samples can verify.")
    matches = [(c,field,value) for c in cards for field,values in c["fields"].items()
               if _field(field) and isinstance(values,list) for value in values
               if isinstance(value,str) and value.casefold()==phrase.casefold() and VALUE.fullmatch(value)]
    if len(matches)!=1:
        return gap("The named business source does not identify one unique source and field in the observed data.")
    selected,field,value = matches[0]
    # Absence from a limited list of representative values is not an exclusion.
    # Every candidate must instead have one observed value on this same native
    # label throughout the window. Sources with a different schema stay unresolved.
    if any(not isinstance(c["uniform"].get(field),str) or
           c["fields"].get(field)!=[c["uniform"][field]] for c in cards):
        return gap("The named source label is not consistently observed across all eligible sources.")
    return {"dataset":{"index":selected["index"],"sourcetype":selected["sourcetype"]},
            "source_marker":{"field":field,"value":value,"examined":len(cards),"query_sha256":rec["query_sha256"],
                             "authority":"observed_source_label","scope":"sources with this exact recorded label"}}


def constrain_profiles(profiles, marker, rows, *, unmapped_source=None):
    """Carry the sample hypothesis into the raw-record census as a mandatory predicate."""
    if not marker:
        return profiles
    field, value = marker["field"], marker["value"]
    if (not _field(field) or not isinstance(value,str) or not VALUE.fullmatch(value) or not rows or
            any(not isinstance(r,dict) or (_json_object(r.get("_raw")) or {}).get(field)!=value
                or r.get(field)!=value for r in rows)):
        return []
    if not profiles and unmapped_source:
        from scalar_average_population import PopulationError, dimension
        try:
            if any(any(row.get(k)!=v for k,v in unmapped_source.items()) or
                   dimension(_json_object(row["_raw"]),unmapped_source,settings=[]) for row in rows):
                return []
        except PopulationError:
            return []
        # A matching record proves its own existence. It supplies no business
        # meaning for an unknown measurement, identifier, or subgroup.
        profiles = [{"source":unmapped_source,"format":"json_object","fields":{},"filters":[],
                     "label":"Original JSON records bearing "+value,"source_records_only":True,
                     "provenance":{"kind":"complete_native_source_sample","query_sha256":marker["query_sha256"]}}]
    offered = []
    for p in profiles:
        if p["format"]!="json_object" or any(f["field"]==field and f["value"]!=value for f in p["filters"]):
            continue
        ref = {"kind":"json","key":field}
        if field in p["fields"] and p["fields"][field].get("reference")!=ref:
            continue
        fields = dict(p["fields"])
        fields.setdefault(field,{"meaning":"Exact source label observed in the original JSON record.",
                                 "reference":ref,"examples":[value]})
        selector = {"field":field,"value":value}
        filters = list(p["filters"])
        if selector not in filters:
            filters.append(selector)
        offered.append({**p,"fields":fields,"filters":filters})
    return offered


def certified_record_count(spec, contract):
    measures = contract.get("measures") or []
    return bool(measures and all(m.get("required") and m.get("function")=="count" and not m.get("field")
                                 for m in measures) and not spec["group_by"] and not spec["order"]
                and len(spec["filters"])==1 and all(m["function"] in ("count","count_period")
                    and not m["field"] for m in spec["aggregates"])
                and all(c["function"]=="difference" for c in spec["calculations"]))
