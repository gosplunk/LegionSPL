"""Continue analytical requests with permission-scoped evidence and a bounded local replan."""
from __future__ import annotations

import json
import re

from event_frequency import bounds
from grouped_observations import FUNCTIONS, KIND, attestation_key
from investigation_checkpoint import current_run
from scripts.investigation_context import InvestigationCancelled
from scripts.runtime_config import InvestigationTimeout
from semantic_candidate_select import new_query_budget, reserve_query

NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
SOURCE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
METADATA = {"splunk_get_indexes", "splunk_get_metadata", "splunk_get_info"}


def needs_evidence(state):
    from event_frequency import requirement as frequency
    from mcp_deterministic_routing import classify_mcp_deterministic_eligibility
    from scalar_average_request import average_requirement

    contract = state.get("analyst_requirement_contract") or {}
    plan = state.get("raw_planner_proposal") or {}
    if (not (state.get("clarification_context") or {}).get("model_first_spl")
            or not (contract.get("time") or {}).get("supported")
            or average_requirement(contract) or frequency(contract)
            or state.get("sequence_planner") is not None or state.get("environment_planning")
            or contract.get("authentication_sequence") or contract.get("coverage_request")
            or contract.get("multi_dataset_intents") or contract.get("derivations")
            or (state.get("request_interpretation") or {}).get("disposition", "execute") != "execute"):
        return False
    tool = plan.get("selected_tool")
    if tool in METADATA and classify_mcp_deterministic_eligibility(state["question"]).get("eligible"):
        return False
    if state.get("observation_continuation_required"):
        return True
    if tool == "splunk_run_query":
        # Validation of an advisory plan's shape cannot prove objectives that
        # the ingest contract never captured. Keep claimed percentage operands,
        # member lists and comparisons on the evidence path until certified.
        requested = {d.get("kind") for d in _deliverables(state)}
        captured = {m.get("function") for m in contract.get("measures", [])}
        if (requested - captured).intersection(FUNCTIONS | {"difference","percent","individual_event_records"}):
            return True
    if tool in METADATA:
        return True
    residual = (state.get("model_first_intent") or {}).get("proposal") or {}
    if tool == "splunk_run_query" and residual.get("unsupported_constraint") and not (
            state.get("planner_output") or {}).get("analytical_plan_status", {}).get("valid"):
        return True
    typed = plan.get("analytical_plan") or {}
    execution = (state.get("planner_output") or {}).get("analytical_plan_status") or {}
    return bool(tool == "splunk_run_query" and execution.get("valid") is False
                and isinstance(typed, dict) and (typed.get("analysis") or {}).get("measures"))


def _tokens(value):
    return set(re.findall(r"[^\W_]+", str(value).casefold()))


def source_binding(state, settings):
    """Prefer a more specific named scope only when it contains the other name evidence."""
    from domain_catalog_context import _authorized_inventory, _permitted_sources

    from scalar_average_population import words as source_words

    env = state.get("source_environment") or {}
    if not _authorized_inventory(env) or env["inventory_receipt"].get("truncated"):
        return {"dataset":None,"reason":"The current connection did not return a complete authorized source inventory."}
    question = state["question"]
    words = _tokens(question)
    locks = (state.get("analyst_requirement_contract") or {}).get("dataset_locks") or {}
    sources = {(r["index"], r["sourcetype"]): r for r in settings}
    scores = {}
    identified = set()
    eligible = set()
    question_terms = source_words(question)
    alias_spans = {}
    span_owners = {}
    for row in _permitted_sources(question, env):
        idx, st = row["dataset"]["index"], row["dataset"]["sourcetype"]
        if not SOURCE.fullmatch(idx) or not SOURCE.fullmatch(st):
            continue
        if (locks.get("indexes") and idx not in locks["indexes"]
                or locks.get("sourcetypes") and st not in locks["sourcetypes"]):
            continue
        pair = idx, st
        setting = sources.get(pair, {})
        if setting and not setting.get("enabled"):
            continue
        eligible.add(pair)
        names = [_tokens(idx),_tokens(st)]
        matches = [name for name in names if name and name <= words]
        for alias in setting.get("source_aliases", []):
            terms = tuple(source_words(alias))
            if not terms:
                continue
            if terms not in alias_spans:
                width = len(terms)
                alias_spans[terms] = [(i,i+width) for i in range(len(question_terms)-width+1)
                                      if tuple(question_terms[i:i+width])==terms]
            for span in alias_spans[terms]:
                span_owners.setdefault(span,set()).add(pair)
            if alias_spans[terms]:
                matches.append(_tokens(alias))
        shared = words.intersection(names[0] | names[1])
        if matches or locks.get("indexes") or locks.get("sourcetypes"):
            identified.add(pair)
        if shared or pair in identified:
            scores[pair] = shared.union(*matches)
    if any(len(owners)>1 for owners in span_owners.values()):
        # Identical business names can describe a family. A grouping term in a
        # physical index name cannot break that tie. An explicitly named narrower
        # alias disambiguates only the occurrence of the broad name it contains.
        longest = [span for span in span_owners if not any(other!=span and other[0]<=span[0]
                   and span[1]<=other[1] for other in span_owners)]
        members = set().union(*(span_owners[span] for span in longest))
        if len(members)==1:
            i,st = next(iter(members))
            return {"dataset":{"index":i,"sourcetype":st}}
        return {"dataset":None,"reason":f"The named source family matches {len(members)} authorized sources. "
                    "I could not verify a combined result for that scope.",
                "source_evidence":{"status":"insufficient","matched_source_count":len(members),
                    "matched_sources":[{"index":i,"sourcetype":st} for i,st in sorted(members)[:8]]}}
    maximal = [pair for pair, score in scores.items() if not any(score < s for s in scores.values())]
    if len(maximal) == 1 and maximal[0] in identified:
        i, s = maximal[0]
        return {"dataset":{"index": i, "sourcetype": s}}
    if identified:
        return {"dataset":None,"reason":"The requested scope names more than one possible source."}
    from observation_source import sampled_source
    return sampled_source(state,eligible)


def pick_source(state, settings):
    return source_binding(state,settings)["dataset"]


def _array(schema, limit):
    return {"type":"array", "maxItems":limit, "items":schema}


def _object(properties, required=None):
    return {"type":"object", "properties":properties, "required":list(properties) if required is None else required,
            "additionalProperties":False}


def _enum(values):
    return {"type":"string", "enum":list(values)}


def _class_phrases(profiles, question):
    """Offer only verbatim business phrases matching a class in this source."""
    from observation_evidence import confirmed_class
    from scalar_average_population import words

    words_in_question = list(re.finditer(r"[\w]+(?:[-'][\w]+)*", question))[:180]
    candidates = set()
    for profile in profiles.values():
        axis = profile.get("class_axis")
        if not axis:
            continue
        class_terms = words(axis["value"])
        for i, first in enumerate(words_in_question):
            for last in words_in_question[i:i+5]:
                phrase = question[first.start():last.end()]
                terms = words(phrase)
                if (len(terms) > 1 or terms == class_terms) and confirmed_class(profile, phrase, question):
                    candidates.add(phrase)
    return sorted(candidates, key=lambda p: (len(p), p))[:48]


# These are analyst-facing quantities. The planner binds physical functions only
# after source verification. A member count and a count filtered by a value
# are different quantities even when their English descriptions share a verb.
OUTPUT_KINDS = {
    "group identity": "group", "total observations": "count",
    "number of different members": "dc", "list of member identities": "values",
    "observations having a particular stated value": "count_if",
    "observations in a time period": "count_period", "arithmetic mean": "avg",
    "sum": "sum", "minimum": "min", "maximum": "max", "percentage": "percent",
    "difference": "difference", "ranking": "order",
    "supporting individual event records": "individual_event_records", "other": "other",
}

OBJECTIVE_SYSTEM = """Read the analyst's request as a set of business deliverables. For each
quantity or decision the answer must show, choose its meaning and the statement asking for it.
A distinct count measures membership regardless of repetitions. A conditional count is for
observations with a particular stated value. A total counts all eligible observations. When
comparing two time periods choose the time period count and any requested comparison.
Each statement can support several deliverables. Keep every distinct requested deliverable.
The source family is the analyst's own business description. Leave it empty if none is named.
Do not supply field names, SPL, predictions or search results."""


def _statements(question):
    # Keep dates, units, decimals and punctuation inside tokens intact. Each
    # option is an actual slice of the analyst's input, never model-generated.
    pieces = [s.strip() for s in re.split(r"(?<=[.?!;])\s+", question) if s.strip()]
    return pieces if 0 < len(pieces) <= 24 else [question]


def capture_objective(state, roles, call):
    """An independent logical reading after an existing recipe cannot satisfy the request."""
    from spl_prompt_packets import make_prompt_packet
    q = state["question"]
    run = current_run()
    if not run or not roles:
        return {"reason":"The interpretation could not be recorded for this request."}
    context = state.get("clarification_context") or {}
    window = bounds(state["analyst_requirement_contract"]["time"])
    key = attestation_key(q,window)
    packet = make_prompt_packet("planner",OBJECTIVE_SYSTEM,{"question":q,
        "original_objective":context.get("original_question") or q,"reply":context.get("response","")})
    text = {"type":"string"}
    statements = _statements(q)
    schema = _object({"producer": text, "deliverables": _array(_object({
        "kind": _enum(OUTPUT_KINDS), "quote": _enum(statements)}), 10)})
    def read():
        if not packet.manifest["within_budget"]:
            return {"reason":"The original objective exceeded the local planner's context budget."}
        tag,role = roles[0]
        try:
            proposal = call(model=tag,system_prompt=OBJECTIVE_SYSTEM,user_payload=packet.payload,call_role=role,
                            context_manifest=packet.manifest,response_schema=schema,strict_response=True)
        except (InvestigationCancelled,InvestigationTimeout):
            raise
        except (OSError, TypeError, ValueError, RuntimeError):
            return {"reason":"The local planner could not establish the requested calculations."}
        outputs = proposal.get("deliverables") if isinstance(proposal, dict) else None
        if (not isinstance(outputs, list) or not 1 <= len(outputs) <= 10 or any(
                not isinstance(item, dict) or item.get("kind") not in OUTPUT_KINDS
                or item.get("quote") not in statements for item in outputs)):
            return {"model": tag, "bounds": list(window),
                    "reason": "I could not verify every proposed calculation against the wording of your question."}
        grounded = [{"kind": OUTPUT_KINDS[item["kind"]], "quote": item["quote"]} for item in outputs]
        return {"model": tag, "bounds": list(window),
                "proposal": {"producer": proposal.get("producer", ""), "deliverables": grounded}}
    return run.operation("observation_objective",key,read)


REREAD_SYSTEM = """Read the analyst's question. Mark the requested kinds of answer.
Each output key represents a different quantity. Set it to the ID of a statement
that asks for this quantity or to 'absent'. Several quantities may cite the same statement.
A distinct count measures different identities; a total counts every observation; a member
list shows the identities. A conditional count applies an explicit value criterion.
For a comparison between periods use counts_by_period and any requested difference.
A list of entity identities describes members of the group. It does not show individual
occurrences. Mark original event records only for an explicit request to see the underlying
occurrences themselves. Both are possible when explicitly requested. Do not mark unrequested quantities. If none of the available quantities expresses a request,
mark other. Copy the business source name from the question when one was given.
Do not guess a source, field, query, or answer."""

# Keep one decision per quantity. Sending generated evidence quotations led to
# invented SPL, and free lists of (kind, quote) pairs could repeat one decision
# until the limit. Only references to actual analyst statements are representable.
REREAD_KINDS = {
    "group_identity": "group", "total_observations": "count",
    "distinct_members_count": "dc", "member_identity_list": "values",
    "count_with_value_condition": "count_if", "counts_by_period": "count_period",
    "arithmetic_mean": "avg", "sum": "sum", "minimum": "min", "maximum": "max",
    "percentage": "percent", "difference": "difference", "ranking": "order",
    "original_records_for_individual_occurrences": "individual_event_records", "other": "other",
}



def reread_requirements(state, first, roles, call):
    """Reread with fixed quantity slots, retaining every statement-attested existing obligation."""
    from spl_prompt_packets import make_prompt_packet
    from jsonschema import ValidationError

    q = state["question"]
    window = list(bounds(state["analyst_requirement_contract"]["time"]))
    stored = state.get("observation_objective") or {}
    context = state.get("clarification_context") or {}
    statements = {f"s{i}":value for i,value in enumerate(_statements(q),1)}
    packet = make_prompt_packet("planner",REREAD_SYSTEM,{
        "original_objective":context.get("original_question") or q,
        "reply":context.get("response",""),"statements":statements})
    tag,role = roles[0]
    result = {"model":tag,"role":role,"bounds":window,"packet":packet.payload,"deliverables":[]}
    if (not packet.manifest["within_budget"] or window!=stored.get("bounds") or not first
            or first!=(stored.get("proposal") or {}).get("deliverables")
            or any(d.get("kind") not in REREAD_KINDS.values() or d.get("quote") not in statements.values() for d in first)):
        return {**result,"read_error":"The original statement requirements and pinned window could not be verified."}
    schema = _object({"producer":{"type":"string"},"requested":_object({
        kind:_enum(["absent",*statements]) for kind in REREAD_KINDS})})
    try:
        raw = call(model=tag,system_prompt=REREAD_SYSTEM,user_payload=packet.payload,call_role=role,
                   context_manifest=packet.manifest,response_schema=schema,strict_response=True)
    except (InvestigationCancelled,InvestigationTimeout):
        raise
    except (ValueError,RuntimeError,OSError,ValidationError):
        return {**result,"read_error":"The local planner could not complete a second reading of the original statements."}
    result["proposal"] = raw
    slots = raw.get("requested") if isinstance(raw,dict) else None
    if (not isinstance(slots,dict) or set(slots)!=set(REREAD_KINDS)
            or any(not isinstance(ref,str) or ref!="absent" and ref not in statements for ref in slots.values())
            or all(ref=="absent" for ref in slots.values())):
        return {**result,"read_error":"The second reading contained missing or unattributed requirements."}
    pairs = [(REREAD_KINDS[k],statements[slots[k]]) for k in REREAD_KINDS if slots[k]!="absent"]
    pairs.extend((d["kind"],d["quote"]) for d in first)
    result["deliverables"] = [{"kind":k,"quote":q} for k,q in dict.fromkeys(pairs)]
    return result


def _binding_output_error(exc):
    from jsonschema import ValidationError
    from ollama_client import OllamaResponseError
    from scripts.model_provider_transport import ProviderError
    if isinstance(exc,ValidationError):
        return "planner_response_schema_invalid"
    code = str(exc)
    if isinstance(exc,(OllamaResponseError,ProviderError)) and code in {
            "ollama_output_budget_exhausted","json_object_not_found","expected_json_object","empty_model_text",
            "provider_malformed_structured_output","provider_expected_json_object","provider_response_contract_invalid"}:
        return code
    return None


def _condition_values(offered, deliverables, question):
    from question_intelligence import _NUMBER_WORDS, _parse_cardinal_words
    clauses = [d["quote"] for d in deliverables if d["kind"] in {"count_if","count","percent"}] or [question]
    labels = {str(value) for card in offered.values() for field in card["fields"].values()
              for value in field.get("examples",[]) if isinstance(value,(str,int,float))}
    for clause in clauses:
        labels.update(re.findall(r"(?<![\w.+:-])[+-]?[0-9]+(?:\.[0-9]+)?(?![\w.:+-])",clause))
        word = "(?:"+"|".join(_NUMBER_WORDS)+")"
        for span in re.findall(r"\b"+word+r"(?:[ -]+"+word+r"){0,7}\b",clause,re.I):
            number = _parse_cardinal_words(span)
            if number is not None:
                labels.add(str(number))
    return sorted(v for v in labels if any(_literal(v,clause) for clause in clauses))[:48]


def _schema(offered, deliverables, question, contract=None):
    fields = sorted({f for profile in offered.values() for f in profile["fields"]})
    field = _enum(fields)
    text = {"type":"string"}
    # The source profile's mandatory predicates are already part of the proof.
    # Any extra filter requires an independently captured population restriction.
    predicates = ((contract or {}).get("population_authority") or {}).get("predicates") or []
    allowed = [(p["field"], str(p["value"])) for p in predicates if p.get("field") in fields
               and p.get("operator") in ("eq", "=") and _literal(str(p.get("value", "")), question)]
    restriction = _object({"field": _enum(sorted({f for f, _ in allowed})) if allowed else field,
                           "value": _enum(sorted({v for _, v in allowed})) if allowed else text})
    kinds = {d["kind"] for d in deliverables}
    required = kinds & {"dc","values","avg","sum","min","max","count_if","count_period"}
    if "count" in kinds and "count_period" not in kinds:
        required.add("count")
    if "percent" in kinds:
        required.update(("count_if","count"))
    literals = _condition_values(offered,deliverables,question)
    condition_value = _enum(literals) if literals else text
    one_ratio = (sum(d["kind"]=="percent" for d in deliverables)==1 and
                 sum(d["kind"]=="count_if" for d in deliverables)<=1 and
                 not kinds.intersection({"difference","count_period","sum","avg","min","max","other"}))
    derived = {k:_array(_object({**{op:text for op in ops},"alias":text}),2)
               for k,ops in (("difference",("minuend","subtrahend")),("percent",("numerator","denominator")))}
    measures = {}
    for fn in sorted(FUNCTIONS, key=lambda f:(f not in required, f)):
        if fn == "count_if" and not literals and fn not in required:
            continue
        operands = ({"period":_enum(["first_half","second_half"])} if fn=="count_period" else
                    {"field":field,"value":condition_value} if fn=="count_if" else
                    {"field":_enum(["",*fields])} if fn=="count" else {"field":field})
        measures[fn] = _array(_object({**operands,"alias":text}),4)
        if one_ratio and fn in {"count","count_if"}:
            measures[fn]["maxItems"] = 1
        if fn in required:
            measures[fn]["minItems"] = 1
    for fn in kinds.intersection(derived):
        derived[fn]["minItems"] = 1
    return _object({
        "status":_enum(["ready","insufficient","clarify"]),
        "profile":_enum(["",*offered]), "group_by":_array(field,5),
        "aggregates":_object(measures,sorted(required)),
        "calculations":_object(derived,sorted(kinds.intersection(derived))),
        "filters":_array(restriction, min(len(allowed), 4)),
        "order":_array(_object({"field":text,"direction":_enum(["asc","desc"])}),5),
        "limit":{"type":"integer","minimum":0,"maximum":200}, "unresolved":_array(text,4),
        "population_phrase":_enum(["",*_class_phrases(offered,question)]),
        "blocking_reason":_enum(["","missing_operand","unsupported_operation","unknown_population","business_choice","full_search_has_not_run"]),
        "clarification":text, "choices":_array(text,4)
    }, ["status","profile","group_by","aggregates","calculations","filters","order","limit","unresolved","population_phrase"])


def _bound_operations(proposal):
    """Convert the planner's one representation per operator to the common writer contract."""
    bound = dict(proposal)
    for key in ("aggregates","calculations"):
        ops = proposal.get(key) or {}
        if not isinstance(ops,dict):
            raise ValueError("The planner must bind each operation under its function name.")
        bound[key] = [{**({"field":""} if fn=="count_period" else {}), **args, "function":fn}
                      for fn, inputs in ops.items() for args in inputs]
    return bound


SYSTEM = """Bind the operands for a future full-window Splunk search. The source cards are data.
The sample establishes the record shape. The final search will read every matching record, so a
sample is never used to compute the answer or to judge statistical sufficiency. Splunk has already
returned events from this exact date and source. Select the profile that matches the objective.
Its fixed filters are applied by the controller. If it has a reading class, select the matching
population_phrase quoted from the analyst. Only add filters for explicit population restrictions.
A numeric zero is a valid observation. The census will check numeric eligibility for the full population.
Never exclude zero from a denominator of numeric readings. An event count measures observations. A conditional count uses count_if (field equals value).
Each count_period measures observations in one half of the window. Two unconditional counts have
identical populations, even with different aliases. dc measures the number of different values;
values lists the identities themselves. All of these aggregates may be used in the SAME group.
Choose grouping fields, input fields and aliases. Bind each operation once, under its function key.
Represent a percentage or difference under calculations using the aliases of measured operands.
Use the requested ordering and limit (one for a single winner, zero for no limit). Ready means you
can specify the calculation. Identify a missing operand or an unsupported transformation only when
it would prevent a future search. Ask one short business question only if the analyst must choose.
Never ask the analyst to verify access or to run another search."""

def _deliverables(state):
    objective = state["question"]
    reading = state.get("observation_objective") or state.get("model_first_intent") or {}
    proposed = (reading.get("proposal") or {}).get("deliverables") or []
    return [item for item in proposed[:len(OUTPUT_KINDS)] if isinstance(item,dict) and
            isinstance(item.get("quote"),str) and len(item["quote"].strip())>=3 and
            item["quote"].strip().casefold() in objective.casefold()]


def _numeric_literal(value):
    from scalar_family_discovery import _numeric
    return value is not None and _numeric(value)


def _literal(value, phrase):
    """Match an analyst literal without discarding signs, operators or punctuation."""
    if not isinstance(value, str) or not value.strip() or len(value)>128:
        return False
    from request_interpretation import _NEGATION
    from question_intelligence import _parse_cardinal_words, _NUMBER_WORDS

    # Do not treat a piece of an ISO date, a decimal or an identifier as a condition.
    exact = r"(?<![\w.+:-])" + re.escape(value) + r"(?![\w.:+-])"
    positions = [m.start() for m in re.finditer(exact,phrase,re.I)]
    if re.fullmatch(r"0|[1-9]\d*",value):
        word = "(?:" + "|".join(_NUMBER_WORDS) + ")"
        # A quoted word is literal text even if it also spells a number.
        quoted = list(re.finditer(r"""(?<!\w)(?:"[^"\n]*"|'[^'\n]*'|“[^”\n]*”|‘[^’\n]*’)""", phrase))
        for m in re.finditer(r"\b" + word + r"(?:[ -]+" + word + r"){0,7}\b",phrase,re.I):
            if (_parse_cardinal_words(m.group()) == int(value)
                    and not any(span.start() < m.start() < span.end() for span in quoted)):
                positions.append(m.start())
    return bool(positions) and all(not _NEGATION.search(phrase[:i]) for i in positions)


def _check_logical_operands(proposal, fields, analytical_plan):
    """Detect contradictions between logical operands and independently described physical roles.

    A discovery hypothesis can name a logical relationship even when its physical guesses
    are wrong. Never use its physical guesses to authorize a field or add a requirement.
    """
    analysis = analytical_plan.get("analysis") or {}
    from scalar_average_population import words
    dimensions = {}
    for dim in analysis.get("dimensions") or []:
        if isinstance(dim,str) and dim:
            dimensions[dim] = dim
        elif isinstance(dim,dict) and dim.get("name"):
            dimensions[dim["name"]] = dim.get("role") or dim["name"]
    measures = [m for m in analysis.get("measures", []) if isinstance(m, dict)]
    offered_roles = {field: set(words(card.get("role_name", ""))) for field, card in fields.items()}

    def preference(logical, chosen):
        requested = set(words(logical))
        # Only distinguish roles where the source supplies independent evidence.
        chosen_words = requested & offered_roles.get(chosen, set())
        if any(chosen_words < (requested & role) for role in offered_roles.values()):
            raise ValueError(f"The verified meaning of {chosen} disagrees with the proposed logical role {logical}.")

    def check_operand(measure, actual):
        operand = measure.get("field")
        if not operand or not actual.get("field"):
            return
        if operand in fields and operand != actual["field"]:
            raise ValueError("The logical and source-bound measurements name different observed physical operands.")
        meaning = " ".join(str(v) for v in (dimensions.get(operand,operand),measure.get("name"),measure.get("alias")) if v)
        preference(meaning, actual["field"])

    for m in measures:
        comparable = [a for a in proposal["aggregates"] if a["function"] == m.get("function")]
        if len(comparable) == 1:
            check_operand(m,comparable[0])

    member_inputs = {m.get("field") for m in measures if m.get("function") in {"dc", "values"}}
    entity_dimensions = [role for name, role in dimensions.items() if name not in member_inputs]
    groups = proposal.get("group_by", [])
    if len(entity_dimensions) == len(groups) == 1:
        preference(entity_dimensions[0], groups[0])

    ranking = analysis.get("ranking") or []
    for calculation in proposal.get("calculations", []):
        if calculation["function"] != "percent":
            continue
        ratios = analysis.get("ratios") or []
        if len(ratios) != 1 or not isinstance(ratios[0],dict):
            continue
        prior_name = ratios[0].get("numerator")
        numerator = next((m for m in measures if prior_name in (m.get("name"),m.get("alias"))), {})
        condition = numerator.get("condition") or {}
        bound = next((m for m in proposal["aggregates"] if m["alias"] == calculation.get("numerator")), {})
        if condition and (condition.get("operator") not in ("eq","=")
                          or str(condition.get("value")) != str(bound.get("value"))):
            raise ValueError("The independently proposed numerator and the bound equality test describe different subsets.")

    bound = {m["alias"]:m for m in proposal["aggregates"]}
    order = proposal.get("order") or []
    for position, rank in enumerate(ranking):
        if not isinstance(rank,dict):
            raise ValueError("The logical ranking key cannot be identified.")
        key = rank.get("field")
        ranked = [m for m in measures if key and key in (m.get("alias"),m.get("name"))]
        if not ranked:
            continue  # A speculative physical name supplies no aggregate identity.
        if len(ranked)!=1 or position>=len(order):
            raise ValueError("The logical ranking measure is ambiguous or absent from the resulting order.")
        logical = ranked[0]
        actual = bound.get(order[position]["field"])
        fn = logical.get("function")
        condition = logical.get("condition") or {}
        if not actual or actual["function"] != ("count_if" if fn=="count" and condition else fn):
            raise ValueError("The proposed ordering ranks a different measure from the analyst's comparison.")
        if rank.get("direction") in ("asc","desc") and rank["direction"]!=order[position]["direction"]:
            raise ValueError("The ordering direction contradicts the earlier logical ranking.")
        if condition and (condition.get("operator") not in ("eq","=") or
                          str(condition.get("value"))!=str(actual.get("value"))):
            raise ValueError("The ranked counts select different observations.")
        check_operand({**logical,"field":condition.get("field") or logical.get("field")},actual)
        comparable = [a for a in proposal["aggregates"] if a["function"]==actual["function"]]
        if len(comparable)>1:
            # Aliases may legitimately change. With several same-function
            # measures, prove which physical operand or condition was ranked.
            others = [a for a in comparable if a!=actual]
            operand = condition.get("field") or logical.get("field") or ""
            target = set(words(" ".join([str(dimensions.get(operand,operand)),str(logical.get("name") or "")])))
            selected = target & offered_roles.get(actual["field"],set())
            if any((not condition or a.get("value")==actual.get("value")) and not
                   (operand in fields and operand==actual["field"]!=a["field"] or
                    (target & offered_roles.get(a["field"], set())) < selected)
                   for a in others):
                raise ValueError("Several same-function measures remain plausible ranking operands.")


class UnresolvedBinding(ValueError):
    """The planner cannot settle the remaining choice even with valid operand bindings."""


def checked_plan(proposal, profile, contract, question, deliverables=(), analytical_plan=None):
    """Bind every proposed computation to one evidenced schema; keep known stricter constraints."""
    if profile.get("class_axis"):
        from observation_evidence import confirmed_class
        if not confirmed_class(profile, proposal.get("population_phrase",""), question):
            raise ValueError("The selected reading class needs a matching phrase from the analyst's question or reply.")
    fields = profile["fields"]
    groups, metrics = proposal["group_by"], proposal["aggregates"]
    extras, order, limit = proposal["filters"], proposal["order"], proposal["limit"]
    if (not isinstance(groups,list) or len(groups)>5 or len(groups)!=len(set(groups)) or any(f not in fields for f in groups)
            or not isinstance(metrics,list) or not 1<=len(metrics)<=8):
        raise ValueError("The requested grouping or measurements are unsupported.")
    outputs = list(groups)
    condition_clauses = [d["quote"] for d in deliverables if d.get("kind") in {"count","count_if","percent"}]
    signatures = set()
    for metric in metrics:
        fn, field, alias = metric["function"],metric["field"],metric["alias"]
        if "period" in metric and fn!="count_period":
            raise ValueError(f"{alias} has a period on {fn}. Only count_period counts one half of the window.")
        if fn=="count_period" and field:
            raise ValueError("count_period counts observations in a time interval and requires an empty field.")
        if (fn not in FUNCTIONS or not NAME.fullmatch(alias)
                or field not in fields and not (fn in {"count","count_period"} and field=="")
                or (fn=="count_if" and not any(_literal(metric.get("value"),clause) for clause in (condition_clauses or [question])))
                or fn=="count_period" and metric.get("period") not in ("first_half","second_half")):
            raise ValueError(f"Measurement {alias} uses {fn} with an unverified operand or restriction: {field!r}.")
        signature = (fn,field,metric.get("value"),metric.get("period"))
        if signature in signatures:
            raise ValueError(f"Two {fn} measures have exactly the same operand and population. Bind distinct comparisons to distinct conditions or periods.")
        signatures.add(signature)
        if fn == "values" and field in groups:
            raise ValueError(f"Listing the grouping key {field} repeats the group identity. Bind the requested member identities separately.")
        outputs.append(alias)
    filters = list(profile["filters"])
    for row in extras:
        if row in filters:
            continue
        captured_filters = (contract.get("population_authority") or {}).get("predicates") or []
        captured = any(p.get("field") == row["field"] and p.get("operator") in ("=","eq")
                       and str(p.get("value")) == row["value"] for p in captured_filters)
        if not captured or row["field"] not in fields or not _literal(row["value"],question):
            raise ValueError("A proposed restriction is outside the analyst's stated population.")
        filters.append(row)
    calculations = proposal.get("calculations",[])
    for calc in calculations:
        operands = {"percent":("numerator","denominator"), "difference":("minuend","subtrahend")}.get(calc["function"])
        if not operands or not NAME.fullmatch(calc["alias"]) or not all(calc.get(k) in outputs for k in operands):
            raise ValueError("Each derived result needs both verified operands and their direction.")
        by_alias = {m["alias"]:m for m in metrics}
        if calc["function"] == "percent":
            numerator = by_alias.get(calc["numerator"], {})
            denominator = by_alias.get(calc["denominator"], {})
            if any(f not in profile["filters"] for f in extras):
                raise ValueError("Extra restrictions on the percentage denominator need independent population evidence.")
            if (numerator.get("function") != "count_if" or denominator.get("function") != "count"
                    or denominator["field"] not in ("",numerator["field"])):
                raise ValueError("This percentage needs a qualifying subset and the unconditional count of eligible observations.")
        if calc["function"] == "difference" and calc["minuend"] == calc["subtrahend"]:
            raise ValueError("A difference needs two distinct measured operands.")
        outputs.append(calc["alias"])
    if (len(outputs)!=len(set(outputs)) or type(limit)!=int or not 0<=limit<=200 or limit and not order
            or any(o["field"] not in outputs or o["direction"] not in ("asc","desc") for o in order)):
        raise ValueError("The proposed result columns, order or limit are ambiguous.")
    ranking = contract.get("ranking") or {}
    if ranking and (ranking.get("limit") != limit or not order or ranking.get("direction")!=order[0]["direction"]):
        raise ValueError("The proposal contradicts the requested ranking.")
    # Existing contracts with independently captured restrictions require their own authorizer.
    if any(contract.get(k) for k in ("predicates","predicate_groups","thresholds","derivations","required_literals",
                                      "multi_dataset_intents","ratio_intents","intersections")) or (contract.get("time") or {}).get("time_bin"):
        raise ValueError("An additional captured restriction requires further verification.")
    _check_logical_operands(proposal, fields, analytical_plan or {})
    supplied = {m["function"] for m in metrics}
    capabilities = supplied | {calc["function"] for calc in calculations}
    if "count_period" in supplied:
        capabilities.add("count")
    if order:
        capabilities.add("order")
    if groups:
        capabilities.add("group")
    for item in deliverables:
        if item.get("kind") not in capabilities:
            raise ValueError("The operation does not express "+str(item["kind"])+" requested by "+repr(item["quote"])+".")
    if not {m["function"] for m in contract.get("measures",[]) if m.get("required")} <= capabilities:
        raise ValueError("The proposal omits a captured measure.")
    for captured in contract.get("measures", []):
        if captured.get("required") and captured.get("field_is_literal") and not any(
                m["function"] == captured["function"] and m["field"] == captured["field"] for m in metrics):
            raise ValueError("A captured physical operand is absent from the proposed measurements.")
    if contract.get("output_projection") and contract["output_projection"] != outputs:
        raise ValueError("The proposed columns do not match the analyst's explicit output projection.")
    if (contract.get("dimensions") and contract["dimensions"] != groups or contract.get("ratios") and not calculations or
            (contract.get("population_authority") or {}).get("unresolved_population_terms")):
        raise ValueError("The captured grouping or population is unresolved.")
    remaining = proposal.get("blocking_reason")
    if (proposal.get("status") != "ready" or proposal.get("unresolved")) and (remaining != "full_search_has_not_run" or proposal.get("unresolved")):
        raise UnresolvedBinding("The schema check establishes the operands only. Bind the requested operations for a later full-window search, or identify the specific missing role.")
    return {"group_by":groups, "aggregates":metrics,"filters":filters,"order":order,"limit":limit,"calculations":calculations}


def _packet(state, offered, window, rows_returned, feedback=None, *, requirements=None):
    from spl_prompt_packets import make_prompt_packet
    context = state.get("clarification_context") or {}
    from datetime import datetime, timezone
    times = [datetime.fromtimestamp(int(t), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") for t in window]
    logical = (state.get("raw_planner_proposal") or {}).get("analytical_plan") or {}
    analysis = logical.get("analysis") or {}
    operands = [{k:m[k] for k in ("name","function","field") if k in m}
                for m in (analysis.get("measures") or [])[:8] if isinstance(m, dict)]
    cards = {k:{"population":p["label"], "filters":p["filters"],
                **({"reading_class":p["class_axis"]} if p.get("class_axis") else {}),
                "fields":{f:{"meaning":v["meaning"],"role":v.get("role_name","")} for f,v in p["fields"].items()}} for k,p in offered.items()}
    return make_prompt_packet("planner",SYSTEM,{"objective":context.get("model_first_objective") or state["question"],
            "current_turn":state["question"], "analyst_decision":context.get("observation_decision"),
            "confirmed_reply":context.get("response", ""),
            "source_evidence":{"status":"completed","transport":"splunk_run_query","sampled_events":rows_returned,
                    "earliest_inclusive":times[0],"latest_exclusive":times[1],
                    "time_verified":True,"statement":f"Splunk returned {rows_returned} actual events between {times[0]} and {times[1]}."},
            "logical_measure_hypotheses":operands,
            "answer_search":{"will_scan":"all matching source records in the requested window",
                             "purpose":"compute results after you identify their operands",
                             "supported_together":"cardinalities, collections and totals in the same grouping"},
            "requested_outputs":_deliverables(state) if requirements is None else requirements,"source":state["field_bind_output"]["dataset"],
            "record_populations":cards, **({"validation_feedback":feedback} if feedback else {})})


def _clarification(proposal, state):
    from clarification_composer import _human_text
    question, choices = proposal.get("clarification"),proposal.get("choices") or []
    previous = (state.get("clarification_context") or {}).get("observation_decision") or {}
    labels = [opt.get("label", "") for opt in previous.get("choices", []) if isinstance(opt,dict)]
    if (previous.get("answered_turns", 0) >= 2 or not _human_text(question,200) or question.count("?")!=1
            or re.search(r"\b(index|sourcetype|field name|access|SPL)\b",question,re.I)
            or previous.get("reply") and (_tokens(previous.get("question")) == _tokens(question)
                    or choices and {str(c).casefold() for c in choices} == {c.casefold() for c in labels})
            or len(choices)>4 or not all(_human_text(c,100) for c in choices)):
        return None
    return {"required":True,"label":"Scope","question":question,"prompt":question,
            "choices":[{"id":f"option_{n}","label":v} for n,v in enumerate(dict.fromkeys(choices),1)],
            "reasons":["clarification_required:investigation_scope"]}


def verify(state, runner, call, roles, settings):
    from jsonschema import ValidationError
    from observation_evidence import profiles, census_query, census_verdict, census_copy_fields, numeric_comparison_fields
    from query_policy import validate_query_args
    from spl_field_discovery import field_inventory_completeness_error

    q, contract = state["question"], state["analyst_requirement_contract"]
    budget = state.get("query_budget_output") or new_query_budget()
    dataset = state["field_bind_output"].get("dataset")
    run = current_run()
    if state.get("observation_objective") and not _deliverables(state):
        return {"status":"insufficient", "reason":state["observation_objective"].get("reason")
                or "The planner could not ground the requested outputs in the analyst's words."},budget
    if not dataset or not run:
        binding = state["field_bind_output"]
        return {"status":"insufficient","evidence":binding.get("source_evidence",{}),
                "reason":binding.get("reason","I could not establish one accessible source for the requested scope.")},budget
    window = bounds(contract["time"])
    key = attestation_key(q,window)
    evidence = {"source":dataset,"bounds":list(window),"probes":[],"charged_probes":[]}

    def probe(spl, purpose, cap):
        nonlocal budget
        args = {"query":spl,"earliest_time":window[0],"latest_time":window[1],"row_limit":cap}
        if budget["remaining"]<=1 or not validate_query_args(args,question=q)[0]:
            raise ValueError("The next source check exceeds the read-only search policy or discovery budget.")
        charged, budget = reserve_query(budget,purpose=purpose,candidate_id=key["question_sha256"])
        if not charged:
            raise ValueError("The discovery budget is exhausted.")
        evidence["charged_probes"].append(purpose)
        reply = runner(args,intent=purpose,max_attempts=1)
        if field_inventory_completeness_error(reply):
            raise ValueError("Splunk did not return a complete response to the source check.")
        obj = reply["structured"]
        evidence["probes"].append({"purpose":purpose,"query":spl,"rows":len(obj["results"])})
        return obj

    def investigate():
        base = {**key,"source":dataset,"evidence":evidence,"status":"insufficient"}
        try:
            sample = probe('search index='+json.dumps(dataset["index"])+' sourcetype='+json.dumps(dataset["sourcetype"])
                           +' | head 32 | table *',"observation_schema_sample",32)
            setting = next((s for s in settings if all(s[k]==v for k,v in dataset.items())),{})
            options = profiles(dataset,sample["results"],setting)
            marker = state["field_bind_output"].get("source_marker")
            if marker:
                from observation_source import constrain_profiles
                evidence["source_marker"] = marker
                options = constrain_profiles(options,marker,sample["results"],unmapped_source=dataset if not setting else None)
                if not options:
                    return {**base,"reason":"I found the named source label, but could not verify its original records and the required field meanings together."}
            offered = {"p"+str(i):v for i,v in enumerate(options,1)}
            if not offered or len(offered)>8:
                return {**base,"reason":"I could not verify a record population and its field meanings in the requested window."}
            tag,role = roles[0]
            feedback = None
            requirements = _deliverables(state)
            evidence["interpretations"] = []
            for attempt in range(2):
                packet = _packet(state,offered,window,len(sample["results"]),feedback,requirements=requirements)
                if not packet.manifest["within_budget"]:
                    return {**base,"reason":"The verified schemas exceeded the local planner's context budget."}
                model_fault = None
                try:
                    proposal = call(model=tag, system_prompt=SYSTEM,user_payload=packet.payload,call_role=role,
                                context_manifest=packet.manifest,response_schema=_schema(offered,requirements,q,contract),strict_response=True)
                except (ValueError,ValidationError) as exc:
                    model_fault = _binding_output_error(exc)
                    if not model_fault:
                        raise
                    proposal = {}
                entry = {"packet":packet.payload,"proposal":proposal}
                if model_fault:
                    entry["model_output_error"] = model_fault
                evidence["interpretations"].append(entry)
                evidence.update(planner_model=tag,planner_proposal=proposal)
                if proposal.get("status")=="clarify":
                    clarification = _clarification(proposal,state)
                    if clarification:
                        return {**base,"status":"clarify","clarification":clarification}
                    return {**base,"reason":"The planner still needs a business decision that I could not turn into a new clarification."}
                if (proposal.get("blocking_reason") in {"business_choice","unknown_population"}
                        or proposal.get("unresolved") and proposal.get("status")!="ready"):
                    return {**base,"reason":"The planner could not resolve the requested meaning or population."}
                profile = offered.get(proposal.get("profile"))
                if not profile and not model_fault:
                    return {**base,"reason":"The planner could not bind this objective to one verified record population."}
                try:
                    if model_fault:
                        raise ValueError(model_fault)
                    effective = _bound_operations(proposal)
                    spec = checked_plan(effective,profile,contract,q,requirements,
                                        (state.get("raw_planner_proposal") or {}).get("analytical_plan"))
                    from observation_display import check_display, read_display
                    if "display_requirements" not in evidence:
                        evidence["display_requirements"] = read_display(state, tag, role, call)
                    check_display(spec, evidence["display_requirements"]["required"])
                    if profile.get("source_records_only"):
                        from observation_source import certified_record_count
                        if not certified_record_count(spec,contract):
                            return {**base,"reason":"The named source was observed, but record counts are the only measurement its current evidence verifies."}
                    break
                except ValueError as exc:
                    if attempt or isinstance(exc,UnresolvedBinding) and proposal.get("unresolved"):
                        raise
                    if state.get("observation_objective"):
                        review = reread_requirements(state,requirements,roles,call)
                        evidence["requirement_reread"] = {**review,"reason":str(exc)[:240]}
                        if review.get("read_error"):
                            return {**base,"reason":review["read_error"]}
                        requirements = review["deliverables"]
                    elif model_fault:
                        raise
                    # Retain the rejected output in the journal. Do not reintroduce its
                    # unsupported access or calendar claims as new source evidence.
                    previous = {k:proposal[k] for k in ("group_by","aggregates","filters","order","calculations","limit")
                                if k in proposal}
                    feedback = {"mismatch":str(exc), "attempted_calculations":previous,
                                "verified_fact":f"The source check already returned {len(sample['results'])} events at these bounds.",
                                "instruction":"Correct only resolvable discrepancies. Preserve unresolved business choices."}
                    if proposal.get("unresolved"):
                        # A ready proposal can contain a demonstrably invalid calculation and
                        # speculative questions about that calculation. Keep each question
                        # with the failure. A real decision still needs analyst clarification.
                        feedback["open_issues"] = proposal["unresolved"]
                        feedback["previous_question"] = proposal.get("clarification","")
                        feedback["instruction"] += (" Check each prior issue against the original request and verified "
                            "bindings. Clarify any remaining business decision; do not assume an answer.")
            used = sorted(set(spec["group_by"]+
                    [m["field"] for m in spec["aggregates"] if m["field"]]+[f["field"] for f in spec["filters"]]))
            equality = [(m["field"],m["value"]) for m in spec["aggregates"]
                        if m["function"]=="count_if" and _numeric_literal(m["value"])]
            numeric = sorted({m["field"] for m in spec["aggregates"] if m["function"] in ("avg","sum","min","max")}
                             | {field for field,_ in equality})
            quantities = numeric_comparison_fields(profile, spec, q)
            census = probe(census_query(dataset,profile,used,spec["filters"],numeric_fields=numeric,
                                        equality_checks=equality, numeric_comparisons=quantities),"observation_binding_census",1)
            passed, reason = census_verdict(census)
            evidence.update(record_population=profile["label"],census=census["results"])
            if not passed:
                return {**base,"reason":reason}
            return {**base,**spec,"status":"verified","numeric_fields":numeric,"numeric_comparison_fields":quantities,"copy_fields":census_copy_fields(census,used),"bindings":{f:profile["fields"][f]["meaning"] for f in used}}
        except (InvestigationCancelled,InvestigationTimeout):
            raise
        except (ValueError,KeyError,TypeError,IndexError,RuntimeError,OSError) as exc:
            return {**base,"reason":str(exc)[:240] if isinstance(exc,ValueError) else
                    "Source verification or local planning could not complete ("+type(exc).__name__+")."}
    proof = run.operation(KIND, key, investigate)
    # A resumed node may find its completed evidence operation in the journal
    # before the budget update made it into a LangGraph checkpoint.
    accounted = {(e.get("purpose"),e.get("candidate_id")) for e in budget.get("events", [])}
    for purpose in proof.get("evidence", {}).get("charged_probes", []):
        if (purpose, key["question_sha256"]) not in accounted:
            _, budget = reserve_query(budget, purpose=purpose, candidate_id=key["question_sha256"])
    return proof, budget
