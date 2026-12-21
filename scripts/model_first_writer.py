"""Full-SPL writer handoff and evidence-based authorization for grounded analyses."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
import sqlite3
import hashlib
import json

from model_first_semantics import Unproved, validate, require
from model_first_repair_feedback import repair_mismatches
from selection_ast import SelectionSyntaxError

SYSTEM = (
    "Author the complete read-only Splunk search for the analyst. Return a JSON object with selected_tool "
    "splunk_run_query and tool_args containing query, earliest_time, latest_time, and row_limit. Use the supplied "
    "transport values. Begin with search and select exactly the verified index/sourcetype pairs. Parenthesize each "
    "source conjunction before OR because Splunk search OR binds first. If the sourcetype is shared, the index "
    "predicate can use IN with the verified index names. Field names are local to an event: use the supplied "
    "physical name without an index or source prefix. Keep earliest_time and latest_time in the transport. "
    "Use the exact output column names. "
)


def _time_bucket_instructions(spec):
    if spec["temporal"] == "comparison":
        arms = [f"_time>={a} AND _time<{b},{a}" for a, b in spec["windows"]]
        expression = "case(" + ", ".join(arms) + ")"
        return (f"Use eval bucket={expression} verbatim. The two numeric epoch values identify the buckets. "
                "The UI translates them into human-readable labels.")
    if offset := spec.get("hour_offset_seconds"):
        return f"Assign bucket=floor((_time-{offset})/3600)*3600+{offset} with eval."
    return "Use bin span=1h _time AS bucket to produce numeric hourly starts."


def instructions(spec):
    if spec["operation"] == "windows_events":
        from windows_event_binding import aggregation_stage
        return (SYSTEM + "The first stage may be the exact token verified_input_pipeline or its provided executable SPL. "
                "That stage binds the selected Windows records and fields. Append the aggregation immediately, "
                "before sorting or limiting rows. Use this complete aggregation "
                f"stage exactly:\n| {aggregation_stage(spec)}\n"
                "For a rank, use sort 0 with the requested sign on events, then +provider +event_id, "
                "and head with the requested limit. For other operations omit sorting and head. "
                "Use table to project the specified columns in order.")
    if spec["operation"] == "index_activity":
        ordering = "Omit sorting and head."
        if spec.get("limit"):
            sign = "-" if spec["direction"] == "desc" else "+"
            ordering = (f"After grouping, append | sort 0 {sign}{spec['columns'][1]} +index "
                        f"| head {spec['limit']} exactly.")
        return ("Author the complete read-only SPL and return selected_tool=splunk_run_query with tool_args "
                "query, earliest_time, latest_time and row_limit. Preserve the supplied transport. Start with "
                "search followed by the supplied scope verbatim, then pipe to stats count by index. "
                "Use the supplied count column name. Use event-search stats for these event counts. "
                "Copy the scope without adding parentheses. Omit extra filters and projections. "
                "Keep time controls outside SPL. " + ordering)
    if spec["operation"] == "grouped_observations":
        numeric = ("The numeric_comparison_fields were verified as numbers in the original JSON. "
                   "Compare them to numeric literals after resolving any identical copies. "
                   if spec.get("numeric_comparison_fields") else "")
        return (SYSTEM + numeric + "Use the source and population filters exactly. The bindings describe the meaning of each "
                "physical operand. Count individual observations for an empty count operand, and distinct values "
                "only when requested. Retain requested sets as evidence. Group once by the verified identities, "
                "use the given aliases, rank by the specified keys and apply the limit after aggregating. "
                "Use a simple stats pipeline. For each field listed in copy_fields, assign its first value "
                "back to that same field with mvindex at offset zero before stats; the census established identical copies. "
                "Use the absolute half-open period bounds when supplied. Percentages are 100 times numerator "
                "over denominator, and a difference is minuend minus subtrahend. Do not add an extra filter, "
                "deduplication or an extra sort key.")
    if spec.get("verified_empty"):
        return (SYSTEM + _time_bucket_instructions(spec) +
                " The complete source census found zero events. Verify this with stats count AS readings BY bucket. "
                "Use only the supplied sources. Return the bucket and readings columns.")
    if spec["operation"] == "average":
        scope = ("The same measured field exists in every selected source. Use that field directly. "
                 if len({row['field'] for row in spec['sources']}) == 1 else
                 "Select each source's verified measured field based on its source identity. ")
        cardinality = ("Where cardinality exceeds one, the multiple values are identical copies; take one copy "
                       "per reading, using first-value selection on that source. "
                       if any(row['cardinality']>1 for row in spec['sources']) else "")
        counts = ("The readings output is the number of numeric observations that went into the average. "
                  if "readings" in spec["columns"] else "")
        if len(spec["sources"]) == 1:
            src = spec["sources"][0]
            if src["cardinality"] > 1:
                cardinality = (f"Assign reading=tonumber(mvindex('{src['field']}',0)) in an eval stage. "
                               "Use avg(reading) AS average and, when requested, count(reading) AS readings. ")
        classes = "Filter to the selected native reading classes. "
        if spec.get("selected") and all(set(s.get("classes") or []) == set(spec["selected"])
                                        for s in spec["sources"]):
            classes = "All verified reading classes are selected. Include every class. "
        if spec.get("temporal"):
            class_fields = {s.get("class_field") for s in spec["sources"]}
            selected = spec.get("selected") or []
            if len(class_fields) == 1 and None not in class_fields and len(selected) == 1:
                class_field = next(iter(class_fields))
                classes = f"Select only {class_field}={json.dumps(selected[0])}. "
            operands = {s["field"] for s in spec["sources"]}
            if len(operands) == 1:
                field = next(iter(operands))
                # Every member proved scalar values or identical copies. One
                # source-local value participates in both stats operands.
                reading = f"tonumber(mvindex('{field}',0))"
                binding = f"Assign eval reading={reading} verbatim."
            else:
                binding = scope + cardinality
            return (SYSTEM + binding + " " + classes + _time_bucket_instructions(spec)
                    + " Use stats avg(reading) AS average count(reading) AS readings BY bucket. "
                    "The application labels the buckets and computes changes. Return bucket average readings.")
        return (SYSTEM + scope + cardinality + classes + "The controller supplies the exact dates and hours in transport. "
                "Do not compute or filter _time in SPL. Pool the individual "
                "observations from the verified sources. Compute one arithmetic mean and report it as average. "
                + counts + "Use the already verified fields without reparsing events.")
    source = ("Read the specified XML path from _raw using one structural spath extraction. Its argument names are "
              "input, path and output. "
              "Exclude missing IDs and group by the numeric ID. " if spec.get("raw_xml") else
              "Group by the verified existing event field for each selected source. ")
    return (SYSTEM + source + "Count individual events per grouping key. Sort by count in the requested "
            "direction, then by the grouping key ascending, and return the requested number of groups. "
            "For numeric identities whose spelling is unverified or noncanonical, convert to a number before grouping.")


ROLE_KEYS = ("index","sourcetype","field","unit","unit_field","class_field","family_field","family_value","measure_field","measure_value","classes")


def operation(contract, strategy, *, profile=None, question=None):
    """Derive the writer specification only after checking native proof integrity."""
    from scalar_average_binding import _validated
    from event_frequency import bounds, requirement
    from frequency_source_binding import canonical_id_spelling, validate_frequency_binding
    import raw_event_xml
    contract = contract.to_dict() if hasattr(contract,"to_dict") else contract
    if "windows_events" in strategy:
        from windows_event_binding import operation as windows_operation
        return windows_operation(contract,strategy["windows_events"])
    if "index_activity" in strategy:
        from active_index_inventory import operation as inventory_operation
        return inventory_operation(contract, question, profile)
    if "grouped_observations" in strategy:
        from grouped_observations import operation as verified_operation
        return verified_operation(contract, strategy["grouped_observations"], question)
    proof = strategy.get("scalar_average")
    if proof is not None:
        args = _validated(contract,proof,profile=profile)
        require(args,proof.get("reason") or "The measure has no verified source binding.")
        group = proof["request"].get("temporal")
        grouping = {}
        if group:
            from average_time_results import bucket_intervals, hour_offset_seconds
            intervals = bucket_intervals(proof)
            grouping = {"temporal":group, "bucket_count":len(intervals)}
            if group == "comparison":
                grouping["windows"] = [[str(start), str(end)] for _, start, end in intervals]
            else:
                grouping["hour_offset_seconds"] = hour_offset_seconds(int(args["earliest_time"]), proof["request"]["timezone"])
            if proof["status"] == "verified_empty":
                return {"operation":"average", "verified_empty":True, **grouping, "sources":proof["mapped_sources"],
                        "columns":["bucket", "readings"], "earliest_time":args["earliest_time"], "latest_time":args["latest_time"]}
        pop = proof.get("population") or {}
        family = proof.get("family")
        members = family["verified"] if family else [{**proof["dataset"], "field":proof["field"],
            "class_field":pop.get("field"), "classes":pop.get("choices") or [], "counts":proof["counts"]}]
        srcs=[]
        for v in members:
            s={k:v[k] for k in ROLE_KEYS if v.get(k)}
            s["cardinality"]=v["counts"]["min_cardinality"]
            s["missing"]=v["counts"]["missing"]
            srcs.append(s)
        require(not family or (family.get("unit") and {v.get("unit") for v in members}=={family['unit']}),
                "Incompatible measurement units cannot be averaged.")
        columns=["average","readings"] if family or proof['request'].get('population') else ["average"]
        if group:
            require(not pop.get("comparison"), "A time comparison needs one confirmed population.")
            columns = ["bucket", "average", "readings"]
        return {"operation":"average","sources":srcs, **grouping,"selected":pop.get("selected",[]),
                "comparison":bool(pop.get("comparison")), "columns":columns,
                "earliest_time":args['earliest_time'],"latest_time":args['latest_time']}
    proof=strategy.get("event_frequency") or {}
    req=requirement(contract)
    window=bounds(contract["time"])
    require(req and validate_frequency_binding(proof,req,*window) and proof.get('verified_sources'),
            "The native event source census did not verify the requested grouping key.")
    raw=req["population"]==raw_event_xml.POPULATION
    sources=[]
    for item in proof["verified_sources"]:
        require((raw and item['format']=='xml' and item['origin']=='raw_xml') or
                (not raw and item.get('native_field_covers_dataset') and item['origin']=='verified_extraction'),
                "The writer needs a verified source-local grouping field or a verified raw XML path.")
        source=dict(item["dataset"])
        if raw:
            source['path']=raw_event_xml.PATH
        else:
            source['field']=item["field"]
        if req["dimension"] == "event_id":
            source['frequency_identity']='numeric'
            source['canonical_numeric_ids']=canonical_id_spelling(proof,item,'raw_xml_event_id' if raw else 'event_id')
        else:
            source['frequency_identity']='category'
        sources.append(source)
    # The native census treats other producers and malformed Windows events as
    # different cohorts even when they share a physical index and sourcetype.
    pairs={(src["index"],src["sourcetype"]) for src in sources}
    mixed=raw and any(row["lg_format"] not in ("xml","missing_id")
                      for batch in proof["verification"]["batches"] for row in batch["rows"]
                      if (row["index"],row["sourcetype"]) in pairs)
    return {"operation":"frequency","sources":sources,"raw_xml":raw,"mixed_xml_cohorts":mixed,"columns":[req["dimension"],req["count_alias"]],
            "direction":req["direction"],"limit":req["limit"],"earliest_time":window[0],"latest_time":window[1]}


def _sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def check_args(args,spec,question):
    from query_policy import validate_query_args
    require(all(args.get(k)==spec[k] for k in ('earliest_time','latest_time')), "Preserve the original absolute time bounds.")
    ok,reason=validate_query_args(args,question=question)
    require(ok,reason)
    try:
        validate(args['query'],spec)
    except SelectionSyntaxError as exc:
        raise Unproved(f"The source filter could not be verified ({exc}). "
                       "Use the supplied source scope unchanged.") from exc


def _authored(record, args, spec=None):
    """An inferred producer and a hash alone cannot establish writer ownership."""
    from investigation_checkpoint import current_run
    run = current_run()
    if not run or not record.get("attempts"):
        return False
    attempt = record["attempts"][-1]
    original = attempt.get("query", "")
    materialized, changes = _materialize_proposal(original, spec or {})
    compiled = "compiled_windows_input_pipeline"
    if ((compiled in changes) != (compiled in (attempt.get("controller_changes") or []))
            or materialized != args.get("query") or attempt.get("model") != record.get("model")):
        return False
    with sqlite3.connect(Path(run.path).resolve().as_uri()+"?mode=ro", uri=True) as conn:
        rows = conn.execute("SELECT result_json FROM legion_operations WHERE kind='model' AND status='completed'")
        for (wire,) in rows:
            saved = json.loads(wire)
            response = saved.get("value") or {}
            matches = response.get("selected_tool") == "splunk_run_query" and (response.get("tool_args") or {}).get("query") == original
            if matches and any(r.get("success") and r.get("role")==attempt["role"] and r.get("model")==attempt["model"] for r in saved.get("receipts",[])):
                return True
    return False


def _policy_query(query):
    # Splunk's UI accepts an implicit search. Preserve the draft; only spell
    # out that implicit command for the MCP query policy.
    if re.match(r"\s*tstats\b", query, re.I):
        return "| " + query
    if re.match(r"\s*(?:\(\s*)*(?:index|sourcetype)\s*=",query,re.I):
        return "search " + query
    return query


def _materialize_proposal(query, spec):
    # Only the first stage can reference the request-owned Windows pipeline.
    # The suffix stays byte-identical to the model's journaled proposal. Both
    # adjudication and final dispatch validate the expanded read-only search.
    if spec.get("operation") == "windows_events":
        slot = re.match(r"^\s*verified_input_pipeline\s*(?=\|)", query)
        if slot:
            from windows_event_binding import record_pipeline
            return " | ".join(record_pipeline(spec)) + " " + query[slot.end():], ["compiled_windows_input_pipeline"]
    normalized = _policy_query(query)
    changes = []
    if normalized != query:
        changes = ["explicit_generating_pipe" if normalized.startswith("| ") else "explicit_search_command"]
    return normalized, changes


def authorization(contract,args,strategy):
    """Recheck independently of model attribution, a saved approval, or a compiler fingerprint."""
    from semantic_disposition import classify_semantic_disposition
    try:
        record=strategy["model_first_writer"]
        spec=operation(contract,strategy,question=record["question"])
        require(record.get("status")=="accepted" and _sha(args['query'])==record.get('final_query_sha256')
                and args['row_limit']==record.get('transport',{}).get('row_limit'),"The writer approval does not match these tool arguments.")
        require(_authored(record,args,spec),"No matching completed writer operation.")
        check_args(args,spec,record['question'])
        failures=[]
    except (Unproved,TypeError,KeyError,ValueError,IndexError,sqlite3.Error) as exc:
        failures=["MODEL_FIRST_QUERY_UNPROVED:"+str(exc)]
    disposition=classify_semantic_disposition(failures,phase="final")
    if failures:
        disposition.update(final_query_allowed=False,candidate_execution_allowed=False)
    return {"passed":not failures,"captured":contract.to_dict(),"failures":failures,"authority":"verified_writer_semantics",
            "semantic_disposition":disposition,"intent_scope":{"passed":not failures,"failures":failures}}


def _adjudicate(reply,spec,transport,question,parse):
    args=reply.get('tool_args')
    require(reply.get('selected_tool')=='splunk_run_query' and isinstance(args,dict),
            "The writer must select splunk_run_query and return complete tool arguments.")
    require(isinstance(args.get("query"),str) and args['query'].strip(),"The writer returned no complete SPL.")
    for k in ('earliest_time','latest_time'):
        if args.get(k) not in (None,''):
            require(str(args[k])==transport[k],"The writer changed the frozen time bounds.")
    query, _changes = _materialize_proposal(args["query"], spec)
    actual={"query":query,**transport}
    check_args(actual,spec,question)
    report=parse(actual["query"])
    require(report.get('passed') or report.get('reason_code')=='SPL_PARSE_AUTH_MISSING',
            str(report.get('reason_code') or 'Native syntax check failed.'))
    return actual,{k:report.get(k) for k in ('status','reason_code','http_status','passed','commands','duration_ms')}


def repair_payload(payload, failed_candidate, validation_error):
    enriched = {**payload, "failed_candidate": failed_candidate, "validation_error": validation_error}
    facts = repair_mismatches(_policy_query(failed_candidate), payload["grounded_operation"])
    if facts:
        enriched["verified_mismatches"] = facts
        enriched["repair_instruction"] = ("Change the expressions that contradict verified requirements. "
                                          "Preserve any expression marked preserve_verbatim exactly as written.")
    return enriched


def generate(state,writer_model,repair_model,call,parse,*,allow_repair=True):
    from scripts.inference_tasks import query_repair_budget_available
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout
    from result_collection_budget import trusted_collection_limit
    from spl_prompt_packets import make_prompt_packet
    ctx=state.get('clarification_context') or {}
    question=state['question']
    record={"question":question,"status":"blocked","author":"none","model":"","attempts":[],"private_attempts":[]}
    strategy=state.get("field_strategy_output") or {}
    try:
        spec=operation(state["analyst_requirement_contract"],strategy,profile=state.get('source_environment'),question=question)
    except (KeyError,ValueError,TypeError,IndexError) as exc:
        record['reason']=str(exc)
        return {},record,{}
    if spec["operation"] == "index_activity":
        record["authorized_index_count"] = spec["authorized_index_count"]
    cap=trusted_collection_limit(state.get('result_collection_budget'))
    if type(cap) is not int or cap<=0:
        record['reason']="The validated result collection limit is unavailable."
        return {},record,{}
    if spec["operation"] in {"grouped_observations","windows_events","index_activity"} and (spec.get("limit") or 0) > cap:
        record["reason"] = "The frozen result budget cannot collect all requested ranked groups."
        return {}, record, {}
    if spec.get("bucket_count", 0) > cap:
        record["reason"] = "The result collection limit cannot cover every requested time bucket."
        return {}, record, {}
    transport={"earliest_time":spec['earliest_time'],"latest_time":spec['latest_time'],"row_limit":cap}
    record["transport"]={**transport,"owner":"controller","basis":"anchored_window_and_frozen_collection_budget"}
    payload={"original_question":ctx.get('model_first_objective') or question,"effective_question":question,
             "grounded_operation":spec,"transport":transport}
    if spec["operation"] == "windows_events":
        from windows_event_binding import record_pipeline
        # Send executable stages, including their command verbs. Bare predicates
        # and role names are not SPL commands the writer can place after a pipe.
        payload["grounded_operation"] = {k: v for k, v in spec.items()
                                         if k not in {"sources", "native_steps", "population_conditions", "identity_steps"}}
        payload["grounded_operation"]["verified_input_pipeline"] = " | ".join(record_pipeline(spec))
    if spec.get("temporal") and spec.get("selected"):
        # Other observed classes justify the choice in the census. They are
        # not candidate filters in the writer's final-answer packet.
        payload["grounded_operation"] = {**spec, "sources":[
            {**{k:v for k,v in src.items() if k != "classes"},
             "selected_classes":[v for v in spec["selected"] if v in src.get("classes", [])]}
            for src in spec["sources"]]}
    system=instructions(spec)
    original={}
    for role,tag in [('writer',writer_model),('repair',repair_model)]:
        if role=='repair':
            if not allow_repair or not record['attempts'][-1].get('repairable') or not query_repair_budget_available():
                break
            payload=repair_payload(payload, record['attempts'][-1]['query'], record['reason'])
        attempt={"role":role,"model":tag,"status":"blocked","query":"","transport_usable":False}
        record['attempts'].append(attempt)
        failure_phase = 'writer_packet'
        try:
            packet=make_prompt_packet(role,system,payload,optional_keys=("repair_instruction", "verified_mismatches") if role=="repair" else ())
            require(packet.manifest['within_budget'],"Verified source context exceeds the writer packet budget.")
            saved={"role":role,"model":tag,"system":system,"payload":deepcopy(packet.payload)}
            record['private_attempts'].append(saved)
            failure_phase = 'model_response'
            reply=call(model=tag,system_prompt=system,user_payload=packet.payload,call_role=role,
                       context_manifest={**packet.manifest,"model_first_full_spl":True},raw_text_preview_limit=65536)
            saved['response']=deepcopy(reply)
            if role=='writer':
                original=deepcopy(reply)
            sent=reply.get('tool_args') if isinstance(reply,dict) else None
            if isinstance(sent,dict):
                attempt['query']=sent.get('query') if isinstance(sent.get('query'),str) else ''
                attempt['transport_usable']=all(sent.get(k)==v for k,v in transport.items())
                attempt['proposed_transport']={k:sent.get(k) for k in transport}
            attempt['generation']={k:reply[k] for k in ('_ollama_usage','_ollama_generation_options',
                '_ollama_thinking_control','_ollama_response_metadata','_response_recovery','_ollama_thinking_control_source','_inference_node_id') if k in reply}
            failure_phase = 'candidate_validation'
            args,parser=_adjudicate(reply,spec,transport,question,parse)
            _, changes = _materialize_proposal(attempt["query"], spec)
            attempt.update(status="accepted", controller_changes=changes, query_sha256=_sha(attempt["query"]))
            compiled = "compiled_windows_input_pipeline" in changes
            author = ("aggregation_writer" if role == "writer" else "aggregation_repair") if compiled else (
                "full_spl_writer" if role == "writer" else "query_repair")
            record.update(status="accepted", reason="", author=author, model=tag,
                          final_query_sha256=_sha(args["query"]), parser=parser)
            intent = {"windows_events":"windows_events", "index_activity": "index_activity", "average": "scalar_average", "frequency": "event_frequency", "grouped_observations": "grouped_observations"}[spec["operation"]]
            return {"selected_tool":"splunk_run_query","intent":intent,
                    "source":"model_first_writer" if role=='writer' else "query_repair","tool_args":args,
                    "reason":"Validated the model proposal and native source bindings against the executed SPL."},record,original
        except (InvestigationCancelled, InvestigationTimeout):
            raise
        except Exception as exc:
            attempt['reason']=str(exc)[:480] if isinstance(exc,Unproved) else (getattr(exc,'inference_failure_kind',None) or type(exc).__name__)
            if record['private_attempts'] and record['private_attempts'][-1]['role']==role and 'response' not in record['private_attempts'][-1]:
                record['private_attempts'][-1]['response']=getattr(exc,'writer_candidate_provenance',{}) or {}
            attempt['failure_phase'] = failure_phase
            if isinstance(exc.__cause__, SelectionSyntaxError):
                attempt['reason_code'] = str(exc.__cause__)
                attempt['failure_phase'] = 'semantic_validation'
            # A completed candidate may use the existing single repair. An
            # inference error or an oversized packet has no SPL to repair.
            attempt['repairable'] = isinstance(exc, Unproved) and failure_phase == 'candidate_validation'
            if role=='writer' and not original:
                original=getattr(exc,'writer_candidate_provenance',{}) or {}
            if 'generation' not in attempt and getattr(exc,'writer_candidate_provenance',None):
                attempt['generation']=exc.writer_candidate_provenance.get('_ollama_response_metadata',{})
            record['reason']=attempt['reason']
    return {},record,original
