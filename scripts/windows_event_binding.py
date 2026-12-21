"""Verify Windows event identities per record within the request-owned time and source scope."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from event_frequency import bounds
from frequency_source_binding import MAX_NATIVE_QUERY_CHARS, _base, _pairs, classic_header_parsing
from model_first_semantics import _conditions, _parts, _source_pairs, require
from raw_event_xml import ROOT, WINDOWS_DOCUMENT

KIND = "windows_event_provider_census"
UNKNOWN = "Provider unavailable"
FAMILIES = {"standard", "sysmon", "unclassified"}
PATHS = {"id": "Event.System.EventID", "provider": "Event.System.Provider{@Name}",
         "channel": "Event.System.Channel", "computer": "Event.System.Computer",
         "message": "Event.RenderingInfo.Message"}


NATIVE_FORMATS = ("xml","classic","winlog")
WINLOG_PATHS = {"id":"winlog.event_id", "provider":"winlog.provider_name", "channel":"winlog.channel",
                "computer":"winlog.computer_name", "message":"message"}


def _conditions_for(request):
    filters = dict(request.get("filters") or {})
    for role in ("host", "channel", "provider"):
        value = request.get(role)
        if value:
            require(not filters.get(role) or value == filters[role], "Conflicting Windows event selectors.")
            filters[role] = value
    fields = {"index":"index", "sourcetype":"sourcetype", "source":"source", "host":"host",
              "computer":"lg_computer", "channel":"lg_channel", "provider":"lg_provider"}
    conditions = []
    for key, value in sorted(filters.items()):
        require(key in fields, "The Windows record does not establish the requested " + key + " filter.")
        require(isinstance(value, str) and 0 < len(value) <= 240 and value.isprintable(),
                "A Windows event filter needs an exact literal value.")
        conditions.append("lower(" + fields[key] + ")=" + json.dumps(value.lower()))
    scope = request.get("scope", "")
    if scope in {"security", "system", "application"} and not filters.get("channel"):
        conditions.append("lower(lg_channel)=" + json.dumps(scope))
    member = request.get("include_with_sysmon")
    if member is not None:
        require(scope == "both" and isinstance(member,dict) and len(member)==1,
                "Select one named provider or channel together with Sysmon.")
        role, value = next(iter(member.items()))
        require(role in {"channel","provider"} and isinstance(value,str) and 0<len(value)<=240 and value.isprintable(),
                "A mixed Windows scope needs a named native channel or provider.")
        conditions.append('lg_family="sysmon" OR lower(lg_' + role + ')=' + json.dumps(value.lower()))
    if request.get("event_id") is not None:
        code = request["event_id"]
        require(type(code) is int and 0 <= code <= 4294967295, "A numeric Windows event ID is required.")
        conditions.append("lg_id=" + str(code))
    return conditions


def _native_steps(formats, *, with_message=False, census=False, family=True, need_computer=True):
    # Isolate scratch fields even when a forwarder supplies conflicting extractions.
    stages = ["fields - lg_*"]
    roles = ("id", "provider", "channel") + (("computer",) if need_computer else ()) + (("message",) if with_message else ())
    has_xml, has_classic = "xml" in formats, "classic" in formats
    has_winlog = "winlog" in formats
    tests = []
    if has_xml:
        prefix = "lg_xml_" if len(formats)>1 else "lg_"
        stages.extend(f"spath input=_raw path={PATHS[k]} output={prefix}{k}" for k in roles)
        structural = " OR ".join(f"isnotnull({prefix}{k})" for k in ("id","channel","provider"))
        tests.extend(["match(_raw," + json.dumps(ROOT) + ") AND (" + structural + ")", '"xml"'])
        if census:
            tests.extend(["match(_raw," + json.dumps(WINDOWS_DOCUMENT) + ")", '"invalid"'])
    if has_classic:
        stages.extend(classic_header_parsing().strip().removeprefix("| ").split(" | "))
        header = 'match(_raw,"(?s)^\\s*(?:[0-9][^\\n]*\\n)?LogName=")'
        tests.extend([header + ' AND isnotnull(lg_classic_channel) AND isnotnull(lg_classic_computer) AND isnotnull(lg_classic_id)', '"classic"'])
        if with_message:
            stages.append('rex field=_raw "(?ms)^Message[=:](?<lg_classic_message>.+)$"')
    if has_winlog:
        # Only a Windows event envelope in the original JSON may bind these
        # roles. A dotted search-time alias can exist on any producer.
        winlog_roles = roles if need_computer else (*roles, "computer")
        stages.append("eval " + ",".join(f'lg_w_{k}=json_extract(_raw,"{WINLOG_PATHS[k]}")' for k in winlog_roles))
        # Objects, arrays and booleans can print as text after JSON extraction.
        # A structured identity cannot name the provider or channel.
        stages.append("eval lg_w_provider=if(json_valid(lower(lg_w_provider)),null(),lg_w_provider),"
                      "lg_w_channel=if(json_valid(lower(lg_w_channel)),null(),lg_w_channel)")
        computer = 'len(trim(lg_w_computer))>0 AND NOT json_valid(lower(lg_w_computer))'
        identity = '(isnotnull(lg_w_channel) OR isnotnull(lg_w_provider))'
        event_id = 'match(lg_w_id,"^[0-9]+$")'
        known_header = '(isnotnull(lg_w_channel) AND isnotnull(lg_w_provider))'
        tests.extend([f'json_valid(_raw) AND {computer} AND {identity} AND (({event_id}) OR {known_header})', '"winlog"'])
    if census:
        candidate_fields = ('(isnotnull(EventID) OR isnotnull(EventCode)) AND '
                            '(isnotnull(Channel) OR isnotnull(LogName) OR isnotnull(Provider_Name))')
        tests.extend([candidate_fields + " OR isnotnull('winlog.event_id') OR isnotnull(lg_w_id)"
                      " OR isnotnull(lg_w_channel) OR isnotnull(lg_w_provider)", '"unresolved"'])
    stages.append('eval lg_format=case(' + ",".join([*tests, 'true()', '"other"']) + ')')
    for role in (roles if (has_classic or has_winlog) else ()):
        winlog = f"lg_w_{role}"
        choices = [f'lg_format="{fmt}",' + (winlog if fmt=="winlog" else f"lg_{fmt}_{role}") for fmt in formats]
        value = "case(" + ",".join(choices) + ")"
        stages.append(f"eval lg_{role}={value}")
    stages.append('eval lg_provider=if(mvcount(lg_provider)=1 AND len(trim(lg_provider))>0,trim(lg_provider),null()),'
                  'lg_channel=if(mvcount(lg_channel)=1 AND len(trim(lg_channel))>0,trim(lg_channel),null()),'
                  'lg_id=if(mvcount(lg_id)=1 AND match(lg_id,"^[0-9]+$"),tonumber(lg_id),null())')
    if family:
        stages.append('eval lg_family=case(lower(lg_provider)="microsoft-windows-sysmon" OR '
                  'lower(lg_channel)="microsoft-windows-sysmon/operational","sysmon",'
                  'isnotnull(lg_provider) OR isnotnull(lg_channel),"standard",true(),"unclassified")')
    return stages


def _census_args(pairs, request, window):
    tests = _conditions_for(request)
    # Include nonmatching and foreign cohorts in the census to distinguish zero
    # matching events from a physical source with no proved Windows records.
    match = " AND ".join(tests) or "true()"
    native_steps = _native_steps(NATIVE_FORMATS, census=True, need_computer="computer" in (request.get("filters") or {}))
    steps = [_base(pairs), *native_steps, f"eval lg_selected=if({match},1,0)",
             "stats count as seen sum(lg_selected) as selected "
             "count(eval(lg_selected=1 AND isnull(lg_provider))) as missing_provider "
             "count(eval(lg_selected=1 AND isnull(lg_id))) as missing_id "
             "values(eval(if(lg_selected=1,lg_channel,null()))) as channels "
             "values(eval(if(lg_selected=1,lg_provider,null()))) as providers by index sourcetype lg_format lg_family",
             'eval card=json_object("index",index,"sourcetype",sourcetype,"format",lg_format,"family",lg_family,'
             '"seen",seen,"selected",selected,"missing_provider",missing_provider,"missing_id",missing_id,'
             '"channels",mv_to_json_array(channels,false()),"providers",mv_to_json_array(providers,false()))',
             "stats values(card) as cards count as total"]
    return {"query":" | ".join(steps), "earliest_time":window[0], "latest_time":window[1], "row_limit":1}


def _rows(result, pairs):
    from spl_field_discovery import field_inventory_completeness_error
    from mcp_result_status import mcp_backend_failure
    require(not mcp_backend_failure(result) and not field_inventory_completeness_error(result), "Incomplete Windows event census.")
    (row,) = result["structured"]["results"]
    cards = row.get("cards") or []
    if isinstance(cards,str):
        cards = [cards]
    require(int(row["total"]) == len(cards) <= (len(NATIVE_FORMATS)+3)*len(FAMILIES)*len(pairs), "Incomplete Windows source cohorts.")
    allowed = {(p["index"], p["sourcetype"]) for p in pairs}
    seen = set()
    rows = []
    for card in cards:
        r = json.loads(card)
        key = (r["index"],r["sourcetype"],r["format"],r["family"])
        require(key not in seen and key[:2] in allowed and key[2] in {*NATIVE_FORMATS,"invalid","other","unresolved"}
                and key[3] in FAMILIES, "Unknown cohort in Windows source census.")
        seen.add(key)
        for name in ("seen", "selected", "missing_provider", "missing_id"):
            r[name] = int(r[name])
        require(0 <= r["missing_provider"] <= r["selected"] <= r["seen"] and 0 <= r["missing_id"] <= r["selected"]
                and r["seen"] > 0, "Invalid Windows coverage counts.")
        for name in ("channels", "providers"):
            values = r.get(name) or []
            values = json.loads(values) if isinstance(values,str) else values
            require(isinstance(values,list) and all(isinstance(v,str) and len(v) <= 512 for v in values),
                    "Invalid Windows provider or channel evidence.")
            r[name] = values
        rows.append(r)
    return rows


def _summarize(rows, gaps, request, window, inventory, pairs):
    native = [r for r in rows if r["format"] in NATIVE_FORMATS]
    counts = Counter()
    channels, providers = {}, {}
    for row in native:
        family = row["family"]
        counts[family] += row["selected"]
        channels.setdefault(family,set()).update(row["channels"])
        providers.setdefault(family,set()).update(row["providers"])
    families = sorted(f for f in ("standard","sysmon") if counts[f] > 0)
    from source_inventory import INTERNAL_SCOPE_NOTE, WINDOW_SCOPE_NOTES
    limits = list(inventory.get("limitations") or [])
    if (inventory.get("authorization_refreshed") and inventory.get("truncated") is False
            and inventory.get("status") == "observed" and inventory.get("interface") == "search_visible_tstats_metadata"):
        try:
            covers_request = bounds(inventory.get("window") or {}) == tuple(window)
        except (KeyError, TypeError, ValueError, PermissionError):
            covers_request = False
        if covers_request:
            # Native events were verified after an exhaustive pair listing in
            # these exact bounds. Dormant or policy-excluded indexes cannot
            # contribute to this answer about visible records in this window.
            limits = [note for note in limits if note not in (*WINDOW_SCOPE_NOTES, INTERNAL_SCOPE_NOTE)]
    if inventory.get("status") != "observed" or inventory.get("truncated") or inventory.get("interface") != "search_visible_tstats_metadata":
        limits.append("Source inventory does not establish all visible Windows sources.")
    if any(g["status"] in {"permission_denied", "unverified"} for g in gaps):
        limits.append("Some candidate sources could not be examined.")
    if any(r["format"] == "invalid" for r in rows):
        limits.append("Some Windows documents could not be parsed.")
    hinted = {(p["index"],p["sourcetype"]) for p in pairs if p.get("event_log_hint")
              or "windows" in str((p.get("configured_domain") or {}).get("capability","")).casefold()}
    if any(r["format"] == "unresolved" or r["format"]=="other" and (r["index"],r["sourcetype"]) in hinted for r in rows):
        limits.append("Some records have Windows source or field hints without a verified native Windows envelope.")
    member = request.get("include_with_sysmon") or {}
    if member:
        role, name = next(iter(member.items()))
        native_names = channels if role=="channel" else providers
        if not any(name.casefold() == v.casefold() for values in native_names.values() for v in values):
            limits.append(f"No matching records verified for the requested {role} {name}.")
        if not counts["sysmon"]:
            limits.append("No matching Sysmon records verified.")
    scope = request["scope"]
    selected = [r for r in native if scope not in {"standard","sysmon"} or r["family"] == scope]
    missing = sum(r["missing_provider"] for r in selected)
    if missing:
        limits.append(f"{missing} matching Windows record(s) have unavailable provider identity.")
    no_id = sum(r["missing_id"] for r in selected)
    if no_id:
        limits.append(f"{no_id} matching Windows record(s) have unavailable numeric event ID.")
    if counts["unclassified"]:
        limits.append(f'{counts["unclassified"]} Windows record(s) could not be assigned to a log family.')
    inspected = {(r["index"],r["sourcetype"]) for r in rows}
    empty = [{"index":p["index"],"sourcetype":p["sourcetype"],"status":"empty"} for p in pairs
             if (p["index"],p["sourcetype"]) not in inspected and not any(
                 (g["index"],g["sourcetype"]) == (p["index"],p["sourcetype"]) for g in gaps)]
    return {"status":"verified" if native else "insufficient", "request":request,
            "earliest":window[0], "latest":window[1],
            "available_families":families, "channels":{k:sorted(v) for k,v in channels.items()},
            "providers":{k:sorted(v) for k,v in providers.items()}, "family_counts":dict(counts),"missing_provider_count":missing,"missing_id_count":no_id,
            "unclassified_count":counts["unclassified"],"coverage":[*rows,*gaps,*empty],
            "formats":sorted({r["format"] for r in native}), "sources":[dict(zip(("index","sourcetype"),pair))
                for pair in sorted({(r["index"],r["sourcetype"]) for r in native})],
            "limitations":limits,"complete_within_observed_scope":bool(native) and not limits}


def _key(contract, request, window):
    return {"objective":contract["population_authority"]["question_sha256"], "request":request, "bounds":list(window)}


def verify_plan(state, runner):
    from investigation_checkpoint import current_run
    from investigation_context import InvestigationCancelled
    from query_policy import validate_query_args
    from runtime_config import InvestigationTimeout
    from semantic_candidate_select import new_query_budget, reserve_query
    from windows_event_request import requirement
    contract = state["analyst_requirement_contract"]
    request = requirement(contract)
    window = bounds(contract["time"])
    budget = state.get("query_budget_output") or new_query_budget()
    key = _key(contract,request,window)
    run = current_run()
    inventory = state.get("source_inventory_receipt") or {}
    if not run:
        return {"status":"insufficient", "reason":"A request-bound Windows source census is required."},budget

    def census():
        nonlocal budget
        rows, receipts = [], []
        pairs, gaps = _pairs(state)
        # Narrow discovery before transport so a user-locked index or sourcetype
        # cannot require a wider candidate census to validate the answer.
        locked = {k:v.casefold() for k,v in (request.get("filters") or {}).items() if k in {"index","sourcetype"}}
        pairs = [p for p in pairs if all(p[k].casefold()==v for k,v in locked.items())]
        gaps = [g for g in gaps if all(g[k].casefold()==v for k,v in locked.items())]
        if inventory.get("status") != "observed":
            pairs = []
        try:
            _conditions_for(request)
        except ValueError as exc:
            return {"status":"insufficient", "reason":str(exc)}
        batches = []
        batch = []
        for pair in pairs:
            if batch and len(_census_args([*batch,pair],request,window)["query"]) > MAX_NATIVE_QUERY_CHARS:
                batches.append(batch)
                batch = []
            batch.append(pair)
        for batch in [*batches, *([batch] if batch else [])]:
            args = _census_args(batch, request, window)
            sha = hashlib.sha256(args["query"].encode()).hexdigest()
            try:
                require(len(args["query"]) <= MAX_NATIVE_QUERY_CHARS and validate_query_args(args,question=state["question"])[0],
                        "The Windows census exceeds the query policy.")
                require(budget.get("remaining",0) > 1, "The final Windows answer search is reserved.")
                reserved, budget = reserve_query(budget,purpose=KIND,candidate_id=sha)
                require(reserved, "The Windows census budget is exhausted.")
                receipts.append({"purpose":KIND,"query_sha256":sha,"earliest":window[0],"latest":window[1]})
                rows.extend(_rows(runner(args,intent=KIND,max_attempts=1),batch))
                receipts[-1]["status"] = "completed"
            except (InvestigationCancelled,InvestigationTimeout):
                raise
            except (ValueError,KeyError,TypeError,IndexError,RuntimeError,OSError) as exc:
                if receipts and receipts[-1]["query_sha256"] == sha:
                    receipts[-1]["status"] = "unverified"
                gaps.extend({**{k:p[k] for k in ("index","sourcetype")}, "status":"unverified",
                             "reason":str(exc)[:180] if isinstance(exc,ValueError) else type(exc).__name__} for p in batch)
        return {**_summarize(rows,gaps,request,window,inventory,pairs),"probe_receipts":receipts}
    proof = run.operation(KIND,key,census)
    seen = {e.get("candidate_id") for e in budget.get("events",[]) if e.get("purpose")==KIND}
    for r in proof.get("probe_receipts",[]):
        if r["query_sha256"] not in seen:
            _, budget = reserve_query(budget,purpose=KIND,candidate_id=r["query_sha256"])
    return proof,budget


def public_evidence(proof):
    return {k:v for k,v in proof.items() if k in {"status","available_families","channels","providers","family_counts",
            "missing_provider_count","missing_id_count","unclassified_count","coverage","limitations",
            "complete_within_observed_scope","earliest","latest","sources","probe_receipts","reason"}}


def _spec(request, proof):
    require(proof.get("status") == "verified" and proof["request"] == request,
            proof.get("reason") or "No Windows event source was verified for these bounds.")
    require(not request.get("needs_host"), "Specify the host that recorded this Windows event.")
    scope, kind = request["scope"], request["kind"]
    require(scope in {"", "standard","sysmon","both","security","system","application","channel","provider"} and
            kind in {"rank","id_count","meaning","volume"}, "Unsupported Windows event operation.")
    families = proof["available_families"]
    if not scope and kind == "rank":
        require(len(families) == 1, "Select the Windows event providers to rank.")
    if scope == "both" and request.get("scope_reply"):
        require(set(families)=={"standard","sysmon"}, "The available Windows providers changed since the scope selection.")
    count_only = kind in {"volume","id_count"}
    seen_families = {r.get("family") for r in proof["coverage"] if r.get("format") in NATIVE_FORMATS}
    if scope in {"sysmon","standard"}:
        require(scope in families or count_only and scope in seen_families, "The selected Windows family was not observed in these records.")
    for field in ("channel","provider"):
        if request.get(field):
            observed = {v.casefold() for names in proof[field+"s"].values() for v in names}
            require(request[field].casefold() in observed or count_only and proof["complete_within_observed_scope"], f"The selected Windows {field} was not observed.")
    accepted = NATIVE_FORMATS if "winlog" in proof["formats"] else ("xml","classic")
    conditions = [" OR ".join(f'lg_format="{fmt}"' for fmt in accepted), *_conditions_for(request)]
    if scope in {"standard","sysmon"}:
        conditions.append("lg_family=" + json.dumps(scope))
    if kind == "rank":
        conditions.append("isnotnull(lg_id)")
    normalized = _native_steps(proof["formats"],with_message=kind=="meaning", family=scope in {"sysmon","standard"} or bool(request.get("include_with_sysmon")))
    transforms = []
    columns = ["events"]
    if kind in {"rank","meaning"}:
        # Labeled unknowns preserve every record with an ID, including bare
        # publisher identities from otherwise verified operating-system channels.
        transforms = [f'eval provider=coalesce(lg_provider,{json.dumps(UNKNOWN)}),event_id=lg_id']
        columns = ["provider","event_id",*(["meaning"] if kind=="meaning" else []),"events"]
    return {"operation":"windows_events","kind":kind,"sources":proof["sources"],"native_steps":normalized,
            "population_conditions":conditions,"identity_steps":transforms,"columns":columns,
            "limit":request.get("limit"),"direction":request.get("direction"),
            "earliest_time":proof["earliest"],"latest_time":proof["latest"]}


def operation(contract, proof):
    from investigation_checkpoint import _digest, current_run
    from windows_event_request import requirement
    request = requirement(contract)
    window = bounds(contract["time"])
    key = _key(contract,request,window)
    run = current_run()
    require(run and request and tuple(proof.get(k) for k in ("earliest","latest")) == window,
            "The request has no matching Windows source census.")
    with sqlite3.connect(Path(run.path).resolve().as_uri()+"?mode=ro",uri=True) as db:
        row = db.execute("SELECT result_json FROM legion_operations WHERE id=? AND kind=? AND status='completed'",
                         (_digest([KIND,key]),KIND)).fetchone()
    require(row and json.loads(row[0]) == proof, "The Windows provider proof differs from the journaled source evidence.")
    return _spec(request,proof)


def _where(spec):
    return " AND ".join("(" + expr + ")" if " OR " in expr else expr for expr in spec["population_conditions"])


def record_pipeline(spec):
    """Complete, proof-owned stages that establish the population entering stats."""
    return [_base(spec["sources"]), *spec["native_steps"], "where " + _where(spec), *spec["identity_steps"]]


def aggregation_stage(spec):
    if spec["kind"] == "rank":
        return "stats count AS events BY provider event_id"
    if spec["kind"] == "meaning":
        return "stats count AS events first(lg_message) AS meaning BY provider event_id"
    return "stats count AS events"


def compile_query(spec):
    steps = [*record_pipeline(spec), aggregation_stage(spec)]
    if spec["kind"] == "rank":
        sign = "-" if spec["direction"] == "desc" else "+"
        steps.extend([f"sort 0 {sign}events +provider +event_id", "head " + str(spec["limit"])])
    steps.append("table " + " ".join(spec["columns"]))
    return " | ".join(steps)


def validate(query,spec):
    """Preserve native role meaning and filters before checking the writer's count and ranking."""
    steps = _parts(query,"|")
    first = re.fullmatch(r"search\s+(.+)",steps.pop(0),re.I|re.S)
    require(first,"Select the verified Windows event sources.")
    clauses = _conditions(first[1])
    sources = {(s["index"],s["sourcetype"]) for s in spec["sources"]}
    require(all(len(row)==2 and all(k in {"index","sourcetype"} and op=="=" and "*" not in v for k,op,v in row) for row in clauses)
            and _source_pairs(clauses)==sources, "Select exactly the verified Windows sources.")
    # These native structural expressions are case-sensitive. An alternate
    # field with the same value on the census sample has no population authority.
    where_index = len(spec["native_steps"])
    conditions = spec["population_conditions"]
    if len(steps) > where_index:
        # Wrapping an entire verifiable atomic predicate in parentheses does
        # not change its meaning. Never remove parentheses from an OR term.
        expected = r" AND ".join(
            re.escape("("+expr+")") if " OR " in expr else "(?:"+re.escape(expr)+"|"+re.escape("("+expr+")")+")"
            for expr in conditions)
        if re.fullmatch("(?i:where) "+expected,steps[where_index]):
            steps[where_index] = "where "+_where(spec)
    prefix = [*spec["native_steps"],"where "+_where(spec),*spec["identity_steps"]]
    require(steps[:len(prefix)] == prefix, "Preserve the supplied native Windows extraction, population and identities.")
    steps = steps[len(prefix):]
    require(steps,"Count the qualified native Windows records.")
    stats = re.fullmatch(r"(?i:stats)\s+(.+)",steps.pop(0))
    require(stats, "Aggregate only after filtering each Windows record.")
    pieces = re.split(r"\s+(?i:by)\s+",stats[1])
    expected_groups = ["provider","event_id"] if spec["kind"] in {"rank","meaning"} else []
    group = pieces[1].replace(","," ").split() if len(pieces)==2 else []
    require(len(pieces)<=2 and len(group)==len(expected_groups) and set(group)==set(expected_groups),
            "Keep the provider and event ID together in a single overall count.")
    stats_terms = re.findall(r"(?i:(?:first|count))(?:\(lg_message\))?\s+(?i:AS)\s+(?:events|meaning)",pieces[0])
    require(" ".join(stats_terms)==pieces[0].replace(","," ").strip() and
            {term.lower() for term in stats_terms}==({"count as events","first(lg_message) as meaning"}
             if spec["kind"]=="meaning" else {"count as events"}) and len(stats_terms)==(2 if spec["kind"]=="meaning" else 1),
            "Use count AS events and only the requested native rendered message.")
    if spec["kind"] == "rank":
        sign = "-" if spec["direction"]=="desc" else r"\+?"
        require(len(steps)>=2 and re.fullmatch(r"(?i:sort)\s+0\s+"+sign+r"\s*events\s*,?\s+\+?\s*provider\s*,?\s+\+?\s*event_id",steps[0])
                and re.fullmatch(r"(?i:head)\s+"+str(spec["limit"]),steps[1]),
                "Rank all provider and ID pairs by count, then provider and ID. Apply the requested limit once.")
        steps = steps[2:]
    require(not steps or len(steps)==1 and steps[0].split()==["table",*spec["columns"]],
            "Return the requested Windows result columns without further filtering.")


def materialize_plan(state):
    from result_collection_budget import trusted_collection_limit
    try:
        proof = state["field_strategy_output"]["windows_events"]
        spec = operation(state["analyst_requirement_contract"], proof)
        cap = trusted_collection_limit(state.get("result_collection_budget"))
        require(not spec["limit"] or cap >= spec["limit"], "The result budget cannot return the requested ranking.")
        query = compile_query(spec)
        validate(query,spec)
        return {"selected_tool":"splunk_run_query","intent":"windows_events","source":"verified_windows_event_compiler",
                "tool_args":{"query":query,"earliest_time":spec["earliest_time"],"latest_time":spec["latest_time"],"row_limit":cap}}, ""
    except (KeyError,ValueError,TypeError) as exc:
        return {}, str(exc)


def authorization(contract,args,strategy):
    from semantic_disposition import classify_semantic_disposition
    try:
        spec = operation(contract.to_dict(),strategy["windows_events"])
        require(args["earliest_time"]==spec["earliest_time"] and args["latest_time"]==spec["latest_time"]
                and args["query"]==compile_query(spec), "The search differs from the verified Windows count.")
        validate(args["query"],spec)
        failures = []
    except (ValueError,KeyError,TypeError,sqlite3.Error) as exc:
        failures = ["WINDOWS_PROVIDER_EVIDENCE_REQUIRED:"+str(exc)]
    disposition = classify_semantic_disposition(failures,phase="final")
    if failures:
        disposition.update(final_query_allowed=False,candidate_execution_allowed=False)
    return {"passed":not failures,"captured":contract.to_dict(),"failures":failures,"semantic_disposition":disposition,
            "authority":"verified_windows_event_compilation","intent_scope":{"passed":not failures,"failures":failures}}
