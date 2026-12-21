"""Bind a Windows event dimension to exact datasets using a bounded native census."""

import hashlib
import json
import re
from copy import deepcopy
from itertools import groupby

from mcp_result_status import mcp_backend_failure
from query_policy import validate_query_args
from source_selection import digest
import raw_event_xml

DIMENSIONS = {
    "raw_xml_event_id": (),
    "event_id": ("EventCode", "EventID"),
    "channel": ("Channel", "LogName"),
    "provider": ("Provider_Name", "ProviderName", "SourceName", "Provider"),
}
FORMATS = ("xml", "classic")
DATASET = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")
XML_ROOT = (
    r"(?s)^\s*(?:<[?]xml[^>]*>\s*)?<Event\s+[^>]*\bxmlns=[\x22\x27]"
    r"http://schemas[.]microsoft[.]com/win/2004/08/events/event[\x22\x27]"
)
MAX_PAIRS = 192
MAX_NATIVE_QUERY_CHARS = 5000
_PHYSICAL_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}")


def _literal_field(name):
    if not isinstance(name, str) or not _PHYSICAL_FIELD.fullmatch(name) or name.lower().startswith("lg_"):
        raise ValueError("Unsupported field identifier in native comparison")
    return "'" + name + "'"


def _nominations(state, dimension):
    grounding = (state.get("planner_output") or {}).get("domain_field_grounding") or {}
    if (not isinstance(grounding, dict) or grounding.get("status") != "model_proposed"
            or grounding.get("authority") != "advisory" or not isinstance(grounding.get("model"), str)
            or not grounding["model"] or not isinstance(grounding.get("choices"), list)):
        return {}
    from planner_domain_fields import domain_field_grounding_enabled
    if not domain_field_grounding_enabled():
        return {}
    result = {}
    for choice in grounding["choices"][:12]:
        if not isinstance(choice, dict) or choice.get("status") != "proposed" or choice.get("role") != dimension:
            continue
        field, rival = choice.get("field"), choice.get("rival") or ""
        try:
            _literal_field(field)
            if rival:
                _literal_field(rival)
        except ValueError:
            continue
        if field == rival:
            continue
        key = (choice.get("index"), choice.get("sourcetype"))
        if all(isinstance(v, str) for v in key):
            result.setdefault(key, {"field": field, "rival": rival, "comparison_version": 2})
    return result


def population_hint(profile, index, sourcetype):
    """A source label can prioritize a field lookup, never establish its population."""
    labels = profile.get("index_sourcetype_semantics", {}).get(index, {}).get(sourcetype, {}).get(
        "observed_source_labels", []
    )
    return any(isinstance(value, str) and re.match(r"(?i)^(?:Xml)?WinEventLog(?:$|:)", value)
               for value in [sourcetype, *labels])


def _pairs(state):
    from domain_investigation import load_domain_settings
    from investigation_discovery import permitted_candidates

    profile = state.get("source_environment") or {}
    settings = {(r["index"], r["sourcetype"]): r for r in load_domain_settings() if r["enabled"]}
    inputs = {(i["index"], st) for i in profile.get("indexes", []) for st in i.get("sourcetypes", [])}
    rows = [{"dataset": {"index": i, "sourcetype": st}} for i, st in sorted(inputs)]
    decision = permitted_candidates(
        state["question"], {"discovery": {"candidates": rows}}, profile=profile, candidate_limit=None
    )
    gaps = []
    allowed = []
    for item in decision["excluded_candidates"]:
        gaps.append(
            {
                **item["dataset"],
                "status": "permission_denied" if "denied" in item["reason"] else "excluded",
                "reason": item["reason"],
            }
        )
    for item in decision["candidates"]:
        pair = item["dataset"]
        if not all(DATASET.fullmatch(value) for value in pair.values()):
            gaps.append({**pair, "status": "unverified", "reason": "Unsupported source identifier"})
            continue
        i, st = pair["index"], pair["sourcetype"]
        hint = population_hint(profile, i, st)
        setting = settings.get((i, st))
        # A configured authentication or process domain may be one log family;
        # it can prioritize a native check, never restrict the frequency population.
        saved = {"capability": setting["capability"], "mapping_sha256": digest(setting)} if setting else None
        allowed.append({**pair, "event_log_hint": hint, "configured_domain": saved})
    allowed.sort(
        key=lambda row: (
            not row["event_log_hint"],
            not bool(row["configured_domain"]),
            row["index"],
            row["sourcetype"],
        )
    )
    gaps.extend(
        {**p, "status": "unverified", "reason": "Native source census limit"} for p in allowed[MAX_PAIRS:]
    )
    return allowed[:MAX_PAIRS], gaps


def _selector(pair, joiner=" "):
    return joiner.join(f"{key}={json.dumps(pair[key])}" for key in ("index", "sourcetype"))


def _base(pairs):
    unique = sorted({(p["index"], p["sourcetype"]) for p in pairs})
    clauses = []
    for index, grouped in groupby(unique, key=lambda pair: pair[0]):
        types = [st for _, st in grouped]
        clause = (
            "sourcetype=" + json.dumps(types[0])
            if len(types) == 1
            else "sourcetype IN (" + ",".join(map(json.dumps, types)) + ")"
        )
        clauses.append(f"(index={json.dumps(index)} {clause})")
    return "search (" + " OR ".join(clauses) + ")"


def classic_header_parsing():
    # A message can itself quote another Windows event. Only the header is evidence.
    query = (
        ' | eval lg_classic=if(match(_raw,"(?m)^LogName="),'
        'mvindex(split(replace(_raw,"(?m)^Message[=:]","___LEGION_MESSAGE___"),"___LEGION_MESSAGE___"),0),null())'
    )
    query += ' | eval lg_lines=split(replace(lg_classic,urldecode("%0D"),""),urldecode("%0A"))'
    for native, name in (
        ("LogName", "channel"),
        ("SourceName", "provider"),
        ("EventCode", "id"),
        ("ComputerName", "computer"),
    ):
        selected = f'mvfilter(match(lg_lines,"^{native}="))'
        query += f" | eval lg_classic_{name}=if(mvcount({selected})=1,substr({selected},{len(native) + 2}),null())"
    return query


def _parsing(dimension, formats=FORMATS):
    if dimension == "raw_xml_event_id":
        return raw_event_xml.census_parsing()
    # No body, grouped value or answer counts are returned in model packets.
    query = " | fields - lg_*"
    if "xml" in formats:
        query += " | eval lg_xml=if(match(_raw," + json.dumps(XML_ROOT) + "),_raw,null())"
        query += " | spath input=lg_xml path=Event.System.EventID output=lg_xml_id"
        if dimension != "event_id":
            path = "Event.System.Channel" if dimension == "channel" else "Event.System.Provider{@Name}"
            query += f" | spath input=lg_xml path={path} output=lg_xml_value"
    if "classic" in formats:
        query += classic_header_parsing()
    checks = []
    if "xml" in formats:
        checks += [
            'isnotnull(lg_xml) AND mvcount(lg_xml_id)=1 AND match(lg_xml_id,"^[0-9]+$")',
            '"xml"',
            "isnotnull(lg_xml)",
            '"invalid"',
        ]
    if "classic" in formats:
        checks += [
            'isnotnull(lg_classic_channel) AND isnotnull(lg_classic_provider) AND isnotnull(lg_classic_computer) AND match(lg_classic_id,"^[0-9]+$")',
            '"classic"',
            "isnotnull(lg_classic) AND isnotnull(lg_classic_provider)",
            '"invalid"',
        ]
    query += " | eval lg_format=case(" + ",".join([*checks, "true()", '"other"']) + ")"
    expressions = []
    for family in formats:
        v = (
            "lg_xml_id"
            if family == "xml" and dimension == "event_id"
            else "lg_xml_value"
            if family == "xml"
            else "lg_classic_" + ("id" if dimension == "event_id" else dimension)
        )
        expressions += [f'lg_format="{family}"', f"tonumber({v})" if dimension == "event_id" else v]
    query += " | eval lg_native=case(" + ",".join(expressions) + ")"
    return query


def _usable(field):
    return f"mvcount({field})=1 AND len(trim({field}))>0"


def _equal(left, right, dimension):
    if dimension == "event_id":
        return f'tonumber({left})={right} AND match({left},"^[0-9]+$")'
    return f"md5(tostring({left}))=md5(tostring({right}))"


def _proposal_expression(pairs, column):
    terms = []
    for pair in pairs:
        physical = (pair.get("planner_candidate") or {}).get(column)
        if physical:
            selector = {key: pair[key] for key in ("index", "sourcetype")}
            terms.extend((_selector(selector, " AND "), _literal_field(physical)))
    return "case(" + ",".join([*terms, "true()", "null()"]) + ")" if terms else "null()"


def _comparison_version(pairs):
    versions = {candidate.get("comparison_version", 1) for pair in pairs
                if (candidate := pair.get("planner_candidate"))}
    if not versions:
        return 0
    if len(versions) != 1 or versions not in ({1}, {2}):
        raise ValueError("Unsupported native candidate witness version")
    return versions.pop()


def _comparison_code(field, dimension):
    # 0 is absent or unusable; 1 is a comparable disagreement; 2 is agreement.
    comparable = _usable(field)
    if dimension == "event_id":
        comparable += f' AND match({field},"^[0-9]+$")'
    return f"if({_usable('lg_native')} AND {comparable},if({_equal(field, 'lg_native', dimension)},2,1),0)"


def _spelling_fields(dimension):
    if dimension == "raw_xml_event_id":
        return ("lg_xml_id",)
    return DIMENSIONS["event_id"] if dimension == "event_id" else ()


def canonical_id_spelling(proof, source, dimension):
    """Require a matching complete native count for the authenticated current cohort."""
    field = "lg_xml_id" if dimension == "raw_xml_event_id" else source["field"]
    fields = _spelling_fields(dimension)
    if field not in fields:
        return False
    counter = f"lg_canonical_{fields.index(field)}"
    pair=source["dataset"]
    rows = [row for batch in proof["verification"]["batches"] for row in batch["rows"]
            if row["index"]==pair["index"] and row["sourcetype"]==pair["sourcetype"]
            and row["lg_format"] == source["format"]]
    return bool(rows) and all(counter in row and int(row[counter])==int(row["lg_events"]) for row in rows)


def _args(pairs, dimension, bounds):
    parsing = (raw_event_xml.census_parsing(distinguish_missing=True)
               if dimension=="raw_xml_event_id" and pairs and pairs[0].get("exclude_missing_id")
               else _parsing(dimension))
    q = _base(pairs) + parsing
    version = _comparison_version(pairs)
    if version:
        # Bind each field to its exact source. The name is quoted and cannot
        # inject syntax. Reserved lg_* scratch fields were cleared by _parsing.
        q += " | eval lg_pick=" + _proposal_expression(pairs, "field")
        q += ",lg_rival=" + _proposal_expression(pairs, "rival")
    if version == 2:
        q += " | eval lg_p=" + _comparison_code("lg_pick", dimension)
        q += ",lg_r=" + _comparison_code("lg_rival", dimension)
    q += " | stats count as lg_events count(eval(" + _usable("lg_native") + ")) as lg_bound"
    for n, field in enumerate(DIMENSIONS[dimension]):
        # Comparing SPL strings with '=' can coerce numeric values; event IDs
        # deliberately have numeric meaning, while channel/provider names do not.
        equal = _equal(field, "lg_native", dimension)
        q += f" count(eval({_usable('lg_native')} AND {_usable(field)} AND {equal})) as lg_alias_{n}"
    comparison_counts = []
    if pairs and pairs[0].get("model_first_numeric_spelling"):
        for i, field in enumerate(_spelling_fields(dimension)):
            # Do not compare numeric strings using '=': Splunk may coerce both
            # operands to numbers, concealing different stats BY spellings.
            name = f"lg_canonical_{i}"
            q += f' count(eval(mvcount({field})=1 AND match({field},"^(?:0|[1-9][0-9]*)$") AND NOT match({field},"[^0-9]"))) AS {name}'
            comparison_counts.append(name)
    if version == 2:
        for name, condition in (
            ("lg_pick_agrees", "lg_p=2"), ("lg_rival_agrees", "lg_r=2"),
            ("lg_distinguishes", "lg_p=2 AND lg_r=1"), ("lg_rival_dist", "lg_r=2 AND lg_p=1"),
            ("lg_pick_seen", "lg_p>0"), ("lg_rival_seen", "lg_r>0"),
        ):
            q += f" count(eval({condition})) as {name}"
            comparison_counts.append(name)
    elif version == 1:
        # Retained because verification authenticates the original probe text.
        native = _usable("lg_native")
        pick = _usable("lg_pick")
        rival = _usable("lg_rival")
        pick_matches = _equal("lg_pick", "lg_native", dimension)
        rival_matches = _equal("lg_rival", "lg_native", dimension)
        for name, condition in (
            ("lg_pick_agrees", f"{pick} AND {pick_matches}"),
            ("lg_rival_agrees", f"{rival} AND {rival_matches}"),
            ("lg_distinguishes", f"{pick} AND {rival} AND {pick_matches} AND NOT ({rival_matches})"),
        ):
            q += f" count(eval({native} AND {condition})) as {name}"
            comparison_counts.append(name)
    q += " by index sourcetype lg_format"
    # One transport row can carry multiple cohort cards. The count exposes any truncation.
    q += (
        " | eval lg_card=json_object("
        + ",".join(
            f'"{k}",{k}'
            for k in [
                "index",
                "sourcetype",
                "lg_format",
                "lg_events",
                "lg_bound",
                *(f"lg_alias_{n}" for n in range(len(DIMENSIONS[dimension]))),
                *comparison_counts,
            ]
        )
        + ")"
    )
    q += " | stats values(lg_card) as lg_cards count as lg_total"
    return {"query": q, "earliest_time": str(bounds[0]), "latest_time": str(bounds[1]), "row_limit": 1}


def _run(pairs, dimension, bounds, runner, purpose, question):
    from scripts.investigation_context import InvestigationCancelled
    from scripts.mcp_dispatch_ledger import dispatch_snapshot
    from scripts.runtime_config import InvestigationTimeout

    args = _args(pairs, dimension, bounds)
    sha = hashlib.sha256(args["query"].encode()).hexdigest()
    receipt = {
        "purpose": purpose,
        "earliest_time": args["earliest_time"],
        "latest_time": args["latest_time"],
        "query_sha256": sha,
    }
    try:
        valid, reason = validate_query_args(args, question=question)
        if not valid:
            raise PermissionError(reason)
        reply = runner(args, intent=purpose, max_attempts=1)
        failure = mcp_backend_failure(reply)
        if failure:
            if failure.get("status_code") in (401, 403):
                raise PermissionError("Splunk denied the native source probe")
            raise ValueError("Splunk did not complete the native source probe")
        data = reply["structured"]
        (row,) = data["results"]
        if data.get("truncated") is not False or not isinstance(row, dict):
            raise ValueError("Incomplete native source census")
        cards = row.get("lg_cards", [])
        if isinstance(cards, str):
            cards = [cards]
        total = int(row["lg_total"])
        if total != len(cards) or total > len(pairs) * 4:
            raise ValueError("Incomplete native cohort list")
        rows = [json.loads(card) for card in cards]
        seen = set()
        allowed = {(p["index"], p["sourcetype"]) for p in pairs}
        for r in rows:
            key = (r["index"], r["sourcetype"], r["lg_format"])
            allowed_formats = (*FORMATS, "other", "invalid")
            if dimension=="raw_xml_event_id" and pairs[0].get("exclude_missing_id"):
                allowed_formats += ("missing_id",)
            if key in seen or key[:2] not in allowed or key[2] not in allowed_formats:
                raise ValueError("Unexpected native census row")
            seen.add(key)
            n, bound = int(r["lg_events"]), int(r["lg_bound"])
            if (
                not 0 <= bound <= n
                or n < 1
                or any(not 0 <= int(r[f"lg_alias_{i}"]) <= bound for i in range(len(DIMENSIONS[dimension])))
            ):
                raise ValueError("Invalid native field census counts")
            if pairs[0].get("model_first_numeric_spelling") and any(
                not 0 <= int(r[f"lg_canonical_{i}"]) <= n for i in range(len(_spelling_fields(dimension)))
            ):
                raise ValueError("Invalid native numeric spelling census")
            if any(p.get("planner_candidate") for p in pairs):
                picked, rival, different = (int(r[k]) for k in
                    ("lg_pick_agrees", "lg_rival_agrees", "lg_distinguishes"))
                if not (0 <= picked <= bound and 0 <= rival <= bound and
                        0 <= different <= min(picked, bound - rival)):
                    raise ValueError("Invalid native candidate comparison counts")
                if _comparison_version(pairs) == 2:
                    pick_seen, rival_seen, rival_diff = (int(r[k]) for k in
                        ("lg_pick_seen", "lg_rival_seen", "lg_rival_dist"))
                    if not (picked <= pick_seen <= bound and rival <= rival_seen <= bound and
                            different <= rival_seen - rival and 0 <= rival_diff <= min(rival, pick_seen - picked)):
                        raise ValueError("Inconsistent candidate coverage or directional counts")
        calls = dispatch_snapshot().get("calls", [])
        match = next(
            (
                c
                for c in reversed(calls)
                if c.get("query_sha256") == sha
                and c.get("purpose") == purpose
                and c.get("status") == "completed"
            ),
            {},
        )
        receipt.update(
            operation_id=match.get("operation_id"), response_sha256=digest(rows), status="completed"
        )
        return rows, receipt
    except (InvestigationCancelled, InvestigationTimeout):
        raise
    except PermissionError as exc:
        reserved = any(word in str(exc).lower() for word in ("budget", "reserved", "capacity"))
        receipt.update(status="unverified" if reserved else "permission_denied", reason=str(exc))
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
        denied = getattr(exc, "status_code", None) in (401, 403)
        receipt.update(status="permission_denied" if denied else "unverified", reason=type(exc).__name__)
    return [], receipt


def _bind_pair(pair, current, earlier, dimension, receipt, history_receipt):
    dataset = {key: pair[key] for key in ("index", "sourcetype")}
    coverage = []
    if receipt["status"] != "completed":
        coverage.append(
            {
                "dataset": dataset,
                "status": receipt["status"],
                "reason": "Native source census did not complete",
            }
        )
        return [], coverage
    bound = []
    for r in current or earlier:
        family = r["lg_format"]
        if dimension == "raw_xml_event_id" and family != "xml":
            continue
        if family not in FORMATS or not int(r["lg_bound"]):
            continue
        field = next(
            (f for i, f in enumerate(DIMENSIONS[dimension]) if int(r[f"lg_alias_{i}"]) == int(r["lg_bound"])),
            None,
        )
        candidate = pair.get("planner_candidate")
        check = {}
        if candidate:
            check = {"proposed_field": candidate["field"], "rival_field": candidate["rival"],
                     "disposition": "historical_only"}
            if current:
                checked = int(r["lg_bound"])
                agreed = int(r["lg_pick_agrees"])
                rival = candidate["rival"]
                check.update(reference_count=checked, proposed_agreement=agreed,
                             operation_id=receipt.get("operation_id"))
                if rival:
                    check.update(rival_agreement=int(r["lg_rival_agrees"]),
                                 distinguishing_count=int(r["lg_distinguishes"]))
                symmetric = candidate.get("comparison_version") == 2
                if symmetric:
                    check["proposed_observed"] = int(r["lg_pick_seen"])
                    if rival:
                        check.update(rival_observed=int(r["lg_rival_seen"]),
                                     rival_distinguishing_count=int(r["lg_rival_dist"]))
                if (symmetric and rival and check["rival_agreement"] == checked
                        and check["rival_distinguishing_count"] > 0):
                    check["disposition"] = "rival_confirmed"
                    field = rival
                elif (symmetric and rival and check["rival_agreement"] == checked and agreed < checked
                      and agreed == check["proposed_observed"]):
                    check["disposition"] = "ambiguous"
                elif agreed != checked:
                    check["disposition"] = "mismatch"
                elif rival and not check["distinguishing_count"]:
                    check["disposition"] = "ambiguous"
                else:
                    check["disposition"] = "confirmed"
                    field = candidate["field"]
        bound.append(
            {
                "dataset": dataset,
                "format": family,
                "field": raw_event_xml.PATH if dimension == "raw_xml_event_id" else field or dimension,
                "origin": ("raw_xml" if dimension == "raw_xml_event_id" else
                           "verified_extraction" if field else "native_event_field"),
                "status": "verified" if current else "verified_empty",
                "event_count": int(r["lg_events"]) if current else 0,
                "contributing_count": int(r["lg_bound"]) if current else 0,
                "missing_dimension_count": (int(r["lg_events"]) - int(r["lg_bound"])) if current else 0,
                "native_field_covers_dataset": bool(
                    current and len(current) == 1 and int(r["lg_bound"]) == int(r["lg_events"]) and field
                ),
                "configured_domain": pair.get("configured_domain"),
                **({"planner_field_check": check} if check else {}),
            }
        )

    if bound:
        count = sum(s["contributing_count"] for s in bound)
        coverage.append(
            {
                "dataset": dataset,
                "status": bound[0]["status"],
                "reason": "Native event envelope and ranked field verified",
                "contributing_count": count,
            }
        )
    excluded = sum(int(r["lg_events"]) for r in current if r["lg_format"]=="missing_id")
    if excluded:
        coverage.append({"dataset":dataset, "status":"excluded", "excluded_count":excluded,
            "reason":"Windows XML records with a verified System section and no extracted EventID were excluded."})
    invalid = sum(
        int(r["lg_events"])
        for r in current
        if r["lg_format"] == "invalid" or (pair["event_log_hint"] and r["lg_format"] == "other")
    )
    missing = sum(int(r["lg_events"]) - int(r["lg_bound"]) for r in current if r["lg_format"] in FORMATS)
    if invalid or missing:
        coverage.append(
            {
                "dataset": dataset,
                "status": "unverified",
                "reason": "Some records lack a verified native event envelope or ranked value",
                "unverified_count": invalid + missing,
            }
        )
    elif not bound:
        prior_non_windows = (
            bool(earlier)
            and history_receipt.get("status") == "completed"
            and all(r["lg_format"] == "other" for r in earlier)
        )
        status = (
            "unverified"
            if (
                excluded or pair["event_log_hint"]
                or (not current and pair["configured_domain"] and not prior_non_windows)
            )
            else "not_applicable"
        )
        reason = (
            "Empty source; prior native field meaning could not be verified"
            if not current and pair["event_log_hint"]
            else "No numeric ID was available to verify the requested binding." if excluded
            else "No qualifying native Windows event envelope observed"
        )
        if not current and history_receipt.get("status") == "permission_denied":
            status, reason = "permission_denied", "Splunk denied historical source verification"
        coverage.append({"dataset": dataset, "status": status, "reason": reason})
    return bound, coverage


def _batches(pairs, dimension, bounds):
    """The deployed MCP tool limits a single search string to 5,000 characters."""
    batch = []
    for p in pairs:
        proposal = [*batch, p]
        if batch and len(_args(proposal, dimension, bounds)["query"]) > MAX_NATIVE_QUERY_CHARS:
            yield batch
            batch = []
        batch.append(p)
    if batch:
        yield batch


def _census_batches(pairs, dimension, bounds, runner, purpose, question, remaining, nominations=None):
    output = []
    for batch in _batches(pairs, dimension, bounds):
        # Preserve native batch membership and the final-answer reservation.
        # An optional proposal must fit the existing connector limit.
        if nominations:
            batch = list(batch)
            for i, pair in enumerate(batch):
                nominee = nominations.get((pair["index"], pair["sourcetype"]))
                if nominee:
                    batch[i] = {**pair, "planner_candidate": nominee}
                    if len(_args(batch, dimension, bounds)["query"]) > MAX_NATIVE_QUERY_CHARS:
                        batch[i] = pair
        if remaining > 0:
            rows, r = _run(batch, dimension, bounds, runner, purpose, question)
            remaining -= 1
        else:
            rows, r = [], {"status": "unverified", "reason": "Native source census budget exhausted"}
        output.append({"pairs": batch, "rows": rows, "receipt": r})
    return output, remaining


def _project_batches(batches, history, dimension, gaps):
    verified = []
    coverage = [
        {"dataset": {k: p[k] for k in ("index", "sourcetype")}, "status": p["status"], "reason": p["reason"]}
        for p in gaps
    ]
    history_by_pair = {(p["index"], p["sourcetype"]): batch for batch in history for p in batch["pairs"]}
    for batch in batches:
        rows_by_pair = {}
        for r in batch["rows"]:
            rows_by_pair.setdefault((r["index"], r["sourcetype"]), []).append(r)
        for pair in batch["pairs"]:
            key = (pair["index"], pair["sourcetype"])
            past = history_by_pair.get(key, {})
            prior_rows = [r for r in past.get("rows", []) if (r["index"], r["sourcetype"]) == key]
            sources, observations = _bind_pair(
                pair,
                rows_by_pair.get(key, []),
                prior_rows,
                dimension,
                batch["receipt"],
                past.get("receipt", {}),
            )
            verified.extend(sources)
            coverage.extend(observations)
    return verified, coverage


def verify_frequency_sources(state, requirement, earliest, latest, runner):
    from request_time_contract import _absolute_instant_seconds

    raw_xml = requirement.get("population") == raw_event_xml.POPULATION
    dimension = "raw_xml_event_id" if raw_xml else requirement.get("dimension")
    start, end = map(_absolute_instant_seconds, (earliest, latest))
    if (
        requirement.get("population") not in {"windows_event_log", raw_event_xml.POPULATION}
        or requirement.get("dimension") not in {"event_id", "channel", "provider"}
        or (raw_xml and requirement["dimension"] != "event_id")
        or start is None
        or end is None
        or start >= end
    ):
        raise ValueError("Native frequency census requires a supported dimension and fixed bounds")
    inventory = state.get("source_inventory_receipt") or {}
    pairs, gaps = _pairs(state)
    if (state.get("clarification_context") or {}).get("model_first_spl") and requirement["dimension"]=="event_id":
        pairs=[{**pair,"model_first_numeric_spelling":True} for pair in pairs]
    if raw_xml and requirement.get("exclude_missing_id"):
        pairs = [{**pair,"exclude_missing_id":True} for pair in pairs]
    limits = list(inventory.get("limitations", []))
    if inventory.get("status") != "observed":
        pairs = []
        limits.append("Current authorized source inventory was unavailable")
    if inventory.get("truncated") or inventory.get("interface") != "search_visible_tstats_metadata":
        limits.append("The source inventory did not establish all visible source pairs")
    remaining = max(0, min(3, (state.get("query_budget_output") or {}).get("remaining", 4) - 1))
    batches, remaining = _census_batches(
        pairs, dimension, (earliest, latest), runner, "frequency_field_census", state["question"], remaining,
        {} if raw_xml else _nominations(state, dimension),
    )
    empty = []
    for batch in batches:
        observed = {(r["index"], r["sourcetype"]) for r in batch["rows"]}
        if batch["receipt"]["status"] == "completed":
            empty.extend(
                {key: value for key, value in p.items() if key != "planner_candidate"}
                for p in batch["pairs"]
                if (p["event_log_hint"] or p["configured_domain"])
                and (p["index"], p["sourcetype"]) not in observed
            )
    history = []
    if empty and start > 1:
        history, _ = _census_batches(
            empty,
            dimension,
            (max(1, int(start) - 604800), earliest),
            runner,
            "frequency_empty_source_history",
            state["question"],
            remaining,
        )
    verified, cover = _project_batches(batches, history, dimension, gaps)
    any_gap = any(x["status"] in ("unverified", "permission_denied") for x in cover)
    receipts = [b["receipt"] for b in batches + history if "purpose" in b["receipt"]]
    result = {
        "verified_sources": verified,
        "coverage": cover,
        "probe_receipts": receipts,
        "limitations": limits,
        "complete_within_observed_scope": bool(verified)
        and not any_gap
        and inventory.get("status") == "observed"
        and not inventory.get("truncated")
        and inventory.get("interface") == "search_visible_tstats_metadata",
        "requirement": {k: requirement[k] for k in ("population", "dimension")},
        "earliest": str(earliest),
        "latest": str(latest),
    }
    result["verification"] = {
        "batches": batches,
        "history": history,
        "initial_gaps": gaps,
        "projection_sha256": digest(result),
    }
    return result


def validate_frequency_binding(proof, requirement, earliest, latest):
    from request_time_contract import _absolute_instant_seconds

    from scripts.mcp_dispatch_ledger import dispatch_snapshot

    try:
        if (
            proof["earliest"] != str(earliest)
            or proof["latest"] != str(latest)
            or proof["requirement"] != {k: requirement[k] for k in ("population", "dimension")}
        ):
            return False
        dimension = "raw_xml_event_id" if requirement["population"] == raw_event_xml.POPULATION else requirement["dimension"]
        witness = proof["verification"]
        if (
            not proof["verified_sources"]
            or digest({k: v for k, v in proof.items() if k != "verification"}) != witness["projection_sha256"]
        ):
            return False
        start = _absolute_instant_seconds(earliest)
        expected_receipts = [batch["receipt"] for batch in witness["batches"] + witness["history"]
                             if "purpose" in batch["receipt"]]
        if proof["probe_receipts"] != expected_receipts:
            return False
        for group, purpose, bounds in (
            (witness["batches"], "frequency_field_census", (earliest, latest)),
            (witness["history"], "frequency_empty_source_history", (max(1, int(start) - 604800), earliest)),
        ):
            for batch in group:
                if any(bool(pair.get("exclude_missing_id")) != bool(requirement.get("exclude_missing_id"))
                       for pair in batch["pairs"]):
                    return False
                receipt = batch["receipt"]
                if receipt["status"] != "completed":
                    continue
                args = _args(batch["pairs"], dimension, bounds)
                if (
                    receipt["purpose"] != purpose
                    or receipt["response_sha256"] != digest(batch["rows"])
                    or receipt["query_sha256"] != hashlib.sha256(args["query"].encode()).hexdigest()
                    or any(receipt[k] != args[k] for k in ("earliest_time", "latest_time"))
                ):
                    return False
        projected = _project_batches(
            witness["batches"], witness["history"], dimension, witness["initial_gaps"]
        )
        if projected != (proof["verified_sources"], proof["coverage"]):
            return False
        ledger = dispatch_snapshot()
        if ledger:
            from investigation_checkpoint import current_run

            run = current_run()
            calls = ledger.get("calls", []) + (run.receipts("mcp") if run else [])
            for r in proof["probe_receipts"]:
                if r["status"] == "completed" and not any(
                    c.get("status") == "completed"
                    and c.get("response_received")
                    and all(
                        c.get(k) == r[k]
                        for k in ("operation_id", "purpose", "query_sha256", "earliest_time", "latest_time")
                    )
                    for c in calls
                ):
                    return False
        return True
    except (TypeError, KeyError, ValueError):
        return False


def frequency_search_prefix(proof, requirement, extractor=None):
    if not validate_frequency_binding(proof, requirement, proof.get("earliest"), proof.get("latest")):
        raise ValueError("Unverified frequency source binding")
    sources = proof["verified_sources"]
    dimension = requirement["dimension"]
    if requirement["population"] == raw_event_xml.POPULATION:
        if dimension != "event_id" or any(s["format"] != "xml" or s["origin"] != "raw_xml" for s in sources):
            raise ValueError("Unverified raw XML population")
        return raw_event_xml.answer_prefix(_base([s["dataset"] for s in sources]), extractor)
    formats = [f for f in FORMATS if any(s["format"] == f for s in sources)]
    query = _base([s["dataset"] for s in sources])
    need_native = formats != ["xml"] or not all(s["native_field_covers_dataset"] for s in sources)
    if any((s.get("planner_field_check") or {}).get("disposition") in {"confirmed", "rival_confirmed"} for s in sources):
        need_native = True
    if need_native:
        query += _parsing(dimension, formats)
    else:
        # Keep the native population predicate for late indexing between probe
        # and answer. EventCode alone can also occur in non-Windows records.
        query += (
            " | fields - lg_xml_id | spath input=_raw path=Event.System.EventID output=lg_xml_id"
            " | where match(_raw,"
            + json.dumps(XML_ROOT)
            + ') AND mvcount(lg_xml_id)=1 AND match(lg_xml_id,"^[0-9]+$")'
        )
    cases = []
    for s in sources:
        value = "lg_native"
        if s["origin"] == "verified_extraction":
            value = f"tonumber('{s['field']}')" if dimension == "event_id" else f"'{s['field']}'"
            if (s.get("planner_field_check") or {}).get("disposition") in {"confirmed", "rival_confirmed"}:
                # The source can ingest new events after the census. Preserve
                # the producer's value when the proposed extraction drifts.
                physical = _literal_field(s["field"])
                value = f"if({_usable(physical)} AND {_equal(physical, 'lg_native', dimension)},{value},lg_native)"
        selector = _selector(s["dataset"], " AND ")
        if need_native:
            selector += f' AND lg_format="{s["format"]}"'
        cases.extend([selector, value])
    values = set(cases[1::2])
    expr = next(iter(values)) if not need_native and len(values) == 1 else "case(" + ",".join(cases) + ")"
    required = f"{_usable(dimension)}" + (" AND " + _usable("lg_native") if need_native else "")
    return query + f" | eval {dimension}={expr} | where {required}"


def public_frequency_evidence(proof):
    """Only bounded source, field and receipt facts leave the graph."""
    return {
        k: deepcopy(proof[k])
        for k in (
            "verified_sources",
            "coverage",
            "probe_receipts",
            "limitations",
            "complete_within_observed_scope",
            "requirement",
            "earliest",
            "latest",
        )
        if k in proof
    }
