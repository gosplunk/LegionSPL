"""Receipt-backed requirements for grouped observations and their writer-owned SPL.

Each name after stats carries its semantic origin. An executable count, collection
or sort using a different operand cannot satisfy the original output requirement.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from model_first_semantics import FIELD, Unproved, _conditions, _parts, require

KIND = "grounded_grouped_operation"
FUNCTIONS = {"count", "dc", "values", "avg", "sum", "min", "max", "count_if", "count_period"}
FIELD_OPERAND = rf"(?:{FIELD}|'{FIELD}')"


def attestation_key(question, bounds):
    return {"question_sha256": hashlib.sha256(question.encode()).hexdigest(),
            "bounds": [str(value) for value in bounds]}


def _metric(aggregate):
    return (aggregate["function"], aggregate["field"], aggregate.get("period", aggregate.get("value", "")))


def operation(contract, proof, question):
    """Reconstruct the writer packet from the current run's completed verification."""
    from event_frequency import bounds
    from investigation_checkpoint import _digest, current_run

    require(question and contract["time"].get("supported", True), "An established objective and time window are required.")
    window = bounds(contract["time"])
    key = attestation_key(question, window)
    contract_hash = (contract.get("population_authority") or {}).get("question_sha256")
    require(not contract_hash or contract_hash == key["question_sha256"], "The objective and analyst contract disagree.")
    run = current_run()
    require(run and all(proof.get(k) == v for k, v in key.items()),
            "Source evidence belongs to another question or time window.")
    with sqlite3.connect(Path(run.path).resolve().as_uri() + "?mode=ro", uri=True) as conn:
        row = conn.execute("SELECT result_json FROM legion_operations WHERE id=? AND kind=? AND status='completed'",
                           (_digest([KIND, key]), KIND)).fetchone()
    require(row and json.loads(row[0]) == proof and proof.get("status") == "verified" and proof.get("evidence"),
            "The request has no matching completed source-role verification.")
    from observation_display import DISPLAY_FORMS, check_display
    required = (proof["evidence"].get("display_requirements") or {}).get("required")
    require(isinstance(required, dict) and set(required) == set(DISPLAY_FORMS)
            and all(type(flag) is bool for flag in required.values()),
            "This run needs a current verification of the requested answer form.")
    try:
        check_display(proof, required)
    except ValueError as exc:
        raise Unproved(str(exc)) from exc
    src = proof["source"]
    require(set(src) == {"index", "sourcetype"} and all(isinstance(v, str) and
            re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", v) for v in src.values()), "One exact authorized source is required.")
    for name, plural in (("index", "indexes"), ("sourcetype", "sourcetypes")):
        locked = (contract.get("dataset_locks") or {}).get(plural)
        require(not locked or list(locked) == [src[name]], "The proposed source conflicts with the analyst's requested scope.")
    bindings = proof["bindings"]
    require(isinstance(bindings, dict) and 0 < len(bindings) <= 32 and all(
        re.fullmatch(FIELD, k) and isinstance(v, str) and 0 < len(v.strip()) <= 480 for k, v in bindings.items()),
        "Every operand needs a verified physical field and meaning.")
    groups, aggregates, filters = proof["group_by"], proof["aggregates"], proof["filters"]
    require(isinstance(groups, list) and len(groups) <= 5 and len(set(groups)) == len(groups) and
            all(k in bindings for k in groups), "Group only by the verified identity fields.")
    require(isinstance(filters, list) and len(filters) <= 8, "The population filters exceed the proof budget.")
    for f in filters:
        require(f["field"] in bindings and isinstance(f["value"], str) and len(f["value"]) <= 256 and
                f["value"] and not set('*?\\`').intersection(f["value"]), "Use an exact verified population predicate.")
    require(isinstance(aggregates, list) and 1 <= len(aggregates) <= 8, "A bounded list of verified measures is required.")
    names = list(groups)
    for a in aggregates:
        fn, field, value = _metric(a)
        require(fn in FUNCTIONS and (field in bindings or (fn in {"count","count_period"} and field == "")),
                "An aggregate references an unverified source field.")
        require(fn not in {"avg", "sum", "min", "max"} or field in proof.get("numeric_fields", []),
                "The current source census did not verify a scalar numeric operand for every observation.")
        require(re.fullmatch(FIELD, a["alias"]), "Supply a safe and unambiguous output name.")
        require((fn == "count_if" and isinstance(value, str) and 0 < len(value) <= 256) or
                (fn == "count_period" and not field and value in ("first_half","second_half") and
                 (int(window[1])-int(window[0])) % 2 == 0) or
                (fn not in ("count_if","count_period") and not value), "The conditional count needs a verified comparison value.")
        if fn == "count_if":
            from scalar_family_discovery import _numeric
            if _numeric(value):
                census = proof["evidence"].get("census") or []
                require(len(census)==1 and str(census[0].get("equality_disagreements"))=="0",
                        "An exact identifier and a numeric comparison need matching native population evidence.")
        names.append(a["alias"])
    calculations = proof.get("calculations", [])
    require(isinstance(calculations, list) and len(calculations) <= 3, "Too many derived ratios.")
    counts = {a["alias"] for a in aggregates if a["function"] in {"count", "count_if", "count_period", "dc"}}
    for calc in calculations:
        operands = (("numerator", "denominator") if calc["function"] == "percent"
                    else ("minuend", "subtrahend") if calc["function"] == "difference" else ())
        require(operands and all(calc.get(k) in counts for k in operands) and re.fullmatch(FIELD, calc["alias"]),
                "Specify both operands and their direction for each percentage or signed difference.")
        names.append(calc["alias"])
    require(len({v.casefold() for v in names}) == len(names), "Conflicting output field names.")
    order, limit = proof["order"], proof["limit"]
    require(type(limit) is int and 0 <= limit <= 200 and (not limit or order) and isinstance(order, list) and
            len(order) <= len(names) and len({o["field"] for o in order}) == len(order) and
            all(o["field"] in names and o["direction"] in ("asc", "desc") for o in order),
            "A ranking needs explicit verified keys, directions and limit.")
    copies = proof.get("copy_fields", [])
    require(isinstance(copies,list) and all(f in bindings for f in copies), "Unknown duplicated observation operand.")
    operands = set(groups) | {a["field"] for a in aggregates if a["field"]}
    # Require the count and multiplicity receipts for each specific physical
    # operand. Older evidence without the full census grants no equivalences.
    from observation_evidence import census_verdict
    actual_rows = proof["evidence"].get("census") or []
    valid_census, _ = census_verdict({"results":actual_rows,"total_rows":len(actual_rows),"truncated":False})
    scalar_fields = sorted(f for f in bindings if valid_census and str(actual_rows[0].get("copies_"+f))=="0")
    quantities = proof.get("numeric_comparison_fields", [])
    require(isinstance(quantities, list) and all(valid_census and f in proof.get("numeric_fields", [])
            and f in {m["field"] for m in aggregates if m["function"] == "count_if"}
            and actual_rows[0].get("number_" + f) == actual_rows[0].get("native_population")
            and int(actual_rows[0]["native_population"]) > 0 for f in quantities),
            "The numerical predicate needs a native JSON number in every original observation.")
    # Persisted query strings, probe rows and model-generated prose from the
    # verification ledger are evidence for the controller, never writer examples.
    return {"operation": "grouped_observations", "source": src, "bindings": bindings,
            "filters": [{"field": f["field"], "value": f["value"]} for f in filters],
            "group_by": groups, "aggregates": [{k: a[k] for k in ("function", "field", "value", "period", "alias") if k in a}
                                              for a in aggregates],
            "period_bounds": period_bounds(*window) if any(a["function"] == "count_period" for a in aggregates) else {},
            "copy_fields":sorted(set(copies) & operands), "single_value_fields":scalar_fields,
            **({"numeric_comparison_fields": quantities} if quantities else {}),
            "calculations": [{k:c[k] for k in ("function","numerator","denominator","minuend","subtrahend","alias")
                              if k in c} for c in calculations],
            "order": order, "limit": limit, "columns": names,
            "earliest_time": window[0], "latest_time": window[1]}


def _conditions_set(expr):
    clauses = _conditions(expr)
    require(len(clauses) == 1 and all(op == "=" for _, op, _ in clauses[0]),
            "Select the exact verified source and population using positive equality predicates.")
    return {(name, value) for name, _, value in clauses[0]}


def period_bounds(start, end):
    start, end = int(start), int(end)
    half, odd = divmod(end-start, 2)
    require(half > 0 and not odd, "Equal whole-second comparison periods could not be established.")
    return {"first_half":[start,start+half], "second_half":[start+half,end]}


def _count_condition(condition, spec):
    equality = re.fullmatch(rf"(tonumber\(\s*({FIELD_OPERAND})\s*\)|{FIELD_OPERAND})\s*==?\s*"
                            r'(?:"([^"\\]*)"|(-?\d+(?:\.\d+)?))', condition, re.I)
    if equality:
        field = (equality[2] or equality[1]).strip("'")
        typed = field in spec.get("numeric_comparison_fields", [])
        require(not equality[2] or typed, "Numeric coercion requires an independently verified JSON quantity.")
        if typed:
            require(equality[4] is not None and re.fullmatch(r"-?(?:0|[1-9]\d*)(?:[.]\d+)?", equality[4]),
                    "Compare this native numeric field to a number; a quoted category selects different observations.")
        return ("count_if", field, equality[3] if equality[3] is not None else equality[4])
    terms = _conditions(condition, where=True)
    require(len(terms)==1, "Conditional time counts require one half-open period.")
    start, end = int(spec["earliest_time"]), int(spec["latest_time"])
    for field, op, value in terms[0]:
        require(field == "_time" and op in (">=", "<") and re.fullmatch(r"\d{1,12}", value),
                "Count observations by original event time using inclusive start and exclusive end.")
        if op == ">=":
            start = max(start, int(value))
        else:
            end = min(end, int(value))
    halves = period_bounds(spec["earliest_time"],spec["latest_time"])
    label = next((k for k,v in halves.items() if v==[start,end]), "")
    require(label, "The conditional count does not cover exactly one verified comparison period.")
    return ("count_period", "", label)


def _aggregate_identity(metric, spec):
    one_number = (metric[1] in spec.get("numeric_comparison_fields", []) and
                  metric[1] in spec.get("copy_fields", []))
    if metric[0] == "count" and (metric[1] in spec.get("single_value_fields", []) or one_number):
        return ("count", "", "")
    return metric


def _function_operand(rest):
    if not rest.startswith("("):
        return "", rest
    depth, quote, escaped = 0, "", False
    for i,c in enumerate(rest):
        if quote:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == quote:
                quote = ""
        elif c in ("'", '"'):
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return rest[1:i].strip(), rest[i+1:]
    raise Unproved("Unbalanced aggregate expression.")


def _indicator(expression, spec):
    match = re.fullmatch(r"if\s*\((.+),\s*1\s*,\s*0\s*\)", expression, re.I)
    require(match,"A per-record count indicator must contribute exactly 1 for a match and 0 otherwise.")
    return _count_condition(match[1].strip(),spec)


def _stats(expression, spec, indicators):
    parts = re.split(r"\s+by\s+", expression, flags=re.I)
    require(len(parts) <= 2, "Use a single grouping stage.")
    groups = re.split(r"[\s,]+", parts[1].strip()) if len(parts) == 2 else []
    require(all(re.fullmatch(FIELD_OPERAND, s) for s in groups), "Invalid grouping field.")
    groups = [s.strip("'") for s in groups]
    require(len(set(groups)) == len(groups), "Duplicate grouping field.")
    outputs = {name: ("group", name, "") for name in groups}
    rest = parts[0].strip()
    while rest:
        m = re.match(r"(distinct_count|dc|values|avg|mean|sum|min|max|count)\b",rest,re.I)
        require(m, "Use direct verified field operands in stats.")
        fn = {"mean": "avg", "distinct_count": "dc"}.get(m[1].lower(), m[1].lower())
        field, rest = _function_operand(rest[m.end():])
        condition = re.fullmatch(r"eval\((.+)\)",field,re.I)
        if condition:
            expr = condition[1].strip()
            if fn=="sum":
                metric = _indicator(expr,spec)
            else:
                require(fn=="count","Use count to count qualifying observations.")
                metric = _count_condition(expr,spec)
        else:
            require((fn=="count" and not field) or re.fullmatch(FIELD_OPERAND,field),"The aggregate requires a verified field operand.")
            field = field.strip("'")
            if field in indicators:
                require(fn=="sum","Sum the verified 1/0 indicator to count matching original records.")
                metric = indicators[field]
            else:
                metric = (fn,field,"")
        alias = re.match(rf"\s+as\s+({FIELD})\b",rest,re.I)
        label = alias[1] if alias else "count" if fn=="count" and not field else ""
        require(label and label not in outputs, "Use separate unambiguous result names for all stats terms.")
        if alias:
            rest=rest[alias.end():]
        require(not rest or rest[0].isspace() or rest.startswith(","), "Separate aggregate terms.")
        rest=rest.lstrip()
        if rest.startswith(","):
            rest=rest[1:].lstrip()
            require(rest, "A stats term is missing.")
        outputs[label]=_aggregate_identity(metric,spec)
    return groups, outputs


def _calculation(expr, names):
    target = re.fullmatch(rf"({FIELD})\s*=\s*(.+)", expr)
    require(target and target[1] not in names, "A derived percentage must use its own output field.")
    value = re.sub(r"\s+", "", target[2])
    difference = re.fullmatch(rf"({FIELD})-({FIELD})",value)
    if difference:
        a,b = difference.groups()
        require(a in names and b in names, "Signed difference references an unknown aggregate.")
        return target[1], ("difference", names[a], names[b])
    ratio = re.fullmatch(rf"100\*({FIELD})/({FIELD})|100\*\(({FIELD})/({FIELD})\)|"
                         rf"\(({FIELD})/({FIELD})\)\*100|({FIELD})/({FIELD})\*100", value)
    require(ratio, "Use one percentage of the verified numerator over its intended denominator.")
    n, d = [part for part in ratio.groups() if part is not None]
    require(n in names and d in names, "Percentage references an unknown result.")
    return target[1], ("percent", names[n], names[d])


def validate(query, spec):
    """Symbolically follow permitted row, aggregate and projection stages."""
    stages = _parts(query, "|")
    require(1 < len(stages) <= 24, "Incomplete or excessive aggregate pipeline.")
    required_filters = set(spec["source"].items()) | {(p["field"], p["value"]) for p in spec["filters"]}
    found_filters = set()
    expected = {name: ("group", name, "") for name in spec["group_by"]}
    expected.update({a["alias"]: _aggregate_identity(_metric(a),spec) for a in spec["aggregates"]})
    expected_metrics = Counter(expected.values())
    for calc in spec.get("calculations", []):
        fn = calc["function"]
        left, right = ("numerator","denominator") if fn=="percent" else ("minuend","subtrahend")
        expected[calc["alias"]] = (fn, expected[calc[left]], expected[calc[right]])
    columns = {}
    ordered = limited = False
    required_copies = set(spec.get("copy_fields", []))
    normalized = set()
    indicators = {}
    for idx, stage in enumerate(stages):
        words = stage.split(None, 1)
        require(len(words) == 2, "A pipeline stage is missing its arguments.")
        verb, expression = words[0].lower(), words[1]
        require(idx != 0 or verb == "search", "Begin with an explicit verified source search.")
        if not columns and verb == "search":
            these = _conditions_set(expression)
            these -= {(field, "*") for field in spec.get("single_value_fields", [])}
            if idx == 0:
                require(set(spec["source"].items()) <= these, "Select the verified index and sourcetype in the initial search.")
            require(these <= required_filters, "The search adds a filter outside the verified population.")
            found_filters.update(these)
        elif not columns and verb == "rename":
            for item in _parts(expression):
                names = re.fullmatch(rf"({FIELD})\s+as\s+({FIELD})", item, re.I)
                require(names and names[1] == names[2] and names[1] in spec["bindings"],
                        "Before aggregation, rename may only preserve an existing verified field name.")
        elif not columns and verb == "where":
            terms = re.split(r"\s+and\s+",expression.strip(),flags=re.I)
            for term in terms:
                present = re.fullmatch(rf"isnotnull\(\s*({FIELD_OPERAND})\s*\)",term,re.I)
                require(present and present[1].strip("'") in spec.get("single_value_fields",[]),
                        "Only a redundant presence check on a natively verified populated scalar field is supported.")
        elif not columns and verb == "eval":
            for item in _parts(expression):
                copied = re.fullmatch(rf"({FIELD})\s*=\s*mvindex\(\s*({FIELD_OPERAND})\s*,\s*0\s*\)",item,re.I)
                if copied:
                    field = copied[1]
                    require(field == copied[2].strip("'") and
                            (field in required_copies or field in spec.get("single_value_fields", [])),
                            "Select the first value only on the same field with census-proved cardinality.")
                    if field in required_copies:
                        normalized.add(field)
                    continue
                assignment = re.fullmatch(rf"({FIELD})\s*=\s*(.+)",item)
                require(assignment,"A pre-aggregate assignment needs a safe new indicator field.")
                name, expression = assignment.groups()
                require(len(indicators)<8 and name not in indicators and name not in spec["bindings"]
                        and name not in {"index","sourcetype","source","host"} and not name.startswith("_"),
                        "A count indicator cannot overwrite a bound source field, time, or another indicator.")
                metric = _indicator(expression,spec)
                require(metric in expected_metrics and (metric[1] not in required_copies or metric[1] in normalized),
                        "A count indicator must use the verified condition on one original observation.")
                indicators[name] = metric
        elif not columns and verb == "stats":
            require(normalized == required_copies,
                    "Select one original observation per record before aggregation for these duplicated fields: "
                    + ", ".join(sorted(required_copies-normalized)))
            require(found_filters == required_filters, "The search omitted a required source-specific population filter.")
            groups, columns = _stats(expression, spec, indicators)
            require(set(groups) == set(spec["group_by"]), "The stats grouping changes the verified entity identity.")
            require(Counter(columns.values()) == expected_metrics,
                    "The stats terms must preserve each verified count, distinct operand, requested set or measure. "
                    f"Received {list(columns.values())}; required {list(expected_metrics.elements())}.")
        elif columns and verb == "rename":
            for entry in _parts(expression):
                name = re.fullmatch(rf"({FIELD})\s+as\s+({FIELD})", entry, re.I)
                require(name and name[1] in columns and name[2] not in columns, "Rename only whole, unambiguous result fields.")
                columns[name[2]] = columns.pop(name[1])
        elif columns and verb == "eval":
            new, metric = _calculation(expression, columns)
            require(metric in expected.values(), "The derived result changes the requested operands or their direction.")
            columns[new] = metric
        elif columns and verb == "sort" and not ordered:
            args = re.fullmatch(r"(?:(\d+)\s+)?(.+)", expression)
            count = int(args[1]) if args[1] else None
            if spec["limit"]:
                require(count is None or count == 0 or count >= spec["limit"], "Sort truncates before the requested limit.")
            else:
                require(count == 0, "An unbounded requested ordering needs sort 0.")
            tokens = re.sub(r"([+-])\s+", r"\1", args[2])
            actual = []
            for key in re.split(r"[\s,]+", tokens):
                match = re.fullmatch(rf"([+-]?)({FIELD})", key)
                require(match and match[2] in columns, "Sort by a verified result field.")
                actual.append((columns[match[2]], "desc" if match[1] == "-" else "asc"))
            want = [(expected[o["field"]], o["direction"]) for o in spec["order"]]
            require(want and actual == want, f"Requested ranking keys and directions are {spec['order']}; draft uses {tokens}.")
            ordered, limited = True, bool(spec["limit"] and count == spec["limit"])
        elif columns and verb == "head":
            require(ordered and expression == str(spec["limit"]) and spec["limit"] > 0,
                    "Apply the requested limit after the verified sort.")
            limited = True
        elif columns and verb in ("table", "fields"):
            labels = re.split(r"[\s,]+", expression)
            require(len(labels) == len(set(labels)) and set(labels) == set(expected) == set(columns),
                    "Keep every requested evidence and aggregate column.")
        else:
            raise Unproved(f"Stage {verb!r} can change the verified observation population or requested calculation.")
    require(columns == expected, "The returned column names must label the corresponding verified quantities.")
    require(bool(spec["order"]) == ordered and bool(spec["limit"]) == limited,
            "Preserve the requested ordering and group limit.")


def result_gap(rows, proof):
    """Check a returned aggregate and its member evidence before public display."""
    from decimal import Decimal, InvalidOperation
    if not isinstance(rows, list):
        return "The native answer search did not return a row collection."
    if proof["limit"] and len(rows) > proof["limit"]:
        return "The native result exceeds the verified rank limit."
    if not proof["group_by"] and len(rows) != 1:
        return "The requested scalar aggregation lacks its single native result row."
    metrics = proof["aggregates"]
    counts = [m for m in metrics if m["function"] in ("count", "count_if", "count_period", "dc")]
    census = (proof.get("evidence") or {}).get("census")
    population = None
    if census is not None:
        if (not isinstance(census,list) or len(census)!=1 or not isinstance(census[0],dict)
                or not re.fullmatch(r"[0-9]{1,12}",str(census[0].get("native_population","")))):
            return "The native source census lacks its verified cohort count."
        population = int(census[0]["native_population"])
        if population and not rows:
            return "The native answer has no groups for a cohort with verified populated observations."
    # The source census proved every required role populated by one original
    # value and the validator enforces normalization of duplicated field copies.
    # Each eligible record contributes to exactly one group and time period.
    covered = Counter()
    count_aliases = [m["alias"] for m in counts if m["function"] == "count"]
    periods = {m["period"]:m["alias"] for m in counts if m["function"] == "count_period"}
    previous = None
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            return "The native evidence row is malformed."
        identity = tuple(row.get(g) for g in proof["group_by"])
        if any(not isinstance(v,(str,int,float)) or not str(v).strip() for v in identity) or identity in seen:
            return "A native group has an ambiguous or duplicate identity."
        seen.add(identity)
        if any(not str(row.get(m["alias"], "")).isdigit() for m in counts):
            return "A verified count is missing or nonintegral in the native row."
        n = {m["alias"]:int(row[m["alias"]]) for m in counts}
        covered.update(n)
        totals = [n[alias] for alias in count_aliases]
        if totals and (len(set(totals)) != 1 or any(k>totals[0] for k in n.values())):
            return "A returned distinct or conditional count exceeds the native observation count."
        if totals and len(periods)==2 and sum(n[alias] for alias in periods.values()) != totals[0]:
            return "The two disjoint native time periods do not account for all observations."
        for metric in metrics:
            name = metric["alias"]
            if metric["function"] == "values":
                members = row.get(name)
                members = members if isinstance(members,list) else [] if members in (None,"") else [members]
                if any(not isinstance(v,(str,int,float)) for v in members):
                    return "The native member list has a non-scalar identity."
                distinct = [n[m["alias"]] for m in counts if m["function"]=="dc" and m["field"]==metric["field"]]
                if len(set(map(str,members))) != len(members) or (distinct and len(members)!=distinct[0]):
                    return "The returned native members do not account for the reported number of distinct values."
            if metric["function"] in ("avg","sum","min","max"):
                try:
                    if not Decimal(str(row[name])).is_finite():
                        raise InvalidOperation
                except (KeyError,ValueError,InvalidOperation):
                    return "A verified numeric measure lacks a finite value in the native row."
        for calc in proof.get("calculations",[]):
            if calc["function"]=="difference":
                expected = Decimal(n[calc["minuend"]]-n[calc["subtrahend"]])
            else:
                den = n[calc["denominator"]]
                if not den:
                    if row.get(calc["alias"]) not in (None,""):
                        return "The native ratio has no observations in its denominator."
                    continue
                expected = 100*Decimal(n[calc["numerator"]])/den
            try:
                actual = Decimal(str(row[calc["alias"]]))
                # Native eval may print six fractional places.
                if not actual.is_finite() or abs(actual-expected)>Decimal("0.000001"):
                    raise InvalidOperation
            except (KeyError,InvalidOperation):
                return "A derived value disagrees with the counts returned by the native search."
        order = proof["order"]
        if order and order[0]["field"] in n:
            now = n[order[0]["field"]]
            if previous is not None and ((order[0]["direction"]=="desc" and now>previous)
                                      or (order[0]["direction"]=="asc" and now<previous)):
                return "The native result rows do not follow the verified ranking."
            previous = now
    if population is not None:
        totals = [covered[a] for a in count_aliases]
        if len(periods) == 2:
            totals.append(sum(covered[a] for a in periods.values()))
        complete = not proof["group_by"] or not proof["limit"] or len(rows) < proof["limit"]
        if (any(n > population for n in [*covered.values(), *totals])
                or complete and any(n != population for n in totals)):
            return "The native answer counts disagree with the earlier source census for the same population and time window."
    return ""
