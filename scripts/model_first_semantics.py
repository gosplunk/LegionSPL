"""Bounded relational proof for model-authored, source-verified SPL.

Interpret a supported pipeline against the native source/class bindings. Every
filter must account for all selected cohorts, and every aggregate must operate
directly on native observations. Unknown syntax has no execution authority.
"""
from __future__ import annotations

import re
from selection_ast import parse_selection
from raw_event_xml import extraction as xml_extraction

FIELD = r"[A-Za-z_][A-Za-z0-9_]*"


class Unproved(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Unproved(message)


def _parts(text, delimiter=","):
    """Split outside expressions and quoted SPL strings, without normalizing them."""
    parts, start, depth, quote, escaped = [], 0, 0, "", False
    for i, ch in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch in "[]`":
            raise Unproved("Subsearches and macros are outside the verified operation.")
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            require(depth >= 0, "Unbalanced SPL expression.")
        elif ch == delimiter and depth == 0:
            parts.append(text[start:i].strip())
            start = i+1
    require(not quote and not depth, "Unbalanced SPL expression.")
    return parts + [text[start:].strip()]


def _conditions(expression, where=False):
    if where:
        # In eval/where, equality to a quoted asterisk compares literal text.
        # isnotnull() is the field-presence operation in this context.
        require(not re.search(r'(?:"\*")', expression), "Use a presence test for missing values.")
    try:
        branches = parse_selection(expression, where=where).branches()
    except (ValueError, IndexError, RecursionError) as exc:
        raise Unproved("Use positive exact source/class predicates or verified field presence.") from exc
    return branches


def _scalar_operand(expr, src, assigned):
    """Resolve supported lossless expressions separately for each physical source."""
    expr = expr.strip()
    call = re.fullmatch(r"(tonumber|mvindex|case|if)\s*\((.*)\)", expr, re.I)
    if call:
        fn, args = call[1].lower(), _parts(call[2])
        if fn in ("case", "if"):
            require((fn == "case" and len(args)%2==0) or (fn == "if" and len(args)==3),
                    "Invalid source-specific measure expression.")
            conditions = [_conditions(args[pos],where=True) for pos in range(0,len(args)-1,2)]
            require(all(k in ('index','sourcetype') and op=='=' and '*' not in v
                        for condition in conditions for branch in condition for k,op,v in branch),
                    "Bind the operand using exact physical source selectors.")
            for condition,result in zip(conditions,args[1::2]):
                if any(all(src[k]==v for k,_,v in row) for row in condition):
                    return _scalar_operand(result,src,assigned)
            if fn == "if":
                return _scalar_operand(args[-1],src,assigned)
            raise Unproved("The operand expression omits a verified source.")
        require((fn=="tonumber" and len(args)==1) or (fn=="mvindex" and len(args)==2 and args[1]=="0"),
                "Only a lossless numeric cast or the first verified copy is supported.")
        kind = _scalar_operand(args[0],src,assigned)
        if kind in ('extracted','native_id','numeric_id'):
            return 'numeric_id' if fn=='tonumber' else kind
        require(kind=="operand" or (fn=="mvindex" and kind=="copies"),
                "Take one verified scalar copy before applying numeric conversion.")
        return 'operand' if fn=='mvindex' else kind
    m=re.fullmatch(r"'([^']+)'|("+FIELD+r")",expr)
    require(m, "Unsupported aggregate operand. Use the verified field for this source.")
    name=m[1] or m[2]
    if name in assigned:
        return assigned[name]
    if name == src.get("field"):
        if src.get('frequency_identity')=='numeric':
            return 'native_id'
        if src.get('frequency_identity')=='category':
            return 'category'
        return 'copies' if src.get('cardinality',1)>1 else 'operand'
    if name == src.get("class_field"):
        return 'class'
    raise Unproved("The expression does not use this source's verified operand or reading class.")


def _atom(src, cls, assigned, field, op, value, where):
    if op not in ('=','isnum'):
        raise Unproved("Additional inequalities change the verified observation population.")
    if field in ('index','sourcetype'):
        require(op=='=' and '*' not in value, "Use exact authorized source names.")
        return value==src[field]
    if field == src.get('class_field') or assigned.get(field)=='class':
        require(op=='=' and value in src.get('classes',[]), "Use an observed reading class.")
        return cls==value if where else cls.casefold()==value.casefold()
    for k in ('unit','family','measure'):
        if field == src.get(k+'_field'):
            require(op=='=' and value==src.get(k if k=='unit' else k+'_value'),"The filter disagrees with the verified "+k+".")
            return True
    if field==src.get("field") or assigned.get(field) in ('operand','copies','extracted','native_id','numeric_id','category'):
        require(value=='*' or op=='isnum', "A filter on a measurement value would change the answer.")
        return True
    raise Unproved("A filter references a field outside the verified population.")


def _source_pairs(clauses):
    pairs = set()
    for row in clauses:
        comparisons = [(k, v) for k, op, v in row if k in ("index", "sourcetype") and op == "="]
        physical = dict(comparisons)
        require(len(comparisons) == len(physical) == 2 and set(physical) == {"index", "sourcetype"},
                "Every source branch must select its verified index and sourcetype.")
        pairs.add((physical["index"], physical["sourcetype"]))
    return pairs


def _filter(cohorts, sources, assigned, clauses, initial=False, where=False):
    require(all(op in ("=", "isnum") for row in clauses for _,op,_ in row), "Only exact source and reading-class filters are verified.")
    if initial:
        pairs={(s['index'],s['sourcetype']) for s in sources}
        require(_source_pairs(clauses)==pairs,"The search does not cover exactly the authorized source pairs.")
    matches=set()
    for i,cls in cohorts:
        # Evaluate every condition, including predicates after an untrue one.
        # In a different source branch, different field names are legitimate.
        for row in clauses:
            if any(k in ('index','sourcetype') and sources[i][k]!=v for k,op,v in row):
                continue
            if all([_atom(sources[i],cls,assigned[i],k,op,v,where) for k,op,v in row]):
                matches.add((i,cls))
    return matches


def _guarded_measure(value, sources, assigned, groups, expected):
    """Evaluate mutually exclusive CASE arms against the known source/class cohort."""
    case = re.fullmatch(r"case\s*\((.+)\)",value,re.I|re.S)
    require(case,"Use a numeric field verified for each physical source.")
    parts = _parts(case[1])
    require(2<=len(parts)<=64 and len(parts)%2==0,"Each CASE arm needs one guard and one numeric operand.")
    require(all(type(s.get("cardinality")) is int and s["cardinality"]>=1 and
                type(s.get("missing")) is int and s["missing"]>=0 for s in sources),
            "Guarded CASE operands require a native source census of multiplicity and missing values.")
    admitted, kinds = set(), {}
    for condition, operand in zip(parts[::2],parts[1::2]):
        try:
            node = parse_selection(condition,where=True)
        except (ValueError,TypeError,IndexError,RecursionError) as exc:
            raise Unproved("Use literal source and cohort equalities in CASE guards.") from exc
        terms = node.children if node.kind=="and" else (node,)
        require(all(t.kind=="comparison" and t.operator=="=" and t.value.quote=='"' for t in terms),
                "Guard each CASE arm with a conjunction of exact quoted source and cohort labels.")
        tests = {t.field.value:t.value.value for t in terms}
        require(len(tests)==len(terms),"A CASE arm repeats a population selector.")
        physical = {k:v for k,v in tests.items() if k in ("index","sourcetype")}
        matches = [i for i,src in enumerate(sources) if physical and all(src[k]==v for k,v in physical.items())]
        require(len(matches)==1,"Each CASE arm must select one verified physical source within the initial search.")
        i, = matches
        src = sources[i]
        fixed = {src[k]:src[v] for k,v in (("measure_field","measure_value"),("family_field","family_value"),("unit_field","unit"))
                 if src.get(k) and src.get(v)}
        cohort = {g for g in groups if g[0]==i}
        for field, literal in tests.items():
            if field in physical:
                continue
            if field == src.get("class_field"):
                require(literal in src.get("classes",[]),"A CASE arm refers to an unverified reading class.")
                cohort = {g for g in cohort if g[1]==literal}
            else:
                require(fixed.get(field)==literal,"A CASE guard conflicts with this source's verified family, measure or unit.")
        require(cohort and cohort.isdisjoint(admitted),"A CASE arm is unreachable or overlaps another arm.")
        require(not re.search(r"\b(?:case|if)\s*\(",operand,re.I),"Each guarded arm must yield its source's direct numeric operand.")
        role = _scalar_operand(operand,src,assigned[i])
        require(role in ("operand","copies") and kinds.get(i,role)==role,"Use this source's verified numeric observation in every selected CASE arm.")
        kinds[i] = role
        admitted.update(cohort)
    require(admitted==expected and len(kinds)==len(sources),
            "The CASE guards must admit exactly the selected reading classes across all verified sources.")
    return [kinds[i] for i in range(len(sources))], admitted


def _aggregates(expression, *, with_expression=False):
    """Read stats functions and optional aliases without splitting nested eval arguments."""
    rest=expression.strip()
    while rest:
        start=rest
        name=re.match(r"(avg|mean|count)\b",rest,re.I)
        require(name, "Use arithmetic mean and observation count over the selected records.")
        fn=name[1].lower()
        rest=rest[name.end():]
        operand=""
        if rest.startswith("("):
            depth=0
            end=None
            for i,ch in enumerate(rest):
                if ch=="(": depth+=1
                elif ch==")":
                    depth-=1
                    if depth==0:
                        end=i
                        break
            require(end is not None,"Unclosed stats operand.")
            operand=rest[1:end].strip()
            rest=rest[end+1:]
        alias=re.match(r"\s+as\s+("+FIELD+r")\b",rest,re.I)
        require(alias or (fn=="count" and not operand), "Give the aggregate an explicit output alias.")
        label=alias[1] if alias else "count"
        rest=rest[alias.end():] if alias else rest
        require(not rest or rest[0].isspace() or rest[0]==",", "Separate aggregate functions.")
        term=start[:len(start)-len(rest)]
        rest=rest.lstrip(" ,\n\r\t")
        ev=re.fullmatch(r"eval\((.+)\)",operand,re.I|re.S)
        if ev: operand=ev[1].strip()
        else: require(not operand or re.fullmatch(r"'[^']+'|"+FIELD,operand), "Use a verified field or an eval operand in stats.")
        yield (fn,operand,label,term) if with_expression else (fn,operand,label)


def _window_bucket(expression, windows):
    """Verify the identity and both half-open boundaries of every CASE arm."""
    match = re.fullmatch(r"bucket\s*=\s*(?i:case)\s*\((.+)\)", expression, re.S)
    if not match:
        return False
    arms = _parts(match[1])
    if len(arms) != 2 * len(windows):
        return False
    for condition, value, (start, end) in zip(arms[::2], arms[1::2], windows):
        bounds = re.fullmatch(r"\(?\s*_time\s*>=\s*(\d+)\s+(?i:AND)\s+_time\s*<\s*(\d+)\s*\)?",
                              condition)
        if not bounds or list(bounds.groups()) != [start, end] or value != start:
            return False
    return True


def validate(query, requirement):
    """Raise Unproved unless the entire candidate realizes the grounded operation."""
    require(isinstance(query,str) and 0<len(query)<=5000 and not any(ord(c)<32 and c not in '\n\r\t' for c in query),
            "Invalid SPL text.")
    if requirement.get("operation") == "index_activity":
        from active_index_inventory import validate as validate_inventory
        return validate_inventory(query, requirement)
    if requirement.get("operation") == "windows_events":
        from windows_event_binding import validate as validate_windows
        return validate_windows(query,requirement)
    if requirement.get("operation") == "grouped_observations":
        from grouped_observations import validate as validate_grouped
        return validate_grouped(query, requirement)
    # No macros, comments, subsearches, wildcard source expansion or secondary generators.
    pipeline=_parts(query,'|')
    require(1<len(pipeline)<=20, "A complete bounded event search and aggregation are required.")
    first=re.fullmatch(r"search\s+(.+)",pipeline[0],re.I|re.S)
    require(first,"Start with a search of the verified physical sources.")
    sources=requirement['sources']
    scalar=requirement['operation']=='average'
    raw=requirement.get('raw_xml',False)
    cols=requirement['columns']
    groups={(i,c) for i,s in enumerate(sources) for c in (s.get('classes') or [''])}
    expected={g for g in groups if not scalar or not requirement.get('selected') or g[1] in requirement['selected']}
    assigned=[{} for _ in sources]
    groups=_filter(groups,sources,assigned,_conditions(first[1]),initial=True)
    extracted=None
    if requirement.get("mixed_xml_cohorts"):
        raise Unproved("Multiple producer or invalid XML cohorts share these physical sources. Their separation has not been proved for writer SPL.")
    cleared=set()
    extracted_present=False
    pending_overwrite=None
    pending_cohort = None
    populated_after_case = False
    temporal = requirement.get("temporal")
    bucketed = False
    if temporal:
        require(scalar and all("bucket" not in {s.get(k) for k in ("field", "class_field", "unit_field",
                    "family_field", "measure_field")} for s in sources), "The bucket name shadows a bound field.")
    stats=False
    order=False
    limited=False
    aliases=[]
    roles=[]
    for command in pipeline[1:]:
        m=re.fullmatch(r"([A-Za-z]+)\s+(.+)",command,re.S)
        require(m,"Every SPL stage must be an explicit supported command.")
        verb,expr=m[1].lower(),m[2].strip()
        if pending_cohort is not None:
            alias, included = pending_cohort
            presence = re.fullmatch(r"isnotnull\(\s*(?:'("+FIELD+")'|("+FIELD+r"))\s*\)",expr,re.I)
            require(verb=="where" and presence and (presence[1] or presence[2])==alias,
                    "Immediately exclude nulls of the guarded CASE result to apply the verified population.")
            groups = included
            pending_cohort = None
            populated_after_case = True
            continue
        if pending_overwrite:
            require(verb=='spath', 'A bare null field reference is safe only when the following spath overwrites it.')
        if temporal and not stats and not bucketed and verb in ("bin", "bucket"):
            require(temporal == "hourly" and not requirement.get("hour_offset_seconds") and
                    re.fullmatch(r"(?:(?i:span)\s*=\s*1h\s+_time|_time\s+(?i:span)\s*=\s*1h)\s+(?i:AS)\s+bucket", expr),
                    "Bin the event time by one hour into the numeric bucket column.")
            bucketed = True
        elif temporal and not stats and verb == "eval" and re.match(r"bucket\s*=", expr):
            if temporal == "comparison":
                correct = _window_bucket(expr, requirement["windows"])
            else:
                offset = requirement["hour_offset_seconds"]
                formula = f"bucket=floor((_time-{offset})/3600)*3600+{offset}"
                correct = re.sub(r"\s+", "", expr) == formula
            require(not bucketed and correct, "Bucket each original event using exactly the requested half-open time windows.")
            bucketed = True
        elif bucketed and not stats and verb == "where" and re.fullmatch(r"(?i:isnotnull)\(\s*bucket\s*\)", expr):
            continue
        elif not stats and verb in ('where','search'):
            clauses=_conditions(expr,where=verb=='where')
            groups=_filter(groups,sources,assigned,clauses,where=verb=="where")
            if raw and extracted and all(any(k==extracted and (op=="isnum" or (op=="=" and v=="*")) for k,op,v in row) for row in clauses):
                extracted_present=True
        elif not stats and verb=='fields':
            match=re.fullmatch(r"-\s+("+FIELD+r")",expr)
            require(raw and not extracted and match and match[1] not in ('_raw','index','sourcetype'),
                    "Only clear a fresh XML extraction field before extracting.")
            cleared.add(match[1])
        elif raw and verb=='rex':
            # The source census uses Splunk's structural XML parser. A regexp
            # matching text inside a comment or nested payload needs its own
            # full-population comparison before it can replace that parser.
            raise Unproved("Use structural spath. This regex has no native whole-cohort equivalence receipt.")
        elif not stats and verb=='spath':
            require(raw and not extracted, "Extract the verified Event.System.EventID path directly from _raw.")
            chosen=xml_extraction('spath '+expr)
            require(chosen,"Extract the verified Event.System.EventID path directly from _raw.")
            extracted=chosen[1]
            # Native spath clears its output even when the selected path is absent.
            require(not pending_overwrite or pending_overwrite==extracted,
                    "The extraction does not overwrite the temporary field.")
            pending_overwrite=None
            for row in assigned:
                row[extracted]='extracted'
        elif not stats and verb=='eval':
            for item in _parts(expr):
                definition=re.fullmatch("("+FIELD+r")\s*=\s*(.+)",item,re.S)
                require(definition,"Use named lossless field assignments.")
                name,value=definition[1],definition[2]
                require(not temporal or name.casefold() not in {"bucket", "_time"}, "Preserve original event time and its bucket.")
                require(name not in ('_raw','index','sourcetype') and not any(name==s.get(k) for s in sources for k in ('class_field','unit_field','family_field','measure_field')),
                        "A transformation overwrote a verified selector.")
                if raw and not extracted and value.lower() in ("null","null()"):
                    if value.lower()=="null()":
                        cleared.add(name)
                    else:
                        require(len(_parts(expr))==1,"Use a distinct temporary field for XML extraction.")
                        pending_overwrite=name
                    continue
                try:
                    kinds = [_scalar_operand(value,src,assigned[i]) for i,src in enumerate(sources)]
                except Unproved:
                    if not scalar or not re.match(r"case\s*\(",value,re.I):
                        raise
                    require(len(_parts(expr))==1 and not name.startswith("_") and name not in {"host","source"}
                            and all(name!=s["field"] and name not in aliases for s,aliases in zip(sources,assigned)),
                            "Use one fresh result field for a guarded measurement CASE.")
                    kinds, included = _guarded_measure(value,sources,assigned,groups,expected)
                    pending_cohort = name,included
                for i,kind in enumerate(kinds):
                    assigned[i][name] = kind
        elif raw and not stats and verb=='rename':
            rename=re.fullmatch("("+FIELD+r")\s+as\s+("+FIELD+")",expr,re.I)
            require(rename and rename[1]==extracted and rename[2] not in ('index','sourcetype','_raw'),
                    "Preserve the verified XML extraction in the renamed field.")
            # An absent input must not inherit a value in the destination field.
            require(rename[2] in cleared or (groups and extracted_present),
                    "Filter out absent XML IDs before renaming an extracted field.")
            for row in assigned:
                row[rename[2]]=row.pop(rename[1])
            extracted=rename[2]
        elif not stats and verb=='stats':
            require(groups==expected,"Preserve every verified source and exactly the selected reading classes.")
            if scalar:
                require(not requirement.get('comparison'),"Grouped class comparisons need separate validated outputs.")
                if temporal:
                    grouped = re.fullmatch(r"(.+)\s+(?i:BY)\s+bucket", expr, re.S)
                    require(bucketed and grouped, "Group the verified average and contributing count only by bucket.")
                    expr = grouped[1]
                    roles.append("bucket")
                    aliases.append("bucket")
                for fn,operand,label in _aggregates(expr):
                    if requirement.get("verified_empty"):
                        require(fn == "count" and not operand, "Verify empty scopes by counting all original events.")
                    require(label not in aliases,"Duplicate aggregate output.")
                    if fn in ('mean','avg'):
                        require(operand and 'average' not in roles,"Use one arithmetic mean over the verified numeric operand.")
                        # A native avg over k identical copies per record has
                        # the same numerator/denominator ratio as one copy,
                        # provided k is constant across every pooled operand.
                        weights = set()
                        for i,src in enumerate(sources):
                            kind = _scalar_operand(operand,src,assigned[i])
                            if temporal:
                                require(kind == "operand", "Each observation must contribute once to its bucket average.")
                            require(kind in ("operand","copies"),"Average the verified numeric measure.")
                            weights.add(src["cardinality"] if kind=="copies" else 1)
                        require(len(weights)==1,
                                "Select one copy per observation when multiplicity differs across sources.")
                        roles.append('average')
                    else:
                        if temporal and not requirement.get("verified_empty"):
                            require(operand, "Count the populated numeric operand that contributed to each average.")
                        require('readings' not in roles and (operand or populated_after_case or all(src.get('missing',0)==0 for src in sources)),
                                "Count the same populated observations used in the average.")
                        if operand:
                            require(all(_scalar_operand(operand,src,assigned[i])=='operand' for i,src in enumerate(sources)),
                                    "Count the same scalar operand as the average.")
                        roles.append('readings')
                    aliases.append(label)
                require(set(roles)==set(cols),"Return an arithmetic mean and any requested observation count.")
            else:
                count=re.fullmatch(r"count(?:\(\))?(?:\s+as\s+("+FIELD+r"))?\s+by\s+("+FIELD+r")",expr,re.I)
                require(count,"Count individual events grouped by the verified dimension.")
                group=count[2]
                for i,src in enumerate(sources):
                    role=_scalar_operand(group,src,assigned[i])
                    if raw or src.get('frequency_identity')=='numeric':
                        require(role=='numeric_id' or
                                (role in ('extracted','native_id') and src.get("canonical_numeric_ids") is True),
                                "Normalize the numeric event ID before grouping when its spelling is unproved or noncanonical.")
                    else:
                        require(role=='category',"Group by the verified event dimension without numeric conversion.")
                # Splunk stats BY excludes null grouping values.
                aliases=[group,count[1] or 'count']
            stats=True
        elif stats and verb=='rename':
            for pair in _parts(expr):
                rename=re.fullmatch("("+FIELD+r")\s+as\s+("+FIELD+")",pair,re.I)
                require(rename and rename[1] in aliases and rename[2] not in aliases,"Use unambiguous output aliases.")
                aliases[aliases.index(rename[1])]=rename[2]
        elif stats and temporal and verb == "sort":
            require(re.fullmatch(r"0\s+\+?\s*bucket", expr), "Sort all requested buckets by start time.")
        elif stats and not scalar and verb=='sort' and not order and not limited:
            sort=re.fullmatch(r"(?:(\d+)\s+)?([+-]?)\s*("+FIELD+r")[,\s]+([+-]?)\s*("+FIELD+r")",expr)
            require(sort and sort[2]==('-' if requirement['direction']=='desc' else '+') and sort[3]==aliases[1]
                    and sort[4] in ('','+') and sort[5]==aliases[0], "Sort by frequency in the requested direction, then by the grouping key ascending.")
            require(sort[1] is None or int(sort[1]) in (0,requirement['limit']), "Use the requested ranking limit.")
            order=True
            limited=sort[1] is not None and int(sort[1])==requirement['limit']
        elif stats and not scalar and verb=='head':
            require(order and expr==str(requirement['limit']),"Apply the requested top-N limit after sorting.")
            limited=True
        elif stats and verb in ('table','fields'):
            require(re.split(r"[\s,]+",expr)==cols and set(aliases)==set(cols),
                    "Preserve the requested result columns and their order.")
        else:
            raise Unproved("Unsupported or misplaced SPL stage: "+verb)
    require(stats and set(aliases)==set(cols), "Return every required output column.")
    if scalar:
        require(roles==aliases, "The result labels must identify the arithmetic mean and count correctly.")
    else:
        require(order and limited and aliases==cols, "Preserve grouping, deterministic sorting and the requested limit.")
