"""Explain supported SPL contradictions to the existing repair call using its verified operation."""
from __future__ import annotations

import re

from model_first_semantics import FIELD, Unproved, _aggregates, _conditions, _filter, _parts, _scalar_operand, _source_pairs
from raw_event_xml import extraction as xml_extraction


def _case_operand_feedback(value, src, requirement):
    """Describe a source-local CASE value without assuming the branch executed."""
    case = re.fullmatch(r"case\s*\((.+)\)",value,re.I|re.S)
    if not case or not src.get("measure_field") or src["measure_field"] == src["field"]:
        return
    terms = _parts(case[1])
    if len(terms) % 2 or len(terms)>16:
        return
    known = {("index",src["index"]),("sourcetype",src["sourcetype"])}
    for role in ("family","measure","unit"):
        key = src.get(role+"_field")
        if key:
            known.add((key,src.get(role if role=="unit" else role+"_value")))
    selector_fields = {field for field,_ in known} | {src["field"],src.get("class_field")}
    for condition, branch in zip(terms[::2],terms[1::2]):
        if branch not in (src["measure_field"], "'"+src["measure_field"]+"'"):
            continue
        try:
            alternatives = _conditions(condition,where=True)
        except Unproved:
            continue
        if len(alternatives)!=1 or any(op!="=" for _,op,_ in alternatives[0]):
            continue
        atoms = {(field,literal) for field,_,literal in alternatives[0]}
        if not atoms.intersection(known) or any(field in ("index","sourcetype") and
                                                src[field]!=literal for field,literal in atoms):
            continue
        unknown = sorted(field for field,_ in atoms if field not in selector_fields)
        effect = (f"If selected, this arm returns {branch}, which describes the measure "
                  f"{src.get('measure_value')!r} on this source.")
        if unknown:
            effect += f" Its condition also uses unverified source field(s) {', '.join(unknown)}."
        return dict(issue="numeric_binding",expression=condition+", "+branch,
                    effect=effect,requirement=requirement)


def _numeric_feedback(src, term, operand, fn, assigned, unresolved):
    """Explain a bound operand or a simple field list feeding the aggregate."""
    requirement = (f"Use this source's verified numeric field {src['field']!r} for the pooled mean. "
                   "In if/case operand selection use only exact index or sourcetype conditions. "
                   "Apply reading-class predicates in the event filter, separately from the operand selection.")
    try:
        if operand in unresolved:
            raise Unproved("Unresolved numeric assignment.")
        kind = _scalar_operand(operand, src, assigned)
    except Unproved:
        definition = unresolved.get(operand)
        expression, value = definition if definition else (term, operand)
        branch = _case_operand_feedback(value,src,requirement)
        if branch:
            return branch
        coalesce = re.fullmatch(r'coalesce\s*\((.*)\)', value, re.I | re.S)
        terms = _parts(coalesce[1]) if coalesce else [value]
        if not terms or not all(re.fullmatch(FIELD, item) for item in terms):
            return
        if any(item in unresolved for item in terms):
            return
        uses_measure = src["field"] in terms or any(assigned.get(item) in ("copies", "operand") for item in terms)
        prefix = "Selects the first non-null field. " if coalesce else ""
        if src.get("measure_field") in terms and src["measure_field"] != src["field"]:
            effect = (f"{src['measure_field']!r} describes the measure {src.get('measure_value')!r}. "
                      f"The expression {'also references' if uses_measure else 'omits'} "
                      f"the measured field {src['field']!r}.")
        elif not uses_measure:
            effect = f"The operand does not reference the verified numeric field {src['field']!r}."
        elif coalesce:
            effect = "Field availability does not establish the numeric binding for this source."
        else:
            return
        return dict(issue="numeric_binding", expression=expression, effect=prefix + effect, requirement=requirement)
    if fn == "count" and kind == "copies":
        return dict(issue="observation_count", expression=term,
                    effect=f"Counts {src['cardinality']} identical values per populated observation.",
                    requirement="Count each populated observation once.")
    if kind == "class":
        return dict(issue="numeric_binding", expression=term, effect="Uses the reading-class label as a measure.",
                    requirement=requirement)


def _selection_feedback(expression, clauses, src, assigned, classes, selected, where):
    """Distinguish a proven class selection from a predicate outside this source's evidence."""
    selectors = {"index", "sourcetype", src["field"], *assigned}
    selectors.update(src.get(k) for k in ("class_field", "family_field", "measure_field", "unit_field"))
    applicable = [row for row in clauses if not any(
        k in ("index", "sourcetype") and op == "=" and v != src[k] for k, op, v in row)]
    unknown = sorted({k for row in applicable for k, _, _ in row if k not in selectors})
    if unknown:
        required = "Place source-local predicates inside the corresponding index/sourcetype branch."
        if src.get("class_field") and selected:
            required += f" On this branch use {src['class_field']!r} for the selected classes {sorted(selected)!r}."
        return None, dict(issue="unverified_selector", expression=expression,
                          effect=f"Evaluates unverified field(s) {', '.join(unknown)} on this source.",
                          requirement=required)
    if classes is None:
        return None, None
    groups = _filter({(0,c) for c in classes}, [src], [assigned], applicable, where=where)
    return {c for _,c in groups}, None


def _average_feedback(stages, requirement, src):
    facts = []
    assigned, unresolved = {}, {}
    classes = set(src.get("classes") or [""])
    selected = classes.intersection(requirement["selected"]) if requirement.get("selected") else classes.copy()
    predicates = []
    may_filter_missing = False
    outputs = set()
    for verb, expr in stages:
        if verb in ("where", "search") and not outputs:
            predicates.append(expr)
            try:
                clauses = _conditions(expr, where=verb == "where")
                # Presence and value predicates may remove missing observations. In
                # that case the source-wide missing count does not prove a count error.
                may_filter_missing |= any(field == src["field"] or assigned.get(field) in ("copies", "operand")
                                          for row in clauses for field, _, _ in row)
                classes, issue = _selection_feedback(expr, clauses, src, assigned, classes, selected, verb == "where")
            except Unproved:
                classes = None
                may_filter_missing = True
                continue
            if issue:
                may_filter_missing = True
                facts.append(issue)
        elif verb == "eval":
            for item in _parts(expr):
                m = re.fullmatch("("+FIELD+r")\s*=\s*(.+)", item, re.S)
                if not m:
                    return facts
                name, value = m.groups()
                if outputs:
                    if name in requirement["columns"] and re.fullmatch(FIELD, value) and value not in outputs:
                        facts.append(dict(issue="output_overwrite", expression=item,
                                          effect=f"Overwrites {name!r} with {value!r}, which stats did not emit.",
                                          requirement=f"Preserve the aggregate output {name!r}."))
                    return facts
                if name in ("index", "sourcetype", "_raw") or any(name == src.get(key) for key in
                        ("class_field", "unit_field", "family_field", "measure_field")):
                    return facts
                try:
                    assigned[name] = _scalar_operand(value, src, assigned)
                    unresolved.pop(name, None)
                except Unproved:
                    assigned.pop(name, None)
                    unresolved[name] = item, value
        elif verb == "stats" and not outputs:
            terms = list(_aggregates(expr, with_expression=True))
            if classes is not None and classes != selected:
                fact = dict(issue="reading_classes", expression=predicates[-1],
                            effect=f"Admits observed classes {sorted(classes)!r}.",
                            requirement=f"Select exactly {src.get('class_field')!r} in {sorted(selected)!r} on this source.")
                if len(predicates) > 1:
                    fact["filters"] = predicates.copy()
                bare_count = next((term for fn, operand, label, term in terms
                                   if fn == "count" and not operand and label == "readings"), None)
                if bare_count and "readings" in requirement["columns"] and src["cardinality"] > 1 and all(
                        source["missing"] == 0 for source in requirement["sources"]):
                    fact["preserve_verbatim"] = bare_count
                    fact["observation_count"] = (
                        f"Retain the draft expression {bare_count!r} verbatim. Its bare count correctly counts "
                        f"each observation once. Every event contains {src['cardinality']} identical copies "
                        f"of {src['field']!r}. Replacing the bare count with count({src['field']}) would count "
                        f"{src['cardinality']} values per observation and violate the verified readings requirement.")
                facts.append(fact)
            for fn, operand, label, term in terms:
                outputs.add(label)
                if operand:
                    fact = _numeric_feedback(src, term, operand, fn, assigned, unresolved)
                    if fact and fact not in facts:
                        facts.append(fact)
                elif fn == "count" and src["missing"] > 0 and not may_filter_missing:
                    facts.append(dict(issue="observation_count", expression=term,
                                      effect="Counts surviving events. The source census has missing numeric values and does not prove one observation for every event.",
                                      requirement=f"Count populated observations of {src['field']!r} once."))
        else:
            break
    return facts


def _frequency_feedback(stages, requirement, src):
    """Trace a simple grouping field back through casts, renames and structural XML extraction."""
    raw = requirement.get("raw_xml")
    roles, lineage = {}, {}
    required = (f"Group by the ID extracted from {src.get('path')!r} in _raw." if raw else
                f"Group by this source's verified event dimension {src['field']!r}.")
    for verb, expr in stages:
        if verb in ("search", "where"):
            continue  # These commands do not assign fields.
        if verb == "spath" and raw:
            chosen = xml_extraction("spath " + expr)
            if chosen:
                roles[chosen[1]] = "extracted"
                lineage.pop(chosen[1], None)
                continue
            # Only diagnose unambiguous named literal arguments; the validator supplies
            # its original error for other extraction forms.
            args = {}
            for part in expr.split():
                arg = re.fullmatch(r'(input|path|output)=(?:"([A-Za-z0-9_.]+)"|([A-Za-z0-9_.]+))', part)
                if not arg or arg[1] in args:
                    return []
                args[arg[1]] = arg[2] or arg[3]
            path, input_field = args.get("path"), args.get("input", "_raw")
            if path and (path != src["path"] or input_field != "_raw"):
                return [dict(issue="xml_binding", expression="spath " + expr,
                             effect=f"Extracts path {path!r} from {input_field!r}.", requirement=required)]
            return []
        if verb == "fields" and re.fullmatch(r"-\s+" + FIELD, expr):
            name = expr.split()[1]
            roles[name] = "cleared"
            lineage.pop(name, None)
            continue
        if verb == "eval":
            for item in _parts(expr):
                m = re.fullmatch("("+FIELD+r")\s*=\s*(.+)", item, re.S)
                if not m:
                    return []
                name, value = m.groups()
                try:
                    roles[name] = _scalar_operand(value, src, roles)
                except Unproved:
                    roles[name] = "unknown"
                # A simple identifier or cast preserves its input's lineage.
                ref = re.fullmatch(r"(?:" + FIELD + r"|'[^']+')", value)
                cast = re.fullmatch(r"tonumber\(([^()]+)\)", value, re.I)
                origin = (ref[0] if ref else cast[1].strip() if cast else None)
                if origin:
                    source_name = origin.strip("'")
                    lineage[name] = lineage.get(source_name, (source_name, item) if source_name not in roles else None)
                else:
                    lineage[name] = None
            continue
        if verb == "rename":
            pair = re.fullmatch("("+FIELD+r")\s+as\s+("+FIELD+")", expr, re.I)
            if not pair:
                return []
            old, new = pair.groups()
            lineage[new] = lineage.pop(old, (old, "rename " + expr) if old not in roles else None)
            roles[new] = roles.pop(old, "unknown")
            continue
        if verb == "stats":
            grouped = re.fullmatch(r"count(?:\(\))?(?:\s+as\s+"+FIELD+r")?\s+by\s+("+FIELD+r")", expr, re.I)
            if not grouped:
                return []
            group = grouped[1]
            try:
                role = _scalar_operand(group, src, roles)
            except Unproved:
                role = "unknown"
            if role in ("native_id", "numeric_id", "category", "extracted"):
                return []
            origin = lineage.get(group, (group, "stats " + expr) if group not in roles else None)
            if origin:
                field, expression = origin
                return [dict(issue="group_binding", expression=expression, effect=f"Groups events using {field!r}.",
                             requirement=required)]
        break
    return []


def repair_mismatches(query, requirement):
    """Facts about the draft under review. This read-only diagnostic never grants execution."""
    # Temporal validation already reports the failed bucket/operand proof. The
    # scalar comparator expects one ungrouped stats output and a measured field;
    # neither applies to an empty-source count by bucket.
    if requirement.get("temporal"):
        return []
    if requirement.get("operation") not in ("average", "frequency") or not query or len(query) > 5000:
        return []
    try:
        stages = [stage.split(None, 1) for stage in _parts(query, "|")]
        if not 1 < len(stages) <= 20 or any(len(stage)!=2 for stage in stages):
            return []
        stages = [(verb.lower(), expr) for verb, expr in stages]
        if stages[0][0] != "search":
            return []
        physical = _source_pairs(_conditions(stages[0][1]))
        if any("*" in name for pair in physical for name in pair):
            return []
        diagnose = _average_feedback if requirement["operation"] == "average" else _frequency_feedback
        facts = []
        for src in requirement["sources"]:
            source = {"index": src["index"], "sourcetype": src["sourcetype"]}
            if (src["index"], src["sourcetype"]) not in physical:
                facts.append(dict(source=source, issue="source_scope", expression=stages[0][1],
                                  effect="The initial search omits this verified source.",
                                  requirement="Include this source in the requested population."))
                continue
            facts.extend(dict(source=source, **fact) for fact in diagnose(stages, requirement, src))
        return facts
    except (Unproved, RecursionError):
        return []
