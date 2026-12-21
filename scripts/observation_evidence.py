"""Derive source-specific operand meanings and test them on original events.

A native format definition or an enabled operator mapping supplies the meaning.
A bounded sample supplies candidates. Only the separate whole-window census can
establish that the searchable fields denote those values throughout the cohort.
"""
from __future__ import annotations

import json
import re

from evidence_source_plan import _json_object
from investigation_evidence import _native_definition_context, _native_event_fields
from native_event_discovery import XML_NAMESPACE
from spl_field_discovery import field_inventory_completeness_error

# Record format knowledge supplements the local event catalog. These fields and
# their direction describe any matching record, independently of the question.
PROCESS_CREATION_FIELDS = {
    "Image": "Full executable path of the newly created process (the child program).",
    "ParentImage": "Full executable path of the parent program that launched the newly created process.",
    "ProcessId": "Native process identifier of the newly created process.",
    "ParentProcessId": "Native process identifier of the process that launched it.",
    "ProcessGuid": "Sysmon identifier for the newly created process instance.",
    "ParentProcessGuid": "Sysmon identifier for the originating parent process instance.",
    "Computer": "Computer on which the process creation event was recorded.",
    "User": "Account recorded for the newly created process.",
}
PROCESS_ROLE_NAMES = {
    "Image": "child process executable path",
    "ParentImage": "parent process executable path",
    "ProcessId": "child process identifier",
    "ParentProcessId": "parent process identifier",
    "ProcessGuid": "child process instance identifier",
    "ParentProcessGuid": "parent process instance identifier",
    "Computer": "event-producing computer",
    "User": "child process account",
    "Channel":"event channel",
}

SOURCE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
VALUE = re.compile(r"[A-Za-z0-9_ ./+:@'()-]{1,128}")
SCAN_LIMIT = 10000
MAX_FIELDS = 8


def _field(name):
    return isinstance(name, str) and FIELD.fullmatch(name) and not name.lower().startswith(("legion_obs_", "_"))


def _source(dataset):
    return isinstance(dataset, dict) and set(dataset) == {"index", "sourcetype"} and all(
        isinstance(v, str) and SOURCE.fullmatch(v) for v in dataset.values())


def _observe(fields, row, raw_values, descriptions, kind):
    for key, (meaning, reference) in descriptions.items():
        original, extracted = raw_values.get(key), row.get(key)
        if isinstance(extracted, list):
            # Merely a sample hypothesis. The census checks every relevant record
            # including equality of all copies to the single original JSON value.
            if not 1 <= len(extracted) <= 64 or any(type(v) not in (str,int,float) or str(v)!=str(original) for v in extracted):
                continue
            extracted = extracted[0]
        if (not _field(key) or type(original) not in (str, int, float) or
                type(extracted) not in (str, int, float) or not str(original).strip() or str(original) != str(extracted)):
            continue
        field = fields.setdefault(key, {"meaning": meaning[:480], "reference": {"kind": kind, **reference}, "examples": []})
        if kind == "json":
            field["original_json_number"] = (field.get("original_json_number", True)
                                             and type(original) in (int, float))
        example = str(original)
        if len(field["examples"]) < 3 and len(example) <= 160 and example not in field["examples"]:
            field["examples"].append(example)


def profiles(dataset, rows, setting):
    if not _source(dataset) or not isinstance(rows, list) or not rows or any(
            not isinstance(r, dict) or any(r.get(k) != v for k,v in dataset.items()) for r in rows):
        return []
    if setting and (any(setting.get(k) != v for k,v in dataset.items()) or setting.get("enabled") is not True):
        return []
    from scalar_average_population import PopulationError, dimension
    profiles_by_kind = {}
    class_dimensions = {}
    class_values = {}
    for row in rows[:50]:
        native = _native_event_fields(row)
        if native:
            # Qualify the format using its native record and only the type/namespace
            # fields we would use. An unrelated extracted field (e.g. another
            # provider-name alias) is not an operand and cannot grant or deny it.
            type_fields = {k: row[k] for k in ("Channel", "EventCode", "EventID") if k in row}
            definition = _native_definition_context(native, type_fields)
            if not definition or definition["name"] != "Sysmon Process Create" or native["system"].get("EventID") != "1":
                continue
            system = native["system"]
            # The source-local indexed ID alias must be known and observed.
            code_field = next((f for f in ("EventCode", "EventID") if str(row.get(f)) == system["EventID"]), "")
            if not code_field or row.get("Channel") != system["Channel"]:
                continue
            filters = [{"field": code_field, "value": system["EventID"]}, {"field": "Channel", "value": system["Channel"]}]
            key = ("xml", code_field)
            profile = profiles_by_kind.setdefault(key, {"source":dict(dataset), "format":"windows_event_xml",
                "label":definition["name"], "fields":{}, "filters":filters,
                "native_kind":{"provider":system["Provider"]["Name"], "channel":system["Channel"], "code":system["EventID"]},
                "provenance":{"kind":"local_event_definition", "digest":definition["definition_sha256"]}})
            values = {**native["event_data"], "Computer":system.get("Computer"), "Channel":system["Channel"], code_field:system["EventID"]}
            descriptions = {f:(text, {"section":"System" if f=="Computer" else "EventData", "key":f})
                            for f,text in PROCESS_CREATION_FIELDS.items()}
            descriptions.update({code_field:("Event type identifier in this provider and channel.", {"section":"System","key":"EventID"}),
                                 "Channel":("Native provider channel for this event.", {"section":"System","key":"Channel"})})
            _observe(profile["fields"], row, values, descriptions, "xml")
            for field, card in profile["fields"].items():
                card["role_name"] = PROCESS_ROLE_NAMES.get(field, "event type identifier")
        elif setting:
            raw = _json_object(row.get("_raw"))
            if raw is None:
                continue
            notes = setting.get("field_notes") or {}
            descriptions = {}
            for field, note in notes.items():
                if not _field(field) or not isinstance(note,dict):
                    continue
                meaning = str(note.get("description") or "").strip()
                if not meaning:
                    aliases = [v for v in note.get("aliases", []) if isinstance(v,str) and v.strip()]
                    if aliases:
                        meaning = "Operator-confirmed field names: " + ", ".join(aliases[:4])
                if meaning:
                    descriptions[field] = (meaning, {"key":field})
            for role, field in (setting.get("bindings") or {}).items():
                if _field(field) and role in {"account", "destination", "realm", "outcome"}:
                    descriptions.setdefault(field, (f"Configured {role} for this source.", {"key":field}))
            shape = tuple(sorted(raw))
            try:
                if shape not in class_dimensions:
                    class_dimensions[shape] = dimension(raw, dataset, settings=[setting])
                cls = class_dimensions[shape]
            except PopulationError:
                return []  # Competing record-class axes cannot prove one population.
            filters = list(setting.get("context") or [])
            if any(not isinstance(f,dict) or not _field(f.get("field")) or not VALUE.fullmatch(str(f.get("value",""))) for f in filters):
                continue
            if not all(str(raw.get(f["field"])) == str(f["value"]) for f in filters):
                continue
            class_value = raw.get(cls) if cls else ""
            if cls:
                if not isinstance(class_value,str) or not VALUE.fullmatch(class_value):
                    return []
                class_values.setdefault(cls,set()).add(class_value)
                if not any(f["field"]==cls for f in filters):
                    filters.append({"field":cls, "value":class_value})
            for f in filters:
                descriptions.setdefault(f["field"], ("Native record class" if f["field"]==cls else "Configured record context field.", {"key":f["field"]}))
            if not descriptions:
                continue
            profile = profiles_by_kind.setdefault(("json",cls,class_value), {"source":dict(dataset), "format":"json_object",
                "label":"Operator-described " + str(setting.get("capability") or "application") + " records" +
                        (" ("+class_value+")" if cls else ""),
                "class_axis":{"field":cls,"value":class_value} if cls else {},
                "fields":{}, "filters":[{"field":f["field"],"value":str(f["value"])} for f in filters],
                "provenance":{"kind":"enabled_data_domain_field_mapping"}})
            _observe(profile["fields"], row, raw, descriptions, "json")
            bound_roles = {name: role for role,name in (setting.get("bindings") or {}).items()}
            for field, card in profile["fields"].items():
                aliases = (notes.get(field) or {}).get("aliases") or []
                role = bound_roles.get(field) or next((alias for alias in aliases if isinstance(alias,str) and alias.strip()), "")
                if role:
                    card["role_name"] = role[:100]
    if len(class_values)>1 or any(len(v)>8 for v in class_values.values()):
        return []
    for p in profiles_by_kind.values():
        if p["format"] == "json_object":
            # A shared nickname alone cannot distinguish two physical operands.
            assignments = {}
            for field, card in p["fields"].items():
                role = str(card.get("role_name", "")).strip().casefold()
                if role:
                    assignments.setdefault(role, set()).add(field)
            for field, card in list(p["fields"].items()):
                role = str(card.get("role_name", "")).strip().casefold()
                if len(assignments.get(role, set())) > 1:
                    if card["meaning"].startswith("Operator-confirmed field names: "):
                        del p["fields"][field]
                    else:
                        card.pop("role_name", None)
        axis = p.get("class_axis")
        if axis:
            axis["choices"] = sorted(class_values[axis["field"]])
        elif p["format"]=="json_object" and class_values:
            return []  # Mixed records with and without a class discriminator.
    return [p for p in profiles_by_kind.values() if p["fields"] and all(f["field"] in p["fields"] for f in p["filters"])]


def confirmed_class(profile, phrase, question_or_replies):
    """Confirm a planner's literal analyst phrase against this record population."""
    from scalar_average_population import PopulationError, match_choice
    axis = profile.get("class_axis")
    if not axis:
        return True
    if not isinstance(phrase,str) or not phrase.strip() or len(phrase)>128:
        return False
    texts = [question_or_replies] if isinstance(question_or_replies,str) else list(question_or_replies)
    if not any(isinstance(t,str) and re.search(r"(?<!\w)"+re.escape(phrase)+r"(?!\w)",t,re.I) for t in texts):
        return False
    try:
        return match_choice(phrase.strip(),axis["choices"]) == axis["value"]
    except (PopulationError, ValueError):
        return False


def _xml_node(name):
    return f"*[local-name()='{name}' and namespace-uri()='{XML_NAMESPACE}']"


def _xml_path(reference):
    root = "/" + _xml_node("Event")
    section, key = reference["section"], reference["key"]
    if section == "System" and key in ("EventID", "Channel", "Computer"):
        return root + "/" + _xml_node("System") + "/" + _xml_node(key) + "/text()"
    if section == "EventData" and key in PROCESS_CREATION_FIELDS and key != "Computer":
        return root + "/" + _xml_node("EventData") + "/" + _xml_node("Data") + f"[@Name='{key}']/text()"
    raise ValueError("Unknown native XML role.")


def numeric_comparison_fields(profile, spec, question):
    """Only promote a value comparison. Preserve the spelling of identities and class labels."""
    if profile.get("format") != "json_object":
        return []
    identities = set(spec["group_by"]) | {f["field"] for f in spec["filters"]}
    identities.update(m["field"] for m in spec["aggregates"] if m["function"] in ("dc", "values"))
    candidates, exact = set(), set()
    for measure in spec["aggregates"]:
        if measure["function"] != "count_if":
            continue
        field, value = measure["field"], measure["value"]
        if not isinstance(value, str):
            exact.add(field)
            continue
        quoted = re.search(r"""(["'])\s*""" + re.escape(value) + r"""\s*\1""", question)
        quoted = quoted or any(a + value + b in question for a, b in (("“","”"), ("‘","’")))
        if (profile["fields"].get(field, {}).get("original_json_number") is True
                and re.fullmatch(r"-?(?:0|[1-9][0-9]{0,12})(?:[.][0-9]{1,12})?", value)
                and not quoted):
            candidates.add(field)
        else:
            exact.add(field)
    return sorted(candidates - exact - identities)


def census_query(dataset, profile, fields, filters, *, numeric_fields=(), equality_checks=(), numeric_comparisons=()):
    """Build one aggregate over at most SCAN_LIMIT+1 records. Never rank/answer here."""
    if not _source(dataset) or dataset != profile.get("source"):
        raise ValueError("Cannot verify roles across different sources.")
    available = profile["fields"]
    if (not isinstance(filters,list) or len(filters)>8 or not all(f in filters for f in profile["filters"]) or
            not all(isinstance(f,dict) and set(f)=={"field","value"} and _field(f["field"]) and
                    isinstance(f["value"],str) and VALUE.fullmatch(f["value"]) for f in filters)):
        raise ValueError("A verified source-context filter is missing or unsafe.")
    if len({f["field"] for f in filters}) != len(filters):
        raise ValueError("Conflicting population predicates.")
    fields = list(dict.fromkeys([*fields, *(f["field"] for f in filters)]))
    if not set(numeric_fields) <= set(fields) or len(fields) > MAX_FIELDS or any(not _field(f) or f not in available for f in fields):
        raise ValueError("The requested roles exceed the observed field scope.")
    quantities = set(numeric_comparisons)
    if (not quantities <= {f for f, _ in equality_checks} or not quantities <= set(numeric_fields)
            or any(profile["format"] != "json_object" or available[f].get("original_json_number") is not True
                   for f in quantities)):
        raise ValueError("A numerical equality requires a native JSON quantity and a verified numeric condition.")
    quote = json.dumps
    steps = [f'search index={quote(dataset["index"])} sourcetype={quote(dataset["sourcetype"])}',
             f'head {SCAN_LIMIT+1}', 'fields - legion_obs_*', 'eventstats count AS legion_obs_before']
    physical = " ".join(f'{f["field"]}={quote(f["value"])}' for f in filters)
    steps.append('eval legion_obs_physical=' + (f'if(searchmatch({quote(physical)}),1,0)' if filters else "1"))
    if profile["format"] == "windows_event_xml":
        nk = profile["native_kind"]
        # Strict provider/channel/type qualification before applying role knowledge.
        if nk != {"provider":"Microsoft-Windows-Sysmon","channel":"Microsoft-Windows-Sysmon/Operational","code":"1"}:
            raise ValueError("Unsupported native record definition.")
        sys = _xml_node("System")
        pred = (f"{_xml_node('Provider')}/@Name='{nk['provider']}' and "
                f"{_xml_node('Channel')}='{nk['channel']}' and {_xml_node('EventID')}='{nk['code']}'")
        path = f"/{_xml_node('Event')}/{sys}[{pred}]/{_xml_node('EventID')}/text()"
        steps.append("xpath outfield=legion_obs_kind " + quote(path))
        native_condition = "legion_obs_kind=" + quote(nk["code"])
    elif profile["format"] == "json_object":
        native_condition = 'json_valid(_raw) AND match(_raw,"^\\s*\\{")'
    else:
        raise ValueError("No verified native reference for this record format.")
    raw_fields = {}
    for number, field in enumerate(fields):
        ref = available[field]["reference"]
        name = f"legion_obs_ref{number}"
        raw_fields[field] = name
        if ref["kind"] == "json" and ref["key"] == field and profile["format"]=="json_object":
            steps.append(f'eval {name}=json_extract_exact(_raw,{quote(field)})')
        elif ref["kind"] == "xml" and profile["format"]=="windows_event_xml":
            if ref["section"] == "System" and ref["key"] in {"Channel", "EventID"}:
                # The native kind XPath already witnessed this exact value.
                value = nk["channel"] if ref["key"] == "Channel" else nk["code"]
                steps.append(f"eval {name}=" + quote(value))
            else:
                steps.append(f"xpath outfield={name} " + quote(_xml_path(ref)))
        else:
            raise ValueError("Source field lacks a supported original-record reference.")
    conditions = [native_condition]
    for f in filters:
        # Match the same case-insensitive string population as SPL search.
        conditions.append(f'lower(tostring({raw_fields[f["field"]]}))=lower({quote(f["value"])})')
    steps.append("eval legion_obs_native=if(" + " AND ".join(conditions) + ",1,0)")
    checks = []
    for field, ref in raw_fields.items():
        extracted = f"mvindex('{field}',0)"
        same = f"sha256(tostring({extracted}))=sha256(tostring({ref}))"
        if field in quantities:
            same = (f'typeof({ref})="Number" AND abs({ref})<9007199254740992 '
                    f"AND tonumber({extracted})=tonumber({ref})")
        checks.append(f"(mvcount(mvdedup('{field}'))=1 AND mvcount({ref})=1 "
                      f"AND len(trim(tostring({ref})))>0 AND {same})")
    for field in sorted(set(numeric_fields)):
        # Comparing raw and indexed spellings alone cannot certify a numeric
        # denominator. Every observation in the cohort must be a finite number.
        picked = f"mvindex('{field}',0)"
        is_number = f"isnotnull(tonumber({picked}))" if field in quantities else f"isnum({picked})"
        checks.append(f"({is_number} AND isnum({raw_fields[field]}) AND "
                      f'match(tostring({raw_fields[field]}),"^[+-]?[0-9]+(?:[.][0-9]+)?(?:[Ee][+-]?[0-9]+)?$"))')
    steps.append("eval legion_obs_valid=" + ("if(" + " AND ".join(checks) + ",1,0)" if checks else "1"))
    steps.append("stats max(legion_obs_before) AS before_extract count AS scanned "
                 "sum(legion_obs_native) AS native_population sum(legion_obs_physical) AS physical_population "
                 "count(eval(legion_obs_native!=legion_obs_physical)) AS disagreements "
                 "count(eval(legion_obs_native=1 AND legion_obs_valid=0)) AS invalid_roles")
    for field in fields:
        steps[-1] += f" count(eval(legion_obs_native=1 AND mvcount('{field}')>1)) AS copies_{field}"
    for field in sorted(quantities):
        steps[-1] += f' count(eval(legion_obs_native=1 AND typeof({raw_fields[field]})="Number")) AS number_{field}'
    if equality_checks:
        from scalar_family_discovery import _numeric
        if len(equality_checks)>8 or any(f not in numeric_fields or not isinstance(v,str)
                                         or len(v)>128 or not _numeric(v) for f,v in equality_checks):
            raise ValueError("Unverified numeric comparison in source census.")
        # SPL treats a bare numeric literal and a quoted category differently
        # (e.g. "01" can equal 1). Permit either spelling only after native
        # equality agrees on every record of this particular population.
        predicates = []
        for index, (field, value) in enumerate(equality_checks):
            picked = f"mvindex('{field}',0)"
            if field in quantities:
                if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,12})(?:[.][0-9]{1,12})?", value):
                    raise ValueError("The numerical condition lacks a bounded canonical literal.")
                # Bind the scalar before comparison. Splunk's stats expression
                # type checker cannot infer mvindex's numeric type inline.
                alias = f"legion_obs_pick{index}"
                steps.insert(-1, f"eval {alias}={picked}")
                actual, original = f"{alias}={value}", f"tonumber({raw_fields[field]})={value}"
            else:
                actual, original = f"{picked}={quote(value)}", f"tonumber({picked})=tonumber({quote(value)})"
            predicates.append(f"(if({actual},1,0)=if({original},1,0))")
        same = " AND ".join(predicates)
        steps[-1] += f" count(eval(legion_obs_native=1 AND NOT ({same}))) AS equality_disagreements"
    return " | ".join(steps)


def census_copy_fields(structured, fields):
    row = structured["results"][0]
    copies = []
    for field in fields:
        count = row.get("copies_" + field)
        if not str(count).isdigit() or not 0 <= int(count) <= int(row["native_population"]):
            raise ValueError("The source census lacks a valid observation multiplicity for " + field)
        if int(count):
            copies.append(field)
    return sorted(copies)


def census_verdict(structured):
    error = field_inventory_completeness_error({"structured":structured})
    if error or len(structured["results"]) != 1:
        return False, error or "The source verification did not return its single aggregate receipt."
    row = structured["results"][0]
    keys = ("before_extract","scanned","native_population","physical_population","disagreements","invalid_roles")
    if not isinstance(row,dict) or not all(str(row.get(k,"")).isdigit() for k in keys):
        return False, "Source verification returned missing or invalid counts."
    before, scanned, native, physical, differences, invalid = (int(row[k]) for k in keys)
    if before!=scanned or scanned>SCAN_LIMIT:
        return False, "The bounded source verification could not cover the whole window."
    if native!=physical or differences or native>scanned or physical>scanned:
        return False, "The source filter and original-record population disagree."
    if not native:
        return False, "No original records verified these field roles in the requested population."
    if "equality_disagreements" in row and str(row["equality_disagreements"]) != "0":
        if any(k.startswith("number_") for k in row):
            return False, "The searchable numeric condition and the original JSON number select different observations."
        return False, "A numeric comparison and an exact identifier comparison select different observations."
    if invalid:
        return False, "A required role is missing, has conflicting copies, is nonnumeric for a numeric measure, or differs from the original record."
    return True, "Source filter and requested scalar roles agree with original records throughout this window."
