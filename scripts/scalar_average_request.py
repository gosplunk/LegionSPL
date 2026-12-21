"""Request-owned shape for one mean of readings from one named producer."""
from __future__ import annotations

from datetime import datetime
import re

_WORD = r"[a-z][a-z0-9_-]*"
_PHRASE = rf"{_WORD}(?:\s+{_WORD}){{0,4}}"
# This shape consumes the whole utterance. Grouped, filtered, joined or transformed
# requests stay with the existing analytical framework. The time parser owns bounds.
_WINDOW = (r"(?:in|over|during|for|within)\s+(?:the\s+)?(?:last|past|previous)\s+"
           r"(?:(?:[1-9]\d*|one|two|three|four|five|six|seven|eight|nine|ten|an?)\s+)?"
           r"(?:minutes?|hours?|days?|weeks?)")
def separate_reading_window(reply):
    """Split a complete trailing average-window clause without dropping qualifiers."""
    match = re.search(rf"\b{_WINDOW}\s*[.!?]?$", reply, re.I)
    if match:
        return reply[:match.start()].rstrip(" ,"), match.group().rstrip(" .!?")
    return reply, ""


_SELECT = re.compile(
    rf"(?:(?:please\s+)?(?:what\s+(?:was|is)|calculate|compute|show(?:\s+me)?|give\s+me)\s+)?"
    rf"(?:the\s+)?(?:average|mean)\s+(?:of\s+)?(?:the\s+)?(?P<measure>{_PHRASE})\s+"
    rf"(?:(?:reported|measured|recorded|collected)\s+by|from)\s+"
    rf"(?:(?:my|our|the)\s+)?(?P<source>{_PHRASE})",
    re.I,
)
_RESERVED = set(("by per for each group grouped and or where with without except excluding including "
                 "only above below over under after before during since from between last past previous "
                 "not every daily hourly weekly per overall when than as on in of at then instead total "
                 "average count sum median maximum minimum").split())


_ACTION = r"(?:report(?:s|ed)?|record(?:s|ed)?|measure(?:s|d)?|collect(?:s|ed)?|read(?:s)?)"
_SOURCE_SPAN = re.compile(
    rf"(?:\b(?:from|for)\s+(?:(?:my|our|the)\s+)?|\b(?:my|our)\s+)"
    rf"(?P<source>{_WORD}(?:\s+{_WORD}){{0,4}}?)(?=\s*(?:,|$)|\s+(?:{_ACTION}|what|which)\b)", re.I,
)
_SURFACE = set("what was were is are the did do does please tell show give me calculate compute".split())


def _measure_and_source(text):
    """Recover named-source and measure spans when an analyst moves the average or producer clause.

    A remaining content word is part of the measurement. The physical name or local
    glossary must later support that entire phrase. No token can create a field filter.
    """
    op = re.compile(r"\b(?:on\s+average|(?:the\s+)?(?:mean|average)(?:\s+of)?)\b", re.I)
    if len(op.findall(text)) != 1:
        return None
    rest = op.sub(" ", text)
    spans = list(_SOURCE_SPAN.finditer(rest))
    if len(spans) != 1:
        return None
    span = spans[0]
    remainder = rest[:span.start()] + " " + rest[span.end():]
    if not re.fullmatch(r"[a-zA-Z0-9_\s,-]+", remainder):
        return None
    words = [w.lower() for w in re.split(r"[\s,]+", remainder.strip(" ,")) if w]
    if not all(re.fullmatch(_WORD, word) for word in words):
        return None
    # A comparison, transfer, scope change or true BY cannot disappear as boilerplate.
    measure = [w for w in words if w not in _SURFACE and not re.fullmatch(_ACTION, w)]
    if not measure or len(measure) > 5:
        return None
    return " ".join(measure), span["source"].lower()


_COMPACT = re.compile(
    rf"(?:(?:what (?:was|is)|show(?: me)?|give me|calculate) )?"
    rf"(?:(?:my|our|the) )?(?:mean|average) (?P<source>{_WORD}) (?P<measure>{_PHRASE})", re.I)
_QUOTED_CLASS = r'"[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,63}"'
_SIMPLE_CLASS = r"[a-z][a-z0-9_-]*(?:\s+[a-z][a-z0-9_-]*){0,2}"
_POPULATION = re.compile(
    rf"(?:[.,]?\s+(?:using|across|for|just|only)(?:\s+(?:just|only))?\s+(?:the\s+)?"
    rf"(?P<name>{_QUOTED_CLASS}|{_SIMPLE_CLASS})\s+(?:readings|reports|records)(?:,?\s+including\s+(?P<includes>{_QUOTED_CLASS}|{_SIMPLE_CLASS}))?|"
    rf"[.,]?\s+comparing\s+(?P<a>{_QUOTED_CLASS}|[a-z][\w-]*)\s+and\s+"
    rf"(?P<b>{_QUOTED_CLASS}|[a-z][\w-]*)\s+(?:readings|reports|records))$", re.I)


# Consume time-series output clauses before parsing the producer and measure.
# Unknown predicates and breakdowns stay in the text and fail the whole-shape match.
_HOUR_CLAUSE = (r"(?:(?:for\s+)?(?:each|every|per)\s+hour|by\s+(?:the\s+)?hour"
         r"|in\s+(?:(?:one|1)[ -]hour|hourly)\s+(?:buckets?|bins?|intervals?))")
_HOUR = rf"(?:hourly|{_HOUR_CLAUSE})"
_DELTA = r"(?:how much (?:it|the (?:mean|average)) changed|(?:the )?(?:signed )?(?:change|difference))"
_COUNT = (r"(?:how many (?:readings|observations|records) (?:went into|contributed to) "
          r"(?:each|the) (?:average|mean)|(?:the )?(?:number|count) of (?:contributing )?(?:readings|observations))")
_OUTPUT = re.compile(rf"(?:[.,?!]\s*|\s+and\s+|\s+)(?:(?:show(?: me)?|include|report|give me)\s+)?"
                     rf"(?:(?:the )?(?:average|mean) (?P<hour>{_HOUR})|(?P<both>(?:both|(?:the )?two) (?:averages|means))"
                     rf"|(?P<count>{_COUNT})|(?P<delta>{_DELTA})(?: in (?P<unit>[a-z]+(?: [a-z]+)?))?)$", re.I)
_CLASS = re.compile(rf"(?:[.,?!]\s*|\s+)(?:use|using|across|for)\s+(?:the\s+)?"
                    rf"(?P<name>{_QUOTED_CLASS}|{_SIMPLE_CLASS})\s+(?:readings|observations|records)$", re.I)


def _reading_source(phrase):
    """Partition '<producer> <class> readings' at an installed producer name.

    This only nominates the source and class. The normal native source, field
    and class census must verify both before the writer may use them.
    """
    from domain_investigation import load_domain_settings

    words = phrase.split()
    if not words or words[-1] not in {"readings", "reports", "observations", "records"}:
        return phrase, ""
    names = {tuple(name.casefold().split()) for row in load_domain_settings()
             if row.get("enabled") and not row.get("context") and not row.get("outcomes")
             for name in [row["index"], row["sourcetype"], *row.get("source_aliases", [])]}
    tokens = tuple(words[:-1])
    widths = [len(name) for name in names if name and tokens[:len(name)] == name]
    if not widths:
        return phrase, ""
    width = max(widths)
    return " ".join(tokens[:width]), " ".join(tokens[width:])


def _time_series_shape(rest, window):
    if not window.supported or not window.explicit:
        return {}
    population = None
    output_unit = ""
    hourly = delta = both = False
    while True:
        if match := _OUTPUT.search(rest):
            hourly |= bool(match["hour"])
            delta |= bool(match["delta"])
            both |= bool(match["both"])
            if match["unit"]:
                unit = match["unit"]
                if (output_unit and output_unit != unit or
                        set(unit.casefold().split()).intersection({"percent", "percentage", "relative"})):
                    return {}
                output_unit = unit
        elif match := _CLASS.search(rest):
            if population:
                return {}
            population = match["name"] if match["name"].startswith('"') else match["name"].lower()
        else:
            break
        rest = rest[:match.start()].strip(" ,.!?")
    # A grouping clause can precede the producer. Match an adjective only
    # when it qualifies the mean, so a producer name keeps its own words.
    hour = re.search(rf"\b{_HOUR_CLAUSE}\b|\bhourly(?=\s+(?:average|mean)\b|$)", rest, re.I)
    if hour:
        hourly = True
        rest = " ".join((rest[:hour.start()] + " " + rest[hour.end():]).split())
    windows = getattr(window, "windows", ())
    if not windows and (not hourly or delta or both):
        return {}
    if hourly and any((datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds() > 3600
                      for a, b in windows):
        # Comparing long periods by hour needs more outputs than one mean per period.
        return {}
    # The leading question form identifies the measured quantity and source.
    rest = re.sub(r"^(?:how did|compare)\s+", "", rest, flags=re.I)
    rest = re.sub(r"\s+(?:compare|change)$", "", rest, flags=re.I)
    shape = _base_average_shape(rest)
    if not shape or shape.get("population") not in (None, "unspecified"):
        return {}
    producer, inline_class = _reading_source(shape["source"])
    if inline_class and population:
        return {}
    return {**shape, "source":producer, "population":inline_class or population or "unspecified",
            **({"output_unit":output_unit} if output_unit else {}),
            "temporal":"comparison" if windows else "hourly", "timezone":window.timezone_name,
            **({"windows":[{"earliest":a, "latest":b} for a, b in windows]} if windows else {})}


def average_shape(question):
    text = " ".join(str(question or "").strip().split()).strip(" .?!")
    if not re.search(r"\b(?:average|mean)\b", text, re.I):
        return {}

    from question_intelligence import infer_time_window_details, remove_outer_time_phrases
    window = infer_time_window_details(text)
    if not window.supported:
        return {}
    rest = remove_outer_time_phrases(text, window).strip(" ,.?!")
    rest = re.sub(r"\s+([.,?!])", r"\1", rest)
    temporal = _time_series_shape(rest, window)
    if temporal or window.windows:
        return temporal
    return _base_average_shape(rest)


def _base_average_shape(text):
    def qualifier(value):
        match = _POPULATION.search(value)
        if not match:
            return value, ""
        def normalize(term):
            return term if term.startswith('"') else term.lower()
        name = normalize(match["name"]) if match["name"] else normalize(match["a"]) + "|" + normalize(match["b"])
        if match["includes"]:
            if name != "all":
                return value, ""
            name += ":" + normalize(match["includes"])
        return value[:match.start()].rstrip(" .,"), name

    text, population = qualifier(text)
    match = _SELECT.fullmatch(text)
    if not match and (compact := _COMPACT.fullmatch(text)):
        measure, source = compact["measure"].lower(), compact["source"].lower()
        if not _RESERVED.intersection((source + " " + measure).split()):
            return {"source": source, "measure": measure, "alias": "average",
                    "population": population or "unspecified"}
    captured = ([value.lower() for value in match.group("measure", "source")]
                if match else _measure_and_source(text))
    if not captured:
        return {}
    measure, source = captured
    if _RESERVED.intersection((source + " " + measure).split()):
        return {}
    return {"source": source, "measure": measure, "alias": "average", **({"population": population} if population else {})}


def average_requirement(contract):
    """Only intake can supply the exact source and the corresponding scalar measure."""
    if not contract:
        return {}
    raw = contract.to_dict() if hasattr(contract, "to_dict") else contract
    sources = [r.get("value") for r in raw.get("required_literals", []) if r.get("kind") == "scalar_average_source"]
    measures = raw.get("measures") or []
    time = raw.get("time") or {}
    temporal = next((r["value"] for r in raw.get("required_literals", []) if r.get("kind") == "average_time_grouping"), "")
    metadata = {}
    if temporal:
        if temporal not in {"comparison", "hourly"} or time.get("supported") is not True:
            return {}
        if (list(raw.get("dimensions") or []) != ["bucket"] or len(measures) != 2
                or measures[1].get("function") != "count" or measures[1].get("name") != "readings"
                or measures[1].get("field") != measures[0].get("field")):
            return {}
        if temporal == "comparison" and len(time.get("windows") or []) != 2:
            return {}
        if temporal == "hourly" and (time.get("windows") or time.get("time_bin") != "1h"):
            return {}
        metadata = {"temporal":temporal, "timezone":time["timezone"]}
        output_units = [r.get("value") for r in raw.get("required_literals", []) if r.get("kind") == "average_output_unit"]
        if len(output_units) > 1:
            return {}
        if output_units:
            metadata["output_unit"] = output_units[0]
        if temporal == "comparison":
            metadata["windows"] = list(time["windows"])
    if (len(sources) != 1 or not sources[0] or not temporal and (len(measures) != 1 or raw.get("dimensions"))
            or raw.get("ranking") or raw.get("thresholds") or not temporal and time.get("time_bin")):
        return {}
    item = measures[0]
    if item.get("function") != "avg" or item.get("name") != "average" or not item.get("field"):
        return {}
    pop = [entry.get("value") for entry in raw.get("required_literals", [])
           if entry.get("kind") == "scalar_average_population"]
    units = [entry["value"] for entry in raw.get("required_literals", []) if entry.get("kind") == "scalar_average_unit"]
    if len(pop) > 1 or len(units) > 1:
        return {}
    return {"source": sources[0], "measure": item["field"].replace("_", " "), "alias": item["name"], **metadata,
            **({"population": pop[0]} if pop else {}), **({"unit": units[0]} if units else {})}

def average_value(rows):
    """Only one finite native operand can complete a scalar answer, including zero."""
    from decimal import Decimal, InvalidOperation

    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict) or set(rows[0]) != {"average"}:
        return None
    try:
        value = Decimal(str(rows[0]["average"]))
    except InvalidOperation:
        return None
    return value if value.is_finite() else None

def confirmed_average_rows(rows, proof):
    """Every requested reading class must have exactly one finite native answer."""
    request = (proof or {}).get("request") or {}
    if request.get("temporal"):
        from average_time_results import temporal_rows
        return temporal_rows(rows, proof) is not None
    if (proof or {}).get("status") == "verified_empty":
        # Splunk stats count returns one row even for an empty event population.
        # A nonzero count on the final dispatch invalidates the earlier empty census.
        return (isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)
                and set(rows[0]) == {"readings"} and str(rows[0]["readings"]) == "0")
    if not request.get("population") and not (proof or {}).get("family"):
        return average_value(rows) is not None
    population = proof.get("population") or {}
    selected = population.get("selected", [])
    comparison = population.get("comparison") is True
    columns = {"average", "readings"} | ({"population"} if comparison else set())
    if not isinstance(rows, list) or len(rows) != (len(selected) if comparison else 1) or not rows:
        return False
    for row in rows:
        if (not isinstance(row, dict) or set(row) != columns
                or average_value([{"average":row["average"]}]) is None
                or not re.fullmatch(r"[1-9][0-9]*", str(row["readings"]))):
            return False
    return not comparison or all(isinstance(row["population"], str) for row in rows) and sorted(row["population"] for row in rows) == sorted(selected)
