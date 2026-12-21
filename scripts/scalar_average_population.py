"""Verify a producer's record classes before selecting observations for a mean."""
from __future__ import annotations

import json
import re


class PopulationError(ValueError):
    """The record population could not be grounded."""


def words(value):
    split = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value)
    return [word.removesuffix("s") if len(word) > 3 and not word.endswith("ss") else word
            for word in re.findall(r"[a-z0-9]+", split.lower())]


_CLASS_ROLES = {(kind, suffix) for kind in ("record", "event", "reading", "report", "observation")
                for suffix in ("type", "kind", "class")}


def compact_class_regex():
    return "^(" + "|".join(sorted(a + b for a, b in _CLASS_ROLES)) + ")$"


def approved_dimensions(pair, *, settings=None):
    from domain_investigation import load_domain_settings

    approved = set()
    for row in load_domain_settings() if settings is None else settings:
        if (not row.get("enabled") or row.get("context") or row.get("outcomes")
                or any(row.get(key) != value for key, value in pair.items())):
            continue
        for field, note in row.get("field_notes", {}).items():
            if any(tuple(words(alias)) in _CLASS_ROLES for alias in note.get("aliases", [])):
                approved.add(field)
    return approved


def dimension(fields, pair, *, settings=None):
    from domain_investigation import FIELD
    named = {field for field in fields if tuple(words(field)) in _CLASS_ROLES}
    approved = set(fields) & (approved_dimensions(pair) if settings is None else approved_dimensions(pair, settings=settings))
    possible = approved or named
    if len(possible) > 1:
        raise PopulationError("Several fields may identify the record type. The source owner can define which one to use.")
    result = next(iter(possible), "")
    if result and (not FIELD.fullmatch(result) or result.startswith("_")):
        raise PopulationError("The record type field cannot be verified.")
    return result


def terms(field):
    operand = "'" + field + "'"
    return f"mvindex({operand},0)", f"mvcount(mvdedup({operand}))=1"


def census(field, present):
    if not field:
        return ""
    value, single = terms(field)
    valid = f"({present} AND {single})"
    return (f" count(eval({valid})) AS classified"
            f" dc(eval(if({valid},{value},null()))) AS class_count"
            f" values(eval(if({valid},{value},null()))) AS class_names")


def match_choice(term, choices):
    if term.startswith('"'):
        literal = json.loads(term)
        if literal in choices:
            return literal
        raise PopulationError("The chosen record type is absent from this window.")
    exact = [c for c in choices if c.casefold() == term.casefold()]
    if len(exact) == 1:
        return exact[0]
    irrelevant = {"whole", "level", "individual", "reading", "report", "record"}
    sought = [word for word in words(term) if word not in irrelevant]
    matched = [c for c in choices if sought and [w for w in words(c) if w not in irrelevant] == sought]
    if len(matched) != 1:
        raise PopulationError("The requested reading type does not identify one of the verified choices.")
    return matched[0]


def observe(field, row, counts, selection, *, analyst_question="", measure="", clarify_mixed=False):
    if not field:
        if selection in ("all", "unspecified"):
            return {}
        raise PopulationError("Splunk could not identify a record type field for this selection.")
    names = row.get("class_names", [])
    if isinstance(names, str):
        names = [names]
    if (int(row.get("classified", -1)) != counts["present"] or not isinstance(names, list)
            or not 1 <= len(names) == int(row.get("class_count", -1)) <= 8
            or len(names) != len(set(names)) or any(not isinstance(c, str) or
                not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}", c) for c in names)):
        raise PopulationError("Splunk could not confirm a small complete set of record types for the populated readings.")
    population = select(sorted(names), selection, analyst_question=analyst_question, measure=measure)
    # The same source-local numeric operand has already been verified across
    # every populated event. An unqualified mean includes every record class.
    if selection == "unspecified" and not clarify_mixed and not population["selected"]:
        population["selected"] = list(population["choices"])
    return {"field": field, **population}


def select(choices, selection, *, analyst_question="", measure=""):
    """Resolve the requested populations against a bounded, verified set."""
    if not 1 <= len(choices) <= 8:
        raise PopulationError("The reading classes exceed the number of choices this investigation can verify.")
    if analyst_question and measure:
        # Compare an affirmative, measure-qualified analyst phrase to the
        # complete native class census. A mention elsewhere in the objective
        # (for example in a tester name) does not select a class.
        from scalar_average_request import separate_reading_window
        objective, _ = separate_reading_window(analyst_question)
        tokens = words(objective)
        named = []
        for choice in choices:
            phrase = [*words(measure), "for", *words(choice)]
            if tokens[-len(phrase):] == phrase:
                named.append(choice)
        if len(named) == 1:
            return {"choices":choices, "selected":named, "comparison":False,
                    "selection_basis":"analyst_named_verified_class"}
    selected = []
    if selection.startswith("all:"):
        # "All, including X" requires native evidence for the named class too.
        match_choice(selection[4:], choices)
        selected = list(choices)
    elif selection == "all" or (selection == "unspecified" and len(choices) == 1):
        selected = list(choices)
    elif selection != "unspecified":
        selected = [match_choice(term, choices) for term in selection.split("|")]
        if len(selected) > 2 or len(set(selected)) != len(selected):
            raise PopulationError("A comparison needs two distinct, verified record types.")
    return {"choices":choices, "selected":selected, "comparison":"|" in selection}


def clarification():
    return "Which readings should I average?"


def selection_prefix(population, field, max_events):
    # Recheck the entire bound and class labels before filtering. A new or
    # unclassified populated record must not become an implicit exclusion.
    value, single = terms(population["field"])
    choices = ",".join(json.dumps(c) for c in population["choices"])
    selected = ",".join(json.dumps(c) for c in population["selected"])
    total_guard = f"lg_avg_total<={max_events} AND " if max_events is not None else ""
    return (f" | eval lg_avg_class={value}, lg_avg_valid_class=if(isnull('{field}')"
            f" OR ({single} AND in({value},{choices})),1,0)"
            " | eventstats count AS lg_avg_total min(lg_avg_valid_class) AS lg_avg_all_classified"
            f" | where {total_guard}lg_avg_all_classified=1 AND in(lg_avg_class,{selected})")
