"""Resolve measurement follow-ups against an opaque, session-owned native proof.

The browser passes a reference only. Scope, possible populations and absolute time
come from the previous projected response; the next investigation re-verifies them.
"""
from collections import OrderedDict
from dataclasses import dataclass, replace
import hashlib
import json
import re
import secrets
import threading
import time

from scalar_average_population import match_choice, words
from scalar_average_request import confirmed_average_rows


@dataclass(frozen=True)
class PopulationTurn:
    source: str
    measure: str
    index: str
    sourcetype: str
    field: str
    dimension: str
    choices: tuple[str, ...]
    selected: tuple[str, ...]
    earliest: str
    latest: str
    pending: bool
    family_binding_sha256: str = ""
    chosen_unit: str = ""
    temporal_objective: str = ""


def _text(value, pattern):
    return value if isinstance(value, str) and re.fullmatch(pattern, value) else ""


def _population_turn(response):
    view = response.get("result") or {}
    proof = view.get("scalar_average") or {}
    pending = (proof.get("recovery") == "choose_population" and proof.get("status") == "blocked"
               and response.get("outcome", {}).get("code") == "clarification"
               and view.get("execution_status") == "not_executed"
               and (view.get("semantic_clarification") or {}).get("required") is True)
    receipt = view.get("execution_reproduction") or {}
    args = view.get("executed_query_args") or {}
    complete = (proof.get("status") == "verified" and response.get("outcome", {}).get("success") is True
                and view.get("execution_status") == "complete" and view.get("results_complete") is True
                and view.get("requested_answer_complete") is True
                and receipt.get("status") == "available"
                and proof.get("answer_query_sha256") and proof["answer_query_sha256"] == receipt.get("query_sha256")
                and (args.get("earliest_time"), args.get("latest_time")) == (proof.get("earliest"), proof.get("latest"))
                and confirmed_average_rows(view.get("spl_results_preview"), proof))
    if not (pending or complete):
        return None
    population = proof.get("population") or {}
    choices = population.get("choices")
    selected = population.get("selected") or []
    if not isinstance(choices, list) or not 2 <= len(choices) <= 8 or not isinstance(selected, list):
        return None
    if (any(not _text(v, r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}") for v in choices)
            or len(set(choices)) != len(choices) or any(v not in choices for v in selected)):
        return None
    domain = proof.get("dataset") or {}
    request = proof.get("request") or {}
    source = _text(request.get("source"), r"[A-Za-z][A-Za-z0-9 _-]{0,95}")
    measure = _text(request.get("measure"), r"[A-Za-z][A-Za-z0-9 _-]{0,95}")
    field = _text(proof.get("field"), r"[A-Za-z][\w.:-]{0,127}")
    dim = _text(population.get("field"), r"[A-Za-z][\w.:-]{0,127}")
    index = _text(domain.get("index"), r"[\w.:-]{1,128}")
    sourcetype = _text(domain.get("sourcetype"), r"[\w.:-]{1,128}")
    earliest = _text(proof.get("earliest"), r"\d{1,12}")
    latest = _text(proof.get("latest"), r"\d{1,12}")
    family = proof.get("family") or {}
    binding = _text(family.get("binding_sha256"), r"[a-f0-9]{64}")
    if not all((source, measure, earliest, latest)) or int(earliest) >= int(latest):
        return None
    if family:
        if not binding or not family.get("members"):
            return None
    elif not all((field, dim, index, sourcetype)):
        return None
    objective = ""
    if request.get("temporal"):
        # Reuse the analyst's complete output request; a scalar restatement
        # discards the grouping, second window and change direction.
        from datetime import datetime, timezone
        from question_intelligence import freeze_civil_date
        objective = proof.get("request_question") or response.get("effective_question") or response.get("question")
        if not objective or not request.get("timezone"):
            return None
        objective = freeze_civil_date(objective, datetime.fromtimestamp(int(earliest), timezone.utc).isoformat(),
                                      request["timezone"])
    return PopulationTurn(source, measure, index, sourcetype, field, dim, tuple(choices),
                          tuple(selected) if complete else (), earliest, latest, pending, binding,
                          family.get("selected_unit", ""), objective)


@dataclass
class ChatTurn:
    """A server-owned question and the context needed to continue it once."""
    owner: bytes
    expires: float
    root: str
    original_question: str
    effective_question: str
    request_id: str
    investigation_id: str
    history: tuple
    spec: dict
    population: PopulationTurn | None
    claimed: bool = False


class TurnStore:
    """Short-lived, session-owned return references; requesting a search consumes the question."""
    def __init__(self, capacity=512, ttl=3600):
        self.turns = OrderedDict()
        self.lock = threading.Lock()
        self.capacity = capacity
        self.ttl = ttl

    def _owned(self, session, key):
        if not session or not _text(key, r"[A-Za-z0-9_-]{32}"):
            return None
        turn = self.turns.get(key)
        if turn and time.monotonic() < turn.expires and secrets.compare_digest(
                turn.owner, hashlib.sha256(session.encode()).digest()):
            return turn
        return None

    def current(self, session, key):
        with self.lock:
            turn = self._owned(session, key)
            return turn if turn and not turn.claimed else None

    def claim(self, session, key):
        with self.lock:
            turn = self._owned(session, key)
            if turn and not turn.claimed and turn.spec:
                turn.claimed = True
                return turn
        return None

    def forget(self, session, key):
        with self.lock:
            turn = self._owned(session, key)
            if turn:
                for ref in [ref for ref, entry in self.turns.items() if entry.root == turn.root]:
                    del self.turns[ref]

    def remember(self, session, response, *, parent_key=None, retry=None, changed_window=None, binding_state=None, history=(), original_question=None):
        if not session:
            return ""
        population = retry.population if retry else _population_turn(response)
        spec = {}
        if retry:
            if changed_window and population:
                population = replace(population, earliest=changed_window["earliest_time"],
                                     latest=changed_window["latest_time"])
            spec = {**retry.spec, "prompt": response["summary"]}
            if changed_window and not population:
                spec.update({key: changed_window[key] for key in
                             ("request_time_bounds", "execution_time", "effective_objective")})
        elif population and population.pending:
            spec = {"prompt": (response.get("semantic_clarification") or {}).get("prompt")
                              or "Which readings should I average?",
                    "choices": clarification_choices(population), "label": "Readings"}
        elif response.get("outcome", {}).get("code") == "clarification":
            from clarification_composer import clarification_spec
            spec = clarification_spec(response) or {}
            if spec and binding_state:
                spec.update(verified_bindings=binding_state["verified_bindings"],
                            binding_conflict=binding_state["binding_conflict"])
        if not spec and not population:
            return ""

        key = secrets.token_urlsafe(24)
        with self.lock:
            # Clear chat may be processed while the graph is executing.
            # Never issue a successor to a reference that has been retired.
            parent = self._owned(session, parent_key)
            if parent_key and not parent:
                return ""
            original = original_question or response.get("question", "")
            effective = retry.effective_question if retry else response.get("effective_question") or original
            if spec:
                spec = {**spec, "original_question": original}
            record = ChatTurn(hashlib.sha256(session.encode()).digest(), time.monotonic() + self.ttl,
                              parent.root if parent else key, original, effective, response.get("request_id", ""),
                              (response.get("result") or {}).get("investigation_id", ""), tuple(history), spec, population)
            while len(self.turns) >= self.capacity:
                self.turns.popitem(last=False)
            self.turns[key] = record
        return key

    def lookup(self, session, key):
        turn = self.current(session, key)
        return turn.population if turn else None


def clarification_choices(turn):
    """Choice IDs address the exact server-owned values, even if display names overlap."""
    if turn is None or not turn.pending:
        return []
    paired_labels = {"meter_reading": "Whole-meter readings", "channel_reading": "Individual channel readings"}
    familiar = paired_labels if paired_labels.keys() <= set(turn.choices) else {}
    labels = []
    for value in turn.choices:
        wording = value.replace("_", " ")
        labels.append(familiar.get(value, wording[:1].upper() + wording[1:]))
    all_label = "All readings together"
    folded = [label.casefold() for label in labels]
    options = []
    for i, label in enumerate(labels):
        if folded.count(folded[i]) > 1 or folded[i] == all_label.casefold():
            label = f"{label} ({turn.choices[i]})"
        options.append({"id": f"choice_{i}", "label": label})
    return [*options, {"id": "all", "label": all_label}]


def resolve_choice(choice_id, turn):
    if turn is None or not turn.pending:
        return {"prompt": "These reading choices are no longer available. Ask the original question again to see the current choices."}
    if choice_id == "all":
        return _continuation(turn, list(turn.choices), compare=False)
    for i, value in enumerate(turn.choices):
        if choice_id == f"choice_{i}":
            return _continuation(turn, [value], compare=False)
    return {"prompt": "Which readings should I average? Choose one of the available options or reply in your own words."}


TURNS = TurnStore()
# Require a complete short selection. Qualifications such as "excluding zeros" or
# a new time interval never disappear when lowering a reply into a new investigation.
_TIME = r"(?:(?:over|during|for|in)\s+)?(?:that same|the same|that) (?:hour|period|window|time(?: range)?)"
_COUNT = (r"(?:what(?: was|'s| is) the (?:average|mean)(?:(?:,? and| with) )?)?"
          r"(?:how many (?:readings|reports|records|events)(?: went into it| were there| contributed)?|the count)")
_COMPARE = re.compile(r"(?:how (?:does|did) (?:that|it|this) compare (?:with|to)|compare (?:that|it|this) (?:with|to))\s+", re.I)
_MISSING = ("Which source, measurement and time window should I use? "
            "I need those details to compare readings in a new chat.")


def _pick(phrase, choices):
    normalized = tuple(words(phrase))
    if normalized in (("both",), ("all",), ("all", "reading"), ("all", "report"), ("all", "record"),
                      ("both", "type"), ("all", "of", "them"), ("all", "reading", "together"),
                      ("both", "together"), ("all", "together")):
        return list(choices) if normalized[0] != "both" or len(choices) == 2 else []
    try:
        return [match_choice(phrase, choices)]
    except ValueError:
        return []


def resolve_pending_population(question, turn):
    """A typed reply can change the interval while retaining the measured field and source."""
    from scalar_average_request import separate_reading_window
    from question_intelligence import infer_time_window_details

    selection, window = separate_reading_window(question)
    if window and turn.temporal_objective:
        return {"prompt": "Which readings should I use for the requested time buckets? To change the intervals, include the new bounds in a fresh question."}
    if window:
        from investigation_checkpoint import pin_time_arguments
        inferred = infer_time_window_details(window)
        if inferred.explicit and inferred.supported:
            bounds = pin_time_arguments({"earliest_time": inferred.earliest, "latest_time": inferred.latest},
                                        execution_anchor=int(time.time()), execution_time={})
            if all(_text(value, r"\d{1,12}") for value in bounds.values()):
                revised = replace(turn, earliest=bounds["earliest_time"], latest=bounds["latest_time"])
                answer = resolve(selection, revised) if selection else None
                if answer and answer.get("effective_question"):
                    return answer
                return {"prompt": f"Which readings should I average {window}?", "changed_window": bounds}
    if infer_time_window_details(question).explicit:
        return {"prompt": "Which readings and time window should I use? Choose a reading group to keep the original window, "
                          "or type a group followed by a range such as “for the last two hours”."}
    return resolve(question, turn)


def resolve(question, turn):
    """Return None for a new question, a clarification, or an authorized next turn."""
    text = " ".join(question.strip().casefold().replace("’", "'").split()).strip(" .?!")
    compare = _COMPARE.match(text)
    same_time = re.search(r"\b" + _TIME + r"\b", text)
    selection = re.match(r"(?:just|only|use|show me)\s+(?:the\s+)?", text)
    if not (compare or selection or same_time or (turn and len(text.split()) <= 6)):
        return None
    phrase = text[compare.end():] if compare else text[selection.end():] if selection else text
    phrase = re.sub(r"[.?!,]\s*" + _COUNT + r"$", "", phrase)
    phrase = re.sub(r"(?:[, ]+)" + _TIME + r"$", "", phrase).strip(" .?!,")
    phrase = re.sub(r"^the\s+", "", phrase)
    if not turn:
        # Outside a conversation, ordinary "show me ..." requests remain independent.
        if compare or (same_time and re.search(r"\b(readings?|reports?|records?|average|mean|channels?)\b", text)):
            return {"prompt": _MISSING}
        return None
    selected = _pick(phrase, turn.choices)
    if not selected:
        if (compare or same_time or (selection and selection[0].strip() in {"just", "just the", "only", "only the"})) and not re.search(
                r"\b(last|past|yesterday|today|tomorrow|before|since|ago)\b", text):
            return {"prompt": "Which readings should I use for the previous window?"}
        return None
    if compare:
        if (len(selected) != 1 or len(turn.selected) != 1 or selected[0] == turn.selected[0]):
            return {"prompt": "Which two populations should I compare? Select one population first, "
                              "then ask to compare it with another over the same time window."}
        selected = [turn.selected[0], selected[0]]
    return _continuation(turn, selected, compare=bool(compare))


def _continuation(turn, selected, *, compare):
    if compare:
        qualifier = "comparing " + " and ".join(json.dumps(c) for c in selected) + " readings"
    else:
        qualifier = ("for all readings" if len(selected) == len(turn.choices) else
                     "for " + json.dumps(selected[0]) + " readings")
    scope = ({"family_binding_sha256": turn.family_binding_sha256} if turn.family_binding_sha256 else
             {"dataset": {"index": turn.index, "sourcetype": turn.sourcetype},
              "field": turn.field, "dimension": turn.dimension})
    context = {"scalar_population": {"source": turn.source, "measure": turn.measure, **scope,
                                     "selected": selected, "comparison": compare}}
    if turn.chosen_unit:
        context["scalar_family_unit"] = turn.chosen_unit
    if turn.temporal_objective:
        if compare:
            return {"prompt": "Which one reading population should I use for the time buckets?"}
        population = "all" if len(selected) == len(turn.choices) else json.dumps(selected[0])
        effective = f"{turn.temporal_objective.rstrip()} Use {population} readings."
    else:
        effective = f"What was the average {turn.measure} reported by my {turn.source} {qualifier}?"
    return {"effective_question": effective,
            "request_time_bounds": {"earliest_time": turn.earliest, "latest_time": turn.latest},
            "clarification_context": context}
