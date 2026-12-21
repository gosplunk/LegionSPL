"""Resolve a named mapping whose population was absent from the analyst's inventory window."""
from __future__ import annotations

import hashlib
import re

import scalar_average_binding as avg
from domain_investigation import DATASET
from source_selection import digest

_ACCESS = "mapped_source_visibility"
_ACTIVITY = "mapped_source_window_activity"
_MAX_PAIRS = 8
_HISTORY_SECONDS = 7 * 86400


def _settings():
    from domain_investigation import load_domain_settings
    return [row for row in load_domain_settings() if row.get("enabled") and all(DATASET.fullmatch(row[k]) for k in ("index", "sourcetype"))]


def mentioned_pairs(question):
    """Limit optional discovery before the planner has bound the requested producer."""
    from model_first_intent import mentioned
    if not re.search(r"\b(?:average|mean)\b", question, re.I):
        return set()
    return {(r["index"], r["sourcetype"]) for r in _settings()
            if any(mentioned(name, question) for name in (r["index"], r["sourcetype"], *r.get("source_aliases", [])))}


def configured_pairs(request):
    """Mapping candidates only. A saved name is never proof that this user can search it."""
    words = avg._tokens((request or {}).get("source", ""))
    if not words:
        return set()
    pairs = set()
    for row in _settings():
        pair = row["index"], row["sourcetype"]
        names = [row["index"], row["sourcetype"], *row.get("source_aliases", [])]
        if any(avg._tokens(name) == words for name in names):
            pairs.add(pair)
        elif avg._matches_source(row, request["source"]):
            terminal = avg._tokens(row["sourcetype"].split(":")[-1])
            if set(terminal).issubset(set(words) | avg._SOURCE_SUFFIXES) and set(words).intersection(avg._tokens(row["sourcetype"])):
                pairs.add(pair)
    return pairs


def _members(pairs):
    return [dict(index=index, sourcetype=st) for index, st in sorted(pairs)]


def _queries(pairs, window):
    from scalar_average_family import _source_search

    # Search through the same connector as the answer, including any event-level role filter.
    # Cap the read as well as the time span. Missing a member here means unresolved access.
    scope = _source_search(sorted(pairs))
    history = (str(max(0, int(window[1]) - _HISTORY_SECONDS)), window[1])
    access = (scope + ' | head 2048 | eval visible_pair=index . "/" . sourcetype'
              ' | stats values(visible_pair) AS visible_pairs')
    return (avg._args(access, history), avg._args(scope + ' | head 1 | stats count AS present', window),
            avg._args(scope + ' | stats count AS readings', window))


def _policy_allows(state, pairs):
    from investigation_discovery import permitted_candidates
    members = [{"dataset": pair} for pair in _members(pairs)]
    permitted = permitted_candidates(state["question"], {"discovery": {"candidates": members}},
                                     profile=state.get("source_environment") or {}, candidate_limit=None)
    return {tuple(item["dataset"][key] for key in ("index", "sourcetype"))
            for item in permitted["candidates"]} == pairs


def _visible(row, pairs):
    values = row.get("visible_pairs")
    if isinstance(values, str):
        values = [values]
    return isinstance(values, list) and sorted(values) == sorted(i + "/" + st for i, st in pairs)


def _unverified(request):
    return avg.Unbound(f"Legion could not verify current search access to the mapped source for {request['source']}. "
                       "Its activity in the requested window is unknown.")


def verify_quiet(state, proof, budget, runner, pairs, window):
    from semantic_candidate_select import reserve_query

    request = proof["request"]
    proof.update(source_basis="configured_mapping", earliest=window[0], latest=window[1])
    if len(pairs) > _MAX_PAIRS or not _policy_allows(state, pairs) or budget.get("remaining", 0) < 3:
        proof["reason"] = str(_unverified(request))
        return proof, budget
    access, activity, answer = _queries(pairs, window)
    witnesses = []
    reason = _unverified(request)
    try:
        for purpose, args in ((_ACCESS, access), (_ACTIVITY, activity)):
            reserved, budget = reserve_query(budget, purpose=purpose)
            if not reserved:
                raise reason
            step = avg._call(args, purpose, state, runner)
            if not avg._check_receipt(step, args, purpose):
                raise reason
            if purpose == _ACCESS and not _visible(step["row"], pairs):
                raise reason
            if purpose == _ACCESS:
                reason = avg.Unbound(f"Legion could not establish zero activity for {request['source']} "
                                     "in the requested window.")
            elif avg._count(step["row"].get("present")) != 0:
                raise reason
            witnesses.append(step)
    except (ValueError, KeyError, TypeError, RuntimeError, OSError) as exc:
        from scripts.investigation_context import InvestigationCancelled
        from scripts.runtime_config import InvestigationTimeout
        if isinstance(exc, (InvestigationCancelled, InvestigationTimeout)):
            raise
        proof["reason"] = str(reason)
        return proof, budget
    proof.update(status="verified_empty", mapped_sources=_members(pairs), witness=witnesses,
                 request_question=state["question"], counts={"events": 0, "readings": 0},
                 receipts=[{k: v for k, v in step.items() if k in
                           {"purpose", "query_sha256", "row_sha256", "operation_id"}} for step in witnesses],
                 answer_query_sha256=hashlib.sha256(answer["query"].encode()).hexdigest())
    if state.get("model_first_intent"):
        proof["model_first_intent"] = state["model_first_intent"]
    proof["projection_sha256"] = digest(proof)
    return proof, budget


def validated_empty(request, proof, window, profile):
    from model_first_intent import scalar_matches

    pairs = configured_pairs(request)
    state = {"question": proof["request_question"], "source_environment": profile}
    if (not pairs or len(pairs) > _MAX_PAIRS or not _policy_allows(state, pairs)
            or not scalar_matches(state["question"], request, proof)
            or _members(pairs) != proof["mapped_sources"] or window != (proof["earliest"], proof["latest"])
            or proof["counts"] != {"events": 0, "readings": 0}):
        return None
    access, activity, answer = _queries(pairs, window)
    history, requested = proof["witness"]
    if (avg._check_receipt(history, access, _ACCESS) and _visible(history["row"], pairs)
            and avg._check_receipt(requested, activity, _ACTIVITY) and avg._count(requested["row"].get("present")) == 0
            and proof["answer_query_sha256"] == hashlib.sha256(answer["query"].encode()).hexdigest()):
        return answer
    return None
