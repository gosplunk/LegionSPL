"""Carry an explicit analyst question through the ordinary MCP chat follow-up.

A descriptor is private to an authenticated, server-owned turn. Only the
question, label, and choices are presentation fields. A reply refines analyst
text; all source, predicate, and final-search checks run again on continuation.
"""
from datetime import datetime, timezone
import re
import time

from windows_provider_choice import (
    REASON as PROVIDER_REASON, provider_filter_reply, provider_reply, provider_scope_clarification, public_provider_names,
    asks_about_standard_logs, standard_logs_explanation, PROMPT as PROVIDER_PROMPT,
)

from investigation_clarification import (
    ClarificationRequestError, classify_clarification, parent_execution_time_context,
    saved_parent_time_bounds,
)


def _human_text(value, limit):
    return (isinstance(value, str) and 0 < len(value.strip()) <= limit
            and not re.search(r'[\x00-\x1f\x7f]|\|\s*[a-z]|\x60\x60\x60', value, re.I))


def public_choice_fields(clarification):
    """Keep complete, unambiguous alternatives supplied by the question owner."""
    options = clarification.get("choices")
    if not isinstance(options, list) or not 1 <= len(options) <= 16:
        return {}
    choices = []
    ids, labels = set(), set()
    for option in options:
        if not isinstance(option, dict):
            return {}
        key, label = option.get("id"), option.get("label")
        if (not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key)
                or not _human_text(label, 128) or key in ids or label.strip().casefold() in labels):
            return {}
        ids.add(key)
        labels.add(label.strip().casefold())
        choices.append({"id": key, "label": label.strip()})
    fields = {"choices": choices}
    if _human_text(clarification.get("label"), 48):
        fields["label"] = clarification["label"].strip()
    if PROVIDER_REASON in (clarification.get("reasons") or []):
        names = public_provider_names(clarification.get("windows_provider_names"))
        if names:
            fields["windows_provider_names"] = names
    return fields


def clarification_spec(response):
    """Read a projected result or chat envelope; scalar population has its own proof."""
    if not isinstance(response, dict):
        return None
    view = response.get("result", response)
    if not isinstance(view, dict):
        return None
    outcome = (response.get("outcome") or view.get("outcome") or {}).get("code")
    if (outcome and outcome != "clarification" or view.get("execution_status") != "not_executed"
            or view.get("query_validation_failure") or view.get("failure_code")
            or view.get("scalar_average") or view.get("results_complete") is True
            or (view.get("search_dispatch_budget") or {}).get("remaining") == 0):
        return None
    pending = classify_clarification(view)
    if not pending["required"] or not pending["prompt"].strip():
        return None
    details = view.get("semantic_clarification") or {}
    options = public_choice_fields(details)
    question = response.get("question") or view.get("question") or ""
    if not question:
        return None
    bounds = saved_parent_time_bounds(view)
    provider = PROVIDER_REASON in (details.get("reasons") or [])
    host = "clarification_required:windows_host" in (details.get("reasons") or [])
    if host and (not bounds or not re.search(r"\b(?:this|that) (?:host|computer)\b", question, re.I)):
        return None
    if provider:
        expected = provider_scope_clarification()
        if (not bounds or options.get("choices") != expected["choices"] or pending["prompt"] != expected["prompt"]
                or not response.get("request_id") or not view.get("investigation_id")):
            return None
    if not bounds:
        from question_intelligence import infer_time_window_details
        inferred = infer_time_window_details(question)
        if inferred.supported:
            bounds = {"earliest_time": inferred.earliest, "latest_time": inferred.latest}
    try:
        execution_time = parent_execution_time_context(view, bounds) if bounds else None
        if (provider or host) and execution_time is None:
            # Absolute endpoints can still come from deictic words (e.g.
            # "yesterday"). Reinterpret the saved words at the parent's instant.
            from investigation_clarification import validate_execution_time_context
            anchor = (view.get("graph_checkpoint") or {}).get("request_anchor_epoch")
            execution_time = validate_execution_time_context({"mode":"saved_parent_anchor",
                "requested_bounds":bounds, "request_anchor_epoch":anchor}, bounds)
    except ClarificationRequestError:
        # An earlier rolling interval must never be resolved against reply time.
        return None
    identity = "request_and_investigation" if response.get("request_id") and view.get("investigation_id") else "request"
    environment = view.get('environment_interpretation') or {}
    decisions = {k: environment[k] for k in ('action','question','measure','source_phrase','source_ids','group_role','outcome') if environment.get(k)} if environment.get('version') == 1 else {}
    if decisions:
        decisions['question'] = pending['prompt']
    unit_choice = "clarification_required:scalar_family_unit" in (details.get("reasons") or [])
    # Keep a business choice separate from source or execution authority. The next
    # planner sees the exact question that a typed answer like "the latter" refers to.
    decision = ({"question": pending["prompt"], "choices": options.get("choices", [])}
                if "clarification_required:investigation_scope" in (details.get("reasons") or []) else {})
    unresolved = view.get("time_interpretation") or {}
    clock = {}
    if unresolved.get("supported") is False and unresolved.get("semantic_kind") == "local_calendar":
        anchor = (view.get("graph_checkpoint") or {}).get("request_anchor_epoch")
        if type(anchor) in (int, float) and anchor > 0:
            clock = {"civil_clock": {"anchor": anchor, "zone": unresolved["timezone"]}}
    provider_turn = {"windows_provider_choice": {"pending_request_id": response["request_id"],
                     "pending_investigation_id": view["investigation_id"]}} if provider else {}
    if host:
        provider_turn = {"windows_host_choice": True}
    if options.get("windows_provider_names"):
        provider_turn["windows_provider_names"] = options["windows_provider_names"]
    return {**clock, **provider_turn, **({"observation_decision": decision} if decision else {}), **({"scalar_family_unit_choice": True} if unit_choice and options.get("choices") else {}),
            **({'environment_decisions': decisions} if decisions else {}), "original_question": question, "identity_verification": identity, "prompt": pending["prompt"],
            "label": options.get("label", ""), "choices": options.get("choices", []),
            "request_time_bounds": bounds, "execution_time": execution_time}


def resume_clarification(spec, prior_effective_question, reply, choice_id=None):
    """Apply one reply after the server verifies ownership and claims this turn."""
    retry = {"prompt": spec["prompt"]}
    if spec.get("windows_provider_choice"):
        if choice_id is None and asks_about_standard_logs(reply):
            return {"prompt": standard_logs_explanation(spec.get("windows_provider_names", [])) + PROVIDER_PROMPT}
        # A provider reply chooses exactly one offered reading of the saved
        # question. Never let additional date / predicate text disappear.
        selection = provider_reply(reply)
        native = {}
        if not selection and choice_id is None:
            selection, native = provider_filter_reply(reply, spec.get("windows_provider_names", []))
        if (not selection or (choice_id is not None and selection != choice_id)
                or selection not in {item["id"] for item in spec["choices"]}):
            return retry
        return {"effective_question": prior_effective_question, "request_time_bounds": spec["request_time_bounds"],
                "response": reply.strip(), "clarification_context": {
                    **spec["windows_provider_choice"], "windows_provider_scope": selection,
                    **({"windows_provider_filter":native} if native else {}),
                    "original_question": spec["original_question"], "effective_objective": prior_effective_question,
                    "response": reply.strip(),
                    "identity_verification": spec["identity_verification"], "execution_time": spec["execution_time"]}}
    if spec.get("windows_host_choice"):
        if not isinstance(reply, str) or choice_id is not None:
            return retry
        match = re.fullmatch(r"(?:(?:host|computer)(?:=|\s+))?([a-z0-9][a-z0-9.-]{0,252})", reply.strip(), re.I)
        if not match or match[1].casefold() in {"any","all","unknown","both","either","none","maybe"}:
            return retry
        changed = re.sub(r"\b(?:this|that) (?:host|computer)\b", "host=" + match[1], prior_effective_question, flags=re.I)
        return {"effective_question": changed, "request_time_bounds": spec["request_time_bounds"], "response": reply,
                "clarification_context": {"original_question": spec["original_question"], "response": reply,
                                          "effective_objective":changed, "identity_verification":spec["identity_verification"],
                                          "execution_time":spec["execution_time"]}}
    if choice_id is not None:
        option = next((item for item in spec["choices"] if item["id"] == choice_id), None)
        if not option:
            return retry
        reply = option["label"]
    if not isinstance(reply, str) or not reply.strip():
        return retry
    reply = reply.strip()
    if re.fullmatch(r"(?:i (?:do not|don't|don’t) know|(?:i(?:'m| am) )?(?:not sure|unsure)|"
                    r"i (?:can't|cannot) tell|maybe|either)[.?!]?", reply, re.I):
        return retry
    from question_intelligence import infer_time_window_details
    from scalar_average_request import separate_reading_window
    marker = "\n\nAnalyst clarification: "
    previous_root, *previous_replies = prior_effective_question.split(marker)
    objective = spec.get("effective_objective") or previous_root
    bounds = spec["request_time_bounds"]
    execution_time = spec.get("execution_time")
    clock = spec.get("civil_clock")
    clock_answer = None
    if clock:
        from question_intelligence import clarify_civil_window
        clock_answer = clarify_civil_window(objective, reply, now=datetime.fromtimestamp(clock["anchor"], timezone.utc),
                                            timezone_name=clock["zone"])
        if not clock_answer:
            return retry
        objective, resolved = clock_answer
        if not resolved.supported:
            return {"prompt": resolved.explanation, "changed_window": {"request_time_bounds": {},
                    "execution_time": None, "effective_objective": objective}}
        bounds = {"earliest_time": resolved.earliest, "latest_time": resolved.latest}
    inferred = infer_time_window_details(reply)
    if not clock_answer and inferred.explicit:
        remaining, clause = separate_reading_window(reply)
        old_objective, old_clause = separate_reading_window(objective)
        if (not clause or not inferred.supported or infer_time_window_details(remaining).explicit
                or infer_time_window_details(objective).explicit and not old_clause):
            return {"prompt": "Which time range should I use? Include your reply and one time range, such as “for the last two hours”."}
        window = infer_time_window_details(clause)
        if not window.supported or (inferred.earliest, inferred.latest) != (window.earliest, window.latest):
            return {"prompt": "Which single time range should I use?"}
        objective = old_objective.rstrip(" .?!") + " " + clause + "?"
        bounds = {"earliest_time": window.earliest, "latest_time": window.latest}
        # An explicitly changed rolling window starts at the analyst's revision.
        # Hold this anchor even if another reply arrives minutes later.
        execution_time = {"mode": "saved_parent_anchor", "request_anchor_epoch": int(time.time()),
                          "requested_bounds": bounds}
        reply = remaining
        if not reply and spec["choices"]:
            return {"prompt": spec["prompt"], "changed_window": {"request_time_bounds": bounds,
                    "execution_time": execution_time, "effective_objective": objective}}
    if not bounds:
        return {"prompt": "Which time range should I use? Include one window with your reply."}
    display_reply = reply
    if spec["choices"] and choice_id is None:
        # Resolve plain wording only if it names one offered option. Additional
        # predicates or a conflicting choice must not disappear on the way to SPL.
        chosen = _typed_choice(reply, spec["choices"])
        if chosen:
            choice_id = chosen["id"]
            reply = chosen["label"]
            if not spec.get("environment_decisions"):
                display_reply = reply
        elif not (spec.get("environment_decisions") or spec.get("observation_decision")):
            return retry
        # Environment planning can interpret a description beyond the button
        # text. It must corroborate the analyst's words against its catalog.
    context = {"original_question": spec["original_question"], "response": display_reply,
               "identity_verification": spec["identity_verification"], "interpretation": "combined_analyst_reply"}
    if spec.get("observation_decision"):
        context["observation_decision"] = {**spec["observation_decision"], "reply": display_reply,
                                           "answered_turns": len(previous_replies) + 1}
    if spec.get('environment_decisions'):
        context['environment_decisions'] = spec['environment_decisions']
        if choice_id:
            context['environment_choice_id'] = choice_id
    if objective != spec["original_question"]:
        context["effective_objective"] = objective
    if spec.get("verified_bindings"):
        context["verified_bindings"] = spec["verified_bindings"]
    binding_reply = bool(spec.get("binding_conflict"))
    if binding_reply:
        from clarification_bindings import revised_bindings
        selected = revised_bindings(spec, reply)
        if not selected:
            return retry
        context["verified_bindings"] = selected
        # This choice refines source-to-field agreement; it introduces no
        # extra outcome/measure predicate into the original analyst contract.
        context["response"] = previous_replies[-1] if previous_replies else ""
    if execution_time:
        context["execution_time"] = execution_time
    if spec.get("scalar_family_unit_choice"):
        context["scalar_family_unit"] = reply
    question = marker.join([objective, *previous_replies])
    if reply and not (clock_answer or binding_reply or spec.get("scalar_family_unit_choice")):
        question += marker + reply
    return {"effective_question": question, "request_time_bounds": bounds,
            "clarification_context": context, "response": display_reply}


def _typed_choice(reply, choices):
    words = re.findall(r"[\w'-]+", reply.casefold())
    noise = {"please", "i", "mean", "just", "the", "use", "only", "count", "matching", "log"}
    def meaningful(tokens):
        return {word.removesuffix("s") if len(word) > 3 else word for word in tokens if word not in noise}
    sought = meaningful(words)
    possible = [option for option in choices if sought and sought <= meaningful(
        re.findall(r"[\w'-]+", option["label"].casefold()))]
    return possible[0] if len(possible) == 1 else None
