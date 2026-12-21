"""Resume a stored analyst clarification through the ordinary investigation path.

The saved result establishes conversation identity and prior context, never
query execution authority. The explicit reply becomes analyst text and still
passes normal planning, dataset/binding validation and read-only execution.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import math
import re
from typing import Any, Callable


class ClarificationRequestError(ValueError):
    """Safe, actionable request validation; no stored query or secret prose."""


_REQUEST_KEYS = ("clarification_response", "clarification_request_id", "clarification_investigation_id")
_SETTINGS = ("mode", "pipeline", "session_id", "max_steps", "write_artifact", "result_row_limit")
_MIXED_CONTEXTS = ("pivot_context", "pivot_candidate", "continuation_state")


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def classify_clarification(result: Any) -> dict:
    """Only explicit pending clarification is resumable; refusal stays distinct."""
    result = _dict(result)
    clarification = _dict(result.get("semantic_clarification"))
    semantic = _dict(result.get("semantic_disposition")) or _dict(result.get("semantic_disposition_output"))
    outcome = _dict(result.get("outcome"))
    guardrail = str(semantic.get("guardrail_disposition") or result.get("guardrail_disposition") or "").lower()
    disposition = str(semantic.get("disposition") or "").lower()
    code = str(outcome.get("code") or "").lower()
    resolved = (result.get("clarification_resolved") is True or clarification.get("resolved") is True
                or str(clarification.get("status") or "").lower() in {"resolved", "answered", "superseded"}
                or bool(clarification.get("resolved_request_id")))
    refused = guardrail == "safety_block" or code == "refusal"
    blocked = (guardrail == "authority_block" or disposition in {"hard_block", "blocked", "refused"}
               or code in {"blocked", "rejected", "validation_failed"}
               or bool(semantic.get("safety_blocks")) or bool(semantic.get("authority_blocks")))
    legacy_question = (clarification.get("required") is not False
                       and bool(str(clarification.get("prompt") or clarification.get("question") or "").strip()))
    required = (legacy_question or clarification.get("required") is True or clarification.get("needed") is True
                or semantic.get("clarification_needed") is True
                or disposition in {"clarification_required", "needs_clarification"}
                or str(semantic.get("status") or "").lower() == "needs_clarification"
                or guardrail == "clarification_required" or code == "clarification")
    status = "resolved" if resolved else "refusal" if refused else "blocked" if blocked else "pending" if required else "none"
    reasons = clarification.get("reasons") or semantic.get("clarification_reasons")
    return {"required": status == "pending", "status": status,
            "prompt": str(clarification.get("prompt") or clarification.get("question") or "") if status == "pending" else "",
            "reasons": [value for value in reasons if isinstance(value, str)] if isinstance(reasons, list) else []}


def _identity(value: Any, label: str, *, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str) or len(value) > 512 or any(ord(char) < 32 for char in value):
        raise ClarificationRequestError("The clarification " + label + " is invalid. Reopen the pending step and reply again.")
    value = value.strip()
    if required and not value:
        raise ClarificationRequestError("The clarification " + label + " is missing. Reopen the pending step and reply again.")
    return value


def _already_resumed(case_id: str, node_id: str, parent: dict, *, load_node: Callable,
                     load_case: Callable | None) -> bool:
    if load_case is None:
        return False
    case = load_case(case_id)
    if isinstance(case, list):
        timeline = case
    else:
        case = _dict(case)
        case = _dict(case.get("case")) or case
        timeline = case.get("timeline")
    if not isinstance(timeline, list):
        return False
    for child in timeline:
        if not isinstance(child, dict) or str(child.get("parent_node_id") or "") != node_id:
            continue
        child_id = str(child.get("node_id") or "")
        if not child_id or child_id == node_id:
            continue
        if child.get("node_type") == "clarification":
            return True
        child_result = load_node(case_id, child_id)
        context = _dict(_dict(child_result).get("clarification_context"))
        if str(context.get("parent_node_id") or "") != node_id:
            continue
        known = str(parent.get("request_id") or "")
        if not known or context.get("pending_request_id") == known:
            return True
    return False


def _stored_time_bounds(parent: dict, settings: dict) -> dict:
    bounds = _dict(settings.get("request_time_bounds")) or _dict(parent.get("request_time_bounds"))
    if bounds:
        return {key: deepcopy(value) for key, value in bounds.items()
                if key in {"earliest_time", "latest_time", "conflict"}}
    time = _dict(parent.get("time_interpretation"))
    if not time:
        time = _dict(_dict(parent.get("analyst_requirement_contract")).get("time"))
    if not time and isinstance(parent.get("question"), str):
        from scripts.question_intelligence import infer_time_window_details
        inferred = infer_time_window_details(parent["question"])
        if inferred.explicit and inferred.supported:
            return {"earliest_time": inferred.earliest, "latest_time": inferred.latest}
    if time.get("supported") is False:
        return {}
    output = {}
    for source, target in (("earliest", "earliest_time"), ("latest", "latest_time")):
        value = time.get(source, time.get(target))
        if value is not None and value != "":
            output[target] = deepcopy(value)
    return output


def _absolute_epoch(value):
    if isinstance(value, bool):return None
    text = str(value)
    try:
        if re.fullmatch(r'\d+(?:\.\d+)?', text):
            epoch = Decimal(text)
        else:
            fraction = re.search(r'[Tt]\d{2}:\d{2}:\d{2}\.(\d+)', text)
            if fraction and len(fraction[1]) > 6:return None  # datetime must not truncate supplied precision.
            instant = datetime.fromisoformat(text.replace('Z', '+00:00'))
            if instant.tzinfo is None:return None
            delta = instant.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
            epoch = Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / 1000000
        if not epoch.is_finite() or epoch < 0:return None
        return int(epoch) if epoch == epoch.to_integral_value() else epoch
    except (ValueError, TypeError, OverflowError, InvalidOperation):return None


def _epoch_text(value):
    return format(value, 'f') if isinstance(value, Decimal) else str(value)


def _absolute_bound(value):
    # Date-only bounds remain absolute and use the existing timezone normalizer.
    return _absolute_epoch(value) is not None or bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}', str(value)))


def _stored_execution_time(parent: dict, bounds: dict):
    """Recover an execution window from saved server evidence, never reply time."""
    from request_time_contract import rolling_offset_seconds
    names = ('earliest_time', 'latest_time')
    values = [bounds.get(name) for name in names]
    if all(value is not None and _absolute_bound(value) for value in values):return None
    checkpoint = _dict(parent.get('graph_checkpoint'))
    anchor = checkpoint.get('request_anchor_epoch')
    valid_anchor = (checkpoint.get('persistent') is True and checkpoint.get('version') == '1.0'
                    and type(anchor) in {int, float} and math.isfinite(anchor)
                    and anchor > 0 and float(anchor).is_integer())
    simple = all(value is not None and (_absolute_bound(value) or rolling_offset_seconds(value) is not None) for value in values)
    if simple and valid_anchor:
        return {'mode': 'saved_parent_anchor', 'request_anchor_epoch': int(anchor),
                'requested_bounds': {name: deepcopy(bounds[name]) for name in names}}
    # A failed continuation may retain the accepted context without returning
    # a graph body. Its server-saved clarification still owns the original clock.
    clarification = _dict(parent.get('clarification_context'))
    if clarification.get('execution_time'):
        try:
            inherited = execution_time_from_clarification(clarification, bounds)
            if inherited is not None:return inherited
        except ClarificationRequestError:
            pass
    previous = checkpoint.get('execution_time')
    if checkpoint.get('persistent') is True and checkpoint.get('version') == '1.0' and isinstance(previous, dict) and previous.get('mode') == 'saved_dispatch_bounds':
        try:
            return execution_time_from_clarification({'identity_verification': 'request',
                'execution_time': previous}, bounds)
        except ClarificationRequestError:
            pass  # Only an independently recorded exact dispatch may recover it.
    # A prior completed dispatch can preserve a legacy or native calendar
    # window without inferring a timezone, calendar expression or creation time.
    ledger = _dict(parent.get('actual_mcp_dispatches'))
    recorded_calls = ledger.get('calls')
    complete_ledger = (isinstance(recorded_calls, list)
        and type(ledger.get('total_dispatched')) is int
        and ledger['total_dispatched'] == len(recorded_calls)
        and not ledger.get('dropped')
        and all(isinstance(row, dict) and isinstance(row.get('tool'), str) for row in recorded_calls))
    calls = [row for row in recorded_calls if row['tool'] == 'splunk_run_query'] if complete_ledger else []
    exact = []
    for call in calls:
        pair = tuple(_absolute_epoch(call.get(name)) for name in names)
        if (call.get('response_received') is not True or call.get('status') not in {'complete', 'completed'}
                or None in pair or pair[0] >= pair[1]):
            exact = []; break
        exact.append(pair)
    if values[0] is not None and values[1] is not None and exact and len(set(exact)) == 1:
        if simple:
            offsets = [rolling_offset_seconds(value) for value in values]
            anchors = {instant - offset for instant, offset in zip(exact[0], offsets) if offset is not None}
            if len(anchors) != 1 or any(offset is None and _absolute_epoch(value) != instant
                    for value, instant, offset in zip(values, exact[0], offsets)):
                raise ClarificationRequestError('original_time_window_unavailable: Recorded searches do not establish the original requested interval.')
        return {'mode': 'saved_dispatch_bounds',
                'requested_bounds': {name: deepcopy(bounds[name]) for name in names},
                'execution_bounds': dict(zip(names, map(_epoch_text, exact[0])))}
    raise ClarificationRequestError('original_time_window_unavailable: The original search window cannot be recovered '
        'from this saved step. Start a new investigation with an explicit time window; this reply did not run a new search.')


def execution_time_from_clarification(context, bounds=None):
    """Consume only the server-produced, identity-verified continuation context.

    The HTTP parser removes incoming clarification_context and rebuilds it from
    the saved case. Internal callers cannot grant time authority with an
    unverified marker or a top-level client anchor field.
    """
    if not isinstance(context, dict) or context.get('identity_verification') not in {
            'request_and_investigation', 'request', 'legacy_investigation_only'}:
        return None
    value = context.get('execution_time')
    if value is None:
        if bounds and all(_absolute_bound(bounds.get(name)) for name in ('earliest_time', 'latest_time')):
            return None
        raise ClarificationRequestError('original_time_window_unavailable: The saved clarification has no verified original execution window.')
    if not isinstance(value, dict) or value.get('mode') not in {'saved_parent_anchor', 'saved_dispatch_bounds'}:
        raise ClarificationRequestError('original_time_window_unavailable: The saved execution window is invalid.')
    requested = value.get('requested_bounds')
    if not isinstance(requested, dict) or set(requested) != {'earliest_time', 'latest_time'}:
        raise ClarificationRequestError('original_time_window_unavailable: The saved requested bounds are missing.')
    if bounds is not None:
        from question_intelligence import spl_time_values_equivalent
        if not all(spl_time_values_equivalent(bounds.get(name), requested[name]) for name in requested):
            raise ClarificationRequestError('original_time_window_unavailable: The saved execution window differs from the request.')
    if value['mode'] == 'saved_parent_anchor':
        anchor = value.get('request_anchor_epoch')
        if type(anchor) not in {int, float} or not math.isfinite(anchor) or anchor <= 0 or not float(anchor).is_integer():
            raise ClarificationRequestError('original_time_window_unavailable: The saved execution anchor is invalid.')
        from request_time_contract import rolling_offset_seconds
        if not all(_absolute_bound(bound) or rolling_offset_seconds(bound) is not None for bound in requested.values()):
            raise ClarificationRequestError('original_time_window_unavailable: Native calendar bounds require exact recorded dispatch times.')
    elif not isinstance(value.get('execution_bounds'), dict) or any(
            _absolute_epoch(value['execution_bounds'].get(name)) is None for name in ('earliest_time', 'latest_time')):
        raise ClarificationRequestError('original_time_window_unavailable: The recorded dispatch bounds are invalid.')
    elif _absolute_epoch(value['execution_bounds']['earliest_time']) >= _absolute_epoch(value['execution_bounds']['latest_time']):
        raise ClarificationRequestError('original_time_window_unavailable: The recorded dispatch interval is invalid.')
    return deepcopy(value)


def saved_parent_time_bounds(parent):
    """Logical requested bounds from one identity-validated server snapshot."""
    bounds = _stored_time_bounds(parent, _dict(parent.get('request_context')))
    if not bounds and parent.get('selected_tool') == 'splunk_run_query':
        args = _dict(parent.get('query_args'))
        bounds = {key: args[key] for key in ('earliest_time', 'latest_time') if key in args}
    return bounds


def validate_execution_time_context(context, bounds):
    """Validate an internal server-produced context; never accepts client JSON."""
    if context is None:return None
    return execution_time_from_clarification(
        {'identity_verification': 'request', 'execution_time': context}, bounds)


def effective_execution_bounds(bounds, context=None):
    """Return exact UTC endpoints only, without resolving a fresh 'now'."""
    from request_time_contract import rolling_offset_seconds
    if context is not None:context = validate_execution_time_context(context, bounds)
    if context and context['mode'] == 'saved_dispatch_bounds':
        return {key: _epoch_text(_absolute_epoch(context['execution_bounds'][key])) for key in ('earliest_time', 'latest_time')}
    result = {}
    for key in ('earliest_time', 'latest_time'):
        instant = _absolute_epoch(bounds.get(key))
        if instant is None:
            offset = rolling_offset_seconds(bounds.get(key))
            if not context or offset is None:return {}
            instant = int(context['request_anchor_epoch']) + offset
        result[key] = _epoch_text(instant)
    return result if Decimal(result['earliest_time']) < Decimal(result['latest_time']) else {}


def parent_execution_time_context(parent, bounds=None, *, proposed_bounds=None):
    """Recover saved time, optionally applying an explicit pivot duration change.

    The caller has already loaded and verified the parent case identity. A
    duration extension uses the same parent anchor; it never advances 'now'.
    """
    from request_time_contract import rolling_offset_seconds
    bounds = bounds or saved_parent_time_bounds(parent)
    context = _stored_execution_time(parent, bounds)
    if proposed_bounds is None:return context
    from question_intelligence import spl_time_values_equivalent
    if all(spl_time_values_equivalent(bounds.get(key), proposed_bounds.get(key)) for key in ('earliest_time', 'latest_time')):
        if context:context['requested_bounds'] = deepcopy(proposed_bounds)
        return context
    effective = effective_execution_bounds(bounds, context)
    anchors = {_absolute_epoch(effective[key]) - rolling_offset_seconds(bounds[key])
        for key in ('earliest_time', 'latest_time')
        if key in effective and rolling_offset_seconds(bounds.get(key)) is not None}
    if len(anchors) != 1 or not all(rolling_offset_seconds(proposed_bounds.get(key)) is not None
                                  for key in ('earliest_time', 'latest_time')):
        raise ClarificationRequestError('original_time_window_unavailable: The selected extension cannot preserve the original time anchor.')
    return validate_execution_time_context({'mode': 'saved_parent_anchor',
        'request_anchor_epoch': anchors.pop(), 'requested_bounds': deepcopy(proposed_bounds)}, proposed_bounds)


def pivot_effective_time_metadata(parent, proposed_bounds):
    """Re-derive display endpoints for a persisted candidate from its parent."""
    try:
        bounds = saved_parent_time_bounds(parent)
        context = parent_execution_time_context(parent, bounds)
        proposed = parent_execution_time_context(parent, bounds, proposed_bounds=proposed_bounds)
        return {'parent_effective_time': effective_execution_bounds(bounds, context),
                'effective_time': effective_execution_bounds(proposed_bounds, proposed)}
    except (ClarificationRequestError, TypeError, ValueError):
        return {'parent_effective_time': {}, 'effective_time': {}}


def _explicit_record_restatement(previous_question: str, response: str) -> bool:
    """A full literal record request may replace unresolved semantic wording.

    A source-only reply is never interpreted as permission to discard earlier
    requirements. Existing explicit population predicates and output grouping
    must survive. The chosen request still enters all normal query validators.
    """
    if not re.match(r"^\s*(?:please\s+)?count\s+(?:the\s+)?(?:matching\s+)?records\b", response, re.I):
        return False
    from scripts.analyst_requirements import build_analyst_requirement_contract
    original = build_analyst_requirement_contract(previous_question)
    clarified = build_analyst_requirement_contract(response)
    if not clarified.dataset_locks.indexes and not clarified.dataset_locks.sourcetypes:
        return False
    def population(contract):
        return {(item.field, item.operator, item.value) for item in contract.population_authority.predicates}
    accepted, proposed = population(original), population(clarified)
    if not accepted <= proposed or not any(field not in {"index", "sourcetype", "source", "host"}
                                           for field, _, _ in proposed):
        return False
    if not set(original.dimensions) <= set(clarified.dimensions):
        return False
    if original.ranking or original.thresholds or any(measure.function != "count" for measure in original.measures):
        return False
    return bool(clarified.measures) and all(measure.function == "count" for measure in clarified.measures)


def prepare_clarification_request(data: dict, *, load_node: Callable,
                                  load_case: Callable | None = None,
                                  max_question_chars: int = 4000) -> dict:
    """Validate a reply against stored identity and return ordinary ask inputs.

    Inputs use existing ``case_id``/``parent_node_id`` plus explicit
    ``clarification_response``, ``clarification_request_id`` and
    ``clarification_investigation_id``. Legacy parents without a saved request
    ID require their known investigation ID and report the missing ID honestly.
    ``load_node`` is the existing case_store.load_case_node callback; optional
    ``load_case`` supplies existing timelines to reject an already-resumed step.
    This helper neither persists state nor grants one-time execution authority.
    """
    if not isinstance(data, dict):
        raise ClarificationRequestError("Provide a valid investigation request.")
    output = deepcopy(data)
    # These fields are server-produced only, including on ordinary requests.
    output.pop("_clarification_effective_question", None)
    output.pop("clarification_context", None)
    # The ordinary controller may serialize inactive optional fields as null
    # or empty strings. A real identity/reply (including an invalid type) still
    # enters the strict continuation checks below.
    if all(value is None or isinstance(value, str) and not value.strip()
           for value in (data.get(key) for key in _REQUEST_KEYS)):
        for key in _REQUEST_KEYS:
            output.pop(key, None)
        return output
    if any(data.get(key) is not None for key in _MIXED_CONTEXTS) or data.get("approved_deeper_investigation"):
        raise ClarificationRequestError("Reply to the clarification separately from a pivot or deeper-investigation approval.")
    if data.get("force_saved_query_id"):
        raise ClarificationRequestError("Reply to the clarification without selecting a saved query.")
    response = data.get("clarification_response")
    if not isinstance(response, str) or not response.strip():
        raise ClarificationRequestError("Enter your answer to the pending clarification before continuing.")
    response = response.strip()
    if len(response) > max_question_chars or "\x00" in response:
        raise ClarificationRequestError("The clarification reply is too long or invalid. Shorten it and try again.")
    case_id = _identity(data.get("case_id"), "case ID", required=True)
    node_id = _identity(data.get("parent_node_id"), "step ID", required=True)
    requested_id = _identity(data.get("clarification_request_id"), "request ID")
    requested_investigation = _identity(data.get("clarification_investigation_id"), "investigation ID")
    parent = load_node(case_id, node_id)
    if not isinstance(parent, dict):
        raise ClarificationRequestError("The pending clarification could not be found. Reopen its saved investigation step.")
    context = _dict(parent.get("case_context"))
    if str(context.get("case_id") or "") != case_id or str(context.get("node_id") or "") != node_id:
        raise ClarificationRequestError("The saved clarification does not match the selected case and step. Reopen the correct step.")
    if not classify_clarification(parent)["required"]:
        raise ClarificationRequestError("This step has no pending clarification. Open the current pending step or start a new investigation.")
    stored_id = _identity(parent.get("request_id"), "stored request ID")
    stored_investigation = _identity(parent.get("investigation_id"), "stored investigation ID")
    if stored_id:
        if requested_id != stored_id:
            raise ClarificationRequestError("The reply belongs to a different request. Reopen the pending clarification and reply again.")
    elif not stored_investigation or requested_investigation != stored_investigation:
        raise ClarificationRequestError("This older step has no saved request ID. Reopen it with its recorded investigation identity, or start a new investigation.")
    if stored_investigation and requested_investigation != stored_investigation:
        raise ClarificationRequestError("The reply belongs to a different investigation. Reopen the pending clarification and reply again.")
    if _already_resumed(case_id, node_id, parent, load_node=load_node, load_case=load_case):
        raise ClarificationRequestError("This clarification already has a response. Open the latest investigation step before continuing.")
    previous_question = str(parent.get("effective_question") or parent.get("question") or "").strip()
    if not previous_question:
        raise ClarificationRequestError("The original question was not saved. Start a new investigation with the full question and clarification.")
    combined = previous_question + "\n\nAnalyst clarification: " + response
    settings = _dict(parent.get("request_context"))
    for key in _SETTINGS:
        if key in settings:
            output[key] = deepcopy(settings[key])
    if "mode" not in settings:
        mode = parent.get("mode")
        mode = (_dict(mode).get("requested_mode") or _dict(mode).get("effective_mode")) if isinstance(mode, dict) else mode
        if isinstance(mode, str) and mode in {"live", "demo"}:
            output["mode"] = mode
    if "pipeline" not in settings and isinstance(parent.get("pipeline"), str) and parent["pipeline"] in {"multi_model", "agentic"}:
        output["pipeline"] = parent["pipeline"]
    if "session_id" not in settings and isinstance(parent.get("session_id"), str):
        output["session_id"] = parent["session_id"]
    # Client time fields cannot quietly change the original request. Existing
    # time-contract validation will still reconcile the combined analyst text.
    for key in ("time_range", "earliest_time", "latest_time", "request_time_bounds"):
        output.pop(key, None)
    bounds = _stored_time_bounds(parent, settings)
    saved_time = _dict(parent.get("time_interpretation")) or _dict(_dict(parent.get("analyst_requirement_contract")).get("time"))
    clarified_time = None
    if not bounds and saved_time.get("supported") is False and saved_time.get("semantic_kind") == "local_calendar":
        from question_intelligence import clarify_civil_window, load_time_semantics_profile
        anchor = _dict(parent.get("graph_checkpoint")).get("request_anchor_epoch")
        if type(anchor) in {int, float} and math.isfinite(anchor) and anchor > 0:
            clarified_time = clarify_civil_window(
                previous_question, response, now=datetime.fromtimestamp(anchor, timezone.utc),
                timezone_name=saved_time.get("timezone") or load_time_semantics_profile().timezone_name,
            )
        if clarified_time:
            combined, interpreted = clarified_time
            bounds = ({"earliest_time": interpreted.earliest, "latest_time": interpreted.latest}
                      if interpreted.supported else {})
        else:
            raise ClarificationRequestError(saved_time.get("explanation") or "What start and end times did you mean?")
    execution_time = None if clarified_time and not bounds else _stored_execution_time(parent, bounds)
    output["request_time_bounds"] = bounds
    output.update({key: value for key, value in bounds.items() if key in {"earliest_time", "latest_time"}})
    prior_context = _dict(parent.get("clarification_context"))
    original_question = str(prior_context.get("original_question") or parent.get("question") or previous_question)
    restatement = _explicit_record_restatement(previous_question, response)
    effective_question = response if restatement else combined
    if len(effective_question) > max_question_chars:
        raise ClarificationRequestError("The original question and reply are too long together. Start a new investigation with a concise complete question.")
    output.update(question=original_question, case_id=case_id, parent_node_id=node_id,
                  _clarification_effective_question=effective_question,
                  clarification_context={"original_question": original_question,
                      "response": response, "pending_request_id": stored_id or None,
                      "pending_investigation_id": stored_investigation or None,
                      "case_id": case_id, "parent_node_id": node_id,
                      "interpretation": ("clarified_local_clock" if clarified_time else
                                         "explicit_record_restatement" if restatement else "combined_analyst_reply"),
                      "identity_verification": "request_and_investigation" if stored_id and stored_investigation else
                                               "request" if stored_id else "legacy_investigation_only"})
    if execution_time is not None:
        output['clarification_context']['execution_time'] = execution_time
    return output
