"""Bounded, request-owned discovery of physical field names for planner RAG."""
from __future__ import annotations

import json

from source_selection import digest


def observed_fields(index, st, block, inventory_receipt):
    """Unbound deployment profiles and older search results cannot disclose fields."""
    if not isinstance(block, dict):
        return []
    receipt = block.get("catalog_probe") or {}
    fields = block.get("fields")
    if (not isinstance(fields, list) or not isinstance(receipt, dict)
            or receipt.get("status") != "observed"
            or receipt.get("dataset") != {"index": index, "sourcetype": st}
            or receipt.get("inventory_observation") != _observation(inventory_receipt)
            or receipt.get("fields_sha256") != digest(fields)):
        return []
    return fields


def _observation(receipt):
    return digest([receipt.get(key) for key in ("identity", "observed_at", "response_sha256")])


def _target(state, profile):
    from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
    from domain_catalog_context import _permitted_sources
    from intent_scope import is_index_activity_inventory_question
    from langgraph_minimal_flow import determine_splunk_tool

    question = state["question"]
    if is_index_activity_inventory_question(question) or determine_splunk_tool(question, "")[0] != "splunk_run_query":
        return None
    from scalar_average_request import average_requirement
    numeric = average_requirement(state.get("analyst_requirement_contract") or {})
    if numeric:
        from scalar_average_binding import source_pairs
        pairs = source_pairs({**state, "source_environment": profile}, numeric)
        if len(pairs) != 1:
            return None
        index, st = next(iter(pairs))
        target = {"index": index, "sourcetype": st}
    else:
        sources = _permitted_sources(question, profile)
        if not sources:
            return None
        best = max(s["assessment"]["priority"] for s in sources)
        matches = [s["dataset"] for s in sources if s["assessment"]["priority"] == best]
        if len(matches) != 1 or not best and len(sources) != 1:
            return None
        target = matches[0]
    if KNOWN_SOURCETYPE_SEMANTICS.get(target["sourcetype"].casefold(), {}).get("field_aliases"):
        return None
    return target


def inspect_current_source_fields(state, profile, budget, *, runner):
    """Only spend an optional search on one unambiguous source without bundled vendor field definitions."""
    from mcp_result_status import mcp_backend_failure
    from query_policy import validate_query_args
    from runtime_config import bound_investigation_timeout
    from semantic_candidate_select import reserve_query
    from spl_field_discovery import field_inventory_completeness_error
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout

    source_receipt = profile["inventory_receipt"]
    if (budget.get("remaining", 0) <= 2 or source_receipt.get("authorization_refreshed") is not True
            or source_receipt.get("status") != "observed" or not source_receipt.get("response_sha256")):
        return budget
    from scalar_average_request import average_requirement
    from scalar_family_discovery import inspect_samples
    request = average_requirement(state.get("analyst_requirement_contract"))
    from scalar_average_mapped import configured_pairs, mentioned_pairs
    named = configured_pairs(request) if request else mentioned_pairs(state["question"])
    observed = {(row.get("index"), st) for row in profile.get("indexes", [])
                for st in row.get("sourcetypes", [])}
    if named and named.isdisjoint(observed):
        # An activity census cannot revoke a mapping. Reserve the bounded probes
        # for its identity and requested population instead of sampling other feeds.
        return budget
    if request:
        sampled = inspect_samples(state, profile, request, budget, runner)
        if sampled is not None:
            return sampled
    elif state.get("interpretation_pending") and (state.get("clarification_context") or {}).get("model_first_spl"):
        from domain_catalog_context import planner_field_candidates
        if not planner_field_candidates(state["question"], profile, limit=1)["candidates"]:
            sampled = inspect_samples(state, profile, None, budget, runner)
            if sampled is not None:
                return sampled
    measures = (state.get("analyst_requirement_contract") or {}).get("measures") or []
    needs_numeric_binding = any(
        isinstance(measure, dict) and measure.get("function") in {"sum", "avg"} and not measure.get("field")
        for measure in measures
    )
    if needs_numeric_binding and budget["remaining"] <= 4:
        # The ordinary binder can need its own answer-window inventory, native
        # sample and value verification before the final search. Names from a
        # different, bounded sample cannot stand in for those three dispatches.
        source_receipt["catalog_field_discovery"] = {
            "status": "not_assessed", "reason": "numeric_field_and_answer_capacity_reserved"}
        return budget
    receipt = {"status": "not_assessed"}
    try:
        target = _target(state, profile)
        if not target:
            return budget
        index, st = target["index"], target["sourcetype"]
        window = source_receipt["window"]
        # Search-time fields can change without a token or source list change.
        # Ask Splunk with the current requester and return no values or raw events.
        args = {
            "query": f"search index={json.dumps(index)} sourcetype={json.dumps(st)}"
                     " | head 24 | fields * | fieldsummary maxvals=1 | fields field | head 128",
            "earliest_time": window["earliest"], "latest_time": window["latest"], "row_limit": 128,
        }
        receipt.update(dataset=target, window=dict(window), event_sample_limit=24, field_limit=128,
                       coverage="bounded_discovery_only", inventory_observation=_observation(source_receipt))
        okay, _ = validate_query_args(args, question=state["question"], max_row_limit=128)
        if not okay:
            receipt["reason"] = "field_inventory_policy_denied"
            return budget
        reserved, budget = reserve_query(budget, purpose="domain_catalog_field_discovery")
        if not reserved:
            receipt["reason"] = "field_inventory_budget_unavailable"
            return budget
        result = runner(args, intent="domain_catalog_field_discovery",
                        summary_hint="bounded source-local field names for planner context",
                        timeout_seconds=bound_investigation_timeout(10), max_attempts=1)
        if mcp_backend_failure(result) or field_inventory_completeness_error(result):
            receipt.update(status="unavailable", reason="field_inventory_response_unconfirmed")
            return budget
        rows = result["structured"]["results"]
        if len(rows) > 128 or any(not isinstance(r, dict) or not isinstance(r.get("field"), str)
                                  or not r["field"].isprintable() or len(r["field"]) > 256 for r in rows):
            receipt.update(status="unavailable", reason="field_inventory_response_malformed")
            return budget
        fields = [{"field": name} for name in sorted({r["field"] for r in rows})]
        receipt.update(status="observed", fields_sha256=digest(fields), names_returned=len(fields),
                       query_sha256=digest(args))
        profile.setdefault("index_sourcetype_field_inventory", {}).setdefault(index, {})[st] = {
            "fields": fields, "catalog_probe": dict(receipt)}
    except (InvestigationCancelled, InvestigationTimeout):
        raise
    except Exception as exc:
        receipt.update(status="unavailable", reason=type(exc).__name__)
    finally:
        if "dataset" in receipt or receipt["status"] == "unavailable":
            source_receipt["catalog_field_discovery"] = receipt
    return budget
