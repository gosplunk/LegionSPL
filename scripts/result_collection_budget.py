"""Controller-owned transport collection limits, separate from model/query intent.

Native requests collect at most 100 rows by default. The optional authenticated
``result_row_limit`` request field and the environment/persisted
``AGTSMITH_MAX_RESULT_ROWS`` operator ceiling (default 200) are frozen at ingest.
Original request ranking bounds also constrain collection. These are transport
limits: this module never inserts SPL ``head`` or rewrites analytical intent.

Generic injected candidates do not receive this native proposal normalization.
An explicit low caller/operator cap can therefore still yield incomplete evidence;
that remains an incomplete result rather than permission to expand the cap.
"""
from __future__ import annotations
from copy import deepcopy
from typing import Any

POLICY_MAX_ROWS = 200
DEFAULT_NATIVE_ROWS = 100


def _valid_limit(value: Any) -> bool:
    return type(value) is int and 1 <= value <= POLICY_MAX_ROWS


def build_result_collection_budget(contract: dict[str, Any], *, requested_limit: int | None = None) -> dict[str, Any]:
    from scripts.runtime_config import get_runtime_setting
    raw = get_runtime_setting("AGTSMITH_MAX_RESULT_ROWS", str(POLICY_MAX_ROWS))
    try:
        operator_cap = int(raw)
    except (ValueError, TypeError):
        raise ValueError("invalid_operator_result_row_cap") from None
    if not _valid_limit(operator_cap):
        raise ValueError("invalid_operator_result_row_cap")
    if requested_limit is not None and not _valid_limit(requested_limit):
        raise ValueError("invalid_requested_result_row_limit")
    ranking = contract.get("ranking") or {}
    ranking_limit = ranking.get("limit") if isinstance(ranking, dict) else None
    if ranking_limit is not None and not _valid_limit(ranking_limit):
        # Do not invent an execution authority from an unknown contract form.
        raise ValueError("unsupported_requested_ranking_row_limit")
    target = ranking_limit or requested_limit or DEFAULT_NATIVE_ROWS
    limit = min(operator_cap, requested_limit or POLICY_MAX_ROWS, target)
    return {"version": 1, "owner": "native_request", "row_limit": limit,
            "operator_cap": operator_cap, "requested_limit": requested_limit,
            "ranking_limit": ranking_limit, "default_limit": DEFAULT_NATIVE_ROWS,
            "policy_max": POLICY_MAX_ROWS}


def trusted_collection_limit(budget: Any) -> int | None:
    if not isinstance(budget, dict) or budget.get("version") != 1 or budget.get("owner") != "native_request":
        return None
    limit, cap = budget.get("row_limit"), budget.get("operator_cap")
    if not _valid_limit(limit) or not _valid_limit(cap) or limit > cap:
        return None
    return limit


def apply_native_model_collection_budget(candidate: dict[str, Any], budget: Any, *, producer: str) -> dict[str, Any]:
    """Called only at native model-proposal boundaries, never by generic normalizers."""
    output = deepcopy(candidate)
    limit = trusted_collection_limit(budget)
    args = output.get("tool_args")
    if limit is None or output.get("selected_tool") != "splunk_run_query" or not isinstance(args, dict):
        return output
    previous = args.get("row_limit")
    if "row_limit" in args and not _valid_limit(previous):
        # An invalid/over-policy model proposal remains invalid downstream.
        return output
    if previous != limit:
        args["row_limit"] = limit
        history = list(output.get("collection_budget_adjustments") or [])
        history.append({"producer": producer, "field": "tool_args.row_limit",
                        "before": previous, "after": limit,
                        "reason": "request_owned_transport_collection_budget"})
        output["collection_budget_adjustments"] = history
    return output


def require_collection_within_budget(args: dict[str, Any], budget: Any) -> None:
    limit = trusted_collection_limit(budget)
    if budget is not None and limit is None:
        raise PermissionError("unknown_result_collection_budget")
    if limit is not None and (not _valid_limit(args.get("row_limit")) or args["row_limit"] > limit):
        raise PermissionError("request_result_collection_cap_exceeded")


def restrict_candidate_collection_budget(candidate: dict[str, Any], budget: Any) -> dict[str, Any]:
    """Restrict an execution proposal to caller authority; never raise its cap.

    Original query/time bytes and invalid caps remain untouched. Store narrowing
    provenance so a materialization restriction is not credited as writer output.
    """
    output = deepcopy(candidate)
    limit = trusted_collection_limit(budget)
    args = output.get('tool_args')
    if limit is None or output.get('selected_tool') != 'splunk_run_query' or not isinstance(args, dict):
        return output
    previous = args.get('row_limit')
    if _valid_limit(previous) and previous > limit:
        args['row_limit'] = limit
        history = list(output.get('collection_budget_adjustments') or [])
        history.append({'producer': 'candidate_execution_boundary', 'field': 'tool_args.row_limit',
                        'before': previous, 'after': limit, 'reason': 'restrict_to_request_owned_transport_cap'})
        output['collection_budget_adjustments'] = history
    return output


def trusted_metadata_collection_limit(budget: Any) -> int:
    """Metadata has an independent ceiling; analytical ranking is not a cap.

    Authenticated caller/operator resource ceilings still apply. Missing legacy
    state uses the policy ceiling, while malformed supplied authority fails shut.
    """
    if budget is None:
        return POLICY_MAX_ROWS
    if trusted_collection_limit(budget) is None:
        raise ValueError("unknown_metadata_collection_budget")
    requested = budget.get("requested_limit")
    if requested is not None and not _valid_limit(requested):
        raise ValueError("invalid_metadata_requested_limit")
    return min(POLICY_MAX_ROWS, budget["operator_cap"], requested or POLICY_MAX_ROWS)
