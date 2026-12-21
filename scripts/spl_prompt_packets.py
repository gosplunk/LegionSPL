#!/usr/bin/env python3
"""Small, deterministic model-facing packets and non-content diagnostics.

This module deliberately contains no model or retrieval logic.  It projects the
authoritative typed state into bounded role packets and records sizes/hashes so
Phase 5 experiments can measure context without logging analyst data.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable


ROLE_PACKET_BUDGETS = {
    "planner": 9_000,
    "writer": 9_000,
    "repair": 6_500,
    "analyst_reviewer": 5_500,
    "security_reviewer": 5_500,
    "peer_reviewer": 2_500,
    "evidence_reviewer": 8_000,
    "final_summary": 7_000,
}


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()[:16]


def _bounded_scalar(value: Any, max_chars: int) -> Any:
    if isinstance(value, str) and len(value) > max_chars:
        return value[: max(0, max_chars - 1)] + "…"
    return value


def compact_value(value: Any, *, max_string_chars: int = 480, max_list_items: int = 12) -> Any:
    """Recursively bound telemetry/examples while preserving typed semantics."""
    if isinstance(value, dict):
        return {
            str(key): compact_value(item, max_string_chars=max_string_chars, max_list_items=max_list_items)
            for key, item in value.items()
            if not str(key).startswith("_")
        }
    if isinstance(value, (list, tuple)):
        return [
            compact_value(item, max_string_chars=max_string_chars, max_list_items=max_list_items)
            for item in list(value)[:max_list_items]
        ]
    return _bounded_scalar(value, max_string_chars)


def reconcile_planner_handoff(value: dict[str, Any] | None) -> dict[str, Any]:
    """Keep proposal evidence separate from validated model-facing guidance.

    Validation may reconcile fields/scope in the typed plan. The model's old
    prose cannot remain a competing source of facts after that transformation.
    """
    from copy import deepcopy
    source = deepcopy(value) if isinstance(value, dict) else {}
    status = source.get("analytical_plan_status", {})
    valid = isinstance(status, dict) and status.get("valid") is True
    source["planner_authority"] = "advisory_validated_proposal" if valid else "advisory_unvalidated"
    source["likely_fields"] = []
    source["intent_summary"] = "Use the original user question and verified environment facts."
    source["search_strategy_summary"] = (
        "The validated structured proposal is advisory and must preserve the original question."
        if valid else "No validated structured plan is available; write from the original question and verified facts."
    )
    if not valid:
        if "analytical_plan" in source:
            source.setdefault("analytical_plan_proposal", source.pop("analytical_plan"))
        source["likely_indexes"] = []
        source["likely_sourcetypes"] = []
    else:
        plan = source.get("analytical_plan", {})
        datasets = plan.get("datasets", []) if isinstance(plan, dict) else []
        source["likely_indexes"] = list(dict.fromkeys(
            str(row["index"]) for row in datasets if isinstance(row, dict) and row.get("index")))
        source["likely_sourcetypes"] = list(dict.fromkeys(
            str(row["sourcetype"]) for row in datasets if isinstance(row, dict) and row.get("sourcetype")))
    return source


def compact_planner_output(value: dict[str, Any] | None) -> dict[str, Any]:
    """Deliver validated structure without stale prose or truncated semantics."""
    source = reconcile_planner_handoff(value)
    allowed = ("intent", "selected_tool", "planner_authority", "search_strategy_summary", "analytical_plan")
    return {key: source[key] for key in allowed if key in source}


def compact_field_bind(value: dict[str, Any] | None) -> dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    allowed = (
        "index_expr",
        "sourcetype",
        "field_hints",
        "coalesce_hints",
        "role_mappings",
        "binding_scope",
        "semantic_bindings",
        "source",
        "restriction_provenance",
        "field_discovery",
        "earliest_time",
        "latest_time",
    )
    from copy import deepcopy
    # Preserve bounded source evidence without promoting profile/planner hints.
    # Discovery already bounds inventory; slicing here would hide facts.
    result = deepcopy({key: source[key] for key in allowed if source.get(key) not in (None, "", [], {})})
    if isinstance(result.get("field_discovery"), dict):
        # Timing stays in the diagnostic state, not in the evidence supplied to
        # the writer. Do not remove similarly named event fields or time bounds.
        result["field_discovery"].pop("duration_ms", None)
        if result["field_discovery"].get("source") == "live_mcp":
            result["field_discovery"]["inventory_scope"] = (
                "Returned field metadata from bounded event discovery; inventory_complete concerns returned metadata rows, "
                "not every field or every event in the authorized population. Non-observation does not prove absence."
            )
    if result:
        result["hint_authority"] = {
            "fields": [key for key in ("field_hints", "coalesce_hints", "role_mappings") if key in result],
            "status": "advisory_candidates",
            "meaning": "Hints may come from profiles, cards, planner proposals, or discovery; they do not establish current field existence or semantic equivalence. Use field_strategy evidence for observed fields and verified role bindings. Non-observation does not prove absence.",
        }
    return result


def bounded_rows(
    rows: Iterable[Any] | None,
    *,
    max_rows: int = 10,
    max_fields: int = 16,
    max_value_chars: int = 240,
) -> list[Any]:
    """Bound result evidence by rows, columns, and scalar width."""
    output: list[Any] = []
    for row in list(rows or [])[:max_rows]:
        if not isinstance(row, dict):
            output.append(_bounded_scalar(row, max_value_chars))
            continue
        bounded: dict[str, Any] = {}
        for key, value in list(row.items())[:max_fields]:
            bounded[str(key)] = compact_value(value, max_string_chars=max_value_chars, max_list_items=8)
        output.append(bounded)
    return output


@dataclass(frozen=True)
class PromptPacket:
    role: str
    system_prompt: str
    payload: dict[str, Any]
    manifest: dict[str, Any]


def make_prompt_packet(
    role: str,
    system_prompt: str,
    payload: dict[str, Any],
    *,
    optional_keys: tuple[str, ...] = (),
    max_chars: int | None = None,
) -> PromptPacket:
    """Enforce a role budget by dropping only explicitly optional sections.

    Authoritative question/contract/plan/binding fields are never sliced.  If
    required state alone exceeds the budget, the manifest reports that fact so
    it is observable instead of silently truncating semantic requirements.
    """
    budget = int(max_chars or ROLE_PACKET_BUDGETS.get(role, 8_000))
    # Packet assembly never truncates authoritative values.  Callers use the
    # explicit projection helpers for non-authoritative examples/telemetry.
    bounded_payload = dict(payload)
    dropped: list[str] = []
    for key in optional_keys:
        total = len(system_prompt) + len(canonical_json(bounded_payload))
        if total <= budget:
            break
        if key in bounded_payload:
            bounded_payload.pop(key, None)
            dropped.append(key)
    system_chars = len(system_prompt)
    payload_chars = len(canonical_json(bounded_payload))
    total_chars = system_chars + payload_chars
    sections = {
        key: len(canonical_json(value)) for key, value in bounded_payload.items()
    }
    manifest = {
        "role": role,
        "budget_chars": budget,
        "system_chars": system_chars,
        "payload_chars": payload_chars,
        "total_chars": total_chars,
        "approx_input_tokens": (total_chars + 3) // 4,
        "within_budget": total_chars <= budget,
        "dropped_optional_sections": dropped,
        "section_chars": sections,
        "section_hashes": {key: _digest(value) for key, value in bounded_payload.items()},
        "packet_hash": _digest({"system": system_prompt, "payload": bounded_payload}),
    }
    return PromptPacket(role, system_prompt, bounded_payload, manifest)
