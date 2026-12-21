#!/usr/bin/env python3
"""Strict factual rendering for Phase 6 compiler-authoritative results."""

from __future__ import annotations

from typing import Any


def _safe(value: Any, *, limit: int = 180) -> str:
    text = str(value if value is not None else "null").replace("\r", " ").replace("\n", " ")
    text = text.replace("`", "'").strip()
    return text if len(text) <= limit else text[: max(1, limit - 1)] + "…"


def _zero_status(output: dict[str, Any]) -> str:
    candidates = output.get("semantic_candidates", {}) if isinstance(output.get("semantic_candidates"), dict) else {}
    selected = candidates.get("selected_candidate", {}) if isinstance(candidates, dict) else {}
    zero = selected.get("zero_classification", {}) if isinstance(selected, dict) else {}
    return str(zero.get("status", "")).strip()


def render_factual_result(output: dict[str, Any]) -> str:
    """Render only values already approved by deterministic validation."""
    if output.get("execution_status") in {"error", "incomplete", "not_executed"}:
        return ("- **Evidence**: No complete verified result is available "
                f"({output['execution_status']}). No absence-of-events conclusion is supported.")
    from spl_summary_authority import verified_scoped_record_summary_eligibility
    scoped_records, _ = verified_scoped_record_summary_eligibility(output)
    if scoped_records:
        args = output['query_args']
        labels = [f"`{_safe(row['index'])}/{_safe(row['sourcetype'])}`"
                  for row in output['coverage_authority']['datasets']]
        lines = [f"- **Searched scope**: {', '.join(labels)}, "
                 f"`{_safe(args['earliest_time'], limit=60)}` to `{_safe(args['latest_time'], limit=60)}`."]
        count = output['rows_returned']
        if count == 0:
            lines.append('- **Result**: No matching records were returned in the searched sources and time window.')
        else:
            noun = 'record' if count == 1 else 'records'
            lines.append(f'- **Result**: The validated search returned {count} matching {noun}. See the supporting results table.')
        lines.append('- **Coverage**: This result applies to the searched scope; it does not establish complete environment coverage or a unique attempt count.')
        return '\n'.join(lines)
    query_args = output.get("query_args", {}) if isinstance(output.get("query_args"), dict) else {}
    earliest = _safe(query_args.get("earliest_time", "unknown"), limit=60)
    latest = _safe(query_args.get("latest_time", "now"), limit=60)
    rows = output.get("spl_results_preview", []) if isinstance(output.get("spl_results_preview"), list) else []
    rows = [row for row in rows if isinstance(row, dict)]
    zero_status = _zero_status(output)
    lines = [f"- **Scope**: `{earliest}` to `{latest}` using the validated read-only query."]
    if zero_status == "NO_DATA_IN_SCOPE":
        lines.append("- **Result**: No events were present in the selected dataset and time range.")
        lines.append("- **Validation**: Dataset absence was distinguished from an unresolved semantic binding.")
        return "\n".join(lines)
    if not rows and zero_status != "VALIDATED_ZERO":
        lines.append("- **Result**: No result rows were returned; a zero event count has not been established.")
        return "\n".join(lines)
    if zero_status == "VALIDATED_ZERO":
        lines.append("- **Result**: The validated query returned zero matching events.")
        lines.append("- **Validation**: The dataset and required semantic bindings were verified; zero is a valid result.")
        return "\n".join(lines)

    first = rows[0]
    if len(rows) == 1:
        facts = ", ".join(f"`{_safe(key, limit=80)}={_safe(value)}`" for key, value in first.items())
        lines.append(f"- **Result**: {facts}.")
    else:
        materialization = output.get('ranked_result_materialization') or {}
        if materialization.get('requested_limit') == len(rows) and output.get('requested_answer_complete'):
            lines.append(f"- **Result**: All `{len(rows)}` requested ranked rows were returned completely.")
        else:
            lines.append(f"- **Result**: The validated query returned `{len(rows)}` displayed result rows.")
        previews: list[str] = []
        for row in rows[:3]:
            previews.append(", ".join(f"{_safe(k, limit=60)}={_safe(v, limit=100)}" for k, v in row.items()))
        lines.append("- **Leading rows**: " + " | ".join(f"`{item}`" for item in previews))
    lines.append("- **Validation**: Required analyst semantics and result schema/invariants passed.")
    return "\n".join(lines)
