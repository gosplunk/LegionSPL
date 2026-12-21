"""Bounded, structured semantic boundary telemetry; never confers authority."""
from __future__ import annotations

from functools import wraps
from itertools import islice
import hashlib
import json
from typing import Any

TRACE_VERSION = "1.0"
MAX_BOUNDARIES = 32
MAX_RECORD_BYTES = 65536
MAX_STRING_CHARS = 1024
MAX_CONTAINER_ITEMS = 32
_PRIVATE_KEYS = frozenset({
    "observed_values", "evidence", "raw_sample", "raw_samples", "sample_events",
    "raw_events", "events", "_raw", "raw_result", "results", "content",
    "representative_events", "field_samples_exact",
    "password", "token", "access_token", "api_key", "authorization", "credentials",
    "secret", "prompt", "system_prompt", "user_prompt",
})


def _bounded(value: Any, *, _depth: int = 0, _budget: list[int] | None = None) -> Any:
    """Copy only JSON-shaped metadata with bounded size and no event samples."""
    budget = _budget if _budget is not None else [512, 32768]
    if budget[0] <= 0 or _depth > 8:
        return {"trace_truncated": True, "type": type(value).__name__}
    budget[0] -= 1
    if isinstance(value, str):
        if (len(value) <= MAX_STRING_CHARS + 160
                and " <trace_truncated chars=" in value
                and " sha256=" in value and value.endswith(">")):
            budget[1] -= min(len(value), max(0, budget[1]))
            return value
        limit = min(MAX_STRING_CHARS, max(0, budget[1]))
        budget[1] -= min(len(value), limit)
        if len(value) > limit:
            digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
            return value[:limit] + f" <trace_truncated chars={len(value)} sha256={digest}>"
        return value
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        out = {}
        for position, (key, item) in enumerate(value.items()):
            if position >= MAX_CONTAINER_ITEMS or budget[0] <= 0:
                out["trace_truncated"] = True
                break
            if not isinstance(key, str):
                continue
            if key.casefold() in _PRIVATE_KEYS:
                continue
            out[key[:128]] = _bounded(item, _depth=_depth + 1, _budget=budget)
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value[:MAX_CONTAINER_ITEMS]:
            if budget[0] <= 0:
                break
            out.append(_bounded(item, _depth=_depth + 1, _budget=budget))
        if len(out) < len(value):
            out.append({"trace_truncated": True, "omitted_items": len(value) - len(out)})
        return out
    return {"trace_omitted_type": type(value).__name__}


def _mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _sequence(value: Any) -> list:
    return value[:MAX_CONTAINER_ITEMS] if isinstance(value, (list, tuple)) else []


def planner_projection(value: Any) -> dict:
    """Capture the model's structured proposal before normalization mutates it."""
    if not isinstance(value, dict):
        return {}
    keys = ("selected_tool", "intent", "likely_indexes", "likely_sourcetypes",
            "likely_fields", "filters", "tool_args", "analytical_plan", "source_decisions", "domain_field_choices")
    return {key: _bounded(value[key]) for key in keys if key in value}


def restriction_inventory(candidate: Any) -> list[dict]:
    """Describe proposed constraints, keeping their stage origin separate."""
    if not isinstance(candidate, dict):
        return []
    rows = []
    plan = candidate.get("analytical_plan", candidate)
    if isinstance(plan, dict):
        for number, dataset in enumerate(_sequence(plan.get("datasets"))):
            if not isinstance(dataset, dict):
                continue
            for field in ("index", "sourcetype", "source", "host", "datamodel"):
                if dataset.get(field):
                    rows.append(dict(kind="dataset", field=field, operator="eq", value=dataset[field], branch=number))
            for predicate in _sequence(dataset.get("filters")):
                if isinstance(predicate, dict):
                    rows.append(dict(kind="dataset_predicate", branch=number, **predicate))
        analysis = plan.get("analysis", {})
        if isinstance(analysis, dict):
            for phase in ("pre_aggregation_predicates", "post_aggregation_predicates"):
                for predicate in _sequence(analysis.get(phase)):
                    if isinstance(predicate, dict):
                        rows.append(dict(kind=phase, **predicate))
    for field in ("sourcetype", "index_expr", "filters"):
        if candidate.get(field):
            rows.append(dict(kind="binding_proposal", field=field, value=candidate[field]))
    args = candidate.get("tool_args", {})
    if isinstance(args, dict) and args.get("query"):
        from spl_semantic_coverage import _predicate_stages, _spl_comparison_predicates
        for stage in _predicate_stages(args["query"]):
            command = stage.strip().split(" ", 1)[0].casefold()
            if command in {"search", "where", "tstats"}:
                for field, operator, value in _spl_comparison_predicates(stage):
                    rows.append(dict(kind="spl_predicate", field=field, operator=operator, value=value))
    return rows[:128]


def boundary_record(name: str, state: dict, update: dict) -> dict:
    record: dict[str, Any] = {"version": TRACE_VERSION, "stage": name}
    if name == "ingest_question":
        record["question"] = _bounded(state.get("question", update.get("question", "")))
        record["requirement_contract"] = _bounded(update.get("analyst_requirement_contract", {}))
    if name == "planner":
        record["raw_planner_proposal"] = _bounded(update.get("raw_planner_proposal", {}))
    if isinstance(update.get("coverage_authority"), dict):
        record["coverage_authority"] = _bounded(update["coverage_authority"])
    candidates = {}
    for key in ("planner_output", "field_bind_output", "writer_output", "final_plan"):
        value = update.get(key)
        if not isinstance(value, dict):
            continue
        selected = planner_projection(value)
        for attr in ("index_expr", "sourcetype", "candidate_domains", "field_hints", "profile_native_fields", "source", "analytical_plan_status", "scope_reconciliation", "restriction_provenance"):
            if attr in value:
                selected[attr] = _bounded(value[attr])
        candidates[key] = selected
    record["candidates"] = candidates
    roles = _mapping(update.get("field_strategy_output")).get("roles", {})
    if isinstance(roles, dict):
        record["semantic_bindings"] = {
            role: {k: _bounded(v) for k, v in binding.items() if k in (
                "field", "expression", "selected_field", "binding", "binding_status",
                "binding_kind", "source", "reason_codes", "verified", "semantic_binding",
            )} for role, binding in islice(roles.items(), MAX_CONTAINER_ITEMS) if isinstance(binding, dict)
        }
    restrictions = []
    for origin, candidate in candidates.items():
        for item in restriction_inventory(candidate):
            restrictions.append({**item, "introduced_at": name, "state_key": origin,
                                 "authority": "UNVERIFIED_PROPOSAL"})
    record["restrictions"] = restrictions[:128]
    for key in ("requirement_validation_output", "semantic_coverage_output", "query_repair", "intent_scope_validation"):
        value = update.get(key)
        if isinstance(value, dict):
            record[key] = {k: _bounded(v) for k, v in value.items() if k in (
                "passed", "failures", "hard_failures", "reason_codes", "source",
                "attempted", "ok", "args", "validation_reason", "restrictions", "intent_scope", "coverage_authority",
            )}
    selection = update.get("semantic_candidate_output")
    if isinstance(selection, dict):
        record["candidate_selection"] = {k: _bounded(selection[k]) for k in (
            "blocked", "selected_candidate_id", "reason", "mode", "probes_used",
        ) if k in selection}
        selected = _mapping(selection.get("selected_candidate"))
        selected_evidence = {}
        for key, allowed in (
            ("live_evidence", ("status", "accepted", "rejected", "reason_codes", "score", "schema_score", "rows_returned", "total_rows", "zero_answer")),
            ("parser_validation", ("status", "passed", "available", "reason_code", "duration_ms", "commands")),
            ("zero_classification", ("status", "accepted", "classified", "reason_code")),
        ):
            value = _mapping(selected.get(key))
            if value:
                selected_evidence[key] = {field: _bounded(value[field]) for field in allowed if field in value}
        for key in ("candidate_id", "source", "validation_decision", "validation_reason"):
            if key in selected:
                selected_evidence[key] = _bounded(selected[key])
        record["candidate_evidence"] = selected_evidence
    data = update.get("splunk_data")
    if isinstance(data, dict):
        structured = _mapping(data.get("structured"))
        record["execution"] = {"present": bool(data), "total_rows": structured.get("total_rows"),
                               "row_count": len(structured["results"]) if isinstance(structured.get("results"), list) else None,
                               "query_args": _bounded(data.get("mapped_query", {}))}
    for key in ("validation_ok", "validation_reason", "supported"):
        if key in update:
            record[key] = update[key]
    record = _bounded(record)
    encoded = json.dumps(record, sort_keys=True, ensure_ascii=True)
    if len(encoded.encode("utf-8")) > MAX_RECORD_BYTES - 256:
        record = {"version": TRACE_VERSION, "stage": _bounded(name),
                  "trace_truncated": True,
                  "record_preview": encoded[:MAX_RECORD_BYTES // 4],
                  "original_record_sha256": hashlib.sha256(encoded.encode()).hexdigest()}
        encoded = json.dumps(record, sort_keys=True)
    record["boundary_sha256"] = hashlib.sha256(encoded.encode()).hexdigest()
    return record


def traced_node(name, function):
    @wraps(function)
    def invoke(state):
        from playbook_observation import call_observed_node
        update = call_observed_node(name, function, state)
        if not isinstance(update, dict):
            return update
        try:
            prior = _mapping(state).get("intent_fidelity_trace", [])
            trace = list(prior[:MAX_BOUNDARIES]) if isinstance(prior, list) else []
            if len(trace) < MAX_BOUNDARIES:
                trace.append(boundary_record(name, _mapping(state), update))
            update["intent_fidelity_trace"] = trace
        except Exception as exc:
            # Observability must not turn a completed node into a failure, nor
            # expose exception text which can contain model/event payloads.
            update["intent_fidelity_trace_status"] = "omitted:" + type(exc).__name__
        return update
    return invoke
