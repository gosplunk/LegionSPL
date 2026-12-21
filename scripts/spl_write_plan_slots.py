#!/usr/bin/env python3
"""Apply field discovery coalesce hints into constrained WritePlan slots."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from spl_query_schema import AnalyticalPlan, FieldNormalization, WritePlan

ROLE_GROUP_ALIASES: dict[str, tuple[str, ...]] = {
    "user": ("user", "user_name", "username", "actor", "failed_user"),
    "src_ip": ("src_ip", "src", "srcip", "clientip", "ip", "sourceip", "remote_ip"),
    "dest_ip": ("dest_ip", "destinationip", "destination_ip", "dest"),
    "src_port": ("src_port", "srcport", "source_port", "sourceport", "sport"),
    "dest_port": ("dest_port", "destport", "destination_port", "destinationport", "dstport", "dport"),
    "host": ("host", "computer", "dest"),
    "status": ("status", "status_code", "sc_status"),
    "http_status": ("http_status", "status", "status_code", "sc_status", "response_code"),
    "action": ("action", "eventname", "event_name"),
    "operation": ("operation", "eventname", "event_name", "action"),
    "process": ("process", "process_name", "image", "new_process_name", "newprocessname", "exe", "comm"),
    "process_name": ("process_name", "process", "image", "new_process_name", "newprocessname", "exe", "comm"),
    "process_path": ("process_path", "executable_path", "image", "new_process_name", "newprocessname", "exe"),
    "uri": ("uri", "uri_path", "url", "url_path"),
    "user_agent": ("useragent", "user_agent", "http_user_agent"),
    "method": ("method", "http_method", "verb"),
    "authentication_outcome": ("authentication_outcome",),
}


EVIDENCE_BACKED_SEMANTIC_ROLES = frozenset(
    {"http_method", "http_status", "src_ip", "dest_ip", "src_port", "dest_port", "user", "authentication_outcome", "process_name", "process_path"}
)


def _project_authentication_predicate(
    predicate: dict[str, Any],
    projection: dict[str, Any],
) -> dict[str, Any] | None:
    operator = str(predicate.get("operator", "")).strip().casefold()
    raw_values = predicate.get("value")
    canonical_values = raw_values if operator in {"in", "not_in"} and isinstance(raw_values, list) else [raw_values]
    mapped = [projection.get(str(value).strip().casefold()) for value in canonical_values]
    if not mapped or any(not isinstance(item, dict) for item in mapped):
        return None
    fields = {str(item.get("field", "")).strip() for item in mapped}
    if len(fields) != 1 or not next(iter(fields), ""):
        return None
    source_values: list[Any] = []
    for item in mapped:
        item_operator = str(item.get("operator", "")).strip().casefold()
        item_value = item.get("value")
        if item_operator == "eq":
            values = [item_value]
        elif item_operator == "in" and isinstance(item_value, list):
            values = item_value
        else:
            return None
        for value in values:
            if value not in source_values:
                source_values.append(value)
    negative = operator in {"neq", "not_in"}
    return {
        "field": next(iter(fields)),
        "operator": ("neq" if negative else "eq") if len(source_values) == 1 else ("not_in" if negative else "in"),
        "value": source_values[0] if len(source_values) == 1 else source_values,
    }


def _coalesce_hints(field_bind: dict[str, Any]) -> dict[str, str]:
    raw = field_bind.get("coalesce_hints", {})
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for role, expr in raw.items():
        text = str(expr or "").strip()
        if text:
            out[str(role).strip()] = text
    return out


def apply_field_bind_slots(
    plan: WritePlan,
    field_bind: dict[str, Any] | None,
    *,
    intent: str = "",
    field_strategy: dict[str, Any] | None = None,
) -> WritePlan:
    """Inject only trusted coalesce expressions before aggregation."""
    source = field_bind if isinstance(field_bind, dict) else {}
    if isinstance(field_strategy, dict):
        source = {"coalesce_hints": field_strategy.get("trusted_coalesce_hints", {})}
    if not source:
        return plan
    hints = _coalesce_hints(source)
    if not hints:
        return plan

    updated = deepcopy(plan)
    existing_evals = {
        seg.lower()
        for seg in updated.extra_pipeline
        if isinstance(seg, str) and seg.lower().startswith("eval ")
    }
    new_evals: list[str] = []

    for role, expr in hints.items():
        targets = ROLE_GROUP_ALIASES.get(role, (role,))
        matched_fields: list[str] = []
        for field_name in updated.group_by:
            if field_name.lower() in {t.lower() for t in targets}:
                matched_fields.append(field_name)
        if not matched_fields and role in {"user", "src_ip", "host"}:
            # Prefer canonical output field names for common roles when group_by empty.
            canonical = {"user": "user", "src_ip": "src_ip", "host": "host"}.get(role, role)
            if canonical not in updated.group_by:
                updated.group_by.append(canonical)
                matched_fields = [canonical]
        for field_name in matched_fields:
            eval_seg = f"eval {field_name}={expr}"
            if eval_seg.lower() not in existing_evals:
                new_evals.append(eval_seg)
                existing_evals.add(eval_seg.lower())

    if new_evals:
        updated.extra_pipeline = new_evals + list(updated.extra_pipeline)
    return updated


def group_by_from_role_mappings(
    field_bind: dict[str, Any] | None,
    *,
    intent: str = "",
    field_strategy: dict[str, Any] | None = None,
) -> list[str]:
    """Suggest group-by fields, preferring live-trusted strategy mappings."""
    source = field_bind if isinstance(field_bind, dict) else {}
    if isinstance(field_strategy, dict):
        source = {"role_mappings": field_strategy.get("trusted_role_mappings", {})}
    if not source:
        return []
    mappings = source.get("role_mappings", {})
    if not isinstance(mappings, dict):
        return []
    fields: list[str] = []
    for role in ("user", "src_ip", "host", "status", "method", "uri", "user_agent", "action"):
        names = mappings.get(role, [])
        if isinstance(names, list) and names:
            pick = str(names[0]).strip()
            if pick and pick not in fields:
                fields.append(pick)
    return fields[:6]


def apply_analytical_field_bindings(
    plan: AnalyticalPlan,
    field_strategy: dict[str, Any] | None,
    *,
    literal_fields: set[str] | None = None,
) -> AnalyticalPlan:
    """Bind verified aliases while preserving analyst-explicit native sources."""
    literal_fields = set(literal_fields or ())
    strategy = field_strategy if isinstance(field_strategy, dict) else {}
    roles = strategy.get("roles", {}) if isinstance(strategy.get("roles"), dict) else {}
    updated = deepcopy(plan)
    normalizations = {item.output: item for item in updated.normalizations}
    referenced = set(updated.dimensions)
    referenced.update(updated.output_fields)
    for predicate in updated.pre_aggregation_predicates:
        referenced.add(str(predicate.get("field") or predicate.get("semantic_role") or "").strip())
    for group in updated.pre_aggregation_predicate_groups:
        for predicate in group.members:
            referenced.add(
                str(predicate.get("field") or predicate.get("semantic_role") or "").strip()
            )
    for measure in updated.measures:
        field_name = str(measure.get("field", "")).strip()
        if field_name:
            referenced.add(field_name)
        condition = measure.get("condition")
        if isinstance(condition, dict):
            referenced.add(str(condition.get("field") or condition.get("semantic_role") or "").strip())
    for branch in updated.datasets:
        for predicate in branch.filters:
            referenced.add(str(predicate.get("field") or predicate.get("semantic_role") or "").strip())

    for role, data in roles.items():
        if not isinstance(data, dict):
            continue
        role_name = str(role).strip()
        aliases = ROLE_GROUP_ALIASES.get(role_name, (role_name,))
        output = (
            role_name
            if any(name.casefold() == role_name.casefold() for name in referenced)
            else next(
                (
                    name
                    for name in referenced
                    if name.casefold() in {item.casefold() for item in aliases}
                ),
                role_name,
            )
        )
        declared_normalization = data.get("normalization", {})
        if (
            str(data.get("semantic_role", "")).strip()
            and isinstance(declared_normalization, dict)
            and str(declared_normalization.get("output", "")).strip()
        ):
            output = str(declared_normalization["output"]).strip()
        if output in literal_fields:
            # Discovery aliases cannot replace a specifically requested source.
            continue
        trusted = [
            str(item).strip()
            for item in data.get("trusted_fields", [])
            if str(item).strip()
        ]
        semantic_role = str(data.get("semantic_role", "")).strip().casefold()
        if semantic_role in EVIDENCE_BACKED_SEMANTIC_ROLES and data.get("binding_status") != "verified":
            if any(str(name).strip().casefold() == semantic_role for name in referenced):
                code = next(
                    (
                        str(item).strip()
                        for item in data.get("reason_codes", [])
                        if str(item).strip()
                    ),
                    f"SEMANTIC_BINDING_UNRESOLVED:{semantic_role}",
                )
                if not any(
                    isinstance(item, dict)
                    and str(item.get("semantic_role", "")).strip().casefold() == semantic_role
                    for item in updated.unresolved_requirements
                ):
                    updated.unresolved_requirements.append(
                        {
                            "semantic_role": semantic_role,
                            "required": True,
                            "reason": code,
                        }
                    )
            continue
        semantic_placeholder_referenced = bool(
            semantic_role
            and any(str(name).strip().casefold() == semantic_role for name in referenced)
        )
        if not trusted or (output not in referenced and not semantic_placeholder_referenced):
            continue
        if semantic_role == "authentication_outcome":
            projection = data.get("predicate_projection", {})
            if not isinstance(projection, dict) or not projection:
                continue
            projected_predicates: list[dict[str, Any]] = []
            projection_failed = False

            def project_in_place(items: list[dict[str, Any]]) -> None:
                nonlocal projection_failed
                for item in items:
                    if str(item.get("semantic_role", "")).strip().casefold() != semantic_role:
                        continue
                    projected = _project_authentication_predicate(item, projection)
                    if projected is None:
                        projection_failed = True
                        continue
                    item.clear()
                    item.update(projected)

            project_in_place(updated.pre_aggregation_predicates)
            for group in updated.pre_aggregation_predicate_groups:
                project_in_place(group.members)
            for measure in updated.measures:
                condition = measure.get("condition")
                if isinstance(condition, dict):
                    project_in_place([condition])
            for branch in updated.datasets:
                kept: list[dict[str, Any]] = []
                for item in branch.filters:
                    if str(item.get("semantic_role", "")).strip().casefold() == semantic_role:
                        projected = _project_authentication_predicate(item, projection)
                        if projected is None:
                            projection_failed = True
                        else:
                            projected_predicates.append(projected)
                    else:
                        kept.append(item)
                branch.filters = kept
            existing_keys = {
                (str(item.get("field", "")).casefold(), str(item.get("operator", "")).casefold(), repr(item.get("value")))
                for item in updated.pre_aggregation_predicates
            }
            for item in projected_predicates:
                key = (str(item.get("field", "")).casefold(), str(item.get("operator", "")).casefold(), repr(item.get("value")))
                if key not in existing_keys:
                    updated.pre_aggregation_predicates.append(item)
                    existing_keys.add(key)

            if updated.ratios:
                denominator_names = {
                    str(item.get("denominator", "")).strip()
                    for item in updated.ratios
                    if str(item.get("denominator", "")).strip()
                }
                attempt_scope = data.get("attempt_scope_predicate", {})
                if not isinstance(attempt_scope, dict) or not attempt_scope:
                    updated.unresolved_requirements.append(
                        {
                            "semantic_role": "authentication_denominator",
                            "required": True,
                            "reason": "AUTHENTICATION_DENOMINATOR_UNRESOLVED",
                        }
                    )
                else:
                    for measure in updated.measures:
                        if str(measure.get("name", "")).strip() in denominator_names and not isinstance(measure.get("condition"), dict):
                            measure["condition"] = deepcopy(attempt_scope)
            if projection_failed:
                updated.unresolved_requirements.append(
                    {
                        "semantic_role": semantic_role,
                        "required": True,
                        "reason": "AUTHENTICATION_OUTCOME_PROJECTION_UNRESOLVED",
                    }
                )
            continue
        existing = normalizations.get(output)
        if existing and existing.kind in {"rex", "spath"} and strategy.get("raw_parse_required"):
            continue
        binding_normalization = data.get("normalization", {})
        if semantic_role in EVIDENCE_BACKED_SEMANTIC_ROLES and isinstance(binding_normalization, dict):
            normalization_payload = dict(binding_normalization)
            normalization_payload["output"] = output
            replacement = FieldNormalization.from_dict(normalization_payload)
        else:
            replacement = FieldNormalization(
                output=output,
                kind="native" if len(trusted) == 1 else "coalesce",
                fields=trusted,
            )
        if existing:
            index = updated.normalizations.index(existing)
            updated.normalizations[index] = replacement
        else:
            updated.normalizations.append(replacement)
        normalizations[output] = replacement

        if semantic_role in EVIDENCE_BACKED_SEMANTIC_ROLES:
            aliases_l = {
                item.casefold()
                for item in (*aliases, role_name, semantic_role)
            }
            for predicate in updated.pre_aggregation_predicates:
                if str(predicate.get("semantic_role", "")).strip().casefold() == semantic_role:
                    predicate["field"] = output
                    predicate.pop("semantic_role", None)
            for group in updated.pre_aggregation_predicate_groups:
                for predicate in group.members:
                    if str(predicate.get("semantic_role", "")).strip().casefold() == semantic_role:
                        predicate["field"] = output
                        predicate.pop("semantic_role", None)
            for measure in updated.measures:
                condition = measure.get("condition")
                if not isinstance(condition, dict):
                    continue
                if str(condition.get("semantic_role", "")).strip().casefold() == semantic_role:
                    condition["field"] = output
                    condition.pop("semantic_role", None)
                elif str(condition.get("field", "")).strip().casefold() in aliases_l:
                    condition["field"] = output
            moved: list[dict[str, Any]] = []
            for branch in updated.datasets:
                kept: list[dict[str, Any]] = []
                for predicate in branch.filters:
                    predicate_role = str(predicate.get("semantic_role", "")).strip().casefold()
                    if predicate_role == semantic_role:
                        rebound = deepcopy(predicate)
                        rebound["field"] = output
                        rebound.pop("semantic_role", None)
                        moved.append(rebound)
                    elif str(predicate.get("field", "")).strip().casefold() in aliases_l:
                        rebound = deepcopy(predicate)
                        rebound["field"] = output
                        moved.append(rebound)
                    else:
                        kept.append(predicate)
                branch.filters = kept
            existing_keys = {
                (
                    str(item.get("field", "")).casefold(),
                    str(item.get("operator", "")).casefold(),
                    repr(item.get("value")),
                )
                for item in updated.pre_aggregation_predicates
            }
            for predicate in moved:
                key = (
                    str(predicate.get("field", "")).casefold(),
                    str(predicate.get("operator", "")).casefold(),
                    repr(predicate.get("value")),
                )
                if key not in existing_keys:
                    updated.pre_aggregation_predicates.append(predicate)
                    existing_keys.add(key)

    referenced_fields = set(updated.dimensions)
    referenced_fields.update(updated.output_fields)
    for measure in updated.measures:
        if str(measure.get("field", "")).strip():
            referenced_fields.add(str(measure["field"]).strip())
        condition = measure.get("condition")
        if isinstance(condition, dict) and str(condition.get("field", "")).strip():
            referenced_fields.add(str(condition["field"]).strip())
    for predicate in updated.pre_aggregation_predicates:
        if str(predicate.get("field", "")).strip():
            referenced_fields.add(str(predicate["field"]).strip())
    for group in updated.pre_aggregation_predicate_groups:
        for predicate in group.members:
            if str(predicate.get("field", "")).strip():
                referenced_fields.add(str(predicate["field"]).strip())
    for intersection in updated.intersections:
        referenced_fields.update(
            str(item).strip()
            for item in intersection.get("fields", [])
            if str(item).strip()
        )
    for canonical in ("src_ip", "dest_ip", "src_port", "dest_port"):
        if canonical in literal_fields:
            continue
        if any(
            name.casefold() == canonical.casefold()
            for name in referenced_fields
        ) and not any(
            item.output.casefold() == canonical.casefold()
            for item in updated.normalizations
        ):
            aliases = {
                item.casefold()
                for item in ROLE_GROUP_ALIASES[canonical]
            }
            source = next(
                (
                    item.output
                    for item in updated.normalizations
                    if item.output.casefold() in aliases
                    or any(field.casefold() in aliases for field in item.fields)
                ),
                "",
            )
            if source:
                replacement = FieldNormalization(
                    output=canonical,
                    kind="native",
                    fields=[source],
                )
                updated.normalizations.append(replacement)
                normalizations[canonical] = replacement

    def bound_field(field_name: Any) -> str:
        name = str(field_name or "").strip()
        if not name or name in literal_fields:
            return name
        exact = next(
            (
                item.output
                for item in updated.normalizations
                if item.output.casefold() == name.casefold()
            ),
            "",
        )
        if exact:
            return exact
        return name

    updated.dimensions = [bound_field(item) for item in updated.dimensions]
    for measure in updated.measures:
        if str(measure.get("field", "")).strip():
            measure["field"] = bound_field(measure["field"])
        condition = measure.get("condition")
        if isinstance(condition, dict) and str(condition.get("field", "")).strip():
            condition["field"] = bound_field(condition["field"])
    for intersection in updated.intersections:
        intersection["fields"] = [
            bound_field(item) for item in intersection.get("fields", [])
        ]
    for branch in updated.datasets:
        for predicate in branch.filters:
            if str(predicate.get("field", "")).strip():
                predicate["field"] = bound_field(predicate["field"])
    for predicate in updated.pre_aggregation_predicates:
        if str(predicate.get("field", "")).strip():
            predicate["field"] = bound_field(predicate["field"])
    for group in updated.pre_aggregation_predicate_groups:
        for predicate in group.members:
            if str(predicate.get("field", "")).strip():
                predicate["field"] = bound_field(predicate["field"])
    return updated
