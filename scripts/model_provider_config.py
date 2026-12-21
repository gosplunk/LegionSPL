"""Connection identities over the existing inference-node registry.

No discovery or network calls occur while loading configuration. Legacy Ollama
settings remain intact; their deterministic connection IDs are migrated on save.
Provider transport is separate from this resolver and from output validation.
"""
from __future__ import annotations

import json
from typing import Any

from scripts.investigation_context import PROVIDERS

ASSIGNMENTS_KEY = "MODEL_ROLE_ASSIGNMENTS"
ROLE_ALIASES = {
    "planner": "OLLAMA_MODEL_QUERY_PLANNER", "planner_repair": "OLLAMA_MODEL_QUERY_PLANNER",
    "planner_fallback": "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK", "planner_fallback_repair": "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK",
    "writer": "OLLAMA_MODEL_QUERY_WRITER", "repair": "OLLAMA_MODEL_QUERY_REPAIR", "query_repair": "OLLAMA_MODEL_QUERY_REPAIR",
    "regex_sme": "REGEX_SME_MODEL",
    "security_relevance_peer": "OLLAMA_MODEL_ANALYST_REVIEWER",
    **{role: "OLLAMA_MODEL_" + role.upper() for role in (
        "analyst_reviewer", "security_reviewer", "peer_reviewer", "peer_reviewer_2", "evidence_reviewer",
        "agentic_continuation_reviewer", "final_summary")},
}


def canonical_role_key(role: str) -> str:
    return ROLE_ALIASES.get(role, role)


def parse_role_assignments(raw: str | dict | None) -> dict[str, dict[str, Any]]:
    if not raw:
        return {}
    try:
        payload = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        raise ValueError("Invalid model role assignments JSON") from None
    if not isinstance(payload, dict):
        raise ValueError("Model role assignments must be an object")
    allowed = set(ROLE_ALIASES.values())
    assignments = {}
    for role, row in payload.items():
        key = canonical_role_key(role)
        required = {"connection_id", "model_id"}
        optional = {"fallback_model_ids"} if key == "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK" else set()
        if (key not in allowed or not isinstance(row, dict) or not required <= set(row)
                or set(row) - required - optional):
            raise ValueError("Invalid model role assignment")
        connection_id, model_id = row["connection_id"], row["model_id"]
        if not isinstance(connection_id, str) or not connection_id or not isinstance(model_id, str) or not model_id or len(model_id) > 512 or any(ord(c) < 32 for c in model_id):
            raise ValueError("A connection ID and valid provider model ID are required")
        assignments[key] = {"connection_id": connection_id, "model_id": model_id}
        if "fallback_model_ids" in row:
            candidates = row["fallback_model_ids"]
            if (not isinstance(candidates, list) or not candidates or candidates[0] != model_id
                    or any(not isinstance(item, str) or not item.strip() or len(item) > 512
                           or any(ord(ch) < 32 for ch in item) for item in candidates)):
                raise ValueError("Invalid ordered planner fallback model IDs")
            assignments[key]["fallback_model_ids"] = list(candidates)
    return assignments


def _values(values=None):
    if values is not None:
        return values
    import scripts.runtime_config as runtime
    keys = (*runtime.MODEL_ASSIGNMENT_KEYS, *runtime.MODEL_PULL_EXTRA_KEYS)
    source = {key: runtime.get_model_assignment(key) for key in keys}
    source.update({key: runtime.get_runtime_setting(key, "inherit" if key == "REGEX_SME_MODE" else "")
                   for key in (*runtime.REGEX_SME_CONFIG_KEYS, ASSIGNMENTS_KEY)})
    source["_LEGACY_PLANNER_FALLBACK"] = runtime.get_runtime_setting("OLLAMA_MODEL_QUERY_PLANNER_FALLBACK", "")
    source["OLLAMA_HOST"] = runtime.get_ollama_host()
    return source


def resolve_connection(connection_id: str, *, registry=None, include_secret: bool = False) -> dict[str, Any]:
    from inference_nodes import NodeRegistry, public_connection_url
    registry = registry or NodeRegistry()
    node = registry.get(connection_id)
    if node is None:
        raise ValueError(f"model_connection_missing:{connection_id}")
    if not node.enabled:
        raise ValueError(f"model_connection_disabled:{connection_id}")
    result = {"connection_id": node.id, "connection_name": node.display_name, "provider": node.provider_type, "runner": node.runner_name,
              "endpoint": node.endpoint if include_secret else public_connection_url(node.endpoint), "verify_tls": node.verify_tls}
    if include_secret:
        result["api_key"] = registry.resolve_secret(node.api_key_secret_ref)
    return result


def _legacy_fallback_list(key: str, provider: str, model: str, source: dict) -> bool:
    original = str(source.get("_LEGACY_PLANNER_FALLBACK", source.get("OLLAMA_MODEL_QUERY_PLANNER_FALLBACK", ""))).strip()
    return key == "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK" and provider == "ollama" and "," in original and model == original


def fallback_candidates(role: dict, default: str) -> list[str]:
    if role.get("fallback_model_ids"):
        return list(role["fallback_model_ids"])
    if role.get("legacy_fallback_list"):
        return [item.strip() for item in default.split(",") if item.strip()]
    return [default]


def resolve_role_assignment(role_key: str, values=None, *, registry=None, include_secret: bool = False) -> dict[str, Any]:
    import scripts.runtime_config as runtime
    from inference_nodes import InferenceNode, NodeRegistry, stable_legacy_node_id, public_connection_url
    key = canonical_role_key(role_key)
    frozen = PROVIDERS.get() if values is None else None
    if frozen is not None and key in frozen:
        result = dict(frozen[key])
        if result.get("resolution_error"):
            raise ValueError(result["resolution_error"])
        if not include_secret:
            result.pop("api_key", None)
            result["endpoint"] = public_connection_url(result.get("endpoint", ""))
        return result
    source = _values(values)
    assignments = parse_role_assignments(source.get(ASSIGNMENTS_KEY, ""))
    mode = str(source.get("REGEX_SME_MODE", "inherit") or "inherit") if key == "REGEX_SME_MODEL" else "explicit"
    if key == "REGEX_SME_MODEL" and mode not in {"inherit", "explicit"}:
        raise ValueError("regex_sme_invalid_mode")
    if key == "REGEX_SME_MODEL" and mode == "inherit":
        return {**resolve_role_assignment("OLLAMA_MODEL_QUERY_WRITER", source, registry=registry, include_secret=include_secret),
                "role": key, "mode": "inherit"}
    registry = registry or NodeRegistry()
    if key in assignments:
        assignment = assignments[key]
        result = resolve_connection(assignment["connection_id"], registry=registry, include_secret=include_secret)
        return {**result, "role": key, "mode": mode, "model": assignment["model_id"], "assignment_explicit": True,
                **({"fallback_model_ids": assignment["fallback_model_ids"]} if "fallback_model_ids" in assignment else {}),
                "legacy_fallback_list": "fallback_model_ids" not in assignment and _legacy_fallback_list(key, result["provider"], assignment["model_id"], source)}
    endpoint = str(source.get("OLLAMA_HOST") or runtime.get_ollama_host()).rstrip("/")
    if key == "REGEX_SME_MODEL":
        endpoint = str(source.get("REGEX_SME_HOST") or endpoint).rstrip("/")
        model = str(source.get("REGEX_SME_MODEL", ""))
    else:
        # Legacy named profiles own writer/repair even when older per-role
        # fields remain populated. Explicit connection/model pairs above win.
        profile = str(source.get(runtime.MODEL_PROFILE_ENV_KEY, "")).strip()
        legacy_source = runtime.apply_model_profile(profile, source) if profile else source
        model = runtime.resolve_effective_model_assignments(legacy_source).get(key, "")
    node = next((n for n in registry.list() if n.provider_type == "ollama" and n.endpoint.rstrip("/") == endpoint), None)
    if node is None:
        node = InferenceNode(id=stable_legacy_node_id(endpoint), display_name="Primary Ollama" if key != "REGEX_SME_MODEL" else "Regex Ollama",
                             enabled=True, ollama_url=endpoint, legacy=True)
    if not node.enabled:
        raise ValueError(f"model_connection_disabled:{node.id}")
    result = {"role": key, "mode": mode, "connection_id": node.id, "connection_name": node.display_name,
              "provider": "ollama", "runner": "ollama", "model": model, "endpoint": endpoint if include_secret else public_connection_url(endpoint), "verify_tls": node.verify_tls,
              "assignment_explicit": False, "legacy_fallback_list": _legacy_fallback_list(key, "ollama", model, source)}
    if include_secret:
        result["api_key"] = registry.resolve_secret(node.api_key_secret_ref)
    return result


def effective_role_assignments(values=None, *, registry=None, include_secret=False) -> dict[str, dict[str, Any]]:
    import scripts.runtime_config as runtime
    source = _values(values)
    return {key: resolve_role_assignment(key, source, registry=registry, include_secret=include_secret)
            for key in (*runtime.MODEL_ASSIGNMENT_KEYS, *runtime.MODEL_PULL_EXTRA_KEYS, "REGEX_SME_MODEL")}


def migrate_role_assignments(values: dict[str, str], *, registry=None) -> dict[str, str]:
    """Pure, repeatable migration. Keep old host/model fields as rollback information."""
    import scripts.runtime_config as runtime
    result = dict(values)
    assignments = parse_role_assignments(values.get(ASSIGNMENTS_KEY, ""))
    # Preserve explicit pairs even when their endpoint needs repair. A connection
    # edit must be able to restore that same ID without resolving a replacement.
    if values.get("REGEX_SME_MODE", "inherit") == "inherit":
        assignments.pop("REGEX_SME_MODEL", None)
    for key in (*runtime.MODEL_ASSIGNMENT_KEYS, *runtime.MODEL_PULL_EXTRA_KEYS, "REGEX_SME_MODEL"):
        if key in assignments or (key == "REGEX_SME_MODEL" and values.get("REGEX_SME_MODE", "inherit") == "inherit"):
            continue
        role = resolve_role_assignment(key, values, registry=registry)
        if not role["model"]:
            continue
        assignments[key] = {"connection_id": role["connection_id"], "model_id": role["model"]}
    result[ASSIGNMENTS_KEY] = json.dumps(assignments, sort_keys=True)
    return result


def migration_connections(values: dict[str, str], *, registry=None):
    """Return current nodes plus legacy endpoints needed for a lossless migration."""
    from inference_nodes import InferenceNode, NodeRegistry
    registry = registry or NodeRegistry()
    nodes = registry.list()
    known = {node.id for node in nodes}
    for role in effective_role_assignments(values, registry=registry).values():
        if role["connection_id"] not in known:
            nodes.append(InferenceNode(id=role["connection_id"], display_name=role["connection_name"], enabled=True,
                                       ollama_url=role["endpoint"], legacy=True))
            known.add(role["connection_id"])
    return nodes


def freeze_role_assignments(values: dict[str, str], *, registry=None) -> dict[str, dict[str, Any]]:
    """Freeze even a broken conditional role; fail only if its stage is invoked."""
    import scripts.runtime_config as runtime
    from inference_nodes import NodeRegistry
    registry = registry or NodeRegistry()
    result = {}
    with registry._lock:
        for key in (*runtime.MODEL_ASSIGNMENT_KEYS, *runtime.MODEL_PULL_EXTRA_KEYS, "REGEX_SME_MODEL"):
            try:
                result[key] = resolve_role_assignment(key, values, registry=registry, include_secret=True)
            except ValueError as exc:
                result[key] = {"role": key, "resolution_error": str(exc)}
    return result
