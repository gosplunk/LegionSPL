"""Settings serialization over the existing registry and runtime configuration."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import replace

from scripts.model_provider_config import (
    ASSIGNMENTS_KEY, ROLE_ALIASES, fallback_candidates, parse_role_assignments,
    resolve_role_assignment,
)


def role_descriptors(values=None, *, registry=None, include_secret=False) -> dict:
    import runtime_config as runtime
    from inference_nodes import NodeRegistry
    registry = registry or NodeRegistry()
    roles = {}
    for key in (*runtime.MODEL_ASSIGNMENT_KEYS, *runtime.MODEL_PULL_EXTRA_KEYS, "REGEX_SME_MODEL"):
        try:
            roles[key] = resolve_role_assignment(key, values, registry=registry, include_secret=include_secret)
            if not include_secret:
                from scripts.config_health import public_url
                roles[key]["endpoint"] = public_url(roles[key].get("endpoint", ""))
        except ValueError:
            # A broken assignment must remain visible and repairable in Settings.
            source = values if values is not None else {ASSIGNMENTS_KEY: runtime.get_runtime_setting(ASSIGNMENTS_KEY, "")}
            try:
                pair = parse_role_assignments(source.get(ASSIGNMENTS_KEY, "")).get(key, {})
            except ValueError:
                pair = {}
            roles[key] = dict(role=key, mode="invalid", connection_id=pair.get("connection_id", ""),
                              model=pair.get("model_id", ""), provider="", endpoint="", config_error=True)
    return roles


def public_pairs(roles: dict) -> dict:
    return {key: {"connection_id": role.get("connection_id", ""), "model_id": role.get("model", ""),
                  **({"fallback_model_ids": role["fallback_model_ids"]} if role.get("fallback_model_ids") else {})}
            for key, role in roles.items()}


def connection_snapshot(values=None, *, registry=None, include_secret=False) -> dict:
    from inference_nodes import NodeRegistry
    registry = registry or NodeRegistry()
    nodes = registry.list()
    connections = {node.id: dict(connection_id=node.id, display_name=node.display_name, provider=node.provider_type,
                                endpoint=node.endpoint, runner=node.runner_name, verify_tls=node.verify_tls, enabled=node.enabled,
                                **({"api_key": registry.resolve_secret(node.api_key_secret_ref)} if include_secret else {}))
                   for node in nodes}
    # Legacy dedicated regex endpoints are part of migration even before a registry save.
    for role in role_descriptors(values, registry=registry, include_secret=include_secret).values():
        if role.get("connection_id") and role.get("endpoint") and role["connection_id"] not in connections:
            connections[role["connection_id"]] = {**role, "enabled": True, "display_name": role.get("connection_name", "Legacy Ollama")}
    return connections


def public_connections(values=None, *, registry=None) -> list:
    from inference_nodes import NodeRegistry
    registry = registry or NodeRegistry()
    nodes = {node.id: node.public_dict() for node in registry.list()}
    for cid, role in connection_snapshot(values, registry=registry).items():
        if cid not in nodes:
            nodes[cid] = dict(id=cid, display_name=role["display_name"], enabled=True, provider_type=role["provider"],
                              base_url=role["endpoint"], runner=role.get("runner", role["provider"]), model_ids=[], api_key_configured=False, legacy=True,
                              ollama={"url": role["endpoint"]}, telemetry={"configured": False})
    return list(nodes.values())


def apply_role_edits(values: dict, pairs: dict, *, registry=None) -> dict:
    """Validate pairs without inference or modifying legacy rollback settings."""
    parsed = parse_role_assignments(values.get(ASSIGNMENTS_KEY, ""))
    for key, pair in parse_role_assignments(pairs).items():
        old = parsed.get(key, {})
        # Older clients echo just the primary pair during unrelated edits.
        if (old.get("fallback_model_ids") and "fallback_model_ids" not in pair
                and all(old.get(field) == pair[field] for field in ("connection_id", "model_id"))):
            continue
        parsed[key] = pair
    merged = {**values, ASSIGNMENTS_KEY: json.dumps(parsed, sort_keys=True)}
    if merged.get("REGEX_SME_MODE", "inherit") == "inherit":
        parsed.pop("REGEX_SME_MODEL", None)
        merged[ASSIGNMENTS_KEY] = json.dumps(parsed, sort_keys=True)
    for key in parsed:
        resolve_role_assignment(key, merged, registry=registry)
    return merged


def provider_payload(values: dict, *, registry=None) -> dict:
    from scripts.model_library_metadata import model_library_metadata_map
    saved = role_descriptors(values, registry=registry)
    active = role_descriptors(registry=registry)
    connections = public_connections(values, registry=registry)
    ids = [model for connection in connections for model in connection.get("model_ids", [])]
    ids.extend(role.get("model", "") for role in (*saved.values(), *active.values()))
    return {"model_connections": connections,
            "role_assignments": public_pairs(saved), "active_role_assignments": public_pairs(active),
            "model_library_metadata": model_library_metadata_map(ids)}


ROLE_LABELS = {
    "OLLAMA_MODEL_QUERY_PLANNER": "Planner", "OLLAMA_MODEL_ANALYST_REVIEWER": "Analyst Reviewer",
    "OLLAMA_MODEL_QUERY_PLANNER_FALLBACK": "Planner Fallback", "OLLAMA_MODEL_QUERY_WRITER": "SPL Writer",
    "OLLAMA_MODEL_QUERY_REPAIR": "Query Repair", "OLLAMA_MODEL_PEER_REVIEWER": "Peer Reviewer 1",
    "OLLAMA_MODEL_PEER_REVIEWER_2": "Peer Reviewer 2", "OLLAMA_MODEL_SECURITY_REVIEWER": "Security Reviewer",
    "OLLAMA_MODEL_EVIDENCE_REVIEWER": "Evidence Reviewer", "OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER": "Continuation Reviewer",
    "OLLAMA_MODEL_FINAL_SUMMARY": "Final Summary", "REGEX_SME_MODEL": "Regex / REX Specialist",
}


def validate_connection_role_edits(values, nodes, *, registry, strict: bool = True, implicit_provider_id: str = "") -> list[dict]:
    """Validate affected references offline; probes may report draft warnings."""
    from scripts.model_provider_config import migrate_role_assignments
    before = {node.id: node for node in registry.list()}
    after = {node.id: node for node in nodes}
    migrated = migrate_role_assignments(values, registry=registry)
    roles = role_descriptors(values, registry=registry)
    class ProposedRegistry:
        def get(self, connection_id):
            return after.get(connection_id)
        def list(self, **kwargs):
            return [node for node in nodes if kwargs.get("include_disabled", True) or node.enabled]
    proposed_registry = ProposedRegistry()
    impacts, invalid = [], []
    for key, role in roles.items():
        cid = role.get("connection_id", "")
        old, new = before.get(cid), after.get(cid)
        if old == new or (implicit_provider_id and cid == implicit_provider_id and new is None):
            continue
        label = ROLE_LABELS.get(key, key)
        try:
            resolved = resolve_role_assignment(key, migrated, registry=proposed_registry)
            if not resolved.get("model"):
                raise ValueError("no model is assigned")
            candidates = fallback_candidates(resolved, resolved["model"])
            if old and any(model in old.model_ids for model in candidates) and not any(model in new.model_ids for model in candidates):
                raise ValueError("the assigned model was removed from this connection's model list")
        except ValueError as exc:
            reason = str(exc)
            if reason.startswith("model_connection_"):
                reason = "the assigned connection is missing or disabled"
            invalid.append(f"{label}: {reason}")
            if not strict:
                impacts.append({"role": key, "label": label, "connection_id": cid,
                                "changed": ["assignment"], "recheck_required": True, "warning": reason})
            continue
        changed = []
        if old is None or old.endpoint != new.endpoint:
            changed.append("endpoint")
        if old is None or old.provider_type != new.provider_type:
            changed.append("transport")
        if old is None or old.runner_name != new.runner_name:
            changed.append("runner")
        if old is None or old.model_ids != new.model_ids:
            changed.append("model list")
        if changed:
            impacts.append({"role": key, "label": label, "connection_id": cid,
                            "changed": changed, "recheck_required": True})
    if invalid and strict:
        raise ValueError("Reassign affected roles before saving: " + "; ".join(invalid))
    return impacts


def save_connections(rows, values, *, registry, env_path, write_env, implicit_provider_id: str = "") -> list[dict]:
    """Commit the registry and first role migration together in this process.

    New investigations take the same registry lock while resolving their
    snapshot. Failure restores the persisted bytes and the environment key.
    """
    from scripts.model_provider_config import migrate_role_assignments
    with registry._lock:
        assigned = {role["connection_id"] for role in role_descriptors(values, registry=registry).values()
                    if role.get("connection_id")}
        # Existing dangling references must not prevent adding a replacement
        # connection. Only deletion/disable of a currently present connection is guarded.
        assigned.intersection_update(node.id for node in registry.list())
        prepared, _secrets = registry.prepare_connections(rows)
        stored_pairs = parse_role_assignments(values.get(ASSIGNMENTS_KEY, ""))
        if implicit_provider_id and any(pair["connection_id"] == implicit_provider_id for pair in stored_pairs.values()):
            implicit_provider_id = ""
        # A new compatible service must not turn the implicit localhost default
        # into a saved connection or bind that default's roles to the new server.
        omitted_default = implicit_provider_id and all(node.id != implicit_provider_id for node in prepared)
        if omitted_default:
            assigned.discard(implicit_provider_id)
        existing = {node.id: node for node in registry.list()}
        if any(node.id in assigned and node.id in existing and existing[node.id].runner_name == "ollama"
               and node.runner_name == "vllm" for node in prepared):
            raise ValueError("Use Verify and switch for an assigned Ollama connection.")
        impacts = validate_connection_role_edits(values, prepared, registry=registry, implicit_provider_id=implicit_provider_id)
        registry.prepare_connections(rows, assigned_connection_ids=assigned)
        migrated = migrate_role_assignments(values, registry=registry)
        if omitted_default:
            pairs = parse_role_assignments(migrated[ASSIGNMENTS_KEY])
            migrated[ASSIGNMENTS_KEY] = json.dumps({key: pair for key, pair in pairs.items()
                                                    if pair["connection_id"] != implicit_provider_id}, sort_keys=True)
        _persist_provider_settings(registry, env_path, write_env, migrated[ASSIGNMENTS_KEY],
                                   lambda: registry.save_connections(rows, assigned_connection_ids=assigned))
        return impacts


def _persist_provider_settings(registry, env_path, write_env, assignments, save_registry, read_committed=None):
    """Readers freeze their assignments under this same lock."""
    with registry._lock:
        paths = (registry.registry_path, registry.secrets_path, env_path)
        new_backups = [backup for path in paths[:2]
                       if not (backup := path.with_suffix(path.suffix + ".pre-providers")).exists()]
        # Prepare rollback before changing any files. A disk-full error during
        # activation must not require allocating new space to restore a secret.
        originals = {}
        old_env = os.environ.get(ASSIGNMENTS_KEY)
        try:
            for path in paths:
                if not path.exists():
                    originals[path] = None
                    continue
                fd, temporary = tempfile.mkstemp(prefix=".provider-rollback-", dir=path.parent)
                originals[path] = temporary
                with os.fdopen(fd, "wb") as target, path.open("rb") as source:
                    shutil.copyfileobj(source, target)
                    target.flush()
                    os.fsync(target.fileno())
            try:
                save_registry()
                write_env({ASSIGNMENTS_KEY: assignments}, env_path)
                os.environ[ASSIGNMENTS_KEY] = assignments
                if read_committed:
                    return read_committed()
            except BaseException:
                if old_env is None:
                    os.environ.pop(ASSIGNMENTS_KEY, None)
                else:
                    os.environ[ASSIGNMENTS_KEY] = old_env
                for path, temporary in originals.items():
                    if temporary is None:
                        path.unlink(missing_ok=True)
                    else:
                        os.replace(temporary, path)
                for path in new_backups:
                    path.unlink(missing_ok=True)
                raise
        finally:
            for temporary in originals.values():
                if temporary and os.path.exists(temporary):
                    os.unlink(temporary)


class SwitchConflict(ValueError):
    """The saved inputs changed while an operator prepared or checked a switch."""


def switch_roles(saved_roles):
    """Describe each actual assignment and each inherited or ordered fallback slot."""
    result = {}
    for key, role in saved_roles.items():
        if role.get("runner") != "ollama" or not role.get("model"):
            continue
        current = role["model"]
        models = fallback_candidates(role, current)
        for index, model in enumerate(models, 1):
            label = ROLE_LABELS.get(key, key)
            chain = len(models) > 1
            result.setdefault(role["connection_id"], []).append({
                "role": key, "mapping_key": f"{key}#{index}" if chain else key,
                "label": f"{label} ({index} of {len(models)})" if chain else label,
                "current_model": model, "model_id": "",
                "inherits_from": "OLLAMA_MODEL_QUERY_WRITER" if role.get("mode") == "inherit" else "",
            })
    return result


def switch_revision(provider_revision, values, saved_roles):
    from scripts.config_health import ConfigHealthService
    from scripts.model_provider_health import validation_runtime_values, validation_settings_for_role
    runtime_values = validation_runtime_values(values)
    return ConfigHealthService.version({
        "providers": provider_revision, "roles": saved_roles,
        "pairs": values.get(ASSIGNMENTS_KEY, ""), "profile": values.get("AGTSMITH_MODEL_PROFILE", ""),
        "controls": {key: validation_settings_for_role(key, runtime_values) for key in (*saved_roles, *ROLE_ALIASES)},
        "timeout": runtime_values.get("AGTSMITH_OLLAMA_REQUEST_TIMEOUT_SEC", ""),
    })


def _map_switch_roles(roles, models, mapping):
    editable = {row["mapping_key"] for row in roles if not row["inherits_from"]}
    if not isinstance(mapping, dict) or mapping.keys() - editable:
        raise ValueError("Map only the displayed editable roles.")
    if any(not isinstance(model, str) for model in mapping.values()):
        raise ValueError("Choose an exact served model ID.")
    for row in roles:
        choice = mapping.get(row["mapping_key"], row["current_model"])
        row["model_id"] = choice if choice in models else ""
    chosen = {r["mapping_key"]: r["model_id"] for r in roles}
    for row in roles:
        if row["inherits_from"]:
            row["model_id"] = chosen[row["inherits_from"]]


def verify_and_switch(payload, *, registry, snapshot, env_path, write_env):
    from scripts.model_provider_transport import discover_connection
    from scripts.model_provider_health import validation_runtime_values
    from scripts.model_provider_switch import verify_switch_roles
    expected = payload.get("expected_revision")

    def read_current():
        state = snapshot()
        if not expected or expected != state["connection_setup"]["switch_revision"]:
            raise SwitchConflict("The saved connection or role settings changed. Review the current assignments and verify again.")
        return state

    with registry._lock:
        initial = read_current()
        wire = payload.get("connection")
        if not isinstance(wire, dict):
            raise ValueError("Choose the existing Ollama connection to switch.")
        # Only the new server's supplied credential may accompany a switch.
        action = wire.get("api_key_action", "clear")
        wire = {**wire, "model_ids": [], "api_key_action": "clear" if action == "retain" else action}
        nodes, secrets = registry.prepare_connections([wire])
        node = nodes[0]
        previous = registry.get(node.id)
        if (not previous or not previous.enabled or previous.runner_name != "ollama" or
                node.id not in initial["connection_setup"]["provider_ids"] or
                node.runner_name != "vllm" or not node.enabled):
            raise ValueError("Choose an enabled, saved Ollama connection and propose a vLLM server.")
        roles = [dict(row) for row in initial["connection_setup"]["switch_roles"].get(node.id, [])]
        if not roles:
            raise ValueError("This Ollama server has no roles to switch.")
        values = validation_runtime_values(initial["values"])
        connection = {"connection_id": node.id, "provider": node.provider_type, "runner": node.runner_name,
                      "endpoint": node.endpoint, "verify_tls": node.verify_tls,
                      "api_key": secrets.get("provider-" + node.id, "")}

    discovery = discover_connection(connection)
    checks = {name: {"status": "skipped", "message": "Not checked"} for name in
              ("connectivity", "discovery", "generation", "role_checks")}
    for name in ("connectivity", "discovery"):
        phase = discovery[name]
        checks[name] = {"status": "pass" if phase["status"] == "pass" else "error",
                        "message": phase.get("detail", "")}
    models = discovery.get("models", [])
    result = {"state": "failed", "roles": roles, "checks": checks, "model_ids": models, "failures": []}
    def draft_result():
        with registry._lock:
            read_current()
        return result

    if checks["discovery"]["status"] != "pass":
        return draft_result()
    if not models:
        checks["discovery"] = {"status": "error", "message": "The endpoint returned no served model IDs."}
        return draft_result()
    node = replace(node, model_ids=tuple(models))
    node.validate()
    if len(models) > 1024:
        raise ValueError("This endpoint returned more than 1024 served model IDs.")
    _map_switch_roles(roles, models, payload.get("mapping", {}))
    if any(not r["model_id"] for r in roles):
        result["state"] = "mapping_required"
        return draft_result()

    verified = verify_switch_roles(connection, roles, values)
    checks.update(verified["checks"])
    result["failures"] = verified["failures"]
    if result["failures"] or any(phase["status"] != "pass" for phase in checks.values()):
        return draft_result()

    with registry._lock:
        current = read_current()["values"]
        pairs = parse_role_assignments(current.get(ASSIGNMENTS_KEY, ""))
        grouped = {}
        for row in roles:
            if not row["inherits_from"]:
                grouped.setdefault(row["role"], []).append(row["model_id"])
        for role, ids in grouped.items():
            pairs[role] = {"connection_id": node.id, "model_id": ids[0]}
            if len(ids) > 1:
                pairs[role]["fallback_model_ids"] = ids
        if current.get("REGEX_SME_MODE", "inherit") == "inherit":
            pairs.pop("REGEX_SME_MODEL", None)
        saved = json.dumps(parse_role_assignments(pairs), sort_keys=True)
        nodes = [node if entry.id == node.id else entry for entry in registry.list()]

        def read_committed():
            state = snapshot()
            persisted = registry.get(node.id)
            if (state["values"].get(ASSIGNMENTS_KEY) != saved or not persisted or
                    persisted.public_dict() != node.public_dict() or
                    registry.resolve_secret(persisted.api_key_secret_ref) != connection["api_key"]):
                raise RuntimeError("Could not read back the verified connection and assignments.")
            for role, before in initial["active_role_assignments"].items():
                active = state["active_role_assignments"].get(role, {})
                saved_role = state["role_assignments"].get(role, {})
                expected_route = saved_role if saved_role.get("connection_id") == node.id else before
                if active != expected_route:
                    raise ValueError(f"{ROLE_LABELS.get(role, role)} did not activate the verified assignment. "
                                     "Review its runtime settings before retrying.")
            return state

        result["snapshot"] = _persist_provider_settings(
            registry, env_path, write_env, saved, lambda: registry.save_prepared_connections(nodes, secrets),
            read_committed=read_committed)
        result["state"] = "switched"
    return result
