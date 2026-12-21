"""Configuration health for named connections, without inference on page load.

Synthetic qualification is explicit. Its short-lived evidence is bound to the
exact connection settings, credential, and model, never just a display name.
"""
from __future__ import annotations

from concurrent.futures import wait
import copy
from datetime import datetime, timezone
import hashlib
import hmac
import json
import secrets
import threading
import time

_KEY = secrets.token_bytes(32)
_LOCK = threading.Lock()
_QUALIFICATIONS: dict[str, tuple[float, dict]] = {}
QUALIFICATION_TTL = 120.0


def connection_fingerprint(connection: dict, model: str = "", *, role: str = "",
                           settings: dict | None = None, capability_identity: str = "") -> str:
    identity = {key: connection.get(key, "") for key in
                ("connection_id", "provider", "endpoint", "api_key", "verify_tls")}
    identity["runner"] = connection.get("runner") or ("ollama" if connection.get("provider", "ollama") == "ollama" else "openai_compatible")
    identity["model"] = model
    for key in ("runner_version", "model_digest", "capability_overrides"):
        if key in connection:
            identity[key] = connection[key]
    if role or settings is not None or capability_identity:
        identity.update(role=role, settings=settings, capability_identity=capability_identity)
    return hmac.new(_KEY, json.dumps(identity, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def remember_qualification(connection: dict, model: str, result: dict, *, role: str = "",
                           settings: dict | None = None, capability_identity: str = "") -> None:
    with _LOCK:
        now = time.monotonic()
        for key, (stamp, _) in list(_QUALIFICATIONS.items()):
            if now - stamp > QUALIFICATION_TTL:
                _QUALIFICATIONS.pop(key, None)
        if len(_QUALIFICATIONS) >= 256:
            _QUALIFICATIONS.pop(next(iter(_QUALIFICATIONS)))
        _QUALIFICATIONS[connection_fingerprint(connection, model, role=role, settings=settings,
                                              capability_identity=capability_identity)] = (now, copy.deepcopy(result))


def qualification_for(connection: dict, model: str, *, role: str = "",
                      settings: dict | None = None, capability_identity: str = "") -> dict:
    with _LOCK:
        stamp, result = _QUALIFICATIONS.get(connection_fingerprint(connection, model, role=role,
            settings=settings, capability_identity=capability_identity), (0, {}))
        return copy.deepcopy(result) if time.monotonic() - stamp <= QUALIFICATION_TTL else {}


def validation_runtime_role(role: str, values: dict) -> str:
    """Resolve the source of generation settings as the graph does."""
    from scripts.model_provider_config import ROLE_ALIASES
    aliases = {value: key for key, value in ROLE_ALIASES.items()
               if key not in {"planner_repair", "planner_fallback_repair", "query_repair"}}
    name = aliases.get(role, role)
    if name == "regex_sme" and (values.get("REGEX_SME_MODE") or "inherit") == "inherit":
        return "writer"
    return name


def validation_settings_for_role(role: str, values: dict) -> dict:
    """Settings identity for saved-stack checks; never reads another config file."""
    normalized = validation_runtime_role(role, values).upper()
    defaults = {"NUM_CTX": "16384", "NUM_PREDICT": "2048"}
    settings = {name.lower(): str(values.get(f"OLLAMA_{normalized}_{name}",
                                values.get("OLLAMA_" + name, default)))
                for name, default in defaults.items()}
    settings.update(thinking_control=str(values.get(f"OLLAMA_{normalized}_THINKING_CONTROL", "default")),
                    temperature=str(values.get("OLLAMA_STRUCTURED_TEMPERATURE", "0")),
                    seed=str(values.get("OLLAMA_STRUCTURED_SEED", "17")))
    if values.get("MODEL_CAPABILITY_OVERRIDES"):
        settings["capability_overrides_sha256"] = hashlib.sha256(
            str(values["MODEL_CAPABILITY_OVERRIDES"]).encode()).hexdigest()
    return settings


def validation_runtime_values(values: dict) -> dict:
    """Include inference budgets in validation without adding configuration UI.

    Existing saved advanced settings remain authoritative. No credentials or
    recommendations are read, changed, or synthesized by this helper.
    """
    from scripts.runtime_config import DEFAULT_OLLAMA_REQUEST_TIMEOUT_SEC, get_runtime_setting
    from scripts.model_provider_config import ROLE_ALIASES
    result = dict(values)
    defaults = {'AGTSMITH_OLLAMA_REQUEST_TIMEOUT_SEC': DEFAULT_OLLAMA_REQUEST_TIMEOUT_SEC,
                'OLLAMA_NUM_CTX': '16384', 'OLLAMA_NUM_PREDICT': '2048',
                'OLLAMA_STRUCTURED_TEMPERATURE': '0', 'OLLAMA_STRUCTURED_SEED': '17',
                'MODEL_CAPABILITY_OVERRIDES': '', 'AGTSMITH_OLLAMA_REQUEST_TIMEOUT_SEC': '180'}
    for key, default in defaults.items():
        if not result.get(key):
            result[key] = get_runtime_setting(key, default)
    for role in ROLE_ALIASES:
        for suffix in ('NUM_CTX', 'NUM_PREDICT', 'THINKING_CONTROL'):
            key = f'OLLAMA_{role.upper()}_{suffix}'
            if not result.get(key):
                result[key] = get_runtime_setting(key, 'default' if suffix == 'THINKING_CONTROL'
                                                  else result['OLLAMA_' + suffix])
    return result


def qualification_evidence(connection: dict, model: str, result: dict, *, role: str = "",
                           settings: dict | None = None, capability_identity: str = "") -> dict:
    """Separate synthetic compatibility evidence from availability and accuracy.

    A generic JSON smoke test cannot establish the writer's contract. Its caller
    must explicitly test that contract and pass ``role_output_contract``. No
    generation or hardware discovery occurs here.
    """
    from scripts.config_health import public_url
    generated = result.get("generation", {}).get("status") == "pass"
    discovered = result.get("discovery", {}).get("status") == "pass"
    connectivity = result.get("connectivity", {}).get("status", "unknown")
    available = "pass" if generated or model in result.get("models", []) else "fail" if discovered else "unknown"
    contract = result.get("role_output_contract", {}) if role else {}
    contract_status = contract.get("status", "unknown")
    if contract_status not in {"pass", "fail", "unknown", "skipped"}:
        contract_status = "unknown"
    return dict(
        tested_at=datetime.now(timezone.utc).isoformat(), model=model, role=role,
        connection_id=connection.get("connection_id", ""),
        endpoint=public_url(connection.get("endpoint", "")), runner=connection.get("runner") or connection.get("provider", "ollama"),
        runner_version=(result.get('tested_capability_identity') or {}).get('runner_version', connection.get('runner_version')),
        model_digest=(result.get('tested_capability_identity') or {}).get('model_digest', connection.get('model_digest')),
        reasoning_control_verification=copy.deepcopy(result.get('reasoning_control_verification',
            {'status': 'unknown', 'detail': 'not_checked'})),
        settings=copy.deepcopy(settings), capability_identity=capability_identity or None,
        identity=connection_fingerprint(connection, model, role=role, settings=settings,
                                        capability_identity=capability_identity),
        endpoint_reachable=dict(status="pass" if generated else connectivity),
        model_available=dict(status=available),
        role_output_contract=dict(status=contract_status, detail=contract.get("detail", "role_contract_not_tested")),
        memory_fit=dict(status="unknown", detail="synthetic_output_does_not_measure_memory_fit"),
        task_accuracy=dict(status="unknown", detail="synthetic_output_does_not_establish_spl_accuracy"),
        evidence="synthetic_role_contract_only" if role else "synthetic_generation_only")


def remember_role_qualification(connection: dict, model: str, result: dict, *, role: str,
                                settings: dict, capability_identity: str = "") -> dict:
    evidence = qualification_evidence(connection, model, result, role=role, settings=settings,
                                     capability_identity=capability_identity)
    stored = {**result, "validation": evidence}
    remember_qualification(connection, model, stored, role=role, settings=settings,
                           capability_identity=capability_identity)
    return stored


def role_qualification_freshness(connection: dict, model: str, *, role: str,
                                 settings: dict, capability_identity: str = "") -> str:
    fingerprint = connection_fingerprint(connection, model, role=role, settings=settings,
                                          capability_identity=capability_identity)
    previous = False
    with _LOCK:
        for key, (stamp, result) in _QUALIFICATIONS.items():
            identity = result.get("validation", {})
            if (identity.get("connection_id") == connection.get("connection_id", "") and
                    identity.get("model") == model and identity.get("role") == role):
                if key == fingerprint and time.monotonic() - stamp <= QUALIFICATION_TTL:
                    return "current"
                previous = True
    return "stale" if previous else "not_checked"


def current_capability_identity(connection: dict, model: str) -> str:
    """Use already-observed metadata without adding health-poll requests."""
    from scripts.inference_capabilities import CapabilityError, cached_capabilities
    try:
        cached = cached_capabilities(connection, model)
    except CapabilityError:
        return ""
    return cached.get("fingerprint", "") if cached else ""


def assess_provider_health(service, snapshot: dict) -> dict:
    """Run within the existing coordinator and fixed-size probe pool."""
    from scripts.config_health import check, environment_check, public_url
    from scripts.model_provider_transport import discover_connection
    from scripts.model_library_metadata import model_library_metadata_map

    connections = snapshot["provider_connections"]
    roles = snapshot["provider_roles"]
    futures = {service._pool.submit(service.mcp_probe, snapshot["values"]): ("mcp", "")}
    futures.update({service._pool.submit(discover_connection, connection, timeout=4.0): ("connection", cid)
                    for cid, connection in connections.items() if connection.get("enabled", True)})
    done, pending = wait(futures, timeout=service.budget)
    results = {}
    mcp = dict(status="unknown", message="Splunk MCP validation timed out.", control="cfg-splunk-mcp")
    for future in done:
        kind, cid = futures[future]
        try:
            result = future.result()
        except Exception:
            result = {}
        if kind == "mcp":
            if result:
                mcp = result
        else:
            results[cid] = result
    for future in pending:
        future.cancel()
    checks, rows, hosts, models = [], [], [], []
    required = {role.get("connection_id") for role in roles.values()}
    for cid, connection in connections.items():
        result = results.get(cid, {})
        discovery = result.get("discovery", {})
        connectivity = result.get("connectivity", {})
        state = ("pass" if discovery.get("status") == "pass" else
                 "error" if connectivity.get("status") in {"fail", "error"} or
                 (connectivity.get("status") == "pass" and discovery.get("status") == "fail") else "unknown")
        ids = list(result.get("models", []))
        manual_proofs = []
        if discovery.get("status") != "pass":
            for role in roles.values():
                if role.get("connection_id") != cid:
                    continue
                proof = qualification_for(connection, role.get("model", ""))
                if (proof.get("generation", {}).get("status") == "pass" and
                    proof.get("discovery", {}).get("status") != "pass" and
                    proof.get("discovery", {}).get("detail") == discovery.get("detail")):
                    manual_proofs.append(role["model"])
            if manual_proofs:
                state = "pass"
                ids.extend(model for model in manual_proofs if model not in ids)
        row = dict(connection_id=cid, provider=connection["provider"], status=state,
                   model_ids=ids, models=ids, host=public_url(connection["endpoint"]),
                   reason=discovery.get("detail", "unchecked"), discovery=discovery, connectivity=connectivity,
                   availability_source="synthetic_generation" if manual_proofs else "discovery")
        rows.append(row)
        hosts.append(row)
        if state != "pass":
            checks.append(check("provider-" + cid, "error" if state == "error" and cid in required else "unknown",
                                connection.get("display_name", cid),
                                "The endpoint is unavailable. Review its URL and authentication." if state == "error" else
                                "Model discovery is unconfirmed. Enter a model ID and run a generation check.",
                                "connections", "cfg-model-providers", "Review connection"))
    by_id = {row["connection_id"]: row for row in rows}
    for key, role in roles.items():
        cid, model = role.get("connection_id", ""), role.get("model", "")
        if role.get("config_error"):
            checks.append(check("model-" + key, "error", "Model assignment",
                                "This role references a missing, disabled, or invalid connection. Reassign the role in Models.",
                                "connections" if key == "EDGE_LLM_MODEL" else "models",
                                "cfg-edge-model" if key == "EDGE_LLM_MODEL" else "cfg-model-planner", "Review assignment"))
            if cid and cid not in by_id:
                missing = dict(connection_id=cid, status="error", model_ids=[], models=[], host="", reason="connection_missing")
                rows.append(missing)
                by_id[cid] = missing
        connection = connections.get(cid, {})
        inventory = by_id.get(cid, {})
        proof = qualification_for(connection, model)
        from scripts.model_provider_config import fallback_candidates
        candidates = fallback_candidates(role, model)
        generated = (proof.get("generation", {}).get("status") == "pass" and
                     inventory.get("status") == "unknown" and connection.get("enabled", True) and not role.get("config_error"))
        status = ("unassigned" if not model else "available" if generated else
                  "available" if any(item in inventory.get("model_ids", []) for item in candidates) else
                  "missing" if inventory.get("status") == "pass" else "unknown")
        settings = role.get("validation_settings") or validation_settings_for_role(key, snapshot["values"])
        capability_identity = role.get("capability_identity") or current_capability_identity(connection, model)
        role_proof = qualification_for(connection, model, role=key, settings=settings,
                                      capability_identity=capability_identity)
        evidence = role_proof.get("validation") or qualification_evidence(
            connection, model, {}, role=key, settings=settings)
        # Inventory proves availability only. It never upgrades role compatibility,
        # memory fit, or accuracy, including when another role uses the same model.
        evidence["endpoint_reachable"] = dict(status=inventory.get("connectivity", {}).get("status", "unknown"))
        evidence["model_available"] = dict(status="pass" if status == "available" else
                                         "fail" if status in {"missing", "unassigned"} else "unknown")
        if not role_proof:
            evidence["tested_at"] = None
        evidence["freshness"] = role_qualification_freshness(connection, model, role=key,
            settings=settings, capability_identity=capability_identity)
        models.append(dict(key=key, connection_id=cid, model=model,
                           host=public_url(role.get("endpoint", "")), status=status, candidates=candidates,
                           validation=evidence))
        if role_proof and evidence.get("role_output_contract", {}).get("status") == "fail":
            checks.append(check("role-contract-" + key, "error", "Role output compatibility",
                                "The tested model did not satisfy this role's final-output contract. Review the model or its supported settings.",
                                "models", "cfg-model-query-writer" if key == "OLLAMA_MODEL_QUERY_WRITER" else "cfg-model-planner",
                                "Review role compatibility"))
        if status in {"missing", "unassigned"}:
            checks.append(check("model-" + key, "error", "Assigned model",
                                "The role has no model or its assigned model was not discovered on this connection.",
                                "connections" if key == "EDGE_LLM_MODEL" else "models",
                                "cfg-edge-model" if key == "EDGE_LLM_MODEL" else "cfg-model-planner", "Review assignment"))
    regex = dict(roles.get("REGEX_SME_MODEL", {}))
    regex_row = next((row for row in models if row["key"] == "REGEX_SME_MODEL"), {})
    regex.update(status=regex_row.get("status", "unknown"), healthy=regex_row.get("status") == "available",
                 health_result=regex_row.get("status", "unknown"))
    checks.append(check("splunk-mcp", mcp["status"], "Splunk MCP", mcp["message"],
                        "connections", mcp["control"], "Review MCP endpoint"))
    env_check, environment = environment_check(snapshot)
    checks.append(env_check)
    issues = [row for row in checks if row["status"] in {"error", "warning"}]
    status = "error" if any(row["status"] == "error" for row in issues) else "warning" if issues else "unknown" if any(row["status"] == "unknown" for row in checks) else "healthy"
    return dict(status=status, issue_count=len(issues), checks=checks, connections=rows,
                hosts=hosts, models=models, regex_sme=regex, environment=environment,
                model_library_metadata=model_library_metadata_map(
                    [model for row in rows for model in row.get("model_ids", [])] +
                    [role.get("model", "") for role in roles.values()]),
                assessment="connectivity_authentication_and_discovery_only", accuracy_validated=False)
