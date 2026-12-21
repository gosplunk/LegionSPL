"""Endpoint/model capabilities used by the existing provider transports.

Discovery is metadata-only: it never loads a model or runs an inference probe.
Capabilities advertised by a runner are distinct from behavior verified by an
explicit model-validation call. Unknown support is deliberately not optimism.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit


class CapabilityError(ValueError):
    """A bounded, credential-free configuration/compatibility error."""
    inference_failure_kind = "role_incompatible"


CAPABILITY_TTL_SECONDS = 120.0
OVERRIDES_SETTING = "MODEL_CAPABILITY_OVERRIDES"
_CACHE: dict[tuple, tuple[float, dict]] = {}
_LOCK = threading.RLock()
_FEATURES = ("json_schema", "json_mode", "tool_calling", "streaming",
             "cancellation", "shared_output_budget")
_REASONING_PARAMETERS = {"think", "reasoning_effort", "chat_template_kwargs.enable_thinking"}
_OUTPUT_TOKEN_PARAMETERS = {"max_tokens", "max_completion_tokens"}
_SAMPLING_PARAMETERS = {"temperature", "seed", "top_p", "stop", "frequency_penalty", "presence_penalty"}
_OVERRIDE_KEYS = set(_FEATURES) | {"reasoning_control", "context_limit", "output_limit",
                                  "runner_version", "model_digest", "minimum_recovery_seconds",
                                  "output_token_parameter", "sampling_parameters"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def _endpoint(connection: dict) -> str:
    parts = urlsplit(str(connection.get("endpoint") or "").rstrip("/"))
    if (parts.scheme not in {"http", "https"} or not parts.hostname or parts.username
            or parts.password or parts.query or parts.fragment):
        raise CapabilityError("capability_invalid_endpoint")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), "", ""))


def _positive(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _feature(value: bool | None = None, source: str = "unknown") -> dict:
    return {"supported": value, "advertised": value, "verified": None, "source": source}


def _valid_reasoning_control(raw: Any, provider: str) -> dict:
    if not isinstance(raw, dict) or set(raw) - {"parameter", "values", "default", "disable_value"}:
        raise CapabilityError("capability_invalid_reasoning_override")
    parameter = raw.get("parameter")
    if parameter not in _REASONING_PARAMETERS or (provider == "ollama" and parameter != "think"):
        raise CapabilityError("capability_unsupported_reasoning_parameter")
    if provider == "openai_compatible" and parameter == "think":
        raise CapabilityError("capability_unsupported_reasoning_parameter")
    values = raw.get("values")
    if (not isinstance(values, list) or not values or len(values) > 16
            or any(not (isinstance(v, bool) or isinstance(v, str) and 0 < len(v) <= 32) for v in values)):
        raise CapabilityError("capability_invalid_reasoning_values")
    # Named effort levels are passed only when explicitly documented/configured;
    # there is no cross-runner translation between low and false.
    for key in ("default", "disable_value"):
        if key in raw and not any(type(raw[key]) is type(v) and raw[key] == v for v in values):
            raise CapabilityError("capability_invalid_reasoning_value")
    result = copy.deepcopy(raw)
    result["values"] = list(dict.fromkeys(values))
    return result


def _overrides(connection: dict, model: str, supplied: dict | None) -> dict:
    if supplied is not None:
        raw = supplied
    elif "capability_overrides" in connection:
        raw = connection["capability_overrides"]
    else:
        from scripts.runtime_config import get_runtime_setting
        configured = get_runtime_setting(OVERRIDES_SETTING, "")
        if not configured:
            return {}
        try:
            rows = json.loads(configured)
        except (TypeError, ValueError):
            raise CapabilityError("capability_invalid_overrides_json") from None
        if not isinstance(rows, list) or any(not isinstance(row, dict) or set(row) != {
                "connection_id", "model_id", "capabilities"} for row in rows):
            raise CapabilityError("capability_overrides_require_exact_connection_and_model")
        matches = [row["capabilities"] for row in rows if row["connection_id"] == connection.get("connection_id")
                   and row["model_id"] == model]
        if len(matches) > 1:
            raise CapabilityError("capability_duplicate_override")
        raw = matches[0] if matches else {}
    if not isinstance(raw, dict) or set(raw) - _OVERRIDE_KEYS:
        raise CapabilityError("capability_invalid_override")
    provider = connection.get("provider", "ollama")
    for key in _FEATURES:
        if key in raw and not isinstance(raw[key], bool):
            raise CapabilityError("capability_invalid_boolean_override")
    for key in ("context_limit", "output_limit"):
        if key in raw and _positive(raw[key]) is None:
            raise CapabilityError("capability_invalid_limit_override")
    for key in ("runner_version", "model_digest"):
        if key in raw and (not isinstance(raw[key], str) or not raw[key] or len(raw[key]) > 256):
            raise CapabilityError("capability_invalid_identity_override")
    if "minimum_recovery_seconds" in raw and (isinstance(raw["minimum_recovery_seconds"], bool)
            or not isinstance(raw["minimum_recovery_seconds"], (float, int))
            or not math.isfinite(raw["minimum_recovery_seconds"]) or raw["minimum_recovery_seconds"] <= 0):
        raise CapabilityError("capability_invalid_recovery_override")
    if "output_token_parameter" in raw or "sampling_parameters" in raw:
        if provider != "openai_compatible":
            raise CapabilityError("capability_generation_control_provider_unsupported")
        if "output_token_parameter" in raw and (not isinstance(raw["output_token_parameter"], str)
                or raw["output_token_parameter"] not in _OUTPUT_TOKEN_PARAMETERS):
            raise CapabilityError("capability_invalid_output_token_parameter")
        if "sampling_parameters" in raw and (not isinstance(raw["sampling_parameters"], list)
                or any(not isinstance(value, str) or value not in _SAMPLING_PARAMETERS
                       for value in raw["sampling_parameters"])):
            raise CapabilityError("capability_invalid_sampling_parameters")
    result = copy.deepcopy(raw)
    if "reasoning_control" in raw:
        result["reasoning_control"] = _valid_reasoning_control(raw["reasoning_control"], provider)
    if "sampling_parameters" in raw:
        result["sampling_parameters"] = sorted(set(raw["sampling_parameters"]))
    return result


def invalidate_capabilities(*, connection_id: str | None = None, endpoint: str | None = None,
                            model: str | None = None) -> None:
    """Called by discovery/validation after a runner, artifact or setting changes."""
    with _LOCK:
        for key, (_, snapshot) in list(_CACHE.items()):
            identity = snapshot["identity"]
            if ((connection_id is None or identity["connection_id"] == connection_id)
                    and (endpoint is None or identity["endpoint"] == endpoint.rstrip("/"))
                    and (model is None or identity["model_id"] == model)):
                del _CACHE[key]


def observe_model_identity(connection: dict, model: str, *, digest: str | None = None,
                            version: str | None = None) -> int:
    """Invalidate stale proof when existing discovery observes a new identity.

    This helper performs no network call. A nonempty provider-observed digest
    or version is compared only within the same endpoint/runner/model and
    connection/authentication partition. Missing identity remains unknown.
    """
    for value in (digest, version):
        if value is not None and (not isinstance(value, str) or not value or len(value) > 256
                                  or any(ord(char) < 32 for char in value)):
            raise CapabilityError("capability_invalid_observed_identity")
    partition = _cache_key(connection, model, {})[:6]
    removed = 0
    with _LOCK:
        for key, (_, snapshot) in list(_CACHE.items()):
            if key[:6] != partition:
                continue
            identity = snapshot["identity"]
            if ((digest is not None and digest != identity["model_digest"])
                    or (version is not None and version != identity["runner_version"])):
                del _CACHE[key]
                removed += 1
    return removed


def _cache_key(connection: dict, model: str, override: dict) -> tuple:
    provider = connection.get("provider", "ollama")
    identity_hint = (connection.get("runner_version"), connection.get("model_digest"),
                     connection.get("model_identity"))
    return (_endpoint(connection), provider, connection.get("runner", provider), model,
            connection.get("connection_id", ""), _digest(connection.get("api_key", "")),
            _digest(identity_hint), _digest(override), bool(connection.get("verify_tls", True)))


def cached_capabilities(connection: dict, model: str, *, overrides: dict | None = None) -> dict | None:
    """Read-only/no-network lookup for stack-health staleness checks."""
    key = _cache_key(connection, model, _overrides(connection, model, overrides))
    with _LOCK:
        cached = _CACHE.get(key)
        if cached is None or cached[0] <= time.monotonic():
            return None
        return _current_verification(copy.deepcopy(cached[1]))


def resolve_capabilities(connection: dict, model: str, *, fetch: Callable | None = None,
                         overrides: dict | None = None, timeout: float = 4.0,
                         refresh: bool = False) -> dict:
    """Resolve conservative capabilities through existing bounded transport.

    ``fetch`` has the same signature as model_provider_transport._request and
    supports deterministic fixtures. Cache entries are scoped by endpoint,
    provider, runner, exact model ID, supplied runner/artifact identity and
    override fingerprint. Metadata is refreshed after at most two minutes;
    callers with new catalog metadata can pass model_digest/runner_version or
    explicitly invalidate/refresh to detect a mutable tag immediately.
    """
    if not isinstance(model, str) or not model or len(model) > 512 or any(ord(c) < 32 for c in model):
        raise CapabilityError("capability_invalid_model")
    endpoint = _endpoint(connection)
    provider = connection.get("provider", "ollama")
    if provider not in {"ollama", "openai_compatible"}:
        raise CapabilityError("capability_provider_unsupported")
    override = _overrides(connection, model, overrides)
    cache_key = _cache_key(connection, model, override)
    with _LOCK:
        cached = _CACHE.get(cache_key)
        if not refresh and cached and cached[0] > time.monotonic():
            snapshot = copy.deepcopy(cached[1])
            snapshot["cache_hit"] = True
            return _current_verification(snapshot)
    if fetch is None:
        from scripts.model_provider_transport import _request
        fetch = _request
    snapshot = {"identity": {"endpoint": endpoint, "provider": provider,
                "connection_id": connection.get("connection_id", ""),
                "runner": connection.get("runner", provider), "model_id": model,
                "runner_version": connection.get("runner_version"),
                "model_digest": connection.get("model_digest"), "metadata_fingerprint": None,
                "runner_version_source": "configuration_hint" if connection.get("runner_version") else "unknown",
                "model_digest_source": "configuration_hint" if connection.get("model_digest") else "unknown"},
                "features": {name: _feature() for name in _FEATURES},
                "reasoning_advertisement": {"thinking": None, "control_metadata_present": None},
                "role_verifications": {},
                "_verification_partition": _digest(cache_key),
                "reasoning_control": {"parameter": None, "values": [], "default": None,
                                      "source": "unknown", "verified_values": []},
                "generation_controls": ({"output_token_parameter": "max_tokens", "sampling_parameters": [],
                                         "source": "conservative_chat_completions"}
                                        if provider == "openai_compatible" else
                                        {"output_token_parameter": "options.num_predict",
                                         "sampling_parameters": ["temperature", "seed", "top_p", "stop"],
                                         "source": "ollama_native_options"}),
                "limits": {"context": None, "output": None}, "minimum_recovery_seconds": None,
                "observed_at": _now(), "cache_ttl_seconds": CAPABILITY_TTL_SECONDS,
                "cache_hit": False, "discovery_errors": [],
                "identity_hints": {name: override.get(name, connection.get(name))
                                   for name in ("runner_version", "model_digest")}}
    deadline = time.monotonic() + min(8.0, max(0.1, float(timeout)))

    def request(path: str, payload: dict | None = None) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CapabilityError("capability_metadata_deadline_exhausted")
        result = fetch(connection, path, payload=payload, timeout=remaining, trust_env=False)
        if not isinstance(result, dict):
            raise CapabilityError("capability_invalid_metadata")
        return result

    if provider == "ollama":
        # API behavior is advertised by this adapter; model-specific thinking
        # support MUST come from the model metadata (not a name/architecture).
        snapshot["features"].update({name: _feature(True, "ollama_api_documented")
                                    for name in ("json_schema", "json_mode", "streaming", "shared_output_budget")})
        for path in ("/api/version", "/api/show", "/api/tags"):
            try:
                metadata = request(path, {"model": model} if path == "/api/show" else None)
            except Exception as exc:
                # Metadata absence never becomes an affirmative capability.
                # Preserve cancellation/deadline semantics rather than hiding it.
                from scripts.investigation_context import InvestigationCancelled
                from scripts.runtime_config import InvestigationTimeout
                if isinstance(exc, (InvestigationCancelled, InvestigationTimeout)):
                    raise
                snapshot["discovery_errors"].append({"path": path, "error": type(exc).__name__})
                continue
            if path == "/api/version":
                version = metadata.get("version")
                if isinstance(version, str) and version and len(version) <= 128:
                    snapshot["identity"]["runner_version"] = version
                    snapshot["identity"]["runner_version_source"] = "ollama_version_metadata"
                continue
            if path == "/api/tags":
                rows = metadata.get("models")
                if isinstance(rows, list):
                    # A similar tag or implicit :latest alias is not an exact
                    # immutable artifact identity for the requested assignment.
                    matches = [row for row in rows if isinstance(row, dict)
                               and (row.get("name") == model or row.get("model") == model)]
                    digests = {row["digest"] for row in matches if isinstance(row.get("digest"), str)
                               and row["digest"] and len(row["digest"]) <= 256}
                    if len(digests) == 1:
                        snapshot["identity"]["model_digest"] = digests.pop()
                        snapshot["identity"]["model_digest_source"] = "ollama_exact_tag_metadata"
                continue
            snapshot["identity"]["metadata_fingerprint"] = _digest(metadata)
            if isinstance(metadata.get("digest"), str) and metadata["digest"]:
                snapshot["identity"]["model_digest"] = metadata["digest"]
                snapshot["identity"]["model_digest_source"] = "ollama_show_metadata"
            caps = metadata.get("capabilities")
            snapshot["reasoning_advertisement"] = {"thinking": "thinking" in caps if isinstance(caps, list) else None,
                                                    "control_metadata_present": "thinking" in metadata}
            if isinstance(caps, list):
                snapshot["features"]["tool_calling"] = _feature("tools" in caps, "ollama_model_metadata")
                if "completion" not in caps:
                    for name in ("json_schema", "json_mode"):
                        snapshot["features"][name] = _feature(False, "ollama_model_metadata")
            thinking = metadata.get("thinking")
            if isinstance(thinking, dict) and isinstance(thinking.get("values"), list):
                try:
                    control = _valid_reasoning_control({"parameter": "think", **thinking}, provider)
                except CapabilityError:
                    snapshot["discovery_errors"].append({"path": path, "error": "invalid_thinking_metadata"})
                else:
                    snapshot["reasoning_control"] = {**control, "source": "ollama_model_metadata",
                                                      "verified_values": []}
            info = metadata.get("model_info")
            if isinstance(info, dict):
                contexts = [_positive(value) for key, value in info.items() if key.endswith(".context_length")]
                contexts = [value for value in contexts if value is not None]
                snapshot["limits"]["context"] = min(contexts) if contexts else None
    # No portable /v1/models fields advertise JSON/reasoning compatibility.
    # OpenAI-compatible runners require runner metadata supplied by their
    # existing discovery/validation integration or an exact-pair override.
    for name in _FEATURES:
        if name in override:
            snapshot["features"][name] = _feature(override[name], "explicit_override")
    if "reasoning_control" in override:
        snapshot["reasoning_control"] = {**override["reasoning_control"], "source": "explicit_override",
                                         "verified_values": []}
    for key, target in (("context_limit", "context"), ("output_limit", "output")):
        if key in override:
            snapshot["limits"][target] = override[key]
    for key in ("runner_version", "model_digest"):
        # Explicit configuration is a fallback when metadata is unavailable.
        # It must not conceal a new provider-observed version or artifact.
        if key in override and snapshot["identity"][key + "_source"] in {"unknown", "configuration_hint"}:
            snapshot["identity"][key] = override[key]
            snapshot["identity"][key + "_source"] = "explicit_override"
    if "minimum_recovery_seconds" in override:
        snapshot["minimum_recovery_seconds"] = float(override["minimum_recovery_seconds"])
    # Optional OpenAI-compatible controls are exact-pair declarations, never
    # assumptions from an endpoint URL, model substring, or runner label.
    for name in ("output_token_parameter", "sampling_parameters"):
        if name in override:
            snapshot["generation_controls"][name] = copy.deepcopy(override[name])
            snapshot["generation_controls"]["source"] = "explicit_override"
    snapshot = _restore_verification(snapshot)
    snapshot["fingerprint"] = capability_fingerprint(snapshot)
    with _LOCK:
        _CACHE[cache_key] = (time.monotonic() + CAPABILITY_TTL_SECONDS, copy.deepcopy(snapshot))
    return snapshot


def capability_identity(snapshot: dict) -> dict:
    return copy.deepcopy(snapshot["identity"])


def capability_fingerprint(snapshot: dict) -> str:
    """Stable validation identity; observation time/cache hits do not stale it."""
    features = {name: {key: value for key, value in feature.items() if key != "verified_at"}
                for name, feature in snapshot["features"].items()}
    reasoning = _verification_fingerprint(snapshot["reasoning_control"])
    return _digest({"identity": snapshot["identity"], "features": features,
                    "reasoning_control": reasoning, "limits": snapshot["limits"],
                    "generation_controls": snapshot.get("generation_controls", {}),
                    "reasoning_advertisement": snapshot.get("reasoning_advertisement", {}),
                    "role_verifications": {role: _verification_fingerprint(proof) for role, proof
                                           in snapshot.get("role_verifications", {}).items()}})


def record_capability_verification(snapshot: dict, feature: str, value: Any = True,
                                    *, elapsed_seconds: float | None = None,
                                    parameter: str | None = None, verification_settings: dict | None = None) -> dict:
    """Record a real bounded validation result; never called by discovery itself."""
    result = copy.deepcopy(snapshot)
    if feature == "reasoning_control":
        role = verification_settings.get('role') if isinstance(verification_settings, dict) else None
        if verification_settings is not None and (not _valid_verification_settings(verification_settings)
                or value is not False or parameter != 'think'):
            raise CapabilityError('capability_invalid_role_verification')
        base = result['reasoning_control']
        control = copy.deepcopy(result.get('role_verifications', {}).get(role) or
            (_unknown_reasoning() if base.get('verification_settings') and
             base['verification_settings'].get('role') != role else base))
        if not any(type(value) is type(v) and value == v for v in control["values"]):
            if control["values"] or parameter is None:
                raise CapabilityError("capability_unadvertised_reasoning_value")
            discovered = _valid_reasoning_control({"parameter": parameter, "values": [value]},
                                                   result["identity"]["provider"])
            control.update(discovered, source="verified_probe")
        if value not in control["verified_values"]:
            control["verified_values"].append(value)
        control["verified_at"] = _now()
        if verification_settings is not None:
            from scripts.inference_compatibility_store import new_proof_validity, proof_key, save_proof
            issued = time.time()
            partition = _role_partition(result, role)
            validity = new_proof_validity(issued, identity_complete=bool(proof_key(partition, result['identity'])))
            control.update(verification_settings=copy.deepcopy(verification_settings),
                           identity_sha256=proof_key(partition, result['identity']), **validity)
            control['durable_receipt'] = save_proof(_role_partition(result, role), result['identity'],
                {'parameter': parameter, 'value': value, 'verification_settings': verification_settings,
                 **validity,
                 'verified_at': control['verified_at']})
            result.setdefault('role_verifications', {})[role] = copy.deepcopy(control)
        if role in {None, 'writer'}:
            result['reasoning_control'] = control
    elif feature in _FEATURES:
        if not isinstance(value, bool):
            raise CapabilityError("capability_invalid_verification")
        result["features"][feature]["verified"] = value
        result["features"][feature]["verified_at"] = _now()
    else:
        raise CapabilityError("capability_unknown_verification_feature")
    if elapsed_seconds is not None:
        if not math.isfinite(elapsed_seconds) or elapsed_seconds <= 0:
            raise CapabilityError("capability_invalid_verification_duration")
        result["minimum_recovery_seconds"] = max(float(result.get("minimum_recovery_seconds") or 0),
                                                  elapsed_seconds * 1.25 + 0.5)
    result["fingerprint"] = capability_fingerprint(result)
    # Cache proof only within the same connection/auth/config partition. An
    # explicit role verification may additionally save a private durable receipt.
    with _LOCK:
        for key, (expiry, cached) in list(_CACHE.items()):
            if (cached["identity"] == result["identity"]
                    and cached.get("_verification_partition") == result.get("_verification_partition")):
                _CACHE[key] = (expiry, copy.deepcopy(result))
    return result


def _unknown_reasoning():
    return {'parameter': None, 'values': [], 'default': None, 'source': 'unknown', 'verified_values': []}


def _verification_fingerprint(value):
    return {key: item for key, item in value.items() if key not in {
        'verified_at', 'verified_at_epoch', 'expires_at_epoch', 'durable_receipt',
        'version', 'validity_policy', 'validity_ttl_seconds', 'proof_id', 'identity_sha256'}}


def role_verification_settings(role: str, generation_options: dict) -> dict:
    from scripts.inference_contract import machine_final_role
    from scripts.role_output_contracts import get_role_test_contract
    logical = machine_final_role(role)
    contract = get_role_test_contract(role)
    if not logical or not contract:
        raise CapabilityError('capability_role_contract_unavailable')
    return {'role': logical, 'generation_options': copy.deepcopy(generation_options),
            'contract_sha256': _digest(contract['schema'])}


def writer_verification_settings(generation_options: dict) -> dict:
    # Preserve the existing writer receipt identity during this extension.
    return role_verification_settings('writer', generation_options)


def _valid_verification_settings(value) -> bool:
    if not isinstance(value, dict) or set(value) != {'role', 'generation_options', 'contract_sha256'}:
        return False
    options = value.get('generation_options')
    if not isinstance(options, dict) or not options or set(options) - {"num_ctx", "num_predict", "temperature", "seed"}:
        return False
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v)
           for v in options.values()):
        return False
    if any(k in options and (not isinstance(options[k], int) or options[k] <= 0)
           for k in ("num_ctx", "num_predict")):
        return False
    try:
        return value == role_verification_settings(value['role'], options)
    except (TypeError, ValueError):
        return False


def _role_partition(snapshot, role):
    partition = snapshot.get('_verification_partition', '')
    if not isinstance(partition, str) or len(partition) != 64 or any(c not in '0123456789abcdef' for c in partition):
        return ''
    # Existing writer filenames stay unchanged; other role proofs cannot collide.
    return partition if role == 'writer' else _digest({'partition': partition, 'role': role})


def _proof_current(control):
    from scripts.inference_compatibility_store import proof_is_current
    return (proof_is_current(control)
            and _valid_verification_settings(control.get('verification_settings')))


def _current_verification(snapshot):
    control = snapshot['reasoning_control']
    if control.get('verification_settings') is not None and not _proof_current(control):
        snapshot['reasoning_control'] = _unknown_reasoning()
    snapshot['role_verifications'] = {role: proof for role, proof in snapshot.get('role_verifications', {}).items()
        if _proof_current(proof)}
    snapshot['fingerprint'] = capability_fingerprint(snapshot)
    return snapshot


def _control_for_role(snapshot, role, options=None):
    from scripts.inference_contract import machine_final_role
    logical = machine_final_role(role)
    proof = snapshot.get('role_verifications', {}).get(logical)
    base = snapshot['reasoning_control']
    if not proof and base.get('verification_settings') and base['verification_settings'].get('role') == logical:
        proof = base  # Backward-compatible writer proof.
    if proof:
        if _proof_current(proof) and (options is None or proof['verification_settings'] == role_verification_settings(role, options)):
            return proof
        return _unknown_reasoning()
    return _unknown_reasoning() if base.get('verification_settings') or (logical == 'repair' and base.get('source') == 'verified_probe') else base


def role_verification_requires_renewal(snapshot: dict, role: str) -> bool:
    """A cached smoke result cannot migrate an older compatibility policy."""
    from scripts.inference_compatibility_store import proof_uses_current_policy
    control = _control_for_role(snapshot, role)
    return (control.get('source') == 'verified_probe'
            and bool(control.get('verification_settings')) and not proof_uses_current_policy(control))


def observe_reasoning_control(snapshot: dict, role: str, settings: dict, completion) -> bool:
    """Conclusive counterevidence retires proof; ordinary call failures do not."""
    if (completion.complete is not True or not completion.reasoning
            or settings.get('request_parameters', {}).get('think') is not False):
        return False
    control = _control_for_role(snapshot, role, settings.get('generation_options'))
    if control.get('source') != 'verified_probe' or not control.get('verification_settings'):
        return False
    from scripts.inference_compatibility_store import revoke_proof
    revoked = revoke_proof(control)
    _current_verification(snapshot)
    return revoked


def reasoning_probe_candidate(snapshot: dict, role: str, thinking_control: str = 'default',
                              generation_options: dict | None = None, *, reverify: bool = False) -> dict | None:
    """Documented explicit-role probe, never an inferred execution capability."""
    from scripts.inference_contract import machine_final_role
    advertisement = snapshot.get('reasoning_advertisement') or {}
    control = _control_for_role(_current_verification(copy.deepcopy(snapshot)), role, generation_options)
    if (machine_final_role(role) and thinking_control == 'default'
            and snapshot['identity']['provider'] == 'ollama'
            and advertisement.get('thinking') is True and advertisement.get('control_metadata_present') is False
            and (control.get('source') == 'unknown' and not control.get('values')
                 or reverify and control.get('source') == 'verified_probe'
                 and control.get('verification_settings') is not None and False in control.get('verified_values', []))):
        return {'think': False}
    return None


def writer_reasoning_probe_candidate(snapshot: dict, role: str, thinking_control: str = 'default') -> dict | None:
    return reasoning_probe_candidate(snapshot, role, thinking_control)


def _restore_verification(snapshot):
    from scripts.inference_compatibility_store import load_proof
    for role in ('writer', 'repair'):
        if not reasoning_probe_candidate(snapshot, role):
            continue
        proof = load_proof(_role_partition(snapshot, role), snapshot['identity'])
        if (proof and proof.get('parameter') == 'think' and proof.get('value') is False
                and isinstance(proof.get('verified_at'), str) and 0 < len(proof['verified_at']) <= 128
                and _valid_verification_settings(proof.get('verification_settings'))
                and proof['verification_settings']['role'] == role):
            control = {'parameter': 'think', 'values': [False], 'default': None,
                'source': 'verified_probe', 'verified_values': [False], 'durable_receipt': True,
                **{key: copy.deepcopy(proof[key]) for key in ('verification_settings', 'verified_at',
                                                           'verified_at_epoch', 'expires_at_epoch')},
                **{key: copy.deepcopy(proof[key]) for key in ('version', 'validity_policy', 'validity_ttl_seconds',
                                                            'proof_id', 'identity_sha256') if key in proof}}
            snapshot.setdefault('role_verifications', {})[role] = control
            if role == 'writer':
                snapshot['reasoning_control'] = copy.deepcopy(control)
    return snapshot


def _supported(snapshot: dict, feature: str) -> bool:
    value = snapshot["features"][feature]
    return value.get("verified") is True or value.get("verified") is not False and value.get("supported") is True


def select_role_settings(snapshot: dict, role: str, *, response_schema: dict | None = None,
                          thinking_control: str = "default", generation_options: dict | None = None,
                          automatic_reasoning: bool = True) -> dict:
    """Translate the writer's final-answer requirement without model-name rules."""
    options = copy.deepcopy(generation_options or {})
    for key, limit_name in (("num_ctx", "context"), ("num_predict", "output")):
        limit = snapshot["limits"][limit_name]
        if limit is not None and key in options and options[key] > limit:
            raise CapabilityError("role_configured_" + limit_name + "_limit_exceeded")
    output_mode = ("schema" if response_schema is not None and _supported(snapshot, "json_schema") else
                   "json" if _supported(snapshot, "json_mode") else "prompt")
    from scripts.inference_contract import role_requirement
    requirement = role_requirement(role)
    snapshot = _current_verification(copy.deepcopy(snapshot))
    control = _control_for_role(snapshot, role, options)
    values = control["values"]
    effective = thinking_control
    reason = "explicit_control" if thinking_control != "default" else "provider_default"
    value = None
    if thinking_control != "default":
        value = {"enabled": True, "disabled": control.get("disable_value", False)}.get(
            thinking_control, thinking_control)
        if not any(type(value) is type(v) and value == v for v in values):
            raise CapabilityError("role_reasoning_control_unsupported")
    elif automatic_reasoning and requirement["bounded_machine_final"] and _supported(snapshot, "shared_output_budget"):
        disable = control.get("disable_value", False)
        if any(type(disable) is type(v) and disable == v for v in values):
            value, effective, reason = disable, "disabled", requirement["machine_final_role"] + "_final_answer_budget"
    parameters: dict = {}
    if value is not None:
        parameter = control["parameter"]
        if parameter == "chat_template_kwargs.enable_thinking":
            parameters["chat_template_kwargs"] = {"enable_thinking": value}
        elif parameter in {"think", "reasoning_effort"}:
            parameters[parameter] = value
        else:
            raise CapabilityError("role_reasoning_parameter_unsupported")
    if output_mode == "schema":
        if snapshot["identity"]["provider"] == "ollama":
            parameters["format"] = copy.deepcopy(response_schema)
        else:
            parameters["response_format"] = {"type": "json_schema", "json_schema": {
                "name": "legion_response", "schema": copy.deepcopy(response_schema), "strict": True}}
    elif output_mode == "json":
        if snapshot["identity"]["provider"] == "ollama":
            parameters["format"] = "json"
        else:
            parameters["response_format"] = {"type": "json_object"}
    requirement.update(complete_final_answer=requirement["complete_final_required"],
                       machine_readable_object=requirement["final_format"] == "json_object",
                       local_schema_validation=True, reasoning_is_final_answer=requirement["reasoning_is_answer"])
    return {"output_mode": output_mode, "thinking_control": effective,
            "thinking_control_source": reason, "request_parameters": parameters,
            "generation_options": options, "minimum_recovery_seconds": snapshot.get("minimum_recovery_seconds"),
            "requirements": requirement,
            "diagnostics": {"capability_fingerprint": snapshot.get("fingerprint"),
                            "identity": capability_identity(snapshot), "output_mode": output_mode,
                            "reasoning_control_source": control["source"],
                            "reasoning_control_values": copy.deepcopy(values)}}


def recovery_fits(snapshot: dict, remaining_seconds: float, *, observed_attempt_seconds: float | None = None) -> dict:
    """Do not start a second call when measured/configured cost cannot fit."""
    minimum = snapshot.get("minimum_recovery_seconds")
    if minimum is None and observed_attempt_seconds is not None and observed_attempt_seconds > 0:
        minimum = observed_attempt_seconds * 1.25 + 0.5
    if minimum is None:
        return {"allowed": False, "reason": "recovery_cost_unknown", "minimum_seconds": None,
                "remaining_seconds": remaining_seconds}
    allowed = math.isfinite(remaining_seconds) and remaining_seconds >= minimum
    return {"allowed": allowed, "reason": "adequate_remaining_deadline" if allowed else "insufficient_recovery_deadline",
            "minimum_seconds": minimum, "remaining_seconds": remaining_seconds}
