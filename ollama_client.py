"""Shared Ollama helpers for A.G.E.N.T. Smith."""

from __future__ import annotations

import json
import hashlib
import os
import re
import threading
import time
from contextlib import contextmanager
from collections.abc import Iterable
from typing import Any, Literal

import httpx

from scripts.bounded_http import bounded_http_client
from scripts.investigation_context import check_investigation_cancelled
from scripts.investigation_checkpoint import checkpoint_generation
from scripts.inference_nodes import NodeRegistry
from scripts.inference_tasks import TASK_TRACKER, infer_role_for_model, tracked_inference_task
from scripts.runtime_config import (
    bound_investigation_timeout,
    get_runtime_setting,
    get_ollama_host,
    get_ollama_keep_alive,
    get_ollama_request_timeout_sec,
    get_ollama_warm_keep_alive,
    ollama_warm_model_names,
)

OLLAMA_HOST = get_ollama_host()
DEFAULT_MODEL = "granite4:3b"
OLLAMA_TIMEOUT_EVENTS: list[dict[str, Any]] = []
ThinkingControl = Literal["default", "enabled", "disabled"]
_HOST_LOCKS: dict[str, threading.Lock] = {}
_HOST_LOCKS_GUARD = threading.Lock()


class OllamaResponseError(ValueError):
    """A completed HTTP request did not contain a usable final model answer."""


@contextmanager
def serialized_ollama_request(host: str, timeout: float):
    """Bound contention within this controller without unloading other clients' models."""
    with _HOST_LOCKS_GUARD:
        lock = _HOST_LOCKS.setdefault(host.rstrip("/"), threading.Lock())
    started = time.monotonic()
    while True:
        check_investigation_cancelled()
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise httpx.PoolTimeout("ollama_generation_queue_timeout")
        if lock.acquire(timeout=min(remaining, .25)):
            break
    try:
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise httpx.PoolTimeout("ollama_generation_queue_timeout")
        yield remaining
    finally:
        lock.release()


def final_answer_text(text: str) -> str:
    """Remove explicitly delimited reasoning, never promote its draft JSON."""
    cleaned = str(text or "").strip()
    # Ollama normally separates thinking. Imported GGUF templates sometimes
    # return their native tags in content instead.
    for opening, closing in (("<think>", "</think>"), ("[THINK]", "[/THINK]")):
        while cleaned.lower().startswith(opening.lower()):
            end = cleaned.lower().find(closing.lower(), len(opening))
            if end < 0:
                raise OllamaResponseError("incomplete_reasoning_without_final_answer")
            cleaned = cleaned[end + len(closing):].strip()
        if cleaned.lower().startswith(closing.lower()):
            cleaned = cleaned[len(closing):].strip()
    return cleaned


def ollama_response_metrics(body: dict[str, Any]) -> dict[str, Any]:
    from scripts.inference_contract import normalize_completion
    completion = normalize_completion('ollama', body)
    metrics = {**completion.usage, **completion.timings}
    metrics.update(done=body.get("done"), done_reason=body.get("done_reason"),
                   response_model=body.get("model"))
    return metrics


def validate_ollama_completion(body: dict[str, Any]) -> None:
    if body.get("error"):
        raise OllamaResponseError(str(body["error"]))
    if body.get("done") is not True:
        raise OllamaResponseError("incomplete_ollama_response")
    reason = str(body.get("done_reason") or "")
    if reason == "length":
        raise OllamaResponseError("ollama_output_budget_exhausted")
    if reason and reason != "stop":
        raise OllamaResponseError(f"unexpected_ollama_terminal_reason:{reason}")


def thinking_observation(body: dict[str, Any], requested: ThinkingControl) -> dict[str, Any]:
    """Record observed channels separately from requested provider controls.

    No returned reasoning is promoted to an answer. Absence of a channel is
    not proof that a model did no internal reasoning; a present channel is
    direct evidence against a requested disabled output control.
    """
    message = body.get("message")
    message = message if isinstance(message, dict) else {}
    thinking = str(message.get("thinking") or "")
    content = str(message.get("content") or "")
    inline = bool(re.match(r"\s*(?:<think>|\[THINK\])", content, re.I))
    returned = bool(thinking) or inline
    return {
        "thinking_present": returned,
        "thinking_channel_present": bool(thinking),
        "inline_thinking_present": inline,
        "thinking_character_count": len(thinking),
        "thinking_sha256": hashlib.sha256(thinking.encode("utf-8")).hexdigest(),
        "thinking_control_observation": (
            "contradicted_by_returned_thinking" if requested == "disabled" and returned
            else "not_contradicted_by_response" if requested == "disabled"
            else "not_requested_disabled"
        ),
    }


def structured_generation_options(values: dict | None = None) -> dict[str, Any]:
    setting = get_runtime_setting if values is None else values.get
    try:
        temperature = max(0.0, min(2.0, float(setting("OLLAMA_STRUCTURED_TEMPERATURE", "0"))))
    except (TypeError, ValueError):
        temperature = 0.0
    try:
        seed = int(setting("OLLAMA_STRUCTURED_SEED", "17"))
    except (TypeError, ValueError):
        seed = 17
    return {"temperature": temperature, "seed": seed}


def bounded_generation_options(role: str = "", *, values: dict | None = None) -> dict[str, Any]:
    """Finite runtime budgets; per-role overrides retain one shared call path."""
    setting = get_runtime_setting if values is None else values.get
    options = structured_generation_options() if values is None else structured_generation_options(values)
    prefix = "OLLAMA_" + re.sub(r"[^A-Z0-9]+", "_", role.upper()).strip("_")
    for option, suffix, default, minimum, maximum in (
        ("num_ctx", "NUM_CTX", 16384, 1024, 131072),
        ("num_predict", "NUM_PREDICT", 2048, 64, 16384),
    ):
        raw = setting(prefix + "_" + suffix, setting("OLLAMA_" + suffix, str(default)))
        try:
            value = int(raw)
        except (ValueError, TypeError):
            raise ValueError(f"invalid_ollama_generation_budget:{option}") from None
        if not minimum <= value <= maximum:
            raise ValueError(f"invalid_ollama_generation_budget:{option}")
        options[option] = value
    return options


def resolve_thinking_control(role: str, explicit: ThinkingControl | None = None) -> tuple[ThinkingControl, str]:
    """Resolve optional role controls through the same saved/env config as budgets.

    None means configuration; explicit default always omits Ollama's think key.
    No universal model capability is inferred from a model name or tag.
    """
    if explicit is not None:
        value, source = explicit, "explicit"
    else:
        normalized_role = re.sub(r"[^A-Z0-9]+", "_", role.upper()).strip("_")
        key = f"OLLAMA_{normalized_role}_THINKING_CONTROL" if normalized_role else ""
        value = get_runtime_setting(key, "default") if key else "default"
        source = key or "default"
    if value not in {"default", "enabled", "disabled"}:
        raise ValueError("invalid_thinking_control")
    return value, source


def build_ollama_chat_payload(
    *,
    model: str,
    system_prompt: str,
    user_text: str,
    keep_alive: str | int,
    generation_options: dict[str, Any] | None = None,
    thinking_control: ThinkingControl = "default",
    response_schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a structured object request with model-specific optional controls."""
    if thinking_control not in {"default", "enabled", "disabled"}:
        raise ValueError(f"invalid_thinking_control:{thinking_control}")
    from copy import deepcopy
    schema = deepcopy(response_schema) if response_schema is not None else {"type": "object"}
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ValueError("structured_response_schema_must_be_object")
    payload: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_text},
        ],
        "stream": False,
        "format": schema,
        "keep_alive": keep_alive,
        "options": dict(generation_options or structured_generation_options()),
    }
    if thinking_control != "default":
        payload["think"] = thinking_control == "enabled"
    return payload


def extract_json_object(text: str) -> dict[str, Any]:
    if not text:
        raise ValueError("empty_model_text")

    cleaned = final_answer_text(text)
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    if cleaned.startswith("["):
        raise ValueError("expected_json_object_received_array")

    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass

    # A malformed outer object must not become a valid nested fragment. In
    # particular, a truncated writer plan can contain a complete tool_args
    # object even though no complete model answer was returned.
    if cleaned.startswith('{'):
        raise ValueError('json_object_not_found')

    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", cleaned):
        start = match.start()
        try:
            obj, _end = decoder.raw_decode(cleaned[start:])
        except Exception:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("json_object_not_found")


def reset_ollama_timeout_events() -> None:
    OLLAMA_TIMEOUT_EVENTS.clear()


def get_ollama_timeout_events() -> list[dict[str, Any]]:
    return [dict(item) for item in OLLAMA_TIMEOUT_EVENTS]


def _ollama_management_supported(host: str) -> bool:
    """A configured compatible connection is endpoint-managed, never /api/ps."""
    normalized = host.rstrip("/")
    for node in NodeRegistry().list():
        if getattr(node, "provider_type", "ollama") != "ollama" and getattr(node, "endpoint", "").rstrip("/") == normalized:
            return False
    return True


def list_loaded_ollama_models(*, host: str | None = None) -> list[str]:
    """Return model names currently loaded in Ollama VRAM."""
    ollama_host = str(host or get_ollama_host()).strip().rstrip("/")
    if not ollama_host or not _ollama_management_supported(ollama_host):
        return []
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(f"{ollama_host}/api/ps")
            resp.raise_for_status()
            body = resp.json()
    except Exception:
        return []
    models = body.get("models", []) if isinstance(body, dict) else []
    names: list[str] = []
    for item in models:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        if name and name not in names:
            names.append(name)
    return names


def warm_ollama_models(
    models: Iterable[str] | None = None,
    *,
    host: str | None = None,
    keep_alive: str | int | None = None,
) -> dict[str, Any]:
    """Best-effort preload of planner/writer models into Ollama memory."""
    ollama_host = str(host or get_ollama_host()).strip().rstrip("/")
    if not ollama_host:
        return {"warmed": [], "errors": ["missing_ollama_host"]}
    if not _ollama_management_supported(ollama_host):
        return {"warmed": [], "errors": ["provider_lifecycle_endpoint_managed"]}
    if models is None:
        from scripts.model_provider_config import resolve_role_assignment
        targets = []
        for role in ("planner", "writer"):
            try:
                assignment = resolve_role_assignment(role)
            except ValueError:
                continue
            if assignment["provider"] == "ollama" and assignment["endpoint"].rstrip("/") == ollama_host and assignment["model"]:
                if assignment["model"] not in targets:
                    targets.append(assignment["model"])
    else:
        targets = [str(item).strip() for item in models if str(item).strip()]
    if not targets:
        return {"warmed": [], "errors": ["no_warm_models_configured"]}
    retention = get_ollama_warm_keep_alive() if keep_alive is None else keep_alive
    warmed: list[str] = []
    errors: list[str] = []
    with httpx.Client(timeout=120.0) as client:
        for model in targets:
            try:
                resp = client.post(
                    f"{ollama_host}/api/generate",
                    json={
                        "model": model,
                        "prompt": "Reply with exactly: WARM_OK",
                        "stream": False,
                        "keep_alive": retention,
                    },
                )
                resp.raise_for_status()
                warmed.append(model)
            except Exception as exc:
                errors.append(f"{model}:{type(exc).__name__}:{exc}")
    return {"warmed": warmed, "errors": errors}


def release_ollama_vram(models: Iterable[str] | None = None, *, host: str | None = None) -> None:
    """Best-effort unload of Ollama models from GPU/CPU memory."""
    ollama_host = str(host or get_ollama_host()).strip().rstrip("/")
    if not ollama_host or not _ollama_management_supported(ollama_host):
        return
    targets = [str(item).strip() for item in (models or []) if str(item).strip()]
    # No list means no owned resources. Enumerating /api/ps here used to evict
    # unrelated jobs on a shared server whenever a UI request finished.
    if not targets:
        return
    with httpx.Client(timeout=10.0) as client:
        for model in targets:
            try:
                client.post(
                    f"{ollama_host}/api/generate",
                    json={"model": model, "keep_alive": 0},
                )
            except Exception:
                continue


@checkpoint_generation
def call_ollama_json(
    *,
    model: str,
    system_prompt: str,
    user_payload: dict[str, Any],
    timeout: float | None = None,
    host: str | None = None,
    keep_alive: str | int | None = None,
    call_role: str = "",
    context_manifest: dict[str, Any] | None = None,
    raw_text_preview_limit: int = 1200,
    thinking_control: ThinkingControl | None = None,
    generation_options: dict[str, Any] | None = None,
    trust_env: bool = True,
    response_schema: dict[str, Any] | None = None,
    strict_response: bool = False,
) -> dict[str, Any]:
    """Shared structured generation entry point (legacy name retained for callers).

    Named role assignments select the provider before any Ollama API is used.
    Unassigned developer callers retain the historical explicit host/model path.
    """
    from scripts.model_provider_config import ROLE_ALIASES, fallback_candidates, resolve_role_assignment
    connection = resolve_role_assignment(call_role, include_secret=True) if call_role in ROLE_ALIASES else None
    if connection and connection.get("assignment_explicit"):
        if connection.get("legacy_fallback_list") or connection.get("fallback_model_ids"):
            # The graph has selected one candidate from this ordered assignment.
            if model not in fallback_candidates(connection, connection["model"]):
                raise ValueError("configured_planner_fallback_candidate_required")
        else:
            model = connection["model"]
        host = connection["endpoint"]
    if connection and connection["provider"] == "openai_compatible":
        from scripts.model_provider_transport import call_compatible_json
        effective_options = bounded_generation_options(call_role)
        effective_options.update(generation_options or {})
        compatible_thinking, compatible_source = resolve_thinking_control(call_role, thinking_control)
        return call_compatible_json(connection=connection, model=model,
            system_prompt=system_prompt, user_payload=user_payload,
            timeout=bound_investigation_timeout(get_ollama_request_timeout_sec() if timeout is None else max(0.1, float(timeout))),
            call_role=call_role, context_manifest=context_manifest,
            raw_text_preview_limit=raw_text_preview_limit,
            thinking_control=compatible_thinking,
            generation_options=effective_options, trust_env=trust_env,
            response_schema=response_schema, strict_response=strict_response,
            automatic_reasoning=compatible_source != 'explicit')
    if connection and connection["provider"] != "ollama":
        raise ValueError("provider_type_unsupported")
    ollama_host = str(host or get_ollama_host()).strip().rstrip("/")
    if connection and connection["endpoint"].rstrip("/") != ollama_host:
        # A legacy caller may explicitly target another host. Credentials and
        # identity belong to the resolved endpoint, never to an arbitrary host.
        connection = None
    request_headers = ({"Authorization": "Bearer " + connection["api_key"]}
                       if connection and connection.get("api_key") else {})
    verify_tls = connection.get("verify_tls", True) if connection else True
    if not str(model).strip() or any(c in str(model) for c in ('"', "'", '\n', '\r')):
        raise ValueError('invalid_configured_model_tag')
    # Object insertion order is not evidence. Keep the actual model input as
    # stable as its canonical packet hash, without reordering semantic lists.
    user_text = f"Return strict JSON only. No prose.\n\nINPUT:\n{json.dumps(user_payload, indent=2, sort_keys=True)}"
    effective_thinking, thinking_source = resolve_thinking_control(call_role, thinking_control)
    effective_options = bounded_generation_options(call_role)
    if generation_options:
        effective_options.update(generation_options)
    if int(effective_options["num_predict"]) <= 0 or int(effective_options["num_ctx"]) <= 0:
        raise ValueError("unbounded_ollama_generation_budget")
    from scripts.inference_capabilities import resolve_capabilities, select_role_settings, recovery_fits, CapabilityError
    request_timeout = bound_investigation_timeout(
        get_ollama_request_timeout_sec() if timeout is None else max(0.1, float(timeout)))
    request_deadline = time.monotonic() + request_timeout
    if str(get_runtime_setting('AGTSMITH_VERIFY_INSTALLED_MODELS', '0')).lower() in {'1', 'true'}:
        # Preserve the existing review boundary before metadata POSTs as well
        # as generation. Discovery never installs or substitutes a model.
        with bounded_http_client(timeout=min(8.0, request_timeout), deadline=request_deadline,
                                 trust_env=trust_env, verify=verify_tls) as catalog_client:
            catalog = catalog_client.get(f'{ollama_host}/api/tags',
                **({'headers': request_headers} if request_headers else {}))
            catalog.raise_for_status()
            installed = {str(x.get('name', '')) for x in catalog.json().get('models', [])}
        if model not in installed:
            raise ValueError('configured_model_not_installed:' + str(model))
    capabilities = resolve_capabilities(connection or {'provider': 'ollama', 'endpoint': ollama_host},
                                        model, timeout=min(4.0, request_timeout))
    settings = select_role_settings(capabilities, call_role,
        response_schema=response_schema if response_schema is not None else {'type': 'object'},
        thinking_control=effective_thinking, generation_options=effective_options,
        automatic_reasoning=thinking_source != 'explicit')
    if settings['thinking_control'] != effective_thinking:
        thinking_source = 'capability_' + settings['thinking_control_source']
    effective_thinking = settings['thinking_control']
    payload = build_ollama_chat_payload(
        model=model,
        system_prompt=system_prompt,
        user_text=user_text,
        keep_alive=get_ollama_keep_alive() if keep_alive is None else keep_alive,
        generation_options=effective_options,
        thinking_control='default',
        response_schema=response_schema,
    )
    payload.pop('format', None)
    payload.update(settings['request_parameters'])
    remaining_request = request_deadline - time.monotonic()
    if remaining_request <= 0:
        from scripts.runtime_config import InvestigationTimeout
        raise InvestigationTimeout('inference_metadata_deadline_exhausted')
    node = NodeRegistry().primary()
    for candidate in NodeRegistry().list(include_disabled=False):
        if candidate.ollama_url == ollama_host:
            node = candidate
            break
    from scripts.inference_nodes import stable_legacy_node_id
    node_id = (connection["connection_id"] if connection else
               node.id if node.ollama_url == ollama_host else stable_legacy_node_id(ollama_host))
    task_id = TASK_TRACKER.begin(
        awaiting_dispatch=True,
        role=str(call_role or infer_role_for_model(model)),
        model=model,
        node_id=node_id,
    )
    metrics = dict(context_manifest or {})
    from scripts.model_response_recovery import safe_inference_endpoint, thinking_only_writer_exhaustion
    metrics['endpoint'] = safe_inference_endpoint(ollama_host)
    metrics.update({"provider": "ollama", "connection_id": node_id,
                    "resolved_model": model, "retries": 0, "generation_options": effective_options, "thinking_control": effective_thinking,
                    "thinking_control_source": thinking_source,
                    "request_timeout_seconds": request_timeout, "keep_alive": payload["keep_alive"],
                    "response_schema": response_schema,
                    "capability_identity": capabilities['fingerprint'],
                    "output_mode": settings['output_mode']})
    request_started = time.monotonic()
    http_started = None
    capture_full_spl = bool((context_manifest or {}).get("model_first_full_spl"))
    wire_attempts = []

    def capture_response(body):
        if not capture_full_spl or not isinstance(body, dict):
            return
        message = body.get("message") or {}
        wire_attempts.append({
            "model": body.get("model", model),
            "endpoint": metrics["endpoint"],
            "generation_options": dict(effective_options),
            "thinking_control": effective_thinking,
            "content": message.get("content") if isinstance(message, dict) else None,
            "thinking_character_count": len(str(message.get("thinking") or "")) if isinstance(message, dict) else 0,
            **{key: body.get(key) for key in (
                "done", "done_reason", "load_duration", "total_duration", "prompt_eval_count",
                "prompt_eval_duration", "eval_count", "eval_duration")},
        })

    def attach_writer_failure(exc):
        if capture_full_spl:
            exc.writer_candidate_provenance = {
                "_model_first_wire_attempts": wire_attempts,
                "_model_first_wire_content": wire_attempts[0]["content"] if wire_attempts else None,
                "_ollama_response_metadata": {key: metrics.get(key) for key in (
                    "done_reason", "eval_count", "prompt_eval_count", "thinking_control",
                    "generation_options", "thinking_character_count", "completion_failure")},
            }

    body = None
    http_phase = 'initial_http_ms'
    try:
        with serialized_ollama_request(ollama_host, remaining_request) as remaining:
            metrics['queue_wait_ms'] = round((time.monotonic() - request_started) * 1000, 3)
            check_investigation_cancelled()
            if str(call_role) in {'repair', 'query_repair'}:
                from scripts.inference_tasks import claim_query_repair
                claim_query_repair()
            with bounded_http_client(timeout=remaining, deadline=request_deadline,
                                     connect_timeout=min(8.0, remaining), trust_env=trust_env, verify=verify_tls) as client:
                http_started = time.monotonic()
                TASK_TRACKER.mark_dispatched(task_id)
                resp = client.post(f"{ollama_host}/api/chat", json=payload,
                    **({"headers": request_headers} if request_headers else {}))
                metrics['initial_http_ms'] = round((time.monotonic() - http_started) * 1000, 3)
                metrics['http_status_code'] = getattr(resp, 'status_code', None)
                resp.raise_for_status()
                body = resp.json()
                capture_response(body)
                # A completed thinking-only response is distinct from a lost
                # stream or partial SPL. Reuse this SAME client/deadline and
                # exact endpoint/model/prompt/budgets; only disable the default
                # thinking channel for one observable response repair.
                from scripts.inference_tasks import claim_writer_response_recovery
                from scripts.inference_contract import normalize_completion
                normalized = normalize_completion('ollama', body)
                from scripts.inference_capabilities import observe_reasoning_control
                if observe_reasoning_control(capabilities, call_role, settings, normalized):
                    metrics['reasoning_control_proof_revoked'] = True
                recovery_settings = None
                if (call_role == 'writer' and effective_thinking == 'default'
                        and thinking_source != 'explicit'
                        and normalized.failure_kind() == 'reasoning_only_exhaustion'
                        and (normalized.usage['eval_count'] is None or
                             normalized.usage['eval_count'] >= effective_options['num_predict'])
                        and (normalized.usage['prompt_eval_count'] is None or
                             normalized.usage['prompt_eval_count'] < effective_options['num_ctx'])):
                    try:
                        recovery_settings = select_role_settings(capabilities, call_role,
                            response_schema=response_schema if response_schema is not None else {'type': 'object'},
                            thinking_control='disabled', generation_options=effective_options)
                    except CapabilityError:
                        metrics['recovery_decision'] = 'reasoning_control_unavailable'
                    if recovery_settings:
                        fit = recovery_fits(capabilities, request_deadline - time.monotonic(),
                                            observed_attempt_seconds=metrics['initial_http_ms'] / 1000)
                        metrics.update(recovery_decision=fit['reason'],
                                       recovery_remaining_seconds=fit['remaining_seconds'])
                        if not fit['allowed']:
                            recovery_settings = None
                if recovery_settings and claim_writer_response_recovery():
                    failed_metrics = {**metrics, **normalized.diagnostics(), **ollama_response_metrics(body),
                                      **thinking_observation(body, effective_thinking),
                                      'response_recovery_eligible': True, 'retries': 0}
                    TASK_TRACKER.finish(task_id, success=False,
                        error='OllamaResponseError:ollama_output_budget_exhausted', metrics=failed_metrics)
                    failed_task_id = task_id
                    task_id = TASK_TRACKER.begin(role=call_role, model=model, awaiting_dispatch=True,
                        node_id=str(metrics.get('connection_id') or node.id))
                    effective_thinking = 'disabled'
                    thinking_source = 'bounded_writer_response_recovery'
                    metrics.update(retries=1, thinking_control=effective_thinking,
                        http_status_code=None,
                        thinking_control_source=thinking_source,
                        response_recovery_attempt=1,
                        response_recovery_reason='empty_final_thinking_budget_exhausted',
                        response_recovery_original_task_id=failed_task_id,
                        response_recovery={'attempt': 1, 'max_attempts': 1,
                            'reason': 'empty_final_thinking_budget_exhausted',
                            'original_done_reason': body['done_reason'],
                            'original_eval_count': body.get('eval_count'),
                            'original_task_id': failed_task_id,
                            'shared_original_deadline': True,
                            'model_changed': False, 'endpoint_changed': False})
                    retry_payload = {**payload, **recovery_settings['request_parameters']}
                    # Preserve the original request's auth headers in memory;
                    # rebuild Content-Length for the one changed JSON member.
                    headers = {k: v for k, v in resp.request.headers.items()
                               if k.lower() != 'content-length'}
                    retry_request = client.build_request('POST', resp.request.url,
                                                        headers=headers, json=retry_payload)
                    http_started = time.monotonic()
                    http_phase = 'recovery_http_ms'
                    TASK_TRACKER.mark_dispatched(task_id)
                    resp = client.send(retry_request)
                    metrics['recovery_http_ms'] = round((time.monotonic() - http_started) * 1000, 3)
                    metrics['http_status_code'] = getattr(resp, 'status_code', None)
                    resp.raise_for_status()
                    body = resp.json()
                    capture_response(body)
                    if observe_reasoning_control(capabilities, call_role, recovery_settings,
                                                 normalize_completion('ollama', body)):
                        metrics['reasoning_control_proof_revoked'] = True
    except httpx.TimeoutException as exc:
        if http_started is not None:
            metrics[http_phase] = round((time.monotonic() - http_started) * 1000, 3)
        metrics.update(completion_failure='timeout', remote_cancellation_confirmed=False)
        attach_writer_failure(exc)
        exc.inference_failure_kind = 'timeout'
        exc.inference_timeout_source = ('inference_queue_deadline' if isinstance(exc, httpx.PoolTimeout)
                                        else 'inference_transport_timeout')
        if http_started is None:
            metrics['queue_wait_ms'] = round((time.monotonic() - request_started) * 1000, 3)
        OLLAMA_TIMEOUT_EVENTS.append(
            {
                "model": model,
                "timeout_seconds": round(request_timeout, 3),
            }
        )
        TASK_TRACKER.finish(task_id, success=False, error="timeout", metrics=metrics)
        raise
    except Exception as exc:
        from scripts.inference_contract import transport_failure
        if http_started is not None:
            metrics[http_phase] = round((time.monotonic() - http_started) * 1000, 3)
        metrics.update(completion_failure=transport_failure(exc), remote_cancellation_confirmed=False)
        attach_writer_failure(exc)
        exc.inference_failure_kind = metrics['completion_failure']
        if str(exc) == 'http_total_deadline_exhausted':
            exc.inference_timeout_source = 'inference_request_deadline'
        TASK_TRACKER.finish(task_id, success=False, error=f"{type(exc).__name__}:{exc}", metrics=metrics)
        raise

    try:
        if not isinstance(body, dict):
            raise OllamaResponseError("invalid_ollama_response_envelope")
        metrics.update(ollama_response_metrics(body))
        from scripts.inference_contract import normalize_completion
        completion = normalize_completion('ollama', body)
        metrics.update(completion.diagnostics())
        # Retain this evidence even when completion/extraction subsequently
        # fails (e.g. all output budget consumed by a thinking channel).
        metrics.update(thinking_observation(body, effective_thinking))
        message = body.get("message") or {}
        if isinstance(message, dict):
            original_content = str(message.get("content") or "")
            metrics.update(
                response_content_character_count=len(original_content),
                response_content_sha256=hashlib.sha256(original_content.encode("utf-8")).hexdigest(),
                thinking_character_count=len(str(message.get("thinking") or "")),
            )
        check_investigation_cancelled()
        metrics["context_limit_tokens"] = int(effective_options["num_ctx"])
        prompt_tokens = completion.usage['prompt_eval_count']
        metrics["context_limit_reached"] = (prompt_tokens >= int(effective_options["num_ctx"])
                                            if prompt_tokens is not None else None)
        # Ollama has no portable original-token count. This detects a known
        # saturated input; a smaller count is not proof that no truncation occurred.
        metrics["input_truncation_status"] = "context_limit_reached" if metrics["context_limit_reached"] else "not_reported_by_backend"
        validate_ollama_completion(body)
        completion.require_final()
        if metrics["context_limit_reached"]:
            raise OllamaResponseError("ollama_input_context_exhausted")
        message = body.get("message") or {}
        if not isinstance(message, dict):
            raise OllamaResponseError("invalid_ollama_message")
        thinking = str(message.get("thinking") or "")
        raw = final_answer_text(str(message.get("content") or ""))
        preview_limit = max(0, min(65536, int(raw_text_preview_limit)))
        preview = raw[:preview_limit]
        metrics.update(
            content_character_count=len(raw),
            final_content_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            response_preview_character_count=len(preview),
            response_preview_limit=preview_limit,
            response_preview_truncated=len(raw) > len(preview),
            response_preview_kind="reasoning_removed_final_content",
        )
        # Every structured adapter obeys the same complete-object contract.
        # Prefixes or arbitrary JSON fragments cannot become a plan or repair.
        try:
            from scripts.writer_json import writer_json_text
            parsed = json.loads(writer_json_text(raw, call_role))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise OllamaResponseError('json_object_not_found') from None
        if not isinstance(parsed, dict):
            raise OllamaResponseError("expected_json_object")
        if response_schema is not None:
            from jsonschema import Draft202012Validator
            Draft202012Validator(response_schema).validate(parsed)
    except Exception as exc:
        metrics['completion_failure'] = metrics.get('completion_failure') or 'output_contract_failure'
        attach_writer_failure(exc)
        exc.inference_failure_kind = metrics['completion_failure']
        exc.inference_recovery_decision = metrics.get('recovery_decision')
        TASK_TRACKER.finish(task_id, success=False, error=f"{type(exc).__name__}:{exc}", metrics=metrics)
        raise
    structured_response = dict(parsed) if strict_response else None
    if capture_full_spl:
        parsed["_model_first_wire_attempts"] = wire_attempts
        parsed["_model_first_wire_content"] = wire_attempts[0]["content"]
    parsed["_raw_text_preview"] = preview
    parsed["_raw_output_metadata"] = {
        key: metrics[key] for key in (
            "response_content_character_count", "response_content_sha256",
            "content_character_count", "final_content_sha256",
            "response_preview_character_count", "response_preview_limit",
            "response_preview_truncated", "response_preview_kind",
        )
    }
    parsed["_model_provider"] = "ollama"
    parsed["_model_connection_id"] = node_id
    parsed["_model_id"] = model
    parsed["_ollama_model"] = model
    parsed["_inference_node_id"] = node_id
    usage = {**completion.usage, **completion.timings}
    metrics.update(usage)
    metrics.update(
        {
            "generation_temperature": effective_options["temperature"],
            "generation_seed": effective_options["seed"],
        }
    )
    parsed["_ollama_usage"] = usage
    parsed["_prompt_context"] = dict(context_manifest or {})
    parsed["_ollama_generation_options"] = effective_options
    parsed["_ollama_thinking_control"] = effective_thinking
    parsed["_ollama_thinking_control_source"] = thinking_source
    if metrics.get('response_recovery'):
        parsed['_response_recovery'] = dict(metrics['response_recovery'])
    parsed["_ollama_response_metadata"] = {
        "done": bool(body.get("done")),
        "done_reason": str(body.get("done_reason") or ""),
        "content_present": bool(raw),
        "thinking_present": bool(thinking),
        "thinking_character_count": len(thinking),
        **thinking_observation(body, effective_thinking),
    }
    TASK_TRACKER.finish(task_id, success=True, metrics=metrics)
    return structured_response if strict_response else parsed


def generate(
    prompt: str,
    model: str = DEFAULT_MODEL,
    timeout: float = 120.0,
    *,
    think: bool | None = None,
    keep_alive: str | int | None = None,
) -> str:
    """Legacy developer helper, using the same finite completion boundary."""
    from scripts.model_provider_transport import call_model_text
    return call_model_text(model=model, prompt=prompt, call_role='model_task',
                           timeout=timeout, think=think, keep_alive=keep_alive)


if __name__ == "__main__":
    reply = generate("Reply with exactly: CUSTOM_OLLAMA_WRAPPER_OK")
    print(reply)
