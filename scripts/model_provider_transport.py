"""Small Chat Completions boundary; output policy remains in native contracts.

Uses the pinned bounded httpx client, not an additional SDK/retry framework.
Future native providers implement this boundary without emulating Ollama APIs.
"""
from __future__ import annotations

import copy
import hashlib
import json
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
from jsonschema import Draft202012Validator, ValidationError

from scripts.bounded_http import bounded_http_client
from scripts.investigation_context import check_investigation_cancelled
from scripts.runtime_config import InvestigationTimeout, bound_investigation_timeout


class ProviderError(ValueError):
    """Public fixed code: never includes credentials or upstream response prose."""
    def __init__(self, code, *, kind=None, http_status=None):
        super().__init__(code)
        self.failure_kind = kind
        self.http_status = http_status


def compatible_api_root(endpoint: str) -> str:
    base = str(endpoint).strip().rstrip('/')
    parts = urlsplit(base)
    if (parts.scheme not in {'http', 'https'} or not parts.hostname or parts.username
            or parts.password or parts.query or parts.fragment):
        raise ProviderError('provider_invalid_url')
    if parts.path.endswith(('/chat/completions', '/models')):
        raise ProviderError('provider_base_url_required')
    return base if parts.path.endswith('/v1') else base + '/v1'


def _headers(connection: dict) -> dict:
    key = str(connection.get('api_key') or '')
    return {'Authorization': 'Bearer ' + key} if key else {}


def _http_error(status: int, *, structured: bool = False) -> ProviderError:
    code = ('provider_authentication_failed' if status in {401, 403} else
            'provider_model_or_endpoint_missing' if status == 404 else
            'provider_rate_limited' if status == 429 else
            'provider_structured_output_unsupported_or_request_rejected' if status in {400, 422} and structured else
            'provider_request_rejected' if 400 <= status < 500 else 'provider_unavailable')
    return ProviderError(code, kind='provider_failure', http_status=status)


def _request(connection: dict, path: str, *, payload: dict | None = None,
             timeout: float = 20.0, trust_env: bool = True, deadline: float | None = None,
             observe=None, on_dispatch=None) -> dict:
    check_investigation_cancelled()
    timeout = bound_investigation_timeout(max(0.1, float(timeout)))
    provider = connection.get('provider', 'ollama')
    root = compatible_api_root(connection['endpoint']) if provider == 'openai_compatible' else connection['endpoint'].rstrip('/')
    try:
        with bounded_http_client(timeout=timeout, deadline=deadline, connect_timeout=min(8.0, timeout),
                                 trust_env=trust_env, verify=connection.get('verify_tls', True)) as client:
            if on_dispatch is not None:
                on_dispatch()
            response = (client.get(root + path, headers=_headers(connection)) if payload is None else
                        client.post(root + path, json=payload, headers=_headers(connection)))
            if observe:
                observe('provider_response', response_received=True, http_status=response.status_code)
            if response.status_code >= 400:
                error = _http_error(response.status_code, structured=bool(payload and 'response_format' in payload))
                # Fixed classifications only; never retain arbitrary upstream prose.
                # A small provider error can distinguish request rejection from a
                # runner failure without exposing echoed prompts or image content.
                if len(response.content) <= 4096:
                    try: prose = str(response.json().get('error', '')).lower()
                    except (ValueError, AttributeError): prose = ''
                    for pattern, code in [('failed to parse grammar', 'provider_grammar_rejected'),
                                          ('requires more system memory', 'provider_insufficient_memory'),
                                          ('out of memory', 'provider_out_of_memory'),
                                          ('runner process has terminated', 'provider_runner_terminated'),
                                          ('failed to load model', 'provider_model_load_failed'),
                                          ('invalid image', 'provider_invalid_image')]:
                        if pattern in prose:
                            error.safe_code = code
                            break
                raise error
            body = response.json()
        check_investigation_cancelled()
    except (httpx.TimeoutException, InvestigationTimeout):
        raise ProviderError('provider_timeout', kind='timeout') from None
    except httpx.RequestError as exc:
        from scripts.inference_contract import transport_failure
        raise ProviderError('provider_connection_failed', kind=transport_failure(exc)) from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ProviderError('provider_invalid_response_envelope', kind='output_contract_failure',
                            http_status=response.status_code) from None
    if not isinstance(body, dict):
        raise ProviderError('provider_invalid_response_envelope', kind='output_contract_failure',
                            http_status=response.status_code)
    body['_legion_http_status'] = response.status_code
    return body


def compatible_payload(*, model: str, system_prompt: str, user_text: str,
                       generation_options: dict, response_schema: dict | None,
                       thinking_control: str = 'default',
                       generation_controls: dict | None = None) -> dict:
    if not model or any(c in model for c in '\n\r\x00'):
        raise ProviderError('provider_invalid_model_id')
    # No portable Chat Completions think switch exists. Never claim an Ollama
    # think directive was applied to an endpoint that did not qualify it.
    if thinking_control != 'default':
        raise ProviderError('provider_thinking_control_unsupported: choose Default for this role')
    allowed = {'temperature', 'seed', 'num_predict', 'num_ctx', 'top_p', 'stop', 'frequency_penalty', 'presence_penalty'}
    if set(generation_options) - allowed:
        raise ProviderError('provider_generation_option_unsupported')
    budget = int(generation_options.get('num_predict', 2048))
    if not 1 <= budget <= 16384:
        raise ProviderError('provider_invalid_output_budget')
    controls = generation_controls or {'output_token_parameter': 'max_tokens', 'sampling_parameters': []}
    token_parameter = controls.get('output_token_parameter')
    sampling_parameters = controls.get('sampling_parameters', [])
    if (token_parameter not in {'max_tokens', 'max_completion_tokens'} or
            not isinstance(sampling_parameters, list) or
            any(key not in allowed - {'num_predict', 'num_ctx'} for key in sampling_parameters)):
        raise ProviderError('provider_generation_control_unsupported')
    payload = {'model': model, 'messages': [{'role': 'system', 'content': system_prompt},
                                           {'role': 'user', 'content': user_text}],
               'stream': False, token_parameter: budget}
    for key in ('temperature', 'seed', 'top_p', 'stop', 'frequency_penalty', 'presence_penalty'):
        if key in generation_options and key in sampling_parameters:
            payload[key] = generation_options[key]
    if response_schema is not None:
        schema = copy.deepcopy(response_schema)
        if not isinstance(schema, dict) or schema.get('type') != 'object':
            raise ProviderError('structured_response_schema_must_be_object')
        Draft202012Validator.check_schema(schema)
        payload['response_format'] = {'type': 'json_schema', 'json_schema': {
            'name': 'legion_response', 'schema': schema, 'strict': True}}
    return payload


def _completion(body: dict) -> tuple[str, dict, dict]:
    from scripts.inference_contract import normalize_completion, OutputContractError
    completion = normalize_completion('openai_compatible', body)
    try:
        raw = completion.require_final()
    except OutputContractError:
        kind = completion.failure_kind()
        code = ('output_budget_exhausted' if kind == 'reasoning_only_exhaustion' else kind)
        raise ProviderError('provider_' + code, kind=kind) from None
    message = body['choices'][0]['message']
    from ollama_client import final_answer_text
    return final_answer_text(raw), message, body.get('usage') or {}


def call_compatible_json(*, connection: dict, model: str, system_prompt: str,
                         user_payload: dict, timeout: float, call_role: str,
                         context_manifest: dict | None = None, raw_text_preview_limit: int = 1200,
                         thinking_control: str = 'default', generation_options: dict | None = None,
                         trust_env: bool = True, response_schema: dict | None = None,
                         strict_response: bool = False, automatic_reasoning: bool = True) -> dict:
    from scripts.inference_tasks import TASK_TRACKER, claim_query_repair, claim_writer_response_recovery
    from scripts.inference_contract import normalize_completion, transport_failure
    from scripts.inference_capabilities import (resolve_capabilities, select_role_settings,
        recovery_fits, CapabilityError, observe_reasoning_control)
    from ollama_client import serialized_ollama_request
    started = time.monotonic()
    deadline = started + bound_investigation_timeout(timeout)
    schema = response_schema if response_schema is not None else {'type': 'object'}
    options = dict(generation_options or {})
    capabilities = resolve_capabilities(connection, model, timeout=min(4.0, timeout))
    try:
        settings = select_role_settings(capabilities, call_role, response_schema=schema,
            thinking_control=thinking_control, generation_options=options,
            automatic_reasoning=automatic_reasoning)
    except CapabilityError as exc:
        raise ProviderError('provider_' + str(exc), kind='role_incompatible') from None
    payload = compatible_payload(model=model, system_prompt=system_prompt,
        user_text=f'Return strict JSON only. No prose.\n\nINPUT:\n{json.dumps(user_payload, indent=2, sort_keys=True)}',
        generation_options=options, response_schema=None, thinking_control='default',
        generation_controls=capabilities['generation_controls'])
    payload.update(settings['request_parameters'])
    metrics = {**(context_manifest or {}), 'provider': 'openai_compatible',
               'connection_id': connection.get('connection_id', ''), 'resolved_model': model,
               'request_timeout_seconds': timeout, 'generation_options': {k: v for k, v in payload.items()
                   if k not in {'messages', 'response_format', 'model'}},
               'retries': 0, 'input_truncation_status': 'not_reported_by_backend',
               'residency': 'unavailable', 'lifecycle': 'endpoint_managed',
               'capability_identity': capabilities['fingerprint'], 'output_mode': settings['output_mode'],
               'thinking_control': settings['thinking_control'],
               'thinking_control_source': settings['thinking_control_source']}
    from scripts.investigation_failure_diagnostics import safe_model_endpoint
    metrics['endpoint'] = safe_model_endpoint(compatible_api_root(connection['endpoint']) + '/chat/completions')
    task_id = TASK_TRACKER.begin(role=call_role, model=model, awaiting_dispatch=True, node_id=connection.get('connection_id', ''))
    try:
        if call_role in {'repair', 'query_repair'}:
            claim_query_repair()
        queue_started = time.monotonic()
        with serialized_ollama_request(connection['endpoint'], max(.001, deadline - time.monotonic())):
            metrics['queue_wait_ms'] = round((time.monotonic() - queue_started) * 1000, 3)
            http_started = time.monotonic()
            body = _request(connection, '/chat/completions', payload=payload,
                timeout=max(.001, deadline - time.monotonic()), deadline=deadline, trust_env=trust_env,
                on_dispatch=lambda: TASK_TRACKER.mark_dispatched(task_id))
            metrics['initial_http_ms'] = round((time.monotonic() - http_started) * 1000, 3)
            completion = normalize_completion('openai_compatible', body, runner=connection.get('runner'))
            metrics.update(completion.diagnostics(), http_status_code=body.get('_legion_http_status'), response_model=body.get('model'))
            if observe_reasoning_control(capabilities, call_role, settings, completion):
                metrics['reasoning_control_proof_revoked'] = True
            recovery = None
            if (call_role == 'writer' and automatic_reasoning and settings['thinking_control'] == 'default'
                    and completion.failure_kind() == 'reasoning_only_exhaustion'
                    and (completion.usage['eval_count'] is None or
                         completion.usage['eval_count'] >= int(options.get('num_predict', 2048)))):
                try:
                    recovery = select_role_settings(capabilities, call_role, response_schema=schema,
                        thinking_control='disabled', generation_options=options)
                except CapabilityError:
                    metrics['recovery_decision'] = 'reasoning_control_unavailable'
                if recovery:
                    fit = recovery_fits(capabilities, deadline - time.monotonic(),
                        observed_attempt_seconds=metrics['initial_http_ms'] / 1000)
                    metrics.update(recovery_decision=fit['reason'], recovery_remaining_seconds=fit['remaining_seconds'])
                    if not fit['allowed']:
                        recovery = None
            if recovery and claim_writer_response_recovery():
                original_task = task_id
                TASK_TRACKER.finish(task_id, success=False, error='reasoning_only_exhaustion', metrics=metrics)
                task_id = TASK_TRACKER.begin(role=call_role, model=model, awaiting_dispatch=True, node_id=connection.get('connection_id', ''))
                for key in completion.diagnostics():
                    metrics.pop(key, None)
                metrics = {**metrics, 'retries': 1, 'thinking_control': 'disabled',
                    'http_status_code': None, 'response_model': None,
                    'thinking_control_source': 'bounded_writer_response_recovery',
                    'response_recovery_original_task_id': original_task,
                    'response_recovery_reason': 'empty_final_thinking_budget_exhausted',
                    'response_recovery_attempt': 1}
                payload.update(recovery['request_parameters'])
                http_started = time.monotonic()
                body = _request(connection, '/chat/completions', payload=payload,
                    timeout=max(.001, deadline - time.monotonic()), deadline=deadline, trust_env=trust_env,
                    on_dispatch=lambda: TASK_TRACKER.mark_dispatched(task_id))
                metrics['recovery_http_ms'] = round((time.monotonic() - http_started) * 1000, 3)
                completion = normalize_completion('openai_compatible', body, runner=connection.get('runner'))
                metrics.update(completion.diagnostics(), http_status_code=body.get('_legion_http_status'), response_model=body.get('model'))
                if observe_reasoning_control(capabilities, call_role, recovery, completion):
                    metrics['reasoning_control_proof_revoked'] = True
        raw, message, usage = _completion(body)
        try:
            from scripts.writer_json import writer_json_text
            parsed = json.loads(writer_json_text(raw, call_role))
        except (ValueError, TypeError):
            raise ProviderError('provider_malformed_structured_output') from None
        if not isinstance(parsed, dict):
            raise ProviderError('provider_expected_json_object')
        try:
            Draft202012Validator(schema).validate(parsed)
        except ValidationError:
            raise ProviderError('provider_response_contract_invalid') from None
        reasoning = str(message.get('reasoning') or message.get('reasoning_content') or '')
        elapsed = round((time.monotonic() - started) * 1000, 3)
        usage = {**completion.usage, **completion.timings}
        metrics['measured_call_ms'] = elapsed
        preview = raw[:max(0, min(65536, int(raw_text_preview_limit)))]
        raw_meta = {'response_content_character_count': len(message['content']),
                    'response_content_sha256': hashlib.sha256(message['content'].encode()).hexdigest(),
                    'content_character_count': len(raw), 'final_content_sha256': hashlib.sha256(raw.encode()).hexdigest(),
                    'response_preview_character_count': len(preview), 'response_preview_limit': raw_text_preview_limit,
                    'response_preview_truncated': len(preview) < len(raw),
                    'response_preview_kind': 'reasoning_removed_final_content'}
        metrics.update(usage, **raw_meta, thinking_present=bool(reasoning), thinking_character_count=len(reasoning))
        TASK_TRACKER.finish(task_id, success=True, metrics=metrics)
        if strict_response:
            return parsed
        parsed.update(_raw_text_preview=preview, _raw_output_metadata=raw_meta,
                      _model_provider='openai_compatible', _model_connection_id=connection.get('connection_id', ''),
                      _model_id=model, _inference_node_id=connection.get('connection_id', ''),
                      _model_usage=usage, _prompt_context=dict(context_manifest or {}),
                      # Existing result projections consume these historical generic keys.
                      _ollama_model=model, _ollama_usage=usage, _ollama_generation_options=options,
                      _ollama_response_metadata={'done': True, 'done_reason': 'stop', 'thinking_present': bool(reasoning)})
        return parsed
    except BaseException as exc:
        # Error strings are bounded codes, never upstream text or credential URLs.
        code = str(exc) if isinstance(exc, ProviderError) else type(exc).__name__
        kind = getattr(exc, 'failure_kind', None) or transport_failure(exc)
        metrics.update(completion_failure=kind, remote_cancellation_confirmed=False)
        if 'http_started' in locals():
            metrics['recovery_http_ms' if metrics['retries'] else 'initial_http_ms'] = round((time.monotonic() - http_started) * 1000, 3)
        if getattr(exc, 'http_status', None) is not None:
            metrics['http_status_code'] = exc.http_status
        exc.inference_failure_kind = kind
        exc.inference_recovery_decision = metrics.get('recovery_decision')
        if kind == 'timeout':
            exc.inference_timeout_source = 'inference_request_deadline'
        TASK_TRACKER.finish(task_id, success=False, error=code, metrics=metrics)
        raise


def discover_connection(connection: dict, timeout: float = 4.0) -> dict:
    provider = connection.get('provider', 'ollama')
    if provider not in {'ollama', 'openai_compatible'}:
        raise ProviderError('provider_type_unsupported')
    result = {'connectivity': {'status': 'unknown', 'detail': 'not_checked'},
              'discovery': {'status': 'fail', 'detail': ''}, 'models': [], 'status': 'fail'}
    try:
        body = _request(connection, '/models' if provider == 'openai_compatible' else '/api/tags', timeout=timeout, trust_env=False)
        result['connectivity'] = {'status': 'pass', 'detail': 'endpoint_responded'}
        rows = body.get('data' if provider == 'openai_compatible' else 'models')
        if not isinstance(rows, list):
            raise ProviderError('provider_invalid_discovery_response', http_status=body.get('_legion_http_status', 200))
        ids = [r.get('id' if provider == 'openai_compatible' else 'name') for r in rows if isinstance(r, dict)]
        if provider == 'ollama':
            from scripts.inference_capabilities import observe_model_identity
            for row in rows:
                if isinstance(row, dict) and isinstance(row.get('name'), str) and isinstance(row.get('digest'), str):
                    observe_model_identity(connection, row['name'], digest=row['digest'])
        result.update(models=list(dict.fromkeys(x for x in ids if isinstance(x, str) and x)), status='pass',
                      connectivity={'status': 'pass', 'detail': 'endpoint_responded'},
                      discovery={'status': 'pass', 'detail': 'models_discovered'})
    except ProviderError as exc:
        result['discovery']['detail'] = str(exc)
        result['connectivity'] = ({'status': 'pass', 'detail': 'endpoint_responded'}
                                  if exc.http_status is not None else {'status': 'fail', 'detail': str(exc)})
    return result


def qualify_connection(connection: dict, model_id: str, timeout: float = 20.0, *,
                       role: str = '', generation_options: dict | None = None,
                       thinking_control: str = 'default', switch_contract: dict | None = None) -> dict:
    """Explicit bounded qualification; neither discovery nor HTTP success proves contracts."""
    deadline = time.monotonic() + bound_investigation_timeout(timeout)
    # The switch already performed a fresh inventory on this connection.
    result = ({"connectivity": {"status": "unknown"}, "discovery": {"status": "skipped"}, "models": []}
              if switch_contract is not None else discover_connection(connection, timeout=min(timeout, 4.0)))
    result.update(generation={'status': 'skipped', 'detail': 'model_required'},
                  structured_output={'status': 'skipped', 'detail': 'generation_not_checked'})
    if not model_id:
        return result
    from scripts.inference_capabilities import (resolve_capabilities, select_role_settings,
        record_capability_verification, reasoning_probe_candidate, role_verification_settings,
        observe_reasoning_control)
    from scripts.inference_contract import normalize_completion
    from ollama_client import serialized_ollama_request
    capabilities = resolve_capabilities(connection, model_id,
        timeout=min(4.0, max(.001, deadline - time.monotonic())))
    result['capability_identity'] = capabilities['fingerprint']
    result['tested_capability_identity'] = dict(capabilities['identity'])
    result['tested_settings'] = dict(generation_options or {'num_predict': 64, 'temperature': 0})
    result['test_budget_seconds'] = timeout
    schema = {'type': 'object', 'properties': {'qualified': {'type': 'boolean', 'const': True}},
              'required': ['qualified'], 'additionalProperties': False}
    from scripts.role_output_contracts import get_role_test_contract
    contract = switch_contract or get_role_test_contract(role)
    if contract:
        schema = contract['schema']
    options = dict(generation_options or {'num_predict': 64, 'temperature': 0})
    result['role_output_contract'] = {'status': 'unknown', 'detail': 'role_contract_not_checked'}
    candidate_control = reasoning_probe_candidate(capabilities, role, thinking_control, options, reverify=True)
    from scripts.inference_contract import role_requirement
    machine_contract = switch_contract is not None or (contract is not None and role_requirement(role)['bounded_machine_final'])
    # The explicitly requested machine-final test uses ONE strict role probe, not an
    # expensive default-thinking attempt followed by an independent retry.
    stages = (('structured_output', schema),) if machine_contract else (('generation', None), ('structured_output', schema))
    if candidate_control:
        result['reasoning_control_verification'] = {'status': 'unknown', 'parameter': 'think', 'value': False,
            'detail': 'explicit_documented_runner_candidate_not_yet_verified'}
    for stage, requested_schema in stages:
        received_completion = False
        stage_started = time.monotonic()
        settings = None
        wire_generation = None
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderError('provider_timeout')
            wire_schema = contract.get('wire_schema', requested_schema) if contract else requested_schema
            settings = select_role_settings(capabilities, role, response_schema=wire_schema,
                generation_options=options, thinking_control=thinking_control)
            if candidate_control:
                settings['request_parameters'].update(candidate_control)
                settings['thinking_control'] = 'disabled'
                settings['thinking_control_source'] = 'explicit_documented_compatibility_probe'
            if contract and requested_schema:
                text = contract['prompt']
            elif requested_schema:
                text = ('Return exactly {"qualified":false}.' if settings['output_mode'] == 'schema'
                        else 'Return exactly {"qualified":true}.')
            else:
                text = 'Return exactly {"qualified":true}.'
            if connection.get('provider') == 'openai_compatible':
                payload = compatible_payload(model=model_id, system_prompt='You are a connection test.',
                    user_text=text, generation_options=options, response_schema=None,
                    generation_controls=capabilities['generation_controls'])
                wire_generation = {key: value for key, value in payload.items()
                                   if key not in {'model', 'messages', 'stream'}}
                path = '/chat/completions'
            else:
                from scripts.runtime_config import get_ollama_keep_alive
                payload = {'model': model_id, 'messages': [{'role': 'user', 'content': text}],
                           'stream': False, 'options': options, 'keep_alive': get_ollama_keep_alive()}
                wire_generation = {'options': dict(options)}
                path = '/api/chat'
            payload.update(settings['request_parameters'])
            with serialized_ollama_request(connection['endpoint'], max(.001, deadline - time.monotonic())):
                body = _request(connection, path, payload=payload,
                    timeout=max(.001, deadline - time.monotonic()), deadline=deadline)
            completion = normalize_completion(connection.get('provider', 'ollama'), body, runner=connection.get('runner'))
            received_completion = True
            result['completion'] = completion.diagnostics()
            if observe_reasoning_control(capabilities, role, settings, completion):
                result['reasoning_control_proof_revoked'] = True
            raw = completion.require_final()
            if machine_contract:
                result['generation'] = {'status': 'pass', 'detail': 'complete_final_received',
                                        'same_request_as': 'structured_output'}
            if switch_contract and body.get('model') and body['model'] != model_id:
                raise ProviderError('provider_response_model_mismatch')
            if requested_schema:
                parsed = json.loads(raw)
                Draft202012Validator(schema).validate(parsed)
                if contract:
                    contract['validate'](parsed)
                if candidate_control and completion.reasoning:
                    raise ProviderError('provider_reasoning_control_not_effective', kind='role_incompatible')
                if settings['output_mode'] in {'schema', 'json'}:
                    capabilities = record_capability_verification(capabilities,
                        'json_schema' if settings['output_mode'] == 'schema' else 'json_mode')
                if candidate_control:
                    capabilities = record_capability_verification(capabilities, 'reasoning_control', False,
                        parameter='think', verification_settings=role_verification_settings(role, options),
                        elapsed_seconds=max(.001, time.monotonic() - stage_started))
                    proof_role = role_verification_settings(role, options)['role']
                    proof = capabilities['role_verifications'][proof_role]
                    result['reasoning_control_verification'].update(status='pass',
                        detail='complete_strict_' + proof_role + '_contract_without_reasoning',
                        durable_receipt=proof.get('durable_receipt', False), verified_at=proof['verified_at'])
            else:
                value = json.loads(raw)
                if not isinstance(value, dict):
                    raise ProviderError('provider_expected_json_object')
            result[stage] = {'status': 'pass', 'detail': 'synthetic_check_passed',
                             'output_mode': settings['output_mode']}
            result['connectivity'] = {'status': 'pass', 'detail': 'generation_endpoint_responded'}
        except (ValueError, ValidationError, httpx.HTTPError) as exc:
            from scripts.inference_contract import OutputContractError
            from scripts.role_output_contracts import RoleContractError
            from scripts.inference_capabilities import CapabilityError
            # Never echo provider JSON, subprocess messages or credentials.
            if isinstance(exc, ProviderError):
                reason = getattr(exc, 'safe_code', str(exc))
            elif isinstance(exc, (OutputContractError, RoleContractError, CapabilityError)):
                reason = str(exc)
            elif isinstance(exc, json.JSONDecodeError):
                reason = 'provider_malformed_structured_output'
            else:
                reason = 'provider_response_contract_invalid'
            result[stage] = {'status': 'fail', 'detail': reason,
                             'response_contract_failed': received_completion}
            if candidate_control:
                result['reasoning_control_verification'].update(
                    status='fail' if received_completion else 'unknown',
                    detail=str(exc) if isinstance(exc, ProviderError) else 'control_not_verified_role_contract_invalid')
            if stage == 'generation':
                break
        finally:
            result[stage]['measured_duration_ms'] = round((time.monotonic() - stage_started) * 1000, 3)
            if settings is not None:
                result[stage]['effective_settings'] = {
                    'output_mode': settings['output_mode'],
                    'thinking_control': settings['thinking_control'],
                    'thinking_control_source': settings['thinking_control_source'],
                    'generation_options': settings['generation_options'],
                    'wire_generation_parameters': wire_generation,
                    'request_parameters': dict(settings['request_parameters'])}
            if machine_contract and result['generation']['status'] == 'skipped':
                result['generation'] = {**result[stage], 'same_request_as': 'structured_output'}
    if contract:
        failed_contract = any(result[s].get('response_contract_failed') for s in ('generation', 'structured_output'))
        result['role_output_contract'] = {'status': 'pass' if result['structured_output']['status'] == 'pass' else
                                         'fail' if failed_contract and contract.get('required_for_role', True) else 'unknown',
            'detail': contract['evidence_scope']}
    result['status'] = 'pass' if result['structured_output']['status'] == 'pass' else 'fail'
    result['model'] = model_id
    result['evidence'] = 'synthetic_generation_only'
    result['capability_identity'] = capabilities['fingerprint']
    return result


def call_model_text(*, model: str, prompt: str, call_role: str, timeout: float = 120.0,
                    think: bool | None = None, keep_alive: str | int | None = None) -> str:
    """Legacy plain-text consumers use the same role identity and bounded HTTP."""
    from scripts.model_provider_config import resolve_role_assignment
    from scripts.inference_tasks import TASK_TRACKER
    from scripts.runtime_config import get_ollama_keep_alive
    from ollama_client import bounded_generation_options, final_answer_text, serialized_ollama_request
    from scripts.inference_contract import normalize_completion, transport_failure
    from scripts.inference_capabilities import resolve_capabilities, select_role_settings
    if call_role == 'writer':
        raise ProviderError('writer_requires_structured_generation', kind='role_incompatible')
    connection = resolve_role_assignment(call_role, include_secret=True)
    model = connection['model'] if connection.get('assignment_explicit') else model
    deadline = time.monotonic() + bound_investigation_timeout(timeout)
    task = TASK_TRACKER.begin(role=call_role, model=model, awaiting_dispatch=True, node_id=connection['connection_id'])
    metrics = {'provider': connection['provider'], 'connection_id': connection['connection_id'], 'resolved_model': model, 'retries': 0}
    try:
        options = bounded_generation_options(call_role)
        capabilities = resolve_capabilities(connection, model, timeout=min(4.0, timeout))
        settings = select_role_settings(capabilities, call_role,
            thinking_control='default' if think is None else 'enabled' if think else 'disabled',
            generation_options=options, automatic_reasoning=False)
        # This call explicitly requests prose. JSON and reasoning are separate
        # capabilities; never force a JSON mode on a plain final-text contract.
        parameters = {k: v for k, v in settings['request_parameters'].items()
                      if k not in {'format', 'response_format'}}
        if connection['provider'] == 'openai_compatible':
            payload = compatible_payload(model=model, system_prompt='', user_text=prompt,
                generation_options=options, response_schema=None,
                generation_controls=capabilities['generation_controls'])
            path = '/chat/completions'
        elif connection['provider'] == 'ollama':
            payload = {'model': model, 'prompt': prompt, 'stream': False, 'options': options,
                       'keep_alive': get_ollama_keep_alive() if keep_alive is None else keep_alive}
            path = '/api/generate'
        else:
            raise ProviderError('provider_type_unsupported')
        payload.update(parameters)
        from scripts.investigation_failure_diagnostics import safe_model_endpoint
        root = compatible_api_root(connection['endpoint']) if connection['provider'] == 'openai_compatible' else connection['endpoint'].rstrip('/')
        metrics.update(endpoint=safe_model_endpoint(root + path), request_timeout_seconds=timeout,
            thinking_control=settings['thinking_control'], thinking_control_source=settings['thinking_control_source'],
            capability_identity=capabilities['fingerprint'])
        queued = time.monotonic()
        with serialized_ollama_request(connection['endpoint'], max(.001, deadline - time.monotonic())):
            metrics['queue_wait_ms'] = round((time.monotonic() - queued) * 1000, 3)
            started = time.monotonic()
            body = _request(connection, path, payload=payload,
                timeout=max(.001, deadline - time.monotonic()), deadline=deadline,
                on_dispatch=lambda: TASK_TRACKER.mark_dispatched(task))
        metrics['initial_http_ms'] = round((time.monotonic() - started) * 1000, 3)
        if connection['provider'] == 'ollama':
            body = {**body, 'message': {'content': body.get('response'), 'thinking': body.get('thinking')}}
        completion = normalize_completion(connection['provider'], body, runner=connection.get('runner'))
        metrics.update(completion.diagnostics(), response_model=body.get('model'))
        raw = final_answer_text(completion.require_final())
        if not raw.strip():
            raise ProviderError('provider_missing_final_answer')
        TASK_TRACKER.finish(task, success=True, metrics=metrics)
        return raw
    except BaseException as exc:
        metrics['completion_failure'] = (metrics.get('completion_failure') or getattr(exc, 'failure_kind', None)
            or getattr(exc, 'inference_failure_kind', None) or transport_failure(exc))
        metrics['remote_cancellation_confirmed'] = False
        exc.inference_failure_kind = metrics['completion_failure']
        if 'started' in locals():
            metrics['initial_http_ms'] = round((time.monotonic() - started) * 1000, 3)
        if metrics['completion_failure'] == 'timeout':
            exc.inference_timeout_source = 'inference_request_deadline'
        TASK_TRACKER.finish(task, success=False, error=str(exc) if isinstance(exc, ProviderError) else type(exc).__name__, metrics=metrics)
        raise
