"""Common completion facts at the existing provider boundary.

Adapters retain the original envelope. Only a complete final answer may enter
Legion's JSON/SPL validators; reasoning and tool calls are never draft SPL.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any


class OutputContractError(ValueError):
    pass


@dataclass(frozen=True)
class Completion:
    final: str | None
    reasoning: str | None
    tool_calls: list
    stop_reason: str | None
    complete: bool | None
    usage: dict = field(default_factory=dict)
    timings: dict = field(default_factory=dict)
    provider: str = ''
    failure: str | None = None
    provider_details: dict = field(default_factory=dict)

    def failure_kind(self) -> str | None:
        if self.failure:
            return self.failure
        if self.complete is False:
            return 'interrupted_response'
        if self.stop_reason in {'length', 'max_tokens'}:
            return ('reasoning_only_exhaustion' if self.reasoning and not (self.final or '').strip()
                    and not self.tool_calls else 'output_budget_exhausted')
        if self.complete is not True:
            return 'interrupted_response' if self.complete is False else 'completion_unknown'
        if self.tool_calls or self.stop_reason in {'tool_calls', 'function_call'}:
            return 'unexpected_tool_calls'
        if not isinstance(self.final, str) or not self.final.strip():
            return 'missing_final_answer'
        return None

    def require_final(self) -> str:
        failure = self.failure_kind()
        if failure:
            raise OutputContractError('inference_' + failure)
        return self.final

    def diagnostics(self) -> dict:
        return {'completion_status': 'complete' if self.complete is True else
                'interrupted' if self.complete is False else 'unknown',
                'completion_failure': self.failure_kind(), 'done_reason': self.stop_reason,
                'response_content_character_count': len(self.final) if self.final is not None else None,
                'thinking_character_count': len(self.reasoning) if self.reasoning is not None else None,
                'tool_call_count': len(self.tool_calls), **self.usage, **self.timings,
                'provider_details': self.provider_details}


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0 else None


def normalize_completion(provider: str, body: Any, *, interrupted=False, runner: str | None = None) -> Completion:
    if not isinstance(body, dict):
        return Completion(None, None, [], None, False, provider=provider, failure='invalid_response_envelope')
    if provider == 'ollama':
        message = body.get('message')
        message = message if isinstance(message, dict) else {}
        stop = body.get('done_reason')
        complete = body.get('done') if isinstance(body.get('done'), bool) else None
        usage = {k: _number(body.get(k)) for k in ('prompt_eval_count', 'eval_count')}
        timings = {k + '_ms': (_number(body.get(k)) / 1_000_000
                   if _number(body.get(k)) is not None else None)
                   for k in ('total_duration', 'load_duration', 'prompt_eval_duration', 'eval_duration')}
        reasoning = message.get('thinking')
    elif provider == 'openai_compatible':
        choices = body.get('choices')
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            return Completion(None, None, [], None, False, provider=provider, failure='invalid_completion_choices')
        choice = choices[0]
        message = choice.get('message')
        message = message if isinstance(message, dict) else {}
        stop = choice.get('finish_reason')
        complete = True if stop in {'stop', 'length', 'tool_calls', 'function_call', 'content_filter'} else None
        usage_body = body.get('usage') if isinstance(body.get('usage'), dict) else {}
        usage = {'prompt_eval_count': _number(usage_body.get('prompt_tokens')),
                 'eval_count': _number(usage_body.get('completion_tokens'))}
        details = usage_body.get('completion_tokens_details') or {}
        usage['reasoning_tokens'] = _number(details.get('reasoning_tokens')) if isinstance(details, dict) else None
        details = usage_body.get('prompt_tokens_details') or {}
        usage['cached_prompt_tokens'] = _number(details.get('cached_tokens')) if isinstance(details, dict) else None
        usage['total_tokens'] = _number(usage_body.get('total_tokens'))
        timings = {k: None for k in ('total_duration_ms', 'load_duration_ms', 'prompt_eval_duration_ms', 'eval_duration_ms')}
        reported = body.get('timings')
        if runner == 'llama_cpp' and isinstance(reported, dict):
            # Documented llama.cpp extension; other compatible runners do not
            # inherit its timing semantics merely by sharing an HTTP API.
            timings['prompt_eval_duration_ms'] = _number(reported.get('prompt_ms'))
            timings['eval_duration_ms'] = _number(reported.get('predicted_ms'))
        reasoning = message.get('reasoning_content', message.get('reasoning'))
    else:
        return Completion(None, None, [], None, None, provider=provider, failure='unsupported_provider')
    failure = ('provider_failure' if body.get('error') else
               'refused' if message.get('refusal') or stop == 'content_filter' else
               'unexpected_stop_reason' if stop is not None and stop not in
               {'stop', 'length', 'max_tokens', 'tool_calls', 'function_call'} else None)
    provider_details = {k: body.get(k) for k in ('id', 'model', 'created', 'created_at', 'system_fingerprint')
                        if isinstance(body.get(k), (str, int, float, bool, type(None)))}
    if isinstance(body.get('timings'), dict):
        provider_details['timings'] = {k: _number(v) for k, v in list(body['timings'].items())[:32]
                                       if isinstance(k, str) and len(k) <= 80 and _number(v) is not None}
    return Completion(message.get('content') if isinstance(message.get('content'), str) else None,
                      reasoning if isinstance(reasoning, str) else None,
                      message.get('tool_calls') if isinstance(message.get('tool_calls'), list) else [],
                      stop if isinstance(stop, str) else None,
                      False if interrupted else complete, usage, timings, provider, failure, provider_details)


def transport_failure(exc: BaseException) -> str:
    """Fixed diagnostic codes, never upstream prose, URLs or credentials."""
    import httpx
    from scripts.investigation_context import InvestigationCancelled
    from scripts.runtime_config import InvestigationTimeout
    if isinstance(exc, InvestigationCancelled):
        return 'cancelled'
    if isinstance(exc, (httpx.TimeoutException, InvestigationTimeout, TimeoutError)):
        return 'timeout'
    if isinstance(exc, (httpx.RemoteProtocolError, httpx.ReadError)):
        return 'interrupted_response'
    if isinstance(exc, httpx.HTTPStatusError):
        return 'provider_failure'
    return 'output_contract_failure' if isinstance(exc, ValueError) else 'transport_failure'


def machine_final_role(role: str) -> str | None:
    """Logical roles whose bounded output is a validated SPL machine envelope."""
    return {'writer': 'writer', 'ollama_model_query_writer': 'writer',
            'repair': 'repair', 'query_repair': 'repair',
            'ollama_model_query_repair': 'repair'}.get(str(role).lower())


def role_requirement(role: str) -> dict:
    # Triage produces a small enumerated verdict and uses the same bounded-final controls.
    machine_role = role if role == "security_relevance_peer" else machine_final_role(role)
    return {'role': role, 'complete_final_required': True, 'final_format': 'json_object',
            'reasoning_is_answer': False, 'tool_calls_are_answer': False,
            'execution_authority': False, 'semantic_validation_required': machine_role is not None,
            'bounded_machine_final': machine_role is not None, 'machine_final_role': machine_role}
