"""Opt-in, data-minimal graph receipts. Never change a node/router result.

The callback opts in with ``playbook_observer = True``. Existing seven-argument
progress consumers and all unobserved executions keep their existing contract.
Context is copied by LangGraph into its executor workers, not process-global.
"""
from __future__ import annotations

from contextvars import ContextVar
from contextlib import contextmanager
from functools import wraps
from threading import Lock
from time import perf_counter, perf_counter_ns
from uuid import uuid4
import re
import math

_CURRENT: ContextVar[object | None] = ContextVar('legion_playbook_observation', default=None)
_JOURNAL: ContextVar[dict | None] = ContextVar('legion_execution_journal', default=None)
_NODE: ContextVar[str | None] = ContextVar('legion_observed_graph_node', default=None)
_ATTEMPT: ContextVar[dict | None] = ContextVar('legion_observed_graph_attempt', default=None)
_ID = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,100}$')
_MODEL = re.compile(r'^[\w./:+ -]{1,512}$')
_ASSIGNMENT_KEYS = {
    'planner': 'OLLAMA_MODEL_QUERY_PLANNER', 'writer': 'OLLAMA_MODEL_QUERY_WRITER',
    'generate_regex': 'REGEX_SME_MODEL',
    'spl_validate': 'OLLAMA_MODEL_ANALYST_REVIEWER', 'security_review': 'OLLAMA_MODEL_SECURITY_REVIEWER',
    'peer_review': 'OLLAMA_MODEL_PEER_REVIEWER', 'peer_review_2': 'OLLAMA_MODEL_PEER_REVIEWER_2',
    'validate_final_plan': 'OLLAMA_MODEL_QUERY_REPAIR', 'semantic_candidate_select': 'OLLAMA_MODEL_QUERY_REPAIR',
    'analyst_evidence_review': 'OLLAMA_MODEL_EVIDENCE_REVIEWER', 'security_evidence_review': 'OLLAMA_MODEL_SECURITY_REVIEWER',
    'summarize': 'OLLAMA_MODEL_FINAL_SUMMARY',
}


_WRITER_SOURCES = {
    'verified_scalar_average_compiler': 'deterministic',
    'verified_event_frequency_compiler': 'deterministic',
    'authentication_sequence_compiler': 'deterministic',
    'environment_grouped_count_compiler': 'deterministic',
    'model_first_writer': 'model',
    'query_repair': 'model',
    'analytical_plan_compiler': 'deterministic',
    'native_definition_compiler': 'deterministic',
    'verified_source_plan_compiler': 'deterministic',
    'writer_template_bypass': 'deterministic',
    'writer_template_fallback': 'deterministic',
    'writer_explicit_sourcetype_guard': 'deterministic',
    'domain_knowledge': 'deterministic',
    'domain_knowledge_contract_repair': 'deterministic',
    'saved_query_library': 'reused',
    'writer_model': 'model',
    'writer_constrained': 'model',
    'writer_model_revised': 'model',
    'writer_bypass': 'bypass',
}


def writer_provenance(source):
    """Describe known writer paths without exposing the query or proposal."""
    if not isinstance(source, str) or source not in _WRITER_SOURCES:
        return {}
    return {'writer_path': _WRITER_SOURCES[source], 'writer_source': source}


def model_identifier(value):
    return value if isinstance(value, str) and '://' not in value and _MODEL.fullmatch(value) else ''


def settings_role_steps(journey):
    """Configuration metadata. Receipt status is only produced by an observed run."""
    from scripts.playbook_topology import NODE_DETAILS
    labels = {node: details[1] for node, details in NODE_DETAILS.items()}
    labels.update({step["node"]: step["label"] for step in journey})
    steps = {}
    for node, role in _ASSIGNMENT_KEYS.items():
        steps.setdefault(role, []).append({"node": node, "label": labels.get(node, node)})
    # Fallback runs inside the planner. Continuation belongs to the agentic graph.
    steps["OLLAMA_MODEL_QUERY_PLANNER_FALLBACK"] = [{"node": "planner", "label": labels.get("planner", "Planner")}]
    steps["OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER"] = [{"node": "continuation_review", "label": "Agentic continuation review"}]
    return steps


def graph_assignments(frozen):
    """Only model names from this request. Provider endpoints and credentials stay private."""
    if not isinstance(frozen, dict):
        return {}
    assigned = {node: name for node, key in _ASSIGNMENT_KEYS.items()
                if (name := model_identifier(frozen.get(key)))}
    if frozen.get('REGEX_SME_MODE') == 'inherit':
        assigned.pop('generate_regex', None)
        if 'writer' in assigned:
            assigned['generate_regex'] = assigned['writer']
    return assigned


_RAG_SECTIONS = {
    'SPL_FUNCTION_REFERENCE': 'SPL function references',
    'SPL_OFFLINE_DOCS': 'Offline Splunk documentation',
    'RAG_META': 'Environment profile metadata',
    'RESOLVED_DOMAINS': 'Resolved domain hints',
    'SOURCETYPE_CARDS': 'Sourcetype cards',
    'DOMAIN_KNOWLEDGE': 'Domain knowledge',
    'REPAIR_PATTERN': 'Repair guidance',
}


@contextmanager
def capture_execution_journal():
    """Capture the existing safe receipts for durable case restore, not replay."""
    journal = {'version': '1.0', 'events': [], 'truncated': False}
    token = _JOURNAL.set(journal)
    try:
        yield journal
    finally:
        _JOURNAL.reset(token)


class _Observer:
    def __init__(self, callback):
        self.callback = callback
        self.run = uuid4().hex
        self.serial = 0
        self.lock = Lock()
        self.attempts = {}
        from scripts.investigation_context import MODELS
        self.assigned = graph_assignments(MODELS.get())
        self.started = perf_counter_ns()

    def next_attempt(self, node):
        # Per-run, per-node ordinals remain stable across overlapping workers.
        with self.lock:
            number = self.attempts.get(node, 0) + 1
            self.attempts[node] = number
            return number

    def emit(self, kind, node, phase='', **facts):
        if not _ID.fullmatch(str(node)):
            return
        with self.lock:
            self.serial += 1
            serial = self.serial
        if serial == 1 and kind == 'node' and phase == 'enter' and self.assigned:
            facts['assigned_models'] = self.assigned
        receipt = {'id': f'{self.run}:{serial}', 'run_id': self.run,
                   'sequence': serial, 'kind': kind, 'node': node,
                   'run_elapsed_ms': round((perf_counter_ns() - self.started) / 1_000_000, 3),
                   'phase': phase, 'confirmed': True, **facts}
        journal = _JOURNAL.get()
        if journal is not None:
            with self.lock:
                if len(journal['events']) < 512:
                    safe = public_receipt(receipt)
                    if safe:
                        journal['events'].append(safe)
                else:
                    journal['truncated'] = True
        # No exception prose, state, prompts, query contents or model proposals.
        try:
            if self.callback is not None:
                self.callback(node, 0, 'Observed graph boundary', 'LangGraph', False,
                              'enter' if phase == 'enter' else 'complete',
                              receipt.get('duration_ms'), receipt)
        except Exception:
            # Diagnostics cannot turn a successful operation into a failure.
            pass


def _summary(value):
    if not isinstance(value, dict):
        return {}
    facts = {}
    analysis = value.get('investigation_analysis')
    analysis_status = (analysis or {}).get('status') if isinstance(analysis, dict) else value.get('analysis_status')
    if analysis_status in {'pending', 'complete', 'not_needed', 'unavailable', 'invalid', 'partial'}:
        facts['analysis_status'] = analysis_status
    for key in ('supported', 'validation_ok', 'writer_inference_dispatched', 'regex_needed'):
        if isinstance(value.get(key), bool):
            facts[key] = value[key]
    for key in ('rows_returned', 'total_rows'):
        if (isinstance(value.get(key), (int, float)) and not isinstance(value[key], bool)
                and 0 <= value[key] <= 2**53 - 1 and math.isfinite(value[key])):
            facts[key] = value[key]
    writer_disposition = value.get('writer_controller_disposition')
    if (value.get('writer_inference_dispatched') is False
            and writer_disposition in {'deferred', 'blocked'}):
        facts['writer_controller_disposition'] = writer_disposition
    code = value.get('reason_code') or value.get('validation_reason')
    if isinstance(code, str) and re.fullmatch(r'[A-Z][A-Z0-9_:.-]{0,119}', code):
        facts['reason_code'] = code
    return facts


def _safe_summary(value):
    # Even an unusual successful node return must survive diagnostic projection.
    try:
        return _summary(value)
    except Exception:
        return {}


def current_graph_node():
    """Actual executing node, independent of a model's role or endpoint node ID."""
    return _NODE.get()


def begin_operation(operation, role, *, model='', operation_id=None):
    """Pair the dispatch or retrieval with the exact executing graph visit."""
    observer, node, attempt = _CURRENT.get(), _NODE.get(), _ATTEMPT.get()
    if observer is None or node is None or attempt is None:
        return None
    facts = dict(attempt, operation=operation, role=role, model=model,
                 operation_id=operation_id or uuid4().hex)
    started = perf_counter()
    observer.emit('operation', node, 'enter', **facts, elapsed_ms=0)

    def finish(success, *, sections=(), characters=None, serving_model='', status=None):
        facts['serving_model'] = model_identifier(serving_model)
        phase = status or ('complete' if success else 'failed')
        observer.emit('operation', node, phase, **facts,
                      duration_ms=round((perf_counter() - started) * 1000, 3),
                      sections=sections, characters=characters)
    return finish


def observe_role_retrieval(function):
    @wraps(function)
    def invoke(*args, **kwargs):
        finish = begin_operation('rag', kwargs['role'])
        if finish is None:
            return function(*args, **kwargs)
        try:
            packet = function(*args, **kwargs)
        except BaseException:
            finish(False)
            raise
        # Record the selected reference sections, never retrieved text or the query.
        sections = re.findall(r'^\[([A-Z_]+)\]', packet, re.MULTILINE)
        finish(True, sections=list(dict.fromkeys(key for key in sections if key in _RAG_SECTIONS)),
               characters=len(packet))
        return packet
    return invoke


def call_observed_node(name, function, state):
    token = _NODE.set(name if isinstance(name, str) and _ID.fullmatch(name) else None)
    try:
        return _call_observed_node(name, function, state)
    finally:
        _NODE.reset(token)


def _call_observed_node(name, function, state):
    observer = _CURRENT.get()
    if observer is None:
        return function(state)
    attempt = uuid4().hex
    start = perf_counter()
    number = observer.next_attempt(name)
    timing = {'attempt_id': attempt, 'attempt_number': number,
              'timing_source': 'server_monotonic'}
    observer.emit('node', name, 'enter', **timing,
                  elapsed_ms=round((perf_counter() - start) * 1000, 3))
    token = _ATTEMPT.set(timing)
    try:
        result = function(state)
    except BaseException as exc:
        error_type = type(exc).__name__
        status = 'cancelled' if 'cancel' in error_type.lower() else 'failed'
        observer.emit('node', name, status, **timing,
                      duration_ms=round((perf_counter() - start) * 1000, 3),
                      error_type=error_type if _ID.fullmatch(error_type) else 'ExecutionError')
        raise
    finally:
        _ATTEMPT.reset(token)
    duration_ms = round((perf_counter() - start) * 1000, 3)
    facts = _safe_summary(result)
    if name == 'writer' and isinstance(result, dict):
        selected = dict.get(result, 'writer_output')
        if isinstance(selected, dict):
            facts.update(writer_provenance(dict.get(selected, 'source')))
    observer.emit('node', name, 'complete', **timing, duration_ms=duration_ms, output_excerpt=facts)
    return result


def observe_route(function):
    @wraps(function)
    def invoke(state):
        target = function(state)  # Evaluate exactly once, preserve identity/errors.
        observer = _CURRENT.get()
        if observer is not None and isinstance(target, str) and _ID.fullmatch(target):
            observer.emit('route', function.__name__, 'selected', target=target,
                          reason=f'{function.__name__} returned {target}')
        return target
    return invoke


def observe_progress(function):
    @wraps(function)
    def invoke(*args, **kwargs):
        callback = kwargs.get('progress_cb')
        opted = getattr(callback, 'playbook_observer', False)
        observer = _Observer(callback if opted else None) if opted or _JOURNAL.get() is not None else None
        token = _CURRENT.set(observer)
        try:
            return function(*args, **kwargs)
        finally:
            _CURRENT.reset(token)
    return invoke


def public_receipt(value):
    """Defense-in-depth allowlist for receipts forwarded over authenticated SSE."""
    if not isinstance(value, dict) or value.get('confirmed') is not True:
        return None
    if value.get('kind') not in {'node', 'route', 'operation'} or not _ID.fullmatch(str(value.get('node', ''))):
        return None
    result = {'kind': value['kind'], 'node': value['node'], 'confirmed': True}
    for key in ('id', 'run_id', 'attempt_id', 'operation_id'):
        raw = value.get(key)
        if isinstance(raw, str) and re.fullmatch(r'[A-Za-z0-9_:-]{1,130}', raw):
            result[key] = raw
    timing_keys = ('duration_ms', 'elapsed_ms') if value['kind'] in {'node', 'operation'} else ()
    for key in ('sequence', 'run_elapsed_ms', *timing_keys):
        raw = value.get(key)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool) and 0 <= raw <= 2**53 - 1 and math.isfinite(raw):
            result[key] = raw
    number = value.get('attempt_number')
    if value['kind'] in {'node', 'operation'} and isinstance(number, int) and not isinstance(number, bool) and 1 <= number <= 2**53 - 1:
        result['attempt_number'] = number
    if value['kind'] == 'node' and value.get('timing_source') == 'server_monotonic':
        result['timing_source'] = 'server_monotonic'
    assigned = value.get('assigned_models')
    if result['kind'] == 'node' and value.get('phase') == 'enter' and isinstance(assigned, dict):
        result['assigned_models'] = {node: name for node in _ASSIGNMENT_KEYS
                                     if (name := model_identifier(assigned.get(node)))}
    if value.get('phase') in {'enter', 'complete', 'selected', 'failed', 'cancelled', 'unknown'}:
        result['phase'] = value['phase']
    for key in ('error_type', 'target'):
        if isinstance(value.get(key), str) and _ID.fullmatch(value[key]):
            result[key] = value[key]
    if result['kind'] == 'route' and result.get('target'):
        result['reason'] = f"{result['node']} returned {result['target']}"
    if result['kind'] == 'operation':
        operation, role, model = (value.get(key) for key in ('operation', 'role', 'model'))
        if operation not in ('rag', 'llm', 'splunk') or not result.get('operation_id') or not result.get('attempt_id'):
            return None
        result['operation'] = operation
        if isinstance(role, str) and _ID.fullmatch(role):
            result['role'] = role
        if operation == 'llm':
            for key in ('model', 'serving_model'):
                if name := model_identifier(value.get(key)):
                    result[key] = name
        if operation == 'rag':
            sections = value.get('sections')
            if isinstance(sections, (list, tuple)):
                result['sections'] = [key for key in sections[:12] if isinstance(key, str) and key in _RAG_SECTIONS]
            characters = value.get('characters')
            if type(characters) is int and 0 <= characters <= 100_000:
                result['characters'] = characters
    if 'output_excerpt' in value:
        excerpt = value['output_excerpt']
        result['output_excerpt'] = _safe_summary(excerpt)
        if (result['kind'] == 'node' and result['node'] == 'writer'
                and result.get('phase') == 'complete' and isinstance(excerpt, dict)):
            result['output_excerpt'].update(writer_provenance(dict.get(excerpt, 'writer_source')))
    return result
