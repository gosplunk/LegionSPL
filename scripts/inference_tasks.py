#!/usr/bin/env python3
"""Bounded controller-owned task attribution for inference-node activity."""

from __future__ import annotations

import threading
import json
import time
import uuid
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any


_CURRENT_INVESTIGATION_ID: ContextVar[str] = ContextVar(
    "agtsmith_investigation_id", default=""
)
_REPAIR_BUDGET: ContextVar[dict | None] = ContextVar('agtsmith_repair_budget', default=None)
_REPAIR_LOCK = threading.RLock()


def claim_query_repair() -> None:
    """Spend the one request-wide allowance across adapters and graph stages."""
    from runtime_config import get_runtime_setting
    limit = int(get_runtime_setting('AGTSMITH_QUERY_REPAIR_LIMIT', '0'))
    if not 0 <= limit <= 10:
        raise ValueError('invalid_query_repair_limit')
    budget = _REPAIR_BUDGET.get()
    with _REPAIR_LOCK:
        if budget is not None and budget.get('writer_response_recovery_used'):
            raise RuntimeError('native_query_repair_limit_exhausted')
        if budget is None:
            if limit:
                raise RuntimeError('query_repair_limit_requires_investigation_scope')
            return  # Preserve a standalone single legacy repair call.
        if budget['used'] >= 1:
            raise RuntimeError('native_query_repair_limit_exhausted')
        budget['used'] += 1


def query_repair_budget_available() -> bool:
    """Advisory eligibility; claim_query_repair remains the atomic authority."""
    from runtime_config import get_runtime_setting
    budget = _REPAIR_BUDGET.get()
    if budget is not None and budget.get('writer_response_recovery_used'):
        return False
    limit = int(get_runtime_setting('AGTSMITH_QUERY_REPAIR_LIMIT', '0'))
    if not 0 <= limit <= 10:
        raise ValueError('invalid_query_repair_limit')
    if budget is None:
        return not limit
    return budget['used'] < 1


def claim_writer_response_recovery() -> bool:
    """Spend the existing repair allowance once; prohibit stacked SPL repair."""
    with _REPAIR_LOCK:
        budget = _REPAIR_BUDGET.get()
        if budget is None or budget.get('used', 0) or budget.get('writer_response_recovery_used'):
            return False
        if not query_repair_budget_available():
            return False
        claim_query_repair()
        if budget is not None:
            budget['writer_response_recovery_used'] = True
            budget['used'] = max(1, budget.get('used', 0))
        return True


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class InferenceTaskTracker:
    def __init__(self, max_recent: int = 200) -> None:
        self._lock = threading.RLock()
        self._active: dict[str, dict[str, Any]] = {}
        self._recent: deque[dict[str, Any]] = deque(maxlen=max_recent)

    def begin(
        self,
        *,
        role: str,
        model: str,
        node_id: str,
        investigation_id: str = "",
        awaiting_dispatch: bool = False,
    ) -> str:
        task_id = uuid.uuid4().hex
        record = {
            "id": task_id,
            "role": str(role or "model_task"),
            "model": str(model or ""),
            "node_id": str(node_id or ""),
            "investigation_id": str(investigation_id or _CURRENT_INVESTIGATION_ID.get()),
            "started_at": _now(),
            "completed_at": None,
            "duration_ms": None,
            "success": None,
        }
        if awaiting_dispatch:
            record["dispatched"] = False
        try:
            from playbook_observation import current_graph_node
            observed_node = current_graph_node()
        except ImportError:
            observed_node = None
        if observed_node:
            record['_graph_node'] = observed_node
            record['metrics'] = {'graph_node': observed_node}
        record["_started_monotonic"] = time.monotonic()
        from scripts.case_operation_budget import claim
        claim('models')
        with self._lock:
            self._active[task_id] = record
        return task_id

    def mark_dispatched(self, task_id: str) -> None:
        """Observe the HTTP handoff after queueing and provider preflight."""
        from playbook_observation import begin_operation

        with self._lock:
            record = self._active.get(task_id)
            if record is None or record.get('dispatched'):
                return
            record['dispatched'] = True
        if record.get('_graph_node'):
            record['_playbook_finish'] = begin_operation(
                'llm', record['role'], model=record['model'], operation_id=task_id)

    def finish(
        self,
        task_id: str,
        *,
        success: bool,
        error: str = "",
        metrics: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            record = self._active.pop(str(task_id), None)
            if not record:
                return
            started = float(record.pop("_started_monotonic", time.monotonic()))
            record.update(
                {
                    "completed_at": _now(),
                    "duration_ms": max(0, round((time.monotonic() - started) * 1000)),
                    "success": bool(success),
                    "error": str(error or "")[:300],
                }
            )
            if metrics:
                # Metrics are deliberately non-content diagnostics only.
                record["metrics"] = {
                    str(key): value
                    for key, value in metrics.items()
                    if isinstance(value, (str, int, float, bool, type(None), list, dict))
                }
            observed_node = record.pop('_graph_node', None)
            if observed_node:
                record.setdefault('metrics', {})['graph_node'] = observed_node
            playbook_finish = record.pop('_playbook_finish', None)
            self._recent.appendleft(record)
        if playbook_finish is not None:
            playbook_finish(success, serving_model=record.get("metrics", {}).get("response_model"))
        # The in-memory rail is not a durable request trace. Retain only fixed,
        # non-content timing/completion facts in the existing container log.
        names = ('graph_node', 'provider', 'endpoint', 'resolved_model', 'completion_status',
                 'completion_failure', 'done_reason', 'http_status_code',
                 'prompt_eval_count', 'eval_count', 'thinking_character_count',
                 'response_content_character_count', 'request_timeout_seconds',
                 'queue_wait_ms', 'initial_http_ms', 'recovery_http_ms',
                 'total_duration_ms', 'load_duration_ms', 'prompt_eval_duration_ms',
                 'eval_duration_ms', 'thinking_control', 'thinking_control_source',
                 'recovery_remaining_seconds', 'recovery_decision', 'retries',
                 'remote_cancellation_confirmed', 'capability_identity', 'output_mode')
        facts = record.get('metrics', {})
        safe = {k: facts[k] for k in names if k in facts and
                isinstance(facts[k], (str, int, float, bool, type(None)))}
        print(json.dumps({'event': 'agtsmith_inference_finished',
            **{k: record[k] for k in ('id', 'investigation_id', 'role', 'model',
               'started_at', 'completed_at', 'duration_ms', 'success')},
            'metrics': safe}, separators=(',', ':')), flush=True)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            active = []
            for row in self._active.values():
                item = {key: value for key, value in row.items() if not key.startswith("_")}
                active.append(item)
            return {"active": active, "recent": [dict(row) for row in self._recent]}

    def for_node(self, node_id: str) -> dict[str, Any]:
        snapshot = self.snapshot()
        active = [row for row in snapshot["active"] if row.get("node_id") == node_id]
        recent = [row for row in snapshot["recent"] if row.get("node_id") == node_id]
        return {"active": active, "recent": recent}

    def for_investigation(self, investigation_id: str) -> dict[str, Any]:
        key = str(investigation_id or "")
        snapshot = self.snapshot()
        return {
            "active": [row for row in snapshot["active"] if row.get("investigation_id") == key],
            "recent": [row for row in snapshot["recent"] if row.get("investigation_id") == key],
        }


TASK_TRACKER = InferenceTaskTracker()


def current_investigation_id() -> str:
    """Trusted active request identity; empty outside its runtime context."""
    return _CURRENT_INVESTIGATION_ID.get()


@contextmanager
def tracked_investigation(investigation_id: str):
    """Attribute all nested model calls to one graph investigation."""
    token = _CURRENT_INVESTIGATION_ID.set(str(investigation_id or ""))
    repair_token = _REPAIR_BUDGET.set({'used': 0})
    try:
        yield
    finally:
        _CURRENT_INVESTIGATION_ID.reset(token)
        _REPAIR_BUDGET.reset(repair_token)


def node_id_for_host(host: str) -> str:
    try:
        from inference_nodes import NodeRegistry

        normalized = str(host or "").strip().rstrip("/")
        registry = NodeRegistry()
        for node in registry.list(include_disabled=False):
            if node.ollama_url == normalized:
                return node.id
        return registry.primary().id
    except Exception:
        return "legacy-default"


@contextmanager
def tracked_inference_task(*, role: str, model: str, host: str):
    task_id = TASK_TRACKER.begin(role=role, model=model, node_id=node_id_for_host(host))
    try:
        yield task_id
    except Exception as exc:
        TASK_TRACKER.finish(task_id, success=False, error=f"{type(exc).__name__}:{exc}")
        raise
    else:
        TASK_TRACKER.finish(task_id, success=True)


def infer_role_for_model(model: str) -> str:
    """Resolve a configured role without importing the graph runtime."""
    try:
        from runtime_config import MODEL_ASSIGNMENT_KEYS, get_model_assignment

        normalized = str(model or "").strip().lower().removesuffix(":latest")
        for key in MODEL_ASSIGNMENT_KEYS:
            assigned = str(get_model_assignment(key, "")).strip().lower().removesuffix(":latest")
            if assigned and assigned == normalized:
                return key.removeprefix("OLLAMA_MODEL_").lower()
    except Exception:
        pass
    return "model_task"
