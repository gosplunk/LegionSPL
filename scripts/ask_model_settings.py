"""Resolve the independent Ask Model connection and model assignment."""
from __future__ import annotations

import json
import time
from pathlib import Path

from inference_nodes import NodeRegistry
from scripts.local_inference import local_inference_endpoint
from scripts.model_provider_config import resolve_connection
from scripts.model_provider_transport import discover_connection
from scripts.runtime_config import get_runtime_setting

ASSIGNMENT_KEY = "ASK_MODEL_ASSIGNMENT"
DEFAULT_PATH = Path(__file__).with_name("ask_model_default.json")


def preferred_model() -> str:
    if DEFAULT_PATH.is_file():
        return json.loads(DEFAULT_PATH.read_text(encoding="utf-8"))["model_id"]
    return ""


def _pair(value: dict) -> dict:
    if not isinstance(value, dict) or set(value) != {"connection_id", "model_id"}:
        raise ValueError("Select a connection and model for Ask Model.")
    cid, model = value["connection_id"], value["model_id"]
    if (not isinstance(cid, str) or not cid or not isinstance(model, str)
            or not model.strip() or model != model.strip() or not model.isprintable() or len(model) > 512):
        raise ValueError("Select an exact installed model on a saved connection.")
    if model.lower().endswith((":cloud", "-cloud")):
        raise ValueError("Choose a locally hosted model for Ask Model.")
    return {"connection_id": cid, "model_id": model}


def _local(node) -> bool:
    try:
        return bool(node and node.enabled and local_inference_endpoint(node.endpoint))
    except (OSError, ValueError):
        return False


# Discovery is needed only to choose between several local connections during
# initial setup. A saved operator pair bypasses this selection entirely.
_default_cache = {}
_INVENTORY_TTL = 120


def _preferred_node(model, nodes, registry):
    if len(nodes) < 2 or not model:
        return next(iter(nodes), None)
    key = (model, tuple((n.id, n.endpoint, n.provider_type, n.model_ids) for n in nodes))
    now = time.monotonic()
    with registry._lock:
        cached = _default_cache.get(key)
        if cached and now < cached[1]:
            return next(n for n in nodes if n.id == cached[0])
        # Manual model lists hint at a good place to check. An inventory
        # response establishes that the winning weights are actually served.
        chosen = nodes[0]
        for node in sorted(nodes, key=lambda n: model not in n.model_ids):
            connection = resolve_connection(node.id, registry=registry, include_secret=True)
            inventory = discover_connection(connection, timeout=2.0)
            if inventory.get("status") == "pass" and model in inventory.get("models", []):
                chosen = node
                break
        _default_cache.clear()
        _default_cache[key] = (chosen.id, now + _INVENTORY_TTL)
        return chosen


def assignment_view(raw=None, *, registry=None) -> dict:
    """Describe even an offline or removed selection without leaking connection credentials."""
    registry = registry or NodeRegistry()
    nodes = registry.list()
    local = [node for node in nodes if _local(node)]
    raw = get_runtime_setting(ASSIGNMENT_KEY) if raw is None else raw
    reason = ""
    if raw:
        try:
            pair = _pair(json.loads(raw))
        except (TypeError, ValueError):
            pair = {"connection_id": "", "model_id": ""}
            reason = "Invalid saved assignment"
    else:
        model = preferred_model()
        node = _preferred_node(model, local, registry)
        pair = {"connection_id": node.id if node else "", "model_id": model}
    node = next((n for n in nodes if n.id == pair["connection_id"]), None)
    if not reason and not pair["model_id"]:
        reason = "No model selected"
    if not reason and node not in local:
        reason = "Local connection unavailable"
    return {**pair, "connection_name": node.display_name if node else pair["connection_id"],
            "local_connections": [n.id for n in local], "unavailable_reason": reason,
            "source": "operator" if raw else "preferred"}


def resolve_ask_model(*, registry=None, include_secret=True) -> dict:
    """Resolve once per turn. Never substitute a different model for an unavailable assignment."""
    registry = registry or NodeRegistry()
    with registry._lock:
        choice = assignment_view(registry=registry)
        model = choice["model_id"] or "(unassigned)"
        if choice["unavailable_reason"]:
            raise ValueError(f"Ask Model {model} is unavailable. {choice['unavailable_reason']}.")
        return {**resolve_connection(choice["connection_id"], registry=registry, include_secret=include_secret),
                "model": model}


def assignment_update(value, *, registry=None) -> str:
    """Validate a picker submission against the selected local server's actual inventory."""
    pair = _pair(value)
    registry = registry or NodeRegistry()
    if not _local(registry.get(pair["connection_id"])):
        raise ValueError("Choose an available local connection for Ask Model.")
    connection = resolve_connection(pair["connection_id"], registry=registry, include_secret=True)
    discovered = discover_connection(connection)
    if discovered.get("status") != "pass":
        raise ValueError(f"Could not verify the installed models on {connection['connection_name']}.")
    if pair["model_id"] not in discovered["models"]:
        raise ValueError(f"{pair['model_id']} is unavailable on {connection['connection_name']}.")
    return json.dumps(pair, separators=(",", ":"))
