#!/usr/bin/env python3
"""Inference-node registry and controller-side telemetry aggregation."""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import threading
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from inference_telemetry import SCHEMA_VERSION, validate_snapshot
from ollama_log_stream import RemoteLogSource, StreamParams, utc_now_iso
from ollama_ops_monitor import probe_ollama_host
from runtime_config import DEFAULT_OLLAMA_HOST, UI_ENV_PATH, get_ollama_host, parse_env_file

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY_PATH = PROJECT_ROOT / "config" / "inference_nodes.json"
DEFAULT_SECRETS_PATH = PROJECT_ROOT / "config" / "inference_node_secrets.json"
NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
LIVE_AFTER_SECONDS = 5.0
DELAYED_AFTER_SECONDS = 15.0
STALE_AFTER_SECONDS = 60.0
_REGISTRY_LOCK = threading.RLock()
# Runner labels select existing transports; they are not capability claims.
RUNNER_PROVIDERS = {
    "ollama": "ollama",
    "vllm": "openai_compatible",
    "llama_cpp": "openai_compatible",
    "lm_studio": "openai_compatible",
    "localai": "openai_compatible",
    "openai_compatible": "openai_compatible",
}


def _normalize_url(value: str) -> str:
    return str(value or "").strip().rstrip("/")


def public_connection_url(value: str) -> str:
    """Legacy URLs may predate connection validation; never serialize credentials."""
    parsed = urlparse(str(value or ""))
    hostname = parsed.hostname or ""
    if ":" in hostname:
        hostname = f"[{hostname}]"
    try:
        authority = hostname + (f":{parsed.port}" if parsed.port else "")
    except ValueError:
        return ""
    return parsed._replace(netloc=authority, query="", fragment="").geturl()


def stable_legacy_node_id(ollama_url: str) -> str:
    parsed = urlparse(ollama_url if "://" in ollama_url else f"http://{ollama_url}")
    host = re.sub(r"[^a-z0-9]+", "-", str(parsed.hostname or "ollama").lower()).strip("-") or "ollama"
    digest = hashlib.sha256(_normalize_url(ollama_url).encode("utf-8")).hexdigest()[:8]
    return f"legacy-{host}-{digest}"[:63]


@dataclass(frozen=True)
class InferenceNode:
    id: str
    display_name: str
    enabled: bool
    ollama_url: str = ""
    telemetry_url: str = ""
    auth_secret_ref: str = ""
    labels: tuple[str, ...] = ()
    verify_tls: bool = True
    legacy: bool = False
    provider_type: str = "ollama"
    base_url: str = ""
    api_key_secret_ref: str = ""
    model_ids: tuple[str, ...] = ()
    runner: str = ""

    @property
    def endpoint(self) -> str:
        return self.base_url or self.ollama_url

    @property
    def runner_name(self) -> str:
        # Existing compatible endpoints stay generic; endpoint names are not evidence.
        return self.runner or self.provider_type

    def validate(self) -> None:
        if not NODE_ID_RE.fullmatch(self.id):
            raise ValueError("node id must match [a-z0-9][a-z0-9._-]{0,62}")
        if not self.display_name.strip():
            raise ValueError("node display_name is required")
        if self.provider_type not in {"ollama", "openai_compatible"}:
            raise ValueError("unsupported provider type")
        if self.runner_name not in RUNNER_PROVIDERS:
            raise ValueError("Runner must be one of: " + ", ".join(RUNNER_PROVIDERS))
        expected_provider = RUNNER_PROVIDERS[self.runner_name]
        if self.provider_type != expected_provider:
            raise ValueError("Runner and transport type do not match")
        for label, value in (("base_url", self.endpoint), ("telemetry.url", self.telemetry_url)):
            if not value:
                if label == "telemetry.url":
                    continue
                raise ValueError(f"{label} is required")
            parsed = urlparse(value)
            try:
                parsed.port
            except ValueError:
                raise ValueError(f"{label} has an invalid port") from None
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise ValueError(f"{label} must be an http(s) URL without credentials, query or fragment")
        if any(not model or len(model) > 512 or any(ord(c) < 32 for c in model) for model in self.model_ids):
            raise ValueError("invalid model ID")

    def public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "display_name": self.display_name,
            "enabled": self.enabled,
            "provider_type": self.provider_type,
            "runner": self.runner_name,
            "base_url": public_connection_url(self.endpoint),
            "api_key_configured": bool(self.api_key_secret_ref),
            "model_ids": list(self.model_ids),
            "ollama": {"url": public_connection_url(self.ollama_url)},
            "telemetry": {
                "url": public_connection_url(self.telemetry_url),
                "configured": bool(self.telemetry_url),
                "auth_configured": bool(self.auth_secret_ref),
            },
            "labels": list(self.labels),
            "verify_tls": self.verify_tls,
            "legacy": self.legacy,
        }


class NodeRegistry:
    def __init__(self, registry_path: Path = DEFAULT_REGISTRY_PATH, secrets_path: Path = DEFAULT_SECRETS_PATH) -> None:
        self.registry_path = registry_path
        self.secrets_path = secrets_path
        self._lock = _REGISTRY_LOCK

    def _configured_nodes(self) -> list[InferenceNode]:
        if not self.registry_path.is_file():
            return []
        payload = json.loads(self.registry_path.read_text(encoding="utf-8"))
        rows = payload.get("nodes", []) if isinstance(payload, dict) else []
        nodes: list[InferenceNode] = []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            ollama = row.get("ollama", {}) if isinstance(row.get("ollama"), dict) else {}
            telemetry = row.get("telemetry", {}) if isinstance(row.get("telemetry"), dict) else {}
            node = InferenceNode(
                id=str(row.get("id", "")).strip().lower(),
                display_name=str(row.get("display_name") or row.get("id") or "").strip(),
                enabled=bool(row.get("enabled", True)),
                ollama_url=_normalize_url(ollama.get("url", "")),
                telemetry_url=_normalize_url(telemetry.get("url", "")),
                auth_secret_ref=str(telemetry.get("auth_secret_ref", "")).strip(),
                labels=tuple(str(item).strip() for item in row.get("labels", []) if str(item).strip()),
                verify_tls=bool(telemetry.get("verify_tls", row.get("verify_tls", True))),
                legacy=bool(row.get("legacy", False)),
                provider_type=str(row.get("provider_type", "ollama")),
                runner=str(row.get("runner", "")),
                base_url=_normalize_url(row.get("base_url", "")),
                api_key_secret_ref=str(row.get("api_key_secret_ref", "")),
                model_ids=tuple(str(item) for item in row.get("model_ids", [])),
            )
            node.validate()
            nodes.append(node)
        return nodes

    def _legacy_node(self) -> InferenceNode:
        _lines, env = parse_env_file(UI_ENV_PATH)
        ollama_url = _normalize_url(env.get("OLLAMA_HOST", os.getenv("OLLAMA_HOST", "")) or get_ollama_host() or DEFAULT_OLLAMA_HOST)
        remote_log = _normalize_url(env.get("OLLAMA_LOG_REMOTE_URL", os.getenv("OLLAMA_LOG_REMOTE_URL", "")))
        telemetry_url = ""
        if remote_log:
            parsed = urlparse(remote_log)
            telemetry_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
        return InferenceNode(
            id=stable_legacy_node_id(ollama_url),
            display_name="Primary Ollama",
            enabled=True,
            ollama_url=ollama_url,
            telemetry_url=telemetry_url,
            auth_secret_ref="env:OLLAMA_LOG_REMOTE_TOKEN" if telemetry_url else "",
            labels=("legacy",),
            verify_tls=True,
            legacy=True,
        )

    def list(self, *, include_disabled: bool = True) -> list[InferenceNode]:
        with self._lock:
            nodes = self._configured_nodes()
            if not nodes and not self.registry_path.is_file():
                nodes = [self._legacy_node()]
            return nodes if include_disabled else [node for node in nodes if node.enabled]

    def get(self, node_id: str) -> InferenceNode | None:
        return next((node for node in self.list() if node.id == str(node_id)), None)

    def primary(self) -> InferenceNode:
        nodes = self.list(include_disabled=False)
        if not nodes:
            return self._legacy_node()
        return nodes[0]

    def resolve_secret(self, ref: str) -> str:
        with self._lock:
            value = str(ref or "").strip()
            if not value:
                return ""
            if value.startswith("env:"):
                name = value.removeprefix("env:").strip()
                _lines, file_values = parse_env_file(UI_ENV_PATH)
                return str(file_values.get(name, os.getenv(name, ""))).strip()
            if value.startswith("secret:") and self.secrets_path.is_file():
                payload = json.loads(self.secrets_path.read_text(encoding="utf-8"))
                return str(payload.get(value.removeprefix("secret:"), "")) if isinstance(payload, dict) else ""
            return ""

    @staticmethod
    def _serialize(node: InferenceNode) -> dict[str, Any]:
        return {
            "id": node.id,
            "display_name": node.display_name,
            "enabled": node.enabled,
            "provider_type": node.provider_type,
            "runner": node.runner_name,
            "base_url": node.endpoint,
            "api_key_secret_ref": node.api_key_secret_ref,
            "model_ids": list(node.model_ids),
            "ollama": {"url": node.ollama_url},
            "telemetry": {
                "url": node.telemetry_url,
                "auth_secret_ref": node.auth_secret_ref,
                "verify_tls": node.verify_tls,
            },
            "labels": list(node.labels),
            "legacy": node.legacy,
        }

    def save(self, nodes: list[InferenceNode], tokens: dict[str, str] | None = None) -> None:
        with self._lock:
            seen: set[str] = set()
            for node in nodes:
                node.validate()
                if node.id in seen:
                    raise ValueError(f"duplicate node id: {node.id}")
                seen.add(node.id)
            secrets_payload: dict[str, str] = {}
            if self.secrets_path.is_file():
                raw = json.loads(self.secrets_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    secrets_payload.update({str(k): str(v) for k, v in raw.items()})
            for node_id, token in (tokens or {}).items():
                if token:
                    secrets_payload[node_id] = str(token)
                else:
                    secrets_payload.pop(node_id, None)
            payloads = {self.registry_path: json.dumps({"schema_version": 2, "nodes": [self._serialize(node) for node in nodes]}, indent=2) + "\n"}
            if tokens:
                payloads[self.secrets_path] = json.dumps(secrets_payload, indent=2) + "\n"
            originals = {path: path.read_bytes() if path.exists() else None for path in payloads}
            staged: dict[Path, str] = {}
            replaced: list[Path] = []
            try:
                for path, content in payloads.items():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    fd, temporary = tempfile.mkstemp(prefix="." + path.name, dir=path.parent)
                    staged[path] = temporary
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(content)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.chmod(temporary, 0o600)
                # All reads/writes share the process lock. Secrets are ready before new refs.
                for path in sorted(staged, key=lambda item: item == self.registry_path):
                    os.replace(staged[path], path)
                    replaced.append(path)
            except BaseException:
                for path in reversed(replaced):
                    original = originals[path]
                    if original is None:
                        path.unlink(missing_ok=True)
                    else:
                        fd, temporary = tempfile.mkstemp(prefix=".rollback-", dir=path.parent)
                        try:
                            with os.fdopen(fd, "wb") as handle:
                                handle.write(original)
                                handle.flush()
                                os.fsync(handle.fileno())
                            os.replace(temporary, path)
                        finally:
                            if os.path.exists(temporary):
                                os.unlink(temporary)
                raise
            finally:
                for temporary in staged.values():
                    if os.path.exists(temporary):
                        os.unlink(temporary)


    def prepare_connections(self, rows: list[dict[str, Any]], *, assigned_connection_ids: set[str] | None = None) -> tuple[list[InferenceNode], dict[str, str]]:
        """Validate an edit without writing it; credentials use retain/replace/clear."""
        if not isinstance(rows, list) or len(rows) > 64:
            raise ValueError("Connections must be a list of at most 64 entries")
        existing = {node.id: node for node in self.list()}
        nodes: list[InferenceNode] = []
        secrets: dict[str, str] = {}
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str):
                raise ValueError("A string connection ID is required")
            if not isinstance(row.get("model_ids", []), list) or len(row.get("model_ids", [])) > 1024 or any(not isinstance(model, str) for model in row.get("model_ids", [])):
                raise ValueError("model_ids must be a list of at most 1024 strings")
            if not isinstance(row.get("display_name", ""), str) or len(row.get("display_name", "")) > 200:
                raise ValueError("Connection display name must be at most 200 characters")
            for boolean in ("enabled", "verify_tls"):
                if boolean in row and not isinstance(row[boolean], bool):
                    raise ValueError(f"{boolean} must be a boolean")
            if "base_url" in row and not isinstance(row["base_url"], str):
                raise ValueError("base_url must be a string")
            if "api_key" in row and not isinstance(row["api_key"], str):
                raise ValueError("API key must be a string")
            node_id = str(row.get("id", "")).strip()
            old = existing.get(node_id)
            provider_type = str(row.get("provider_type", "ollama"))
            runner = str(row.get("runner", old.runner_name if old and old.provider_type == provider_type else provider_type))
            endpoint = _normalize_url(row["base_url"] if "base_url" in row else (row.get("ollama") or {}).get("url", ""))
            action = str(row.get("api_key_action", "retain"))
            if action not in {"retain", "replace", "clear"}:
                raise ValueError("API key action must be retain, replace or clear")
            if old and old.api_key_secret_ref and action == "retain" and (
                    endpoint != _normalize_url(old.endpoint) or provider_type != old.provider_type):
                raise ValueError("The endpoint or transport changed. Replace or clear the saved API key before testing or saving this connection.")
            secret_ref = old.api_key_secret_ref if old else ""
            key = f"provider-{node_id}"
            if action == "replace":
                secret = str(row.get("api_key", "")).strip()
                if not secret or any(ord(c) < 32 for c in secret):
                    raise ValueError("A replacement API key is required")
                secret_ref = f"secret:{key}"
                secrets[key] = secret
            elif action == "clear":
                secret_ref = ""
                secrets[key] = ""
            node = InferenceNode(id=node_id, display_name=str(row.get("display_name", "")).strip(),
                enabled=bool(row.get("enabled", True)), ollama_url=endpoint if provider_type == "ollama" else "",
                telemetry_url=old.telemetry_url if old else "", auth_secret_ref=old.auth_secret_ref if old else "",
                labels=old.labels if old else (), verify_tls=bool(row.get("verify_tls", old.verify_tls if old else True)),
                legacy=old.legacy if old else False, provider_type=provider_type, runner=runner, base_url=endpoint,
                api_key_secret_ref=secret_ref, model_ids=tuple(dict.fromkeys(str(item) for item in row.get("model_ids", []))))
            node.validate()
            nodes.append(node)
        if len({node.id for node in nodes}) != len(nodes):
            raise ValueError("duplicate connection ID")
        available = {node.id for node in nodes if node.enabled}
        blocked = set(assigned_connection_ids or ()) - available
        if blocked:
            raise ValueError("Reassign affected roles before deleting or disabling connection: " + ", ".join(sorted(blocked)))
        return nodes, secrets

    def prepare_connection(self, row: dict[str, Any]) -> tuple[InferenceNode, str]:
        """Prepare an unsaved synthetic connection check; never persist test credentials."""
        with self._lock:
            nodes, secrets = self.prepare_connections([row])
            node = nodes[0]
            key = node.api_key_secret_ref.removeprefix("secret:")
            secret = secrets[key] if key in secrets else self.resolve_secret(node.api_key_secret_ref)
            return node, secret

    def save_connections(self, rows: list[dict[str, Any]], *, assigned_connection_ids: set[str] | None = None) -> list[InferenceNode]:
        with self._lock:
            nodes, secrets = self.prepare_connections(rows, assigned_connection_ids=assigned_connection_ids)
            self.save_prepared_connections(nodes, secrets)
            return nodes

    def save_prepared_connections(self, nodes: list[InferenceNode], secrets: dict[str, str]) -> None:
        with self._lock:
            # Save the legacy registry once for operator rollback. ui.env remains unchanged.
            for path in (self.registry_path, self.secrets_path):
                backup = path.with_suffix(path.suffix + ".pre-providers")
                if path.is_file() and not backup.exists():
                    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(path.read_bytes())
            self.save(nodes, secrets)


def parse_timestamp(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def freshness_for(snapshot_timestamp: Any, now: datetime | None = None) -> dict[str, Any]:
    current = now or datetime.now(timezone.utc)
    source = parse_timestamp(snapshot_timestamp)
    if source is None:
        return {"state": "unavailable", "age_seconds": None, "source_timestamp": str(snapshot_timestamp or "")}
    age = max(0.0, (current - source.astimezone(timezone.utc)).total_seconds())
    state = "live" if age <= LIVE_AFTER_SECONDS else "delayed" if age <= DELAYED_AFTER_SECONDS else "stale" if age <= STALE_AFTER_SECONDS else "offline"
    return {"state": state, "age_seconds": round(age, 3), "source_timestamp": source.isoformat()}


@dataclass
class NodeState:
    node: InferenceNode
    ollama: dict[str, Any] = field(default_factory=dict)
    telemetry: dict[str, Any] = field(default_factory=dict)
    snapshot: dict[str, Any] | None = None
    controller_ingest_timestamp: str = ""
    last_seen: str = ""
    last_error: str = ""
    next_poll_at: float = 0.0
    failures: int = 0

    def public_dict(self) -> dict[str, Any]:
        freshness = freshness_for((self.snapshot or {}).get("timestamp")) if self.snapshot else {"state": "unavailable", "age_seconds": None, "source_timestamp": ""}
        if self.telemetry.get("configured") and not self.telemetry.get("reachable") and self.last_seen:
            freshness["state"] = "offline"
        return {
            "node": self.node.public_dict(),
            "ollama": dict(self.ollama),
            "telemetry": {**self.telemetry, "freshness": freshness, "last_seen": self.last_seen},
            "snapshot": self.snapshot,
            "controller_ingest_timestamp": self.controller_ingest_timestamp,
            "last_error": self.last_error,
        }


class InferenceNodeManager:
    """Polls enabled nodes and exposes OS-neutral controller state."""

    def __init__(self, registry: NodeRegistry | None = None, *, auto_start: bool = False) -> None:
        self.registry = registry or NodeRegistry()
        self._states: dict[str, NodeState] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._active_node_id = ""
        self._log_sources: dict[tuple[str, int, str, str], RemoteLogSource] = {}
        self.reload()
        if auto_start:
            self.start()

    def reload(self) -> None:
        with self._lock:
            current = self._states
            self._states = {
                node.id: current[node.id] if node.id in current and current[node.id].node == node else NodeState(node=node)
                for node in self.registry.list(include_disabled=False)
            }
            for node_id, state in self._states.items():
                state.node = next(node for node in self.registry.list(include_disabled=False) if node.id == node_id)

    def start(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="inference-node-manager", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def set_active_node(self, node_id: str) -> None:
        self._active_node_id = str(node_id or "")

    def _interval(self, state: NodeState) -> float:
        if state.node.id == self._active_node_id:
            base = 1.5
        elif state.failures:
            base = min(30.0, 5.0 * (2 ** min(state.failures - 1, 3)))
        else:
            base = 12.0
        return base * random.uniform(0.9, 1.1)

    def _run(self) -> None:
        while not self._stop.is_set():
            now = time.monotonic()
            for state in list(self._states.values()):
                if state.next_poll_at <= now:
                    self.refresh_node(state.node.id)
            self._stop.wait(0.25)

    def refresh_node(self, node_id: str) -> dict[str, Any]:
        with self._lock:
            state = self._states.get(node_id)
        if state is None:
            raise KeyError(node_id)
        node = state.node
        if node.provider_type != "ollama":
            state.ollama = {"reachable": False, "supported": False, "models_loaded": [],
                            "models_loaded_known": False, "models_loaded_checked_at": "",
                            "detail": "Lifecycle and residency are managed by the endpoint"}
            state.telemetry = {"configured": False, "reachable": False, "supported": False,
                               "detail": "unavailable_for_provider"}
            state.snapshot = None
            state.next_poll_at = time.monotonic() + self._interval(state)
            return state.public_dict()
        direct_ollama = probe_ollama_host(node.ollama_url, timeout=4.0)
        state.ollama = {
            "reachable": bool(direct_ollama.get("connected")),
            "version": direct_ollama.get("version", ""),
            "models_installed": direct_ollama.get("models_installed", 0),
            "models_loaded": direct_ollama.get("models_loaded", []),
            "models_loaded_known": direct_ollama.get("connected") is True
                and direct_ollama.get("models_loaded_known") is True
                and isinstance(direct_ollama.get("models_loaded"), list),
            "models_loaded_checked_at": direct_ollama.get("models_loaded_checked_at", ""),
            "detail": direct_ollama.get("detail", ""),
        }
        state.telemetry = {"configured": bool(node.telemetry_url), "reachable": False, "detail": "not_configured" if not node.telemetry_url else ""}
        error = ""
        if node.telemetry_url:
            token = self.registry.resolve_secret(node.auth_secret_ref)
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            try:
                with httpx.Client(timeout=6.0, verify=node.verify_tls) as client:
                    response = client.get(f"{node.telemetry_url}/v1/snapshot", headers=headers)
                if response.status_code != 200:
                    raise RuntimeError(f"telemetry_http_{response.status_code}")
                snapshot = response.json()
                valid, reason = validate_snapshot(snapshot)
                if not valid:
                    raise ValueError(reason)
                reported_id = str(snapshot.get("node", {}).get("id", ""))
                if reported_id != node.id:
                    raise ValueError(f"node_id_mismatch:{reported_id}")
                state.snapshot = snapshot
                state.controller_ingest_timestamp = utc_now_iso()
                state.last_seen = state.controller_ingest_timestamp
                state.telemetry = {"configured": True, "reachable": True, "detail": "ok", "version": snapshot.get("telemetry_version", "")}
                # The local node's Ollama view can enrich, but never override a successful direct probe with offline.
                agent_ollama = snapshot.get("ollama", {}) if isinstance(snapshot.get("ollama"), dict) else {}
                if agent_ollama.get("reachable") or not state.ollama.get("reachable"):
                    state.ollama.update(agent_ollama)
                    if "models_loaded" in agent_ollama:
                        # The marker and timestamp must describe the selected array,
                        # never a previous direct probe's residency evidence.
                        state.ollama["models_loaded_known"] = agent_ollama.get("models_loaded_known") is True
                        state.ollama["models_loaded_checked_at"] = (
                            agent_ollama.get("models_loaded_checked_at") or snapshot.get("timestamp", "")
                        ) if state.ollama["models_loaded_known"] else ""
                state.failures = 0
                state.last_error = ""
            except Exception as exc:
                error = f"{type(exc).__name__}:{exc}"
                state.telemetry = {"configured": True, "reachable": False, "detail": error}
                state.failures += 1
                state.last_error = error
        elif state.ollama.get("reachable"):
            state.failures = 0
            state.last_error = ""
        else:
            state.failures += 1
            state.last_error = str(state.ollama.get("detail", "offline"))
        state.next_poll_at = time.monotonic() + self._interval(state)
        return state.public_dict()

    def snapshot(self, *, refresh: bool = False) -> dict[str, Any]:
        if refresh:
            for node_id in list(self._states):
                self.refresh_node(node_id)
        with self._lock:
            rows = [state.public_dict() for state in self._states.values()]
        return {
            "schema_version": SCHEMA_VERSION,
            "controller_timestamp": utc_now_iso(),
            "nodes": rows,
            "summary": {
                "total": len(rows),
                "ollama_online": sum(1 for row in rows if row["ollama"].get("reachable")),
                "telemetry_online": sum(1 for row in rows if row["telemetry"].get("reachable")),
                "offline": sum(1 for row in rows if not row["ollama"].get("reachable")),
            },
        }

    def node_state(self, node_id: str, *, refresh: bool = False) -> dict[str, Any] | None:
        if refresh and node_id in self._states:
            return self.refresh_node(node_id)
        with self._lock:
            state = self._states.get(node_id)
            return state.public_dict() if state else None

    def primary_state(self, *, refresh: bool = False) -> dict[str, Any]:
        node = self.registry.primary()
        return self.node_state(node.id, refresh=refresh) or NodeState(node=node).public_dict()

    def node_for_ollama_url(self, url: str) -> InferenceNode:
        normalized = _normalize_url(url)
        return next((node for node in self.registry.list(include_disabled=False) if node.provider_type == "ollama" and node.endpoint == normalized), self.registry.primary())

    def log_source(self, node_id: str, params: StreamParams) -> RemoteLogSource | None:
        node = self.registry.get(node_id)
        if not node or node.provider_type != "ollama" or not node.telemetry_url:
            return None
        key = (node.id, params.tail, params.level, params.grep)
        with self._lock:
            source = self._log_sources.get(key)
            if source is None:
                source = RemoteLogSource(
                    remote_url=f"{node.telemetry_url}/v1/logs/stream",
                    remote_token=self.registry.resolve_secret(node.auth_secret_ref),
                    params=params,
                )
                source.start()
                self._log_sources[key] = source
            return source


_MANAGER_LOCK = threading.Lock()
_MANAGER: InferenceNodeManager | None = None


def get_inference_node_manager(*, start: bool = True) -> InferenceNodeManager:
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is None:
            _MANAGER = InferenceNodeManager(auto_start=start)
        elif start:
            _MANAGER.start()
        return _MANAGER


def reset_inference_node_manager() -> None:
    global _MANAGER
    with _MANAGER_LOCK:
        if _MANAGER is not None:
            _MANAGER.stop()
        _MANAGER = None
