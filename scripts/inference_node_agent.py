#!/usr/bin/env python3
"""A.G.E.N.T. Smith Inference Node Telemetry Agent.

The service deliberately exposes four authenticated, read-only GET endpoints.
It has no generic command, file, or administrative API.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import queue
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from inference_telemetry import (
    MAX_RECENT_LOG_LINES,
    TELEMETRY_VERSION,
    CpuProvider,
    LogProvider,
    LogProviderConfig,
    NvidiaProvider,
    OllamaProvider,
    build_snapshot,
)
from ollama_log_stream import format_sse, infer_level, line_matches_filters, redact_secrets, utc_now_iso

DEFAULT_CONFIG_PATH = Path(os.getenv("AGTSMITH_NODE_CONFIG", "config/inference-node-agent.json"))
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


@dataclass(frozen=True)
class AgentConfig:
    node_id: str
    display_name: str
    listen_host: str
    listen_port: int
    auth_token: str
    ollama_url: str
    gpu_mode: str
    cpu_mode: str
    log_config: LogProviderConfig
    tls_cert: str = ""
    tls_key: str = ""

    @property
    def remote_bind(self) -> bool:
        return self.listen_host.strip().lower() not in LOOPBACK_HOSTS

    def validate(self) -> None:
        if not self.node_id.strip():
            raise ValueError("node.id is required")
        if not (1 <= self.listen_port <= 65535):
            raise ValueError("node.listen_port must be between 1 and 65535")
        if self.remote_bind and len(self.auth_token) < 24:
            raise ValueError("remote binding requires an authentication token of at least 24 characters")
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ValueError("TLS certificate and key must be configured together")


def _nested(payload: dict[str, Any], section: str, key: str, default: Any = "") -> Any:
    block = payload.get(section, {})
    return block.get(key, default) if isinstance(block, dict) else default


def load_agent_config(path: Path = DEFAULT_CONFIG_PATH) -> AgentConfig:
    payload: dict[str, Any] = {}
    if path.is_file():
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("agent configuration must be a JSON object")
        payload = raw
    node_id = os.getenv("AGTSMITH_NODE_ID", str(_nested(payload, "node", "id", "local-node"))).strip()
    display_name = os.getenv("AGTSMITH_NODE_DISPLAY_NAME", str(_nested(payload, "node", "display_name", node_id))).strip()
    listen_host = os.getenv("AGTSMITH_NODE_LISTEN_HOST", str(_nested(payload, "node", "listen_host", "127.0.0.1"))).strip()
    listen_port = int(os.getenv("AGTSMITH_NODE_LISTEN_PORT", str(_nested(payload, "node", "listen_port", 11435))))
    token = os.getenv("AGTSMITH_NODE_TOKEN", str(_nested(payload, "auth", "token", ""))).strip()
    ollama_url = os.getenv("AGTSMITH_NODE_OLLAMA_URL", str(_nested(payload, "ollama", "url", "http://127.0.0.1:11434"))).strip()
    log_mode = os.getenv("AGTSMITH_NODE_LOGS", str(_nested(payload, "telemetry", "logs", "auto"))).strip()
    config = AgentConfig(
        node_id=node_id,
        display_name=display_name or node_id,
        listen_host=listen_host or "127.0.0.1",
        listen_port=listen_port,
        auth_token=token,
        ollama_url=ollama_url,
        gpu_mode=os.getenv("AGTSMITH_NODE_GPU", str(_nested(payload, "telemetry", "gpu", "auto"))).strip(),
        cpu_mode=os.getenv("AGTSMITH_NODE_CPU", str(_nested(payload, "telemetry", "cpu", "auto"))).strip(),
        log_config=LogProviderConfig(
            mode=log_mode,
            path=os.getenv("AGTSMITH_NODE_LOG_PATH", str(_nested(payload, "telemetry", "log_path", ""))).strip(),
            systemd_unit=os.getenv("AGTSMITH_NODE_SYSTEMD_UNIT", str(_nested(payload, "telemetry", "systemd_unit", "ollama.service"))).strip(),
            docker_container=os.getenv("AGTSMITH_NODE_DOCKER_CONTAINER", str(_nested(payload, "telemetry", "docker_container", "ollama"))).strip(),
        ),
        tls_cert=os.getenv("AGTSMITH_NODE_TLS_CERT", str(_nested(payload, "tls", "cert", ""))).strip(),
        tls_key=os.getenv("AGTSMITH_NODE_TLS_KEY", str(_nested(payload, "tls", "key", ""))).strip(),
    )
    config.validate()
    return config


class AgentRuntime:
    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.ollama = OllamaProvider(config.ollama_url)
        self.gpu = NvidiaProvider()
        self.cpu = CpuProvider()
        self.logs = LogProvider(config.log_config)
        self.started_at = utc_now_iso()

    def snapshot(self) -> dict[str, Any]:
        return build_snapshot(
            node_id=self.config.node_id,
            display_name=self.config.display_name,
            ollama_provider=self.ollama,
            gpu_provider=self.gpu,
            cpu_provider=self.cpu,
            log_provider=self.logs,
        )

    def health(self) -> dict[str, Any]:
        ollama = self.ollama.collect()
        return {
            "node_id": self.config.node_id,
            "status": "online",
            "timestamp": utc_now_iso(),
            "ollama_reachable": bool(ollama.get("reachable")),
            "telemetry_version": TELEMETRY_VERSION,
            "started_at": self.started_at,
        }


class TelemetryHandler(BaseHTTPRequestHandler):
    server_version = "AGTSmithNodeAgent/1"
    runtime: AgentRuntime

    def log_message(self, fmt: str, *args: Any) -> None:
        # Never include authorization headers or query values in agent logs.
        message = redact_secrets(fmt % args)
        print(f"[{utc_now_iso()}] {self.client_address[0]} {message}")

    def _authorized(self) -> bool:
        expected = self.runtime.config.auth_token
        supplied = self.headers.get("Authorization", "")
        if not expected:
            return not self.runtime.config.remote_bind
        prefix = "Bearer "
        candidate = supplied[len(prefix) :] if supplied.startswith(prefix) else ""
        return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self) -> bool:
        if self._authorized():
            return True
        self._json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
        return False

    @staticmethod
    def _bounded_tail(query: dict[str, list[str]]) -> int:
        try:
            return max(0, min(int(query.get("tail", ["200"])[0]), MAX_RECENT_LOG_LINES))
        except (TypeError, ValueError):
            return 200

    def _stream_logs(self, query: dict[str, list[str]]) -> None:
        provider = self.runtime.logs
        if provider.mode == "unavailable":
            self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "logs_unavailable", "detail": provider.detail})
            return
        tail = self._bounded_tail(query)
        level = str(query.get("level", [""])[0])[:20].lower()
        grep = str(query.get("grep", [""])[0])[:160]
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            self.wfile.write(format_sse("status", {"state": "connected", "node_id": self.runtime.config.node_id, "provider": provider.mode, "ts": utc_now_iso()}))
            for entry in provider.recent(tail=tail, level=level, grep=grep):
                self.wfile.write(format_sse("log", entry))
            self.wfile.flush()
            command = provider.command(tail=0, follow=True)
            if command:
                self._stream_process(command, level=level, grep=grep)
            else:
                self._stream_file(provider.detail, level=level, grep=grep)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _stream_process(self, command: list[str], *, level: str, grep: str) -> None:
        # The command is generated solely from the agent's local provider config.
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                entry = {"line": redact_secrets(raw.rstrip("\r\n")), "level": infer_level(raw), "ts": utc_now_iso()}
                if line_matches_filters(entry, level=level, grep=grep):
                    self.wfile.write(format_sse("log", entry))
                    self.wfile.flush()
        finally:
            if proc.poll() is None:
                proc.terminate()

    def _stream_file(self, path: str, *, level: str, grep: str) -> None:
        target = Path(path)
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(0, 2)
            heartbeat_at = time.monotonic() + 15
            while True:
                line = handle.readline()
                if line:
                    entry = {"line": redact_secrets(line.rstrip("\r\n")), "level": infer_level(line), "ts": utc_now_iso()}
                    if line_matches_filters(entry, level=level, grep=grep):
                        self.wfile.write(format_sse("log", entry))
                        self.wfile.flush()
                    continue
                if time.monotonic() >= heartbeat_at:
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
                    heartbeat_at = time.monotonic() + 15
                time.sleep(0.25)

    def do_GET(self) -> None:  # noqa: N802
        if not self._require_auth():
            return
        parsed = urlparse(self.path)
        if parsed.path == "/v1/health":
            self._json(HTTPStatus.OK, self.runtime.health())
            return
        if parsed.path == "/v1/snapshot":
            self._json(HTTPStatus.OK, self.runtime.snapshot())
            return
        if parsed.path == "/v1/logs/recent":
            query = parse_qs(parsed.query)
            entries = self.runtime.logs.recent(
                tail=self._bounded_tail(query),
                level=str(query.get("level", [""])[0])[:20],
                grep=str(query.get("grep", [""])[0])[:160],
            )
            self._json(HTTPStatus.OK, {"node_id": self.runtime.config.node_id, "logs": entries, "provider": self.runtime.logs.mode, "timestamp": utc_now_iso()})
            return
        if parsed.path == "/v1/logs/stream":
            self._stream_logs(parse_qs(parsed.query))
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "read_only_api"})

    do_PUT = do_POST
    do_PATCH = do_POST
    do_DELETE = do_POST


def create_server(config: AgentConfig) -> ThreadingHTTPServer:
    runtime = AgentRuntime(config)
    handler = type("ConfiguredTelemetryHandler", (TelemetryHandler,), {"runtime": runtime})
    server = ThreadingHTTPServer((config.listen_host, config.listen_port), handler)
    server.daemon_threads = True
    if config.tls_cert and config.tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(config.tls_cert, config.tls_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the A.G.E.N.T. Smith inference-node telemetry agent")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--check", action="store_true", help="validate config and print a single redacted snapshot")
    args = parser.parse_args()
    config = load_agent_config(args.config)
    if args.check:
        snapshot = AgentRuntime(config).snapshot()
        print(json.dumps(snapshot, indent=2))
        return 0
    server = create_server(config)
    scheme = "https" if config.tls_cert else "http"
    print(f"A.G.E.N.T. Smith node agent {TELEMETRY_VERSION} listening on {scheme}://{config.listen_host}:{config.listen_port}")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
