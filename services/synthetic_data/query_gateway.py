"""Fail-closed Synthetic Data query boundary.

The only runnable service mode is MOCK. It has no Splunk credential, no TCP
listener, and never returns native rows. A future native executor must live in
an independently isolated process with a separately attested search identity.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import resource
import socket
import socketserver
import stat
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from pathlib import Path

API_VERSION = "legionspl.synthetic-query/1"
MAX_REQUEST = 16 * 1024
MAX_RESPONSE = 64 * 1024
MAX_SPL = 12_000
JOB_ID = re.compile(r"sdj_[0-9a-f]{32}\Z")
INDEX = re.compile(r"legionbench_[a-z][a-z0-9_]{0,47}\Z")
APP = re.compile(r"[A-Za-z0-9_.-]{1,120}\Z")
BASE = re.compile(
    r'^search index=(legionbench_[a-z][a-z0-9_]{0,47}) '
    r'source="(legionlab/(sdj_[0-9a-f]{32})/(?:[A-Za-z0-9_.-]{1,120}\*?|\*))"'
    r'(?: earliest=\d+)?(?: eventtype=[A-Za-z0-9_.:-]{1,120} tag=authentication)?\Z'
)
STAGES = frozenset({
    "eval", "table", "stats", "where", "sort", "streamstats", "rename",
    "fields", "dedup", "eventstats", "mvexpand", "fillnull", "head",
    "tail", "reverse", "rex", "bin",
})
REQUEST_KEYS = frozenset({"api_version", "job_id", "index", "spl", "timeout_seconds", "app_context"})


class GatewayRejected(ValueError):
    """Request or execution identity does not meet the gateway contract."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GatewayRejected("Duplicate JSON key")
        result[key] = value
    return result


def _pipeline_parts(spl: str) -> list[str]:
    """Split only top-level pipes and reject expansion/comment syntax."""
    parts, start, quoted, escaped = [], 0, False, False
    for at, ch in enumerate(spl):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            if spl[at:at + 2] == "\\|":
                raise GatewayRejected("Escaped pipeline forbidden")
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
            continue
        if not quoted and spl[at:at + 2] in {"/*", "*/"}:
            raise GatewayRejected("SPL comments forbidden")
        if ch in "[]" and not quoted:
            raise GatewayRejected("Subsearch syntax forbidden")
        if ch == "|" and not quoted:
            parts.append(spl[start:at].strip())
            start = at + 1
    if quoted or escaped:
        raise GatewayRejected("Unclosed SPL quote or escape")
    parts.append(spl[start:].strip())
    return parts


@dataclass(frozen=True)
class ScopedQuery:
    job_id: str
    index: str
    spl: str
    timeout_seconds: int
    app_context: str | None
    query_sha256: str


def validate_scoped_query(value: dict, *, approved_index: str = "legionbench_dev") -> ScopedQuery:
    """Validate the entire request independently of the caller's SPL checks."""
    if not isinstance(value, dict) or set(value) != REQUEST_KEYS or value.get("api_version") != API_VERSION:
        raise GatewayRejected("Query contract invalid")
    job_id, index, spl = value["job_id"], value["index"], value["spl"]
    timeout, app = value["timeout_seconds"], value["app_context"]
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise GatewayRejected("Owned job identity required")
    if not isinstance(index, str) or not INDEX.fullmatch(index) or index != approved_index:
        raise GatewayRejected("Index outside gateway policy")
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise GatewayRejected("Search timeout outside bound")
    if app is not None and (not isinstance(app, str) or not APP.fullmatch(app)):
        raise GatewayRejected("Application context invalid")
    if not isinstance(spl, str) or not 1 <= len(spl) <= MAX_SPL or not spl.isascii():
        raise GatewayRejected("SPL size or encoding invalid")
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in spl) or any(ch in spl for ch in "`;#"):
        raise GatewayRejected("SPL control or expansion syntax forbidden")
    parts = _pipeline_parts(spl)
    if len(parts) < 2 or any(not part for part in parts):
        raise GatewayRejected("Bounded search pipeline required")
    match = BASE.fullmatch(parts[0])
    if not match or match.group(1) != index or match.group(3) != job_id or ".." in match.group(2):
        raise GatewayRejected("Search must bind exact index and owned source")
    for part in parts[1:]:
        stage = part.split(None, 1)[0]
        if stage != stage.lower() or stage not in STAGES:
            raise GatewayRejected("SPL command outside read-only allowlist")
    return ScopedQuery(job_id, index, spl, timeout, app, hashlib.sha256(spl.encode()).hexdigest())


def verify_effective_search_identity(evidence: dict, *, approved_index: str = "legionbench_dev") -> bool:
    """Fail closed on effective, rather than requested, Splunk privileges.

    Discovery must obtain this from Splunk independently. This function never
    makes a candidate identity by merely approving application-level SPL.
    """
    if not isinstance(evidence, dict) or set(evidence) != {"username", "roles", "allowed_indexes", "capabilities", "imported_roles"}:
        return False
    roles, indexes, capabilities, inherited = (
        evidence["roles"], evidence["allowed_indexes"],
        evidence["capabilities"], evidence["imported_roles"],
    )
    if (not isinstance(evidence["username"], str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}", evidence["username"])
            or not isinstance(roles, list) or len(roles) != 1 or not isinstance(roles[0], str)
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", roles[0])
            or not isinstance(indexes, list) or indexes != [approved_index]
            or not isinstance(capabilities, list) or len(set(capabilities)) != len(capabilities)
            or not isinstance(inherited, list) or inherited):
        return False
    return set(capabilities) == {"search"}


class MockQueryGateway:
    """Validates requests but cannot execute or qualify native Splunk data."""

    mode = "MOCK"
    native_ready = False

    def __init__(self, approved_index: str = "legionbench_dev"):
        if approved_index != "legionbench_dev":
            raise GatewayRejected("Mock gateway is fixed to the approved dev index")
        self.approved_index = approved_index

    def validate(self, request: dict) -> ScopedQuery:
        return validate_scoped_query(request, approved_index=self.approved_index)

    def execute(self, request: dict) -> dict:
        self.validate(request)
        raise GatewayRejected("NATIVE_EXECUTION_DISABLED")


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class UnixGatewayClient:
    """Client transports only scoped query requests, never Splunk credentials."""

    def __init__(self, socket_path: str):
        self.socket_path = socket_path

    def _call(self, path: str, request: dict | None = None) -> dict:
        try:
            mode = os.stat(self.socket_path)
            parent = os.stat(os.path.dirname(self.socket_path))
            if (not stat.S_ISSOCK(mode.st_mode) or stat.S_IMODE(mode.st_mode) & 0o077
                    or mode.st_uid != os.geteuid() or parent.st_uid != os.geteuid()
                    or stat.S_IMODE(parent.st_mode) & 0o077):
                raise GatewayRejected("Gateway socket is not private")
            conn = _UnixHTTPConnection(self.socket_path, 5)
            body = None if request is None else json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
            if body is not None and len(body) > MAX_REQUEST:
                raise GatewayRejected("Gateway request exceeds bound")
            conn.request("GET" if body is None else "POST", path, body=body,
                         headers={} if body is None else {"Content-Type": "application/json"})
            reply = conn.getresponse()
            wire = reply.read(MAX_RESPONSE + 1)
            conn.close()
            if len(wire) > MAX_RESPONSE:
                raise GatewayRejected("Gateway response exceeds bound")
            result = json.loads(wire)
            if not isinstance(result, dict):
                raise GatewayRejected("Gateway response invalid")
            result["_http_status"] = reply.status
            return result
        except (OSError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            raise GatewayRejected("Isolated query gateway unavailable or invalid") from None

    @property
    def native_ready(self) -> bool:
        try:
            status = self._call("/v1/status")
            return status.get("_http_status") == 200 and status.get("mode") == "NATIVE_VERIFIED" and status.get("native_ready") is True
        except GatewayRejected:
            return False

    def execute(self, request: dict) -> dict:
        result = self._call("/v1/execute", request)
        if result.get("_http_status") != 200 or result.get("mode") != "NATIVE_VERIFIED" or result.get("native") is not True:
            raise GatewayRejected("Native query execution not independently verified")
        return result


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LegionSyntheticQueryGateway/1"
    sys_version = ""

    def log_message(self, *_args):
        pass

    def _reply(self, code: int, body: dict):
        wire = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(wire)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(wire)
        self.close_connection = True

    def do_GET(self):
        if self.path != "/v1/status":
            self._reply(404, {"error": "NOT_FOUND"})
            return
        self._reply(200, {"api_version": API_VERSION, "mode": "MOCK", "native_ready": False,
                          "execution_enabled": False})

    def do_POST(self):
        if self.path not in {"/v1/validate", "/v1/execute"}:
            self._reply(404, {"error": "NOT_FOUND"})
            return
        if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Encoding") or self.headers.get("Content-Type") != "application/json":
            self._reply(400, {"error": "REQUEST_ENCODING_REJECTED"})
            return
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not lengths[0].isdigit() or not 1 <= int(lengths[0]) <= MAX_REQUEST:
            self._reply(413, {"error": "REQUEST_SIZE_REJECTED"})
            return
        self.connection.settimeout(5)
        try:
            wire = self.rfile.read(int(lengths[0]))
            if len(wire) != int(lengths[0]):
                raise GatewayRejected("Incomplete request")
            data = json.loads(wire, object_pairs_hook=_unique_pairs)
            query = self.server.gateway.validate(data)
        except (GatewayRejected, UnicodeDecodeError, json.JSONDecodeError, TimeoutError, OSError):
            self._reply(400, {"error": "QUERY_REJECTED"})
            return
        if self.path == "/v1/execute":
            self._reply(503, {"api_version": API_VERSION, "mode": "MOCK", "native": False,
                              "error": "NATIVE_EXECUTION_DISABLED"})
            return
        self._reply(200, {"api_version": API_VERSION, "mode": "MOCK", "native": False,
                          "accepted": True, "query_sha256": query.query_sha256})

    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = lambda self: self._reply(405, {"error": "METHOD_REJECTED"})


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 8

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(4)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve_mock(socket_path: str, *, approved_index: str = "legionbench_dev") -> None:
    """Serve only over a private Unix socket; recover only a proven stale socket."""
    path = Path(socket_path)
    if not path.is_absolute() or path.is_symlink() or not path.parent.is_dir():
        raise GatewayRejected("Private absolute unused gateway socket path required")
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o077:
        raise GatewayRejected("Gateway socket directory is not private")
    if path.exists():
        old = path.lstat()
        if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid() or stat.S_IMODE(old.st_mode) & 0o077:
            raise GatewayRejected("Existing gateway path is unsafe")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(1)
            probe.connect(str(path))
        except ConnectionRefusedError:
            if path.lstat().st_ino != old.st_ino:
                raise GatewayRejected("Gateway socket changed during recovery")
            path.unlink()
        except OSError:
            raise GatewayRejected("Existing gateway socket could not be verified") from None
        else:
            raise GatewayRejected("Gateway socket is already active")
        finally:
            probe.close()
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(soft, 64), hard))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.nice(5)
    old_umask = os.umask(0o077)
    try:
        with _Server(str(path), _Handler) as server:
            server.gateway = MockQueryGateway(approved_index)
            os.chmod(path, 0o600)
            inode = path.stat().st_ino
            try:
                server.serve_forever(poll_interval=0.2)
            finally:
                if path.exists() and path.stat().st_ino == inode:
                    path.unlink()
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    args = parser.parse_args()
    serve_mock(args.socket)
