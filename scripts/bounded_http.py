"""Finite wall time and cooperative cancellation for owned synchronous HTTP calls.

The pinned httpx0.28/httpcore1.0 stack otherwise applies read timeouts per socket
read, allowing a response that drips bytes to outlive the request's deadline.
This adapter bounds each network operation and polls cancellation during reads.
It never starts a second HTTP request or retries a partial write.
"""
from __future__ import annotations

import time
from typing import Any
import httpcore
import httpx
from httpx._utils import get_environment_proxies
from scripts.investigation_context import check_investigation_cancelled
from scripts.runtime_config import InvestigationTimeout, bound_investigation_timeout

READ_CANCEL_POLL_SECONDS = 0.25


def _remaining(deadline: float, requested: float | None = None) -> float:
    check_investigation_cancelled()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise InvestigationTimeout("http_total_deadline_exhausted")
    return min(remaining, requested) if requested is not None else remaining


def _wrap_stream(stream: Any, deadline: float):
    try:
        _remaining(deadline)
    except BaseException:
        stream.close()
        raise
    return _BoundedStream(stream, deadline)


class _BoundedStream:
    def __init__(self, stream: Any, deadline: float):
        self.stream, self.deadline = stream, deadline

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        operation_deadline = min(self.deadline, time.monotonic() + timeout) if timeout is not None else self.deadline
        while True:
            remaining = _remaining(self.deadline)
            if operation_deadline <= time.monotonic():
                raise httpcore.ReadTimeout("http_read_timeout")
            remaining = min(remaining, operation_deadline - time.monotonic())
            try:
                data = self.stream.read(max_bytes, timeout=min(remaining, READ_CANCEL_POLL_SECONDS))
                _remaining(self.deadline)
                return data
            except httpcore.ReadTimeout:
                # Continue waiting on this SAME socket, not a new request. The
                # short poll makes cancellation responsive while preserving the
                # configured operation timeout and the overall request deadline.
                _remaining(self.deadline)

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.stream.write(buffer, timeout=_remaining(self.deadline, timeout))
        _remaining(self.deadline)

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        stream = self.stream.start_tls(ssl_context, server_hostname=server_hostname,
                                      timeout=_remaining(self.deadline, timeout))
        return _wrap_stream(stream, self.deadline)

    def get_extra_info(self, info):
        return self.stream.get_extra_info(info)

    def close(self):
        return self.stream.close()


class _BoundedBackend:
    def __init__(self, backend: Any, deadline: float):
        self.backend, self.deadline = backend, deadline

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        stream = self.backend.connect_tcp(host, port, timeout=_remaining(self.deadline, timeout),
                                          local_address=local_address, socket_options=socket_options)
        return _wrap_stream(stream, self.deadline)

    def connect_unix_socket(self, path, timeout=None, socket_options=None):
        stream = self.backend.connect_unix_socket(path, timeout=_remaining(self.deadline, timeout), socket_options=socket_options)
        return _wrap_stream(stream, self.deadline)

    def sleep(self, seconds):
        self.backend.sleep(_remaining(self.deadline, seconds))
        _remaining(self.deadline)


class DeadlineHTTPTransport(httpx.HTTPTransport):
    def __init__(self, *, deadline: float, **kwargs):
        super().__init__(**kwargs)
        # httpx's public transport constructor does not expose httpcore's public
        # network_backend option. Keep this one adapter point explicit and fail
        # if the pinned transport layout changes, never silently lose the bound.
        pool = getattr(self, "_pool", None)
        backend = getattr(pool, "_network_backend", None)
        if backend is None:
            raise RuntimeError("deadline_transport_backend_unavailable")
        pool._network_backend = _BoundedBackend(backend, deadline)


def bounded_http_client(*, timeout: float, deadline: float | None = None,
                        verify: bool = True, trust_env: bool = True,
                        follow_redirects: bool = False,
                        connect_timeout: float | None = None) -> httpx.Client:
    deadline = min(deadline, time.monotonic() + timeout) if deadline is not None else time.monotonic() + timeout
    _remaining(deadline)
    transport = DeadlineHTTPTransport(deadline=deadline, verify=verify, trust_env=trust_env)
    # Explicit transports suppress httpx's automatic proxy mounts. Preserve the
    # same environment proxy/NO_PROXY selection with equally bounded transports.
    mounts = {key: (None if proxy is None else DeadlineHTTPTransport(
        deadline=deadline, verify=verify, trust_env=trust_env, proxy=proxy))
        for key, proxy in (get_environment_proxies().items() if trust_env else [])}
    timeout_config = (httpx.Timeout(timeout, connect=min(timeout, connect_timeout))
                      if connect_timeout is not None else timeout)
    return httpx.Client(timeout=timeout_config, verify=verify, trust_env=trust_env,
                        follow_redirects=follow_redirects, transport=transport, mounts=mounts)


def read_bounded_request_body(reader, connection, length: int, *, max_seconds: float = 10.0) -> bytes:
    """Read bounded JSON bytes after authenticated routing, within one deadline.

    read1 performs at most one underlying buffered socket read, unlike read(n),
    so a peer dripping bytes cannot repeatedly reset the entire body budget.
    Header parsing is owned by the HTTP server and is outside this body scope.
    """
    deadline = time.monotonic() + bound_investigation_timeout(max_seconds)
    previous_timeout = connection.gettimeout() if connection is not None else None
    chunks = []
    received = 0
    try:
        while received < length:
            remaining = bound_investigation_timeout(_remaining(deadline))
            if connection is not None:
                connection.settimeout(remaining)
            chunk = reader.read1(min(length - received, 8192))
            if not chunk:
                raise ValueError("incomplete_json_body")
            chunks.append(chunk)
            received += len(chunk)
        _remaining(deadline)
        return b"".join(chunks)
    finally:
        if connection is not None:
            connection.settimeout(previous_timeout)
