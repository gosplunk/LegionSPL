"""Localhost-only authenticated API with bounded requests and durable state."""
from __future__ import annotations

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
from urllib.parse import urlparse

from .store import Conflict, CapacityError


def make_server(controller, token, *, port=8798):
    if not isinstance(token, str) or len(token) < 24:
        raise ValueError("MODEL_LAB_TOKEN must be supplied with at least 24 characters")

    class Handler(BaseHTTPRequestHandler):
        server_version = "SPLModelLab/0.1"

        def log_message(self, *args):
            pass

        def send_json(self, status, body):
            data = json.dumps(body, allow_nan=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def dispatch(self, method):
            # Exact bearer credential is server-side, not a browser session token.
            actual = self.headers.get("Authorization", "")
            if not hmac.compare_digest(actual.encode(), ("Bearer " + token).encode()):
                self.send_json(401, {"error": "unauthorized"})
                return
            path = urlparse(self.path).path
            try:
                if method == "GET":
                    if path == "/health":
                        result = controller.ledger.health() | {"service": "SPL-QLoRA Model Lab", "api_pid": os.getpid()}
                    elif path == "/workspace":
                        result = controller.workspace()
                    elif path == "/campaigns":
                        result = controller.ledger.list("campaign")
                    elif path == "/checkpoints":
                        result = controller.ledger.list("checkpoint")
                    elif path == "/runs":
                        result = controller.ledger.runs()
                    elif re.fullmatch(r"/runs/[A-Za-z0-9_.:-]{1,128}/receipts/[0-9]{1,6}", path):
                        parts = path.strip("/").split("/")
                        result = controller.receipt_page(parts[1], int(parts[3]))
                    elif re.fullmatch(r"/runs/[A-Za-z0-9_.:-]{1,128}(?:/(?:report|receipts))?", path):
                        parts = path.strip("/").split("/")
                        result = controller.detail(parts[1])
                        if len(parts) == 3:
                            result = result[parts[2]]
                    else:
                        raise KeyError("route")
                else:
                    if self.headers.get("Transfer-Encoding"):
                        raise ValueError("chunked request bodies unsupported")
                    size = int(self.headers.get("Content-Length", "0"))
                    if size < 0 or size > 128 * 1024:
                        self.send_json(413, {"error": "request_too_large"})
                        return
                    if size and self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                        raise ValueError("application/json required")
                    body = json.loads(self.rfile.read(size)) if size else {}
                    if not isinstance(body, dict):
                        raise ValueError("JSON object required")
                    if path == "/campaigns":
                        result = controller.create_campaign(body)
                    elif path == "/runs":
                        result = controller.create_run(body)
                    elif re.fullmatch(r"/runs/[A-Za-z0-9_.:-]{1,128}/(?:pause|resume|cancel)", path):
                        _, run_id, action = path.strip("/").split("/")
                        result = controller.ledger.action(run_id, action)
                    else:
                        raise KeyError("route")
                self.send_json(200, result)
            except KeyError:
                self.send_json(404, {"error": "not_found"})
            except Conflict as exc:
                self.send_json(409, {"error": "conflict", "detail": str(exc)})
            except CapacityError:
                self.send_json(507, {"error": "protected_pause_disk_capacity"})
            except (ValueError, TypeError) as exc:
                self.send_json(400, {"error": "invalid_request", "detail": str(exc)[:256]})
            except Exception:
                self.send_json(500, {"error": "controller_failure"})

        def do_GET(self):
            self.dispatch("GET")

        def do_POST(self):
            self.dispatch("POST")

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 16
        # Bound threads; slow clients cannot allocate unbounded controller work.
        slots = threading.BoundedSemaphore(8)

        def process_request(self, request, address):
            if not self.slots.acquire(blocking=False):
                request.close()
                return
            request.settimeout(20)
            try:
                super().process_request(request, address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, request, address):
            try:
                super().process_request_thread(request, address)
            finally:
                self.slots.release()

    return Server(("127.0.0.1", port), Handler)
