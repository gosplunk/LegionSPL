"""Connection-bound HEC settings. No credential is returned by public methods."""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .target import INDEX, TargetError, _NoRedirect, _PinnedHandler, _private_file, _url

CONNECTION_ID = re.compile(r"[A-Za-z0-9_.:-]{1,120}\Z")
TOKEN = re.compile(r"[!-~]{20,4096}\Z")
MAX_REPLY = 4096


def _identity(connection_id: str, connection_url: str) -> str:
    if not isinstance(connection_id, str) or not CONNECTION_ID.fullmatch(connection_id):
        raise TargetError("Unknown connected Splunk environment")
    return hashlib.sha256((connection_id + "\0" + _url(connection_url)).encode()).hexdigest()


def _hec_endpoint(value: str, connection_url: str, approved_url: str = "") -> str:
    endpoint = _url(value)
    host = urllib.parse.urlsplit(endpoint).hostname
    known = {urllib.parse.urlsplit(_url(connection_url)).hostname}
    if approved_url:
        known.add(urllib.parse.urlsplit(_url(approved_url)).hostname)
    if host not in known:
        raise TargetError("HEC endpoint must use the connected or approved Splunk host")
    return endpoint


class HecSettingsStore:
    """Same protected Fernet key and two-volume layout as Synthetic Data credentials."""

    def __init__(self, key_path: Path, state: Path):
        self.key_path, self.state = Path(key_path), Path(state)

    def _path(self, connection_id: str, connection_url: str) -> Path:
        return self.state / "hec-connections" / (_identity(connection_id, connection_url) + ".enc")

    def _key(self) -> bytes:
        self.key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.key_path.exists():
            try:
                fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(Fernet.generate_key())
                    stream.flush(); os.fsync(stream.fileno())
        return _private_file(self.key_path, max_bytes=128)

    def load(self, connection_id: str, connection_url: str) -> dict:
        path = self._path(connection_id, connection_url)
        try:
            raw = Fernet(self._key()).decrypt(_private_file(path, max_bytes=65536))
            record = json.loads(raw)
            if (record.get("connection_id") != connection_id or
                    record.get("connection_url") != _url(connection_url) or
                    not TOKEN.fullmatch(record.get("token", ""))):
                raise TargetError("HEC credential binding invalid")
            return record
        except (OSError, InvalidToken, ValueError, TypeError, KeyError):
            raise TargetError("HEC credential unavailable or invalid") from None

    def summary(self, connection_id: str, connection_url: str, approved_indexes=()) -> dict:
        try:
            record = self.load(connection_id, connection_url)
        except TargetError:
            record = {}
        base = urllib.parse.urlsplit(_url(connection_url))
        suggested = urllib.parse.urlunsplit(("https", base.hostname + ":8088", "", "", ""))
        return {"connection_id": connection_id, "connection_url": _url(connection_url),
                "endpoint": record.get("endpoint", suggested), "index": record.get("index", "legionbench_dev" if "legionbench_dev" in approved_indexes else ""),
                "has_token": bool(record), "has_custom_ca": bool(record.get("ca_pem")),
                "token_scope": "UNVERIFIED", "approved_indexes": list(approved_indexes)}

    def save(self, connection_id: str, connection_url: str, endpoint: str, index: str,
             token: str | None, *, approved_url: str = "", ca_pem: str | None = None) -> dict:
        endpoint = _hec_endpoint(endpoint, connection_url, approved_url)
        if not isinstance(index, str) or not INDEX.fullmatch(index):
            raise TargetError("Choose a dedicated laboratory index")
        previous = None
        if token is None or ca_pem is None:
            try: previous = self.load(connection_id, connection_url)
            except TargetError: pass
        if token is None:
            if previous is None: raise TargetError("HEC token required")
            token = previous["token"]
        elif not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise TargetError("HEC token format invalid")
        if ca_pem is None:
            ca_pem = previous.get("ca_pem", "") if previous else ""
        if not isinstance(ca_pem, str) or len(ca_pem) > 32768 or (ca_pem and ("-----BEGIN CERTIFICATE-----" not in ca_pem or "-----END CERTIFICATE-----" not in ca_pem)):
            raise TargetError("Trusted CA certificate format invalid")
        if ca_pem:
            try: ssl.create_default_context(cadata=ca_pem)
            except (ssl.SSLError, ValueError): raise TargetError("Trusted CA certificate invalid") from None
        record = {"connection_id": connection_id, "connection_url": _url(connection_url),
                  "endpoint": endpoint, "index": index, "token": token, "ca_pem": ca_pem,
                  "updated_at": time.time()}
        path = self._path(connection_id, connection_url)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink() or (path.exists() and path.is_symlink()):
            raise TargetError("HEC credential storage path invalid")
        encrypted = Fernet(self._key()).encrypt(json.dumps(record, sort_keys=True).encode())
        fd, temporary = tempfile.mkstemp(prefix=".hec-", dir=path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encrypted); stream.flush(); os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(directory)
            finally: os.close(directory)
        finally:
            if os.path.exists(temporary): os.unlink(temporary)
        return {"saved": True, "has_token": True, "connection_id": connection_id, "endpoint": endpoint, "index": index}

    def remove(self, connection_id: str, connection_url: str) -> dict:
        path = self._path(connection_id, connection_url)
        if path.is_symlink(): raise TargetError("HEC credential storage path invalid")
        try: path.unlink()
        except FileNotFoundError: pass
        return {"removed": True, "has_token": False, "connection_id": connection_id}


def _request(record: dict, path: str, *, method: str = "GET", body: bytes | None = None,
             channel: str = "",
             ca_pem: str | None = None, server_name: str = "", leaf_pin: str = "") -> tuple[int, dict]:
    context = ssl.create_default_context(cadata=ca_pem) if ca_pem else ssl.create_default_context()
    if server_name and leaf_pin:
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        _PinnedHandler(context, server_name or None, leaf_pin or None), _NoRedirect())
    headers = {"Authorization": "Splunk " + record["token"], "Content-Type": "application/json"}
    if channel:
        headers["X-Splunk-Request-Channel"] = channel
    request = urllib.request.Request(record["endpoint"] + path, data=body, method=method, headers=headers)
    try:
        with opener.open(request, timeout=5) as response:
            wire = response.read(MAX_REPLY + 1)
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
        wire = exc.read(MAX_REPLY + 1)
    if len(wire) > MAX_REPLY: raise TargetError("HEC response exceeds bound")
    try: data = json.loads(wire)
    except (ValueError, UnicodeDecodeError): data = {}
    return status, data if isinstance(data, dict) else {}


def test_connection(record: dict, *, ca_pem: str | None = None,
                    server_name: str = "", leaf_pin: str = "") -> dict:
    """No events: receiver health plus an empty ACK query for token authentication."""
    ca_pem = ca_pem if ca_pem is not None else record.get("ca_pem") or None
    result = {"reachable": False, "tls_trusted": False, "authenticated": False,
              "index_access": "UNVERIFIED_NO_EVENT_SENT", "status": "NETWORK_UNAVAILABLE"}
    try:
        status, health = _request(record, "/services/collector/health", ca_pem=ca_pem,
                                  server_name=server_name, leaf_pin=leaf_pin)
        result.update(reachable=True, tls_trusted=True)
        if status != 200 or health.get("code") not in (17, 0):
            result["status"] = "HEC_UNHEALTHY"; return result
        channel = str(uuid.uuid4())
        status, reply = _request(record, "/services/collector/ack", method="POST", body=b'{"acks":[]}', channel=channel,
                                 ca_pem=ca_pem, server_name=server_name, leaf_pin=leaf_pin)
        if status in (401, 403) or reply.get("code") in (1, 2, 3, 4, 21, 22):
            result["status"] = "INVALID_TOKEN"; return result
        if reply.get("code") == 14:
            result["status"] = "ACK_DISABLED_AUTH_UNVERIFIED"; return result
        if status == 200 and reply.get("acks") == {}:
            result.update(authenticated=True, status="CONNECTED_SCOPE_UNVERIFIED")
            return result
        result["status"] = "AUTH_UNVERIFIED_ACK_REQUIRED"; return result
    except ssl.SSLError:
        result["status"] = "TLS_UNTRUSTED"
    except urllib.error.URLError as exc:
        result["status"] = "TLS_UNTRUSTED" if isinstance(exc.reason, ssl.SSLError) else "NETWORK_UNAVAILABLE"
    except (TimeoutError, ConnectionError, socket.timeout, OSError):
        result["status"] = "NETWORK_UNAVAILABLE"
    return result


def send_test_event(record: dict, *, ca_pem: str | None = None,
                    server_name: str = "", leaf_pin: str = "") -> dict:
    """Exactly one owned event. Caller must verify the separate destination approval."""
    ca_pem = ca_pem if ca_pem is not None else record.get("ca_pem") or None
    check = test_connection(record, ca_pem=ca_pem, server_name=server_name, leaf_pin=leaf_pin)
    if not check["authenticated"]:
        return {"status": check["status"], "sent": False, "acknowledged": False}
    channel = str(uuid.uuid4())
    marker = "legion-hec-test-" + uuid.uuid4().hex
    event = {"time": int(time.time()), "index": record["index"],
             "source": "legionlab/settings/hec-test", "sourcetype": "legionlab:hec:test",
             "host": "legionspl", "event": marker}
    try:
        status, reply = _request(record, "/services/collector/event", method="POST",
                                 body=json.dumps(event, separators=(",", ":")).encode(), channel=channel,
                                 ca_pem=ca_pem, server_name=server_name, leaf_pin=leaf_pin)
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
        return {"status": "DELIVERY_AMBIGUOUS", "sent": True, "acknowledged": False}
    if status in (401, 403) or reply.get("code") in (1, 2, 3, 4, 21, 22):
        return {"status": "TOKEN_NOT_AUTHORIZED_FOR_INDEX", "sent": False, "acknowledged": False}
    if reply.get("code") == 7:
        return {"status": "INDEX_MISSING_OR_NOT_ALLOWED", "sent": False, "acknowledged": False}
    ack_id = reply.get("ackId")
    if status != 200 or reply.get("code") != 0 or type(ack_id) is not int:
        return {"status": "HEC_REJECTED_TEST_EVENT", "sent": False, "acknowledged": False}
    for _ in range(6):
        try:
            ack_status, ack = _request(record, "/services/collector/ack", method="POST",
                                       body=json.dumps({"acks": [ack_id]}).encode(), channel=channel,
                                       ca_pem=ca_pem, server_name=server_name, leaf_pin=leaf_pin)
            if ack_status == 200 and ack.get("acks", {}).get(str(ack_id)) is True:
                return {"status": "HEC_ACKNOWLEDGED_NATIVE_UNVERIFIED", "sent": True,
                        "acknowledged": True, "event_marker": marker}
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
            pass
        time.sleep(0.25)
    return {"status": "DELIVERY_AMBIGUOUS", "sent": True, "acknowledged": False}
