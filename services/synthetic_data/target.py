"""Verified, scoped Splunk target transport for Synthetic Data.

Connection credentials alone never authorize ingestion.  A separate admin
policy and encrypted synthetic-only credentials are both required.  This
module performs no index provisioning and never changes Splunk configuration.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from .query_gateway import GatewayRejected, UnixGatewayClient, verify_effective_search_identity

INDEX = re.compile(r"legionbench_[a-z][a-z0-9_]{0,47}\Z")
NAME = re.compile(r"[A-Za-z0-9_.:-]{1,120}\Z")
APP = re.compile(r"[A-Za-z0-9_.-]{1,120}\Z")
OWNER = re.compile(r"[A-Za-z0-9_.@-]{1,120}\Z")
HEC_INPUT = re.compile(r"(?:http://)?[A-Za-z0-9_.:-]{1,120}\Z")
SOURCETYPE = re.compile(r"[A-Za-z0-9_./:-]{1,150}\Z")
BUILTIN_AUTO_KV = re.compile(r"labforge:(?:auth|access|process|network|cloud|dns):kv:v1\Z")
SID = re.compile(r"[A-Za-z0-9_.-]{1,160}\Z")
SOURCE = re.compile(r'legionlab/[A-Za-z0-9_./*-]{1,200}\Z')
INGEST_SOURCE = re.compile(r'legionlab/[A-Za-z0-9_./-]{1,200}\Z')
SAFE_STAGES = frozenset({"eval", "table", "stats", "where", "sort", "streamstats", "rename", "fields", "dedup", "eventstats", "mvexpand", "fillnull", "head", "tail", "reverse", "rex", "bin"})
ALLOWED_SEARCH_CAPS = frozenset({"search", "get_metadata", "get_typeahead", "rest_properties_get", "change_own_password"})
MAX_RESPONSE = 2 * 1024 * 1024
INSPECTION_PATHS = (
    re.compile(r"/services/server/info\Z"),
    re.compile(r"/services/apps/local\Z"),
    re.compile(r"/services/saved/sourcetypes\Z"),
    re.compile(r"/services/saved/searches\Z"),
    re.compile(r"/services/datamodel/model\Z"),
    re.compile(r"/services/data/indexes/legionbench_[a-z][a-z0-9_]{0,47}\Z"),
    re.compile(r"/services/cluster/manager/(?:health|peers)\Z"),
    re.compile(r"/services/authorization/roles/[A-Za-z0-9_.:-]{1,120}\Z"),
    re.compile(r"/servicesNS/nobody/splunk_httpinput/data/inputs/http/(?:http%3A%2F%2F)?[A-Za-z0-9_.:%-]{1,160}\Z"),
)


class TargetError(ValueError):
    """Fail-closed target, policy, TLS, or capability error."""


class AmbiguousDelivery(TargetError):
    """HEC may have accepted a batch; caller must reconcile before retry."""


def _url(value: str) -> str:
    if not isinstance(value, str):
        raise TargetError("HTTPS target URL required")
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname
    except ValueError:
        raise TargetError("Invalid HTTPS endpoint") from None
    if parsed.scheme != "https" or not host or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise TargetError("Exact HTTPS endpoint without credentials or path required")
    try:
        port = parsed.port
    except ValueError:
        raise TargetError("Invalid Splunk endpoint port") from None
    if port is None:
        raise TargetError("Explicit Splunk endpoint port required")
    return value.rstrip("/")


@dataclass(frozen=True)
class TargetPolicy:
    connection_id: str
    search_url: str
    hec_url: str
    classification: str
    approved_indexes: tuple[str, ...]
    approved_by: str
    approved_at: float
    hec_input_name: str
    retention_ceiling_seconds: int = 172800
    indexer_urls: tuple[str, ...] = ()
    manager_url: str = ""
    tls_server_names: dict[str, str] = field(default_factory=dict)
    tls_leaf_pins: dict[str, str] = field(default_factory=dict)
    risk_reviewed_by: str = ""
    risk_reviewed_at: float = 0.0
    risk_inventory_hash: str = ""
    max_events_per_second: int = 100
    max_search_seconds: int = 30

    def validate(self, configured_connection_url: str | None = None) -> None:
        search, hec = _url(self.search_url), _url(self.hec_url)
        if search != self.search_url or hec != self.hec_url or any(_url(u) != u for u in self.indexer_urls) or self.manager_url and _url(self.manager_url) != self.manager_url:
            raise TargetError("Target URLs must be canonical exact endpoints")
        if configured_connection_url is not None and search != _url(configured_connection_url):
            raise TargetError("Approval is bound to a different LegionSPL connection")
        if self.classification != "dedicated_lab" or not isinstance(self.approved_by, str) or not self.approved_by or type(self.approved_at) not in (int, float) or not 0 < self.approved_at <= time.time() + 60:
            raise TargetError("Separate current administrator lab designation required")
        if not self.connection_id or not NAME.fullmatch(self.connection_id) or not HEC_INPUT.fullmatch(self.hec_input_name):
            raise TargetError("Invalid connection or HEC input identity")
        if not 1 <= len(self.approved_indexes) <= 4 or len(set(self.approved_indexes)) != len(self.approved_indexes) or any(not INDEX.fullmatch(i) for i in self.approved_indexes):
            raise TargetError("Explicit dedicated index allowlist required")
        if type(self.retention_ceiling_seconds) is not int or not 7200 <= self.retention_ceiling_seconds <= 604800:
            raise TargetError("Dedicated lab retention ceiling must be 2 hours to 7 days")
        if type(self.max_events_per_second) is not int or not 1 <= self.max_events_per_second <= 100 or type(self.max_search_seconds) is not int or not 1 <= self.max_search_seconds <= 60:
            raise TargetError("Synthetic rate or native search limit outside bound")
        if self.risk_inventory_hash and not re.fullmatch(r"[0-9a-f]{64}", self.risk_inventory_hash):
            raise TargetError("Invalid scheduled-search and CIM review identity")
        if len(self.indexer_urls) > 8 or len(set(self.indexer_urls)) != len(self.indexer_urls):
            raise TargetError("Bounded unique indexer inventory required")
        if self.indexer_urls and not self.manager_url:
            raise TargetError("Cluster manager verification required for clustered indexes")
        allowed = {search, hec, *(_url(u) for u in self.indexer_urls)}
        if self.manager_url:
            allowed.add(_url(self.manager_url))
        if set(self.tls_server_names) - allowed or set(self.tls_leaf_pins) - allowed:
            raise TargetError("TLS identity override outside approved endpoints")
        for endpoint, name in self.tls_server_names.items():
            if not NAME.fullmatch(name) or not re.fullmatch(r"[0-9a-f]{64}", self.tls_leaf_pins.get(endpoint, "")):
                raise TargetError("A TLS server-name override requires a pinned leaf certificate")


@dataclass(frozen=True)
class CredentialBundle:
    search_token: str
    inspection_token: str
    hec_token: str
    ca_pem: str
    inspection_tokens: dict[str, str] = field(default_factory=dict)

    def validate(self) -> None:
        for value in (self.search_token, self.inspection_token, self.hec_token):
            if not isinstance(value, str) or not 20 <= len(value) <= 4096 or any(ord(c) < 33 or ord(c) > 126 for c in value):
                raise TargetError("Separate bounded synthetic credential required")
        if len({self.search_token, self.inspection_token, self.hec_token}) != 3:
            raise TargetError("Search, inspection, and HEC credentials must be distinct")
        if not isinstance(self.inspection_tokens, dict) or len(self.inspection_tokens) > 10:
            raise TargetError("Invalid endpoint inspection credential map")
        for endpoint, token in self.inspection_tokens.items():
            _url(endpoint)
            if not isinstance(token, str) or not 20 <= len(token) <= 4096 or any(ord(c) < 33 or ord(c) > 126 for c in token) or token in {self.search_token, self.hec_token}:
                raise TargetError("Invalid endpoint inspection credential")
        if not isinstance(self.ca_pem, str) or not 100 <= len(self.ca_pem) <= 32768 or "BEGIN CERTIFICATE" not in self.ca_pem:
            raise TargetError("Trusted CA PEM required")


def _private_file(path: Path, *, max_bytes: int) -> bytes:
    if path.is_symlink():
        raise TargetError("Credential path must not be a symlink")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise TargetError("Credential file owner or permissions invalid")
        value = os.read(descriptor, max_bytes + 1)
        if len(value) > max_bytes:
            raise TargetError("Credential file exceeds bound")
        return value
    finally:
        os.close(descriptor)


class CredentialStore:
    """Local SSH/stdin provisioning; key and ciphertext live in separate volumes."""

    def __init__(self, key_path: Path, encrypted_path: Path):
        self.key_path = Path(key_path)
        self.encrypted_path = Path(encrypted_path)
        if self.key_path == self.encrypted_path:
            raise TargetError("Credential key and ciphertext must be separate")

    def provision(self, bundle: CredentialBundle) -> dict[str, Any]:
        bundle.validate()
        if self.encrypted_path.exists() or self.encrypted_path.is_symlink():
            raise TargetError("Existing credential requires explicit rotation workflow")
        self.key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.encrypted_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.key_path.exists():
            descriptor = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(Fernet.generate_key())
                handle.flush()
                os.fsync(handle.fileno())
        key = _private_file(self.key_path, max_bytes=128)
        payload = Fernet(key).encrypt(json.dumps(asdict(bundle), sort_keys=True).encode())
        descriptor, temporary = tempfile.mkstemp(prefix=".synthetic-credential-", dir=self.encrypted_path.parent)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                # link(2) fails if another provisioner created the destination.
                # replace(2) would silently rotate an existing credential.
                os.link(temporary, self.encrypted_path, follow_symlinks=False)
                parent_descriptor = os.open(self.encrypted_path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(parent_descriptor)
                finally:
                    os.close(parent_descriptor)
            except FileExistsError:
                raise TargetError("Existing credential requires explicit rotation workflow") from None
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return {"stored": True, "encrypted": True, "credential_id": hashlib.sha256(payload).hexdigest()[:16]}

    def load(self) -> CredentialBundle:
        try:
            key = _private_file(self.key_path, max_bytes=128)
            ciphertext = _private_file(self.encrypted_path, max_bytes=65536)
            data = json.loads(Fernet(key).decrypt(ciphertext))
            bundle = CredentialBundle(**data)
            bundle.validate()
            return bundle
        except (OSError, InvalidToken, ValueError, TypeError, KeyError) as exc:
            raise TargetError("Synthetic credential unavailable or invalid") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise TargetError("Splunk endpoint redirected; credential forwarding refused")


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, *args, server_name=None, pin=None, **kwargs):
        self._server_name = server_name
        self._pin = pin
        super().__init__(*args, **kwargs)

    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._server_name or self.host)
        if self._pin and hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest() != self._pin:
            self.sock.close()
            raise ssl.SSLCertVerificationError("Approved Splunk TLS leaf fingerprint changed")


class _PinnedHandler(urllib.request.HTTPSHandler):
    def __init__(self, context, server_name, pin):
        super().__init__(context=context)
        self.server_name, self.pin = server_name, pin

    def https_open(self, request):
        def factory(*args, **kwargs):
            return _PinnedHTTPS(*args, server_name=self.server_name, pin=self.pin, **kwargs)
        return self.do_open(factory, request, context=self._context)


def validate_trusted_spl(query: str, approved_indexes: tuple[str, ...]) -> None:
    if not isinstance(query, str) or not 1 <= len(query) <= 12000 or any(c in query for c in "[]`\r\n;"):
        raise TargetError("Only bounded read-only trusted SPL is permitted")
    parts = [part.strip() for part in query.split("|")]
    first = re.fullmatch(r'search index=(legionbench_[a-z][a-z0-9_]{0,47}) source="(legionlab/[A-Za-z0-9_./*-]{1,200})"(?: earliest=\d+)?(?: eventtype=[A-Za-z0-9_.:-]{1,120} tag=authentication)?', parts[0])
    if not first or first.group(1) not in approved_indexes or not SOURCE.fullmatch(first.group(2)):
        raise TargetError("Search must bind one approved index and owned source")
    if any(not part or part.split(None, 1)[0].lower() not in SAFE_STAGES for part in parts[1:]):
        raise TargetError("SPL command outside read-only allowlist")


class NativeSplunk:
    def __init__(self, policy: TargetPolicy, credentials: CredentialBundle, *, configured_connection_url: str | None = None,
                 query_gateway=None):
        policy.validate(configured_connection_url)
        credentials.validate()
        allowed = {policy.search_url, policy.hec_url, *policy.indexer_urls}
        if policy.manager_url:
            allowed.add(policy.manager_url)
        if set(credentials.inspection_tokens) - allowed:
            raise TargetError("Endpoint credential outside approved Splunk targets")
        self.policy, self.credentials = policy, credentials
        self._preflight_ready = False
        self._next_hec_send_at = 0.0
        self._verified_apps: frozenset[str] = frozenset()
        self._search_owner = ""
        socket_path = os.environ.get("LEGION_SYNTHETIC_QUERY_SOCKET", "")
        self._query_gateway = query_gateway if query_gateway is not None else (UnixGatewayClient(socket_path) if socket_path else None)
        self._query_job_id = ""
        self._query_index = ""

    def bind_query_scope(self, job_id: str, index: str) -> None:
        if not re.fullmatch(r"sdj_[0-9a-f]{32}", job_id) or index not in self.policy.approved_indexes:
            raise TargetError("Owned query scope invalid")
        self._query_job_id, self._query_index = job_id, index

    def _tls_context(self, endpoint: str) -> ssl.SSLContext:
        try:
            context = ssl.create_default_context(cadata=self.credentials.ca_pem)
        except (ssl.SSLError, ValueError):
            raise TargetError("Synthetic CA trust configuration invalid") from None
        # Splunk's legacy management CA has no X.509 CA extensions. Python 3.13
        # enables strict verification by default, which rejects that CA. Keep
        # normal chain/name validation, and relax strict extension checks only
        # for an endpoint whose approved server name and exact leaf are pinned.
        if endpoint in self.policy.tls_server_names and endpoint in self.policy.tls_leaf_pins:
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        return context

    def _request(self, endpoint: str, path: str, *, role: str = "inspection", data: bytes | None = None, method: str = "GET", timeout: int = 10) -> dict:
        endpoint = _url(endpoint)
        allowed = {self.policy.search_url, self.policy.hec_url, *self.policy.indexer_urls}
        if self.policy.manager_url:
            allowed.add(self.policy.manager_url)
        if endpoint not in allowed or not (path.startswith("/services/") or path.startswith("/servicesNS/")):
            raise TargetError("Request outside approved Splunk endpoints")
        plain_path = path.split("?", 1)[0]
        if role == "inspection" and (method != "GET" or data is not None
                                     or not any(rule.fullmatch(plain_path) for rule in INSPECTION_PATHS)):
            raise TargetError("Administrative discovery may only read approved capability endpoints")
        if (role == "inspection" and plain_path.startswith("/services/data/indexes/")
                and plain_path.rsplit("/", 1)[-1] not in self.policy.approved_indexes):
            raise TargetError("Administrative index discovery outside approved indexes")
        if role == "search" and (endpoint != self.policy.search_url or method != "GET" or data is not None
                                 or plain_path != "/services/authentication/current-context"):
            raise TargetError("Candidate search credential may only prove its identity")
        if role == "hec" and (endpoint != self.policy.hec_url or method != "GET" or data is not None
                              or plain_path != "/services/collector/health"):
            raise TargetError("HEC health credential may only prove endpoint reachability")
        context = self._tls_context(endpoint)
        server_name = self.policy.tls_server_names.get(endpoint)
        pin = self.policy.tls_leaf_pins.get(endpoint)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _PinnedHandler(context, server_name, pin), _NoRedirect())
        token = {"inspection": self.credentials.inspection_tokens.get(endpoint, self.credentials.inspection_token), "search": self.credentials.search_token, "hec": self.credentials.hec_token}.get(role)
        if token is None:
            raise TargetError("Unknown synthetic credential role")
        headers = {"Authorization": ("Splunk " if role == "hec" else "Bearer ") + token}
        if data is not None:
            headers["Content-Type"] = "application/json" if role == "hec" else "application/x-www-form-urlencoded"
        request = urllib.request.Request(endpoint + path, data=data, headers=headers, method=method)
        try:
            with opener.open(request, timeout=timeout) as response:
                wire = response.read(MAX_RESPONSE + 1)
            if len(wire) > MAX_RESPONSE:
                raise TargetError("Splunk response exceeds bound")
            result = json.loads(wire)
            if not isinstance(result, dict):
                raise TargetError("Splunk returned invalid JSON")
            return result
        except urllib.error.HTTPError as exc:
            raise TargetError(f"Splunk HTTP {exc.code} for scoped request") from None
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError, json.JSONDecodeError) as exc:
            raise TargetError("Verified Splunk request failed") from None

    def rest(self, path: str, *, role: str = "inspection", endpoint: str | None = None) -> dict:
        separator = "&" if "?" in path else "?"
        return self._request(endpoint or self.policy.search_url, path + separator + "output_mode=json", role=role)

    def search(self, trusted_spl: str, *, timeout_seconds: int = 30, app_context: str | None = None) -> list[dict]:
        if not self._preflight_ready:
            raise TargetError("Current target preflight required before native search")
        validate_trusted_spl(trusted_spl, self.policy.approved_indexes)
        if not 1 <= timeout_seconds <= self.policy.max_search_seconds:
            raise TargetError("Search timeout outside bound")
        if app_context is not None:
            if not isinstance(app_context, str) or not APP.fullmatch(app_context) or app_context not in self._verified_apps or not self._search_owner:
                raise TargetError("Search application context was not verified by preflight")
        if not self._query_job_id or not self._query_index or self._query_gateway is None:
            raise TargetError("Isolated owned query gateway unavailable")
        request = {"api_version": "legionspl.synthetic-query/1", "job_id": self._query_job_id,
                   "index": self._query_index, "spl": trusted_spl,
                   "timeout_seconds": timeout_seconds, "app_context": app_context}
        try:
            response = self._query_gateway.execute(request)
        except GatewayRejected:
            raise TargetError("Isolated native query gateway rejected execution") from None
        if (not isinstance(response, dict) or response.get("mode") != "NATIVE_VERIFIED" or response.get("native") is not True
                or response.get("job_id") != self._query_job_id or response.get("index") != self._query_index
                or response.get("query_sha256") != hashlib.sha256(trusted_spl.encode()).hexdigest()):
            raise TargetError("Native query result lacks bound execution evidence")
        rows = response.get("rows")
        if not isinstance(rows, list) or len(rows) > 10000 or any(not isinstance(row, dict) for row in rows):
            raise TargetError("Native result exceeds bound or has invalid rows")
        return rows

    def hec_batch(self, envelopes: list[dict], channel: str) -> dict:
        if not self._preflight_ready:
            raise TargetError("Current target preflight required before HEC ingestion")
        try:
            uuid.UUID(channel)
        except (ValueError, TypeError):
            raise TargetError("HEC ACK channel must be a UUID") from None
        if not isinstance(envelopes, list) or not 1 <= len(envelopes) <= 50:
            raise TargetError("HEC batch event quota exceeded")
        for event in envelopes:
            if not isinstance(event, dict) or set(event) != {"time", "event", "index", "sourcetype", "host", "source"}:
                raise TargetError("HEC envelope contract invalid")
            if event["index"] not in self.policy.approved_indexes or not isinstance(event["event"], str) or not INGEST_SOURCE.fullmatch(event["source"]):
                raise TargetError("HEC batch outside approved namespace")
            if not isinstance(event["time"], (int, float)) or isinstance(event["time"], bool) or not time.time() - self.policy.retention_ceiling_seconds < event["time"] <= time.time() + 1:
                raise TargetError("HEC event timestamp outside retention window")
            if not isinstance(event["sourcetype"], str) or not SOURCETYPE.fullmatch(event["sourcetype"]) or not isinstance(event["host"], str) or not NAME.fullmatch(event["host"]):
                raise TargetError("HEC metadata invalid")
        wire = b"\n".join(json.dumps(e, sort_keys=True, separators=(",", ":")).encode() for e in envelopes) + b"\n"
        if len(wire) > 131072:
            raise TargetError("HEC batch byte quota exceeded")
        now = time.monotonic()
        scheduled = max(now, self._next_hec_send_at)
        self._next_hec_send_at = scheduled + len(envelopes) / self.policy.max_events_per_second
        if scheduled > now:
            time.sleep(scheduled - now)
        try:
            result = self._hec_request("/services/collector/event", wire, channel)
            if result.get("code") != 0 or not isinstance(result.get("ackId"), int):
                raise AmbiguousDelivery("HEC acceptance or ACK ID uncertain")
            ack_id = result["ackId"]
            for attempt in range(8):
                ack = self._hec_request("/services/collector/ack", json.dumps({"acks": [ack_id]}).encode(), channel)
                if ack.get("acks", {}).get(str(ack_id)) is True:
                    return {"acknowledged": True, "ack_id": str(ack_id), "events": len(envelopes)}
                time.sleep(min(0.25 * 2 ** attempt, 2))
            raise AmbiguousDelivery("HEC ACK not confirmed before deadline")
        except TargetError as exc:
            raise AmbiguousDelivery("HEC delivery or acknowledgment ambiguous; reconcile before retry") from None

    def _hec_request(self, path: str, body: bytes, channel: str) -> dict:
        # Separate method enables hermetic ACK tests.  No hidden retry.
        endpoint = self.policy.hec_url
        context = self._tls_context(endpoint)
        server_name = self.policy.tls_server_names.get(endpoint)
        pin = self.policy.tls_leaf_pins.get(endpoint)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _PinnedHandler(context, server_name, pin), _NoRedirect())
        request = urllib.request.Request(endpoint + path, data=body, method="POST", headers={"Authorization": "Splunk " + self.credentials.hec_token, "Content-Type": "application/json", "X-Splunk-Request-Channel": channel})
        try:
            with opener.open(request, timeout=10) as response:
                wire = response.read(65537)
            if len(wire) > 65536:
                raise TargetError("HEC response exceeds bound")
            result = json.loads(wire)
            if not isinstance(result, dict):
                raise TargetError("HEC response invalid")
            return result
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ssl.SSLError, OSError, json.JSONDecodeError):
            raise TargetError("Verified HEC request failed") from None


def _entry_content(result: dict) -> dict:
    entries = result.get("entry")
    if not isinstance(entries, list) or not entries or not isinstance(entries[0], dict) or not isinstance(entries[0].get("content"), dict):
        raise TargetError("Required Splunk capability response unavailable")
    return entries[0]["content"]


def _entry_named(result: dict, expected_name: str) -> dict:
    """Never infer a HEC credential's scope from the first list entry."""
    entries = result.get("entry")
    if not isinstance(entries, list):
        raise TargetError("Named Splunk capability response unavailable")
    matches = []
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("content"), dict):
            continue
        name = item.get("name")
        identity = urllib.parse.unquote(str(item.get("id", "")).rstrip("/").rsplit("/", 1)[-1])
        if name == expected_name or identity == expected_name:
            matches.append(item["content"])
    if len(matches) != 1:
        raise TargetError("Exact named Splunk capability response unavailable")
    return matches[0]


def preflight(policy: TargetPolicy, credentials: CredentialBundle, configured_connection_url: str, *, required_sourcetypes: tuple[str, ...] | None = None, required_apps: tuple[str, ...] = (), minimum_free_bytes: int = 3 * 1024 ** 3, local_free_bytes: int | None = None, client: NativeSplunk | None = None) -> dict:
    """Read-only, current capability receipt.  Every missing proof blocks live work."""
    blockers: list[str] = []
    try:
        policy.validate(configured_connection_url)
        credentials.validate()
    except TargetError as exc:
        return {"ready": False, "blockers": [str(exc)], "observed_at": time.time()}
    if local_free_bytes is None:
        stats = os.statvfs(Path(__file__).resolve().parents[2])
        local_free_bytes = stats.f_bavail * stats.f_frsize
    # The diagnostic override may increase the floor, but never lower it.
    if type(minimum_free_bytes) is not int or type(local_free_bytes) is not int or local_free_bytes < max(3 * 1024 ** 3, minimum_free_bytes):
        blockers.append("LOCAL_DISK_PRESSURE")
    if not required_sourcetypes or len(required_sourcetypes) > 10 or any(not isinstance(value, str) or not SOURCETYPE.fullmatch(value) for value in required_sourcetypes):
        blockers.append("SOURCE_PLAN_UNVERIFIED")
    if len(required_apps) > 10 or any(not isinstance(value, str) or not APP.fullmatch(value) for value in required_apps):
        blockers.append("TA_PLAN_INVALID")
    c = client or NativeSplunk(policy, credentials, configured_connection_url=configured_connection_url)
    if isinstance(c, NativeSplunk):
        c._preflight_ready = False
        c._verified_apps = frozenset()
        c._search_owner = ""
        if c._query_gateway is None or not c._query_gateway.native_ready:
            blockers.append("QUERY_GATEWAY_NATIVE_IDENTITY_UNVERIFIED")
    result: dict[str, Any] = {"ready": False, "observed_at": time.time(), "connection_id": policy.connection_id, "search_url": policy.search_url, "approved_indexes": list(policy.approved_indexes), "local_free_bytes": local_free_bytes, "server_info": {}, "indexes": {}, "apps": [], "sourcetypes": [], "sourcetype_capabilities": {}, "hec_scope": {}, "search_scope": {}, "scheduled_search_risk": {}, "cim_acceleration_risk": {}, "rate_limit_events_per_second": policy.max_events_per_second, "search_limit_seconds": policy.max_search_seconds, "blockers": blockers, "physical_expiration_verified": False}
    try:
        server = _entry_content(c.rest("/services/server/info"))
        result["server_info"] = {key: server.get(key) for key in ("serverName", "version", "build", "cpu_arch", "guid")}
    except (TargetError, KeyError, TypeError):
        blockers.append("SERVER_INFO_UNAVAILABLE")
    try:
        apps = c.rest("/services/apps/local?count=0").get("entry", [])
        result["apps"] = [{"name": a.get("name"), "version": a.get("content", {}).get("version")} for a in apps if isinstance(a, dict)][:500]
        if any(required not in {item["name"] for item in result["apps"]} for required in required_apps):
            blockers.append("REQUIRED_TA_MISSING")
    except TargetError:
        blockers.append("APP_INVENTORY_UNAVAILABLE")
    try:
        st = c.rest("/services/saved/sourcetypes?count=0").get("entry", [])
        result["sourcetypes"] = sorted({a.get("name") for a in st if isinstance(a, dict) and isinstance(a.get("name"), str)})[:1000]
        installed = set(result["sourcetypes"])
        result["sourcetype_capabilities"] = {
            required: ("available_configured" if required in installed else "builtin_auto_kv_pending_native" if BUILTIN_AUTO_KV.fullmatch(required) else "unavailable")
            for required in required_sourcetypes or ()
        }
        if any(state == "unavailable" for state in result["sourcetype_capabilities"].values()):
            blockers.append("REQUIRED_SOURCETYPE_UNAVAILABLE")
    except TargetError:
        blockers.append("SOURCETYPE_INVENTORY_UNAVAILABLE")
    scheduled = None
    accelerated = None
    try:
        saved = c.rest("/services/saved/searches?count=0").get("entry", [])
        if not isinstance(saved, list) or len(saved) > 2000:
            raise TargetError("Scheduled search inventory exceeds bound")
        scheduled = []
        for item in saved:
            if not isinstance(item, dict):
                continue
            content = item.get("content", {})
            if str(content.get("is_scheduled", "0")).lower() not in {"1", "true"} or str(content.get("disabled", "0")).lower() not in {"0", "false"}:
                continue
            scheduled.append(str(item.get("name", "unknown"))[:120])
        result["scheduled_search_risk"] = {"active_count": len(scheduled), "sample_names": scheduled[:30], "reviewed": False}
    except (TargetError, ValueError, TypeError):
        blockers.append("SCHEDULED_SEARCH_INVENTORY_UNAVAILABLE")
    try:
        models = c.rest("/services/datamodel/model?count=0").get("entry", [])
        if not isinstance(models, list) or len(models) > 1000:
            raise TargetError("Data model inventory exceeds bound")
        accelerated = []
        for item in models:
            if not isinstance(item, dict):
                continue
            content = item.get("content", {})
            value = content.get("acceleration.enabled", content.get("acceleration", "0"))
            if str(value).lower() in {"1", "true"}:
                accelerated.append(str(item.get("name", "unknown"))[:120])
        result["cim_acceleration_risk"] = {"active_count": len(accelerated), "sample_names": accelerated[:30], "reviewed": False}
    except (TargetError, ValueError, TypeError):
        blockers.append("DATA_MODEL_INVENTORY_UNAVAILABLE")
    if scheduled is not None and accelerated is not None:
        risk_hash = hashlib.sha256(json.dumps({"scheduled": sorted(scheduled), "accelerated": sorted(accelerated)}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        result["risk_inventory_hash"] = risk_hash
        reviewed = bool(policy.risk_reviewed_by and policy.risk_reviewed_at >= policy.approved_at and policy.risk_inventory_hash == risk_hash)
        result["scheduled_search_risk"]["reviewed"] = reviewed
        result["cim_acceleration_risk"]["reviewed"] = reviewed
        if (scheduled or accelerated) and not reviewed:
            blockers.append("SCHEDULED_SEARCH_OR_CIM_RISK_UNREVIEWED")
    inventory_urls = policy.indexer_urls or (policy.search_url,)
    peer_identities: dict[str, str] = {}
    if policy.indexer_urls:
        for endpoint in policy.indexer_urls:
            try:
                identity = _entry_content(c.rest("/services/server/info", endpoint=endpoint))
                guid = identity.get("guid")
                if not isinstance(guid, str) or not guid or len(guid) > 160:
                    raise TargetError("Peer GUID unavailable")
                peer_identities[endpoint] = guid
            except (TargetError, KeyError, TypeError):
                blockers.append("INDEXER_IDENTITY_UNAVAILABLE")
        result["indexer_identities"] = peer_identities
    for index in policy.approved_indexes:
        rows = {}
        for endpoint in inventory_urls:
            try:
                content = _entry_named(c.rest("/services/data/indexes/" + urllib.parse.quote(index, safe=""), endpoint=endpoint), index)
                retention = int(content["frozenTimePeriodInSecs"])
                max_mib = int(content["maxTotalDataSizeMB"])
                valid = 7200 <= retention <= policy.retention_ceiling_seconds and max_mib > 0 and str(content.get("disabled", "0")).lower() in {"0", "false"} and not content.get("coldToFrozenDir") and not content.get("coldToFrozenScript")
                rows[endpoint] = {"retention_seconds": retention, "max_total_mib": max_mib, "enabled": str(content.get("disabled", "0")).lower() in {"0", "false"}, "archive_enabled": bool(content.get("coldToFrozenDir") or content.get("coldToFrozenScript")), "compatible": valid}
                if not valid:
                    blockers.append("INDEX_POLICY_INCOMPATIBLE:" + index)
            except (TargetError, KeyError, ValueError, TypeError):
                blockers.append("EFFECTIVE_INDEX_POLICY_UNVERIFIED:" + index)
        result["indexes"][index] = rows
    if policy.indexer_urls:
        try:
            cluster = _entry_content(c.rest("/services/cluster/manager/health", endpoint=policy.manager_url))
            healthy = all(str(cluster.get(key)) == "1" for key in ("all_peers_are_up", "replication_factor_met", "search_factor_met", "all_data_is_searchable", "no_fixup_tasks_in_progress"))
            peers = c.rest("/services/cluster/manager/peers?count=0", endpoint=policy.manager_url).get("entry", [])
            peer_count_matches = isinstance(peers, list) and len(peers) == len(policy.indexer_urls)
            manager_guids = set()
            manager_urls = set()
            if isinstance(peers, list):
                for peer in peers:
                    if not isinstance(peer, dict) or not isinstance(peer.get("content"), dict):
                        continue
                    content = peer["content"]
                    for value in (peer.get("name"), content.get("guid"), content.get("peer_guid")):
                        if isinstance(value, str) and value:
                            manager_guids.add(value)
                    for value in (content.get("peer_uri"), content.get("management_uri")):
                        if isinstance(value, str):
                            try:
                                manager_urls.add(_url(value))
                            except TargetError:
                                pass
            peer_identities_match = peer_count_matches and len(peer_identities) == len(policy.indexer_urls) and len(set(peer_identities.values())) == len(peer_identities) and all(endpoint in manager_urls or guid in manager_guids for endpoint, guid in peer_identities.items())
            result["cluster_health"] = {"healthy": healthy, "peer_count_expected": len(policy.indexer_urls), "peer_count_observed": len(peers) if isinstance(peers, list) else None, "peer_count_matches": peer_count_matches, "peer_identities_match": peer_identities_match}
            if not healthy:
                blockers.append("CLUSTER_NOT_HEALTHY")
            if not peer_count_matches:
                blockers.append("CLUSTER_PEER_INVENTORY_MISMATCH")
            if not peer_identities_match:
                blockers.append("CLUSTER_PEER_IDENTITY_UNVERIFIED")
        except TargetError:
            blockers.append("CLUSTER_HEALTH_UNAVAILABLE")
    try:
        hec = _entry_named(c.rest("/servicesNS/nobody/splunk_httpinput/data/inputs/http/" + urllib.parse.quote(policy.hec_input_name, safe="")), policy.hec_input_name)
        scope = hec.get("indexes") or []
        if isinstance(scope, str):
            scope = [s.strip() for s in scope.split(",") if s.strip()]
        exact = set(scope) == set(policy.approved_indexes)
        ack = str(hec.get("useACK", "0")).lower() in {"1", "true"}
        enabled = str(hec.get("disabled", "1")).lower() in {"0", "false"}
        token_identity = isinstance(hec.get("token"), str) and hec["token"] == credentials.hec_token
        result["hec_scope"] = {"indexes": sorted(scope), "ack_enabled": ack, "enabled": enabled, "token_identity_verified": token_identity}
        if not (exact and ack and enabled and token_identity):
            blockers.append("HEC_SCOPE_OR_IDENTITY_UNVERIFIED")
    except (TargetError, ValueError, TypeError):
        blockers.append("HEC_SCOPE_UNAVAILABLE")
    try:
        current = _entry_content(c.rest("/services/authentication/current-context", role="search"))
        roles = current.get("roles") or []
        if isinstance(roles, str):
            roles = [roles]
        username = current.get("username")
        if not isinstance(username, str) or not OWNER.fullmatch(username) or not roles or len(roles) > 8 or any(not NAME.fullmatch(role) for role in roles):
            raise TargetError("Search roles unavailable")
        allowed: set[str] = set()
        forbidden: set[str] = set()
        effective_capabilities: set[str] = set()
        imported_roles: set[str] = set()
        for role in roles:
            item = _entry_named(c.rest("/services/authorization/roles/" + urllib.parse.quote(role, safe="")), role)
            imported = item.get("imported_roles") or []
            if imported:
                # A separate synthetic search role should not inherit unseen scopes.
                forbidden.add("inherited_roles_unverified")
                imported_roles.add("observed")
            indexes = item.get("srchIndexesAllowed") or []
            if isinstance(indexes, str):
                indexes = [indexes]
            allowed.update(indexes)
            caps = item.get("capabilities") or []
            if isinstance(caps, str):
                caps = [caps]
            effective_capabilities.update(caps)
            forbidden.update(c for c in caps if c not in ALLOWED_SEARCH_CAPS)
        scoped = not forbidden and verify_effective_search_identity({
            "username": username, "roles": roles, "allowed_indexes": sorted(allowed),
            "capabilities": sorted(effective_capabilities), "imported_roles": sorted(imported_roles),
        }, approved_index="legionbench_dev")
        result["search_scope"] = {"username": username, "roles": roles, "allowed_indexes": sorted(allowed), "disallowed_capabilities": sorted(forbidden), "scoped": scoped}
        if not scoped:
            blockers.append("SEARCH_CREDENTIAL_NOT_SCOPED")
    except (TargetError, ValueError, TypeError):
        blockers.append("SEARCH_SCOPE_UNAVAILABLE")
    try:
        # This endpoint proves verified TLS reachability, not token scope.
        c._request(policy.hec_url, "/services/collector/health", role="hec")
        result["hec_tls_verified"] = True
    except TargetError:
        result["hec_tls_verified"] = False
        blockers.append("HEC_TLS_UNAVAILABLE")
    result["blockers"] = sorted(set(blockers))
    result["ready"] = not blockers
    if result["ready"] and isinstance(c, NativeSplunk):
        c._preflight_ready = True
        c._verified_apps = frozenset(required_apps)
        c._search_owner = result["search_scope"]["username"]
    return result


def main() -> int:
    """Provision from a protected local stdin pipe; never echo credential values."""
    import argparse
    parser = argparse.ArgumentParser(description="Provision synthetic-only credentials from stdin JSON")
    parser.add_argument("provision", choices=["provision"])
    parser.add_argument("--key-file", required=True, type=Path)
    parser.add_argument("--encrypted-file", required=True, type=Path)
    args = parser.parse_args()
    wire = sys.stdin.buffer.read(65537)
    if len(wire) > 65536:
        raise SystemExit("Credential input exceeds bound")
    try:
        data = json.loads(wire)
        required = {"search_token", "inspection_token", "hec_token", "ca_pem"}
        if not isinstance(data, dict) or not required <= set(data) or set(data) - (required | {"inspection_tokens"}):
            raise ValueError
        result = CredentialStore(args.key_file, args.encrypted_file).provision(CredentialBundle(**data))
    except (ValueError, TypeError, KeyError):
        raise SystemExit("Credential provisioning failed") from None
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
