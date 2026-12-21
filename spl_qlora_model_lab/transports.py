"""Verified, bounded transports. No insecure TLS fallback or implicit endpoints."""
from __future__ import annotations

import json
from decimal import Decimal, InvalidOperation
import re
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse, quote
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler

from .contracts import ContractError


class EvaluationFault(RuntimeError):
    def __init__(self, category, *, retryable=False):
        super().__init__(category)
        self.category = category
        self.retryable = retryable


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class JsonTransport:
    def __init__(self, endpoint, token, *, ca_file=None, timeout=15, max_bytes=2*1024*1024, allow_loopback_http=False):
        parsed = urlparse(endpoint)
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("endpoint must not contain credentials/query/fragment")
        if parsed.scheme != "https" and not (allow_loopback_http and parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1")):
            raise ValueError("verified HTTPS required; HTTP is allowed only for explicit local tunnel")
        if not token or "\n" in token or "\r" in token:
            raise ValueError("protected transport credential required")
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))

    def request(self, method, path, payload=None, *, form=False):
        data = None
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json"}
        if payload is not None:
            data = (urlencode(payload) if form else json.dumps(payload, allow_nan=False)).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        req = Request(self.endpoint + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                raw = response.read(self.max_bytes + 1)
            if len(raw) > self.max_bytes:
                raise EvaluationFault("RESOURCE")
            def unique_object(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate JSON key")
                    result[key] = value
                return result
            def reject_constant(value):
                raise ValueError("nonfinite JSON constant")
            result = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
            if not isinstance(result, dict):
                raise ValueError("JSON response must be an object")
            return result
        except HTTPError as exc:
            # Response bodies and request objects can contain credentials/data.
            raise EvaluationFault("HTTP_" + str(exc.code), retryable=exc.code in (408, 429, 502, 503, 504)) from None
        except (TimeoutError, URLError, OSError):
            raise EvaluationFault("TRANSPORT_UNAVAILABLE", retryable=True) from None
        except (ValueError, UnicodeError):
            raise EvaluationFault("TRANSPORT_PROTOCOL_INVALID") from None


class FrozenWorker:
    evidence_source = "native"

    def __init__(self, transport):
        self.transport = transport

    def infer(self, checkpoint, inference, case):
        try:
            identity = self.transport.request("GET", "/identity")
            if identity.get("worker_identity") != inference.worker_identity or identity.get("inference_digest") != inference.digest:
                raise EvaluationFault("PROVENANCE_INVALID")
            ready = identity.get("checkpoints", {}).get(checkpoint.checkpoint_id)
            if not ready or ready.get("checkpoint_digest") != checkpoint.digest or ready.get("ready") is not True:
                raise EvaluationFault("PROVENANCE_INVALID")
            payload = {"checkpoint_id": checkpoint.checkpoint_id, "checkpoint_digest": checkpoint.digest,
                       "inference_digest": inference.digest, "input": case.worker_prompt()}
            result = self.transport.request("POST", "/infer", payload)
            if any(result.get(k) != payload[k] for k in ("checkpoint_id", "checkpoint_digest", "inference_digest")):
                raise EvaluationFault("PROVENANCE_INVALID")
            if result.get("case_id") != case.case_id or not isinstance(result.get("response"), str):
                raise EvaluationFault("RUNNER_FAILURE")
            return result["response"], result.get("costs", {})
        except EvaluationFault as exc:
            if exc.category.startswith("HTTP_") or exc.category.startswith("TRANSPORT_"):
                raise EvaluationFault("RUNNER_FAILURE", retryable=exc.retryable) from None
            raise
        except (AttributeError, KeyError, TypeError, ValueError):
            raise EvaluationFault("RUNNER_FAILURE") from None


class SplJudge:
    """Transport must be an authenticated verified local tunnel to .246:8796."""
    def __init__(self, transport):
        self.transport = transport

    def screen(self, contract, query):
        from .intake import JUDGE_SCHEMA_SHA256
        health = self.transport.request("GET", "/health")
        if health.get("service") != "SPLJudge" or health.get("native_authority") is not False:
            raise EvaluationFault("SCORER_CONFLICT")
        version = self.transport.request("GET", "/version")
        if version.get("schema_sha256") != JUDGE_SCHEMA_SHA256:
            raise EvaluationFault("SCORER_CONFLICT")
        result = self.transport.request("POST", "/judge", {"scenario": contract, "candidate_spl": query})
        # Keep raw screen separate: even PASS_PROVEN has no native authority.
        verdict = result.get("verdict") or result.get("status")
        screen = "PASS" if verdict in ("PASS", "PASS_PROVEN") else "FAIL" if verdict in ("FAIL", "FAIL_PROVEN") else "UNKNOWN"
        return {"verdict": screen, "raw_verdict": verdict, "schema_digest": JUDGE_SCHEMA_SHA256,
                "native_authority": False}


def decode_splunk_rows(response, case):
    """Decode the REST string representation using the qualified column contract.

    This asserts transport conformance, not Splunk's internal runtime types.
    Schema fields distinguish a null cell omitted by REST from a missing column.
    """
    fields = response.get("fields", [])
    names = [f.get("name") for f in fields if isinstance(f, dict)]
    rows = response.get("results")
    if not isinstance(rows, list) or len(names) != len(set(names)):
        raise EvaluationFault("SPLUNK_UNAVAILABLE", retryable=True)
    if set(names) != set(case.columns):
        return rows  # comparator diagnoses the native output shape
    result = []
    for row in rows:
        if not isinstance(row, dict):
            raise EvaluationFault("SPLUNK_UNAVAILABLE")
        converted = dict(row)
        for name, kind in case.column_types.items():
            value = row.get(name)
            if value is None:
                converted[name] = None
            elif kind in ("number", "integer") and isinstance(value, str):
                try:
                    if kind == "integer" and re.fullmatch(r"-?(?:0|[1-9][0-9]*)", value):
                        converted[name] = int(value)
                    elif kind == "number" and re.fullmatch(r"-?(?:0|[1-9][0-9]*)", value):
                        converted[name] = int(value)
                    elif kind == "number" and re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", value):
                        decoded = float(value)
                        if Decimal(str(decoded)) != Decimal(value):
                            # This controller cannot faithfully represent the
                            # native value; it is not a model semantic failure.
                            raise EvaluationFault("SCORER_CONFLICT")
                        converted[name] = decoded
                except (ValueError, OverflowError):
                    pass  # comparator records type failure
            elif kind == "boolean" and value in ("true", "false"):
                converted[name] = value == "true"
        result.append(converted)
    return result


class NativeSplunk:
    evidence_source = "native"

    def __init__(self, transport, *, max_rows=1000, max_seconds=20, job_started=None, clock=time.monotonic, sleep=time.sleep):
        if max_rows < 1 or max_rows > 10000 or max_seconds < 1 or max_seconds > 60:
            raise ValueError("native resource bounds outside allowed controller limits")
        self.transport, self.max_rows, self.max_seconds = transport, max_rows, max_seconds
        self.job_started = job_started or (lambda sid: None)
        self.clock, self.sleep = clock, sleep

    def execute(self, query, case):
        case.ensure_live()
        sid = None
        started = self.clock()
        try:
            # Verify platform identity/version before spending a native search.
            info = self.transport.request("GET", "/services/server/info?output_mode=json")
            version = info["entry"][0]["content"]["version"]
            if version != case.splunk_version:
                raise EvaluationFault("PROVENANCE_INVALID")
            created = self.transport.request("POST", "/services/search/jobs", {
                "search": query, "earliest_time": str(case.earliest), "latest_time": str(case.latest),
                "exec_mode": "normal", "output_mode": "json", "auto_cancel": "30",
                "max_time": str(self.max_seconds), "status_buckets": "0", "max_count": str(self.max_rows+1),
            }, form=True)
            sid = created.get("sid")
            if not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", sid):
                raise EvaluationFault("SPLUNK_UNAVAILABLE")
            self.job_started(sid)
            path = "/services/search/jobs/" + quote(sid, safe="")
            while self.clock() - started < self.max_seconds:
                case.ensure_live()
                status = self.transport.request("GET", path + "?output_mode=json")
                content = status["entry"][0]["content"]
                state = content.get("dispatchState")
                if state in ("FAILED", "INTERNAL_CANCEL"):
                    # Splunk errors aren't classified as model syntax without
                    # independently supported parser evidence.
                    raise EvaluationFault("SPLUNK_UNAVAILABLE", retryable=True)
                messages = content.get("messages", [])
                if (state == "FINALIZING" or str(content.get("isFinalized", "0")).lower() in ("1", "true") or
                    any(m.get("type", "").upper() in ("ERROR", "FATAL", "WARN", "WARNING") for m in messages)):
                    raise EvaluationFault("RESOURCE")
                if state == "DONE" and str(content.get("isDone", "0")).lower() in ("1", "true"):
                    result_count = int(content.get("resultCount", self.max_rows + 1))
                    if result_count < 0 or result_count > self.max_rows:
                        raise EvaluationFault("RESOURCE")
                    response = self.transport.request("GET", path + "/results?" + urlencode({"output_mode": "json", "count": self.max_rows+1}))
                    if self.clock() - started >= self.max_seconds:
                        raise EvaluationFault("TIMEOUT", retryable=True)
                    if (str(response.get("preview", "false")).lower() in ("1", "true") or
                        len(response.get("results", [])) != result_count or
                        any(m.get("type", "").upper() in ("WARN", "WARNING", "ERROR", "FATAL") for m in response.get("messages", []))):
                        raise EvaluationFault("RESOURCE")
                    case.ensure_live()
                    return {"rows": decode_splunk_rows(response, case), "job_id": sid,
                            "columns": [f["name"] for f in response.get("fields", [])],
                            "elapsed_seconds": self.clock()-started, "native_searches": 1,
                            "transport_types": "qualified_rest_serialization"}
                self.sleep(.1)
            raise EvaluationFault("TIMEOUT", retryable=True)
        except EvaluationFault as exc:
            if exc.category.startswith("HTTP_") or exc.category.startswith("TRANSPORT_"):
                raise EvaluationFault("SPLUNK_UNAVAILABLE", retryable=exc.retryable) from None
            raise
        except ContractError:
            raise  # preserve fixture expiry/clock identity for the controller
        except (KeyError, IndexError, TypeError, ValueError, AttributeError, OverflowError):
            raise EvaluationFault("SPLUNK_UNAVAILABLE", retryable=True) from None
        finally:
            # Only a SID returned by our POST can be cancelled. Never list or
            # cancel another principal's jobs. Completion receipts retain ID/hash.
            if sid:
                try:
                    self.transport.request("POST", "/services/search/jobs/" + quote(sid, safe="") + "/control", {"action": "cancel", "output_mode": "json"}, form=True)
                except EvaluationFault:
                    pass  # auto_cancel bounds jobs if cancellation transport fails


class MockWorker:
    evidence_source = "simulation"
    def __init__(self, responses):
        self.responses = responses
    def infer(self, checkpoint, inference, case):
        value = self.responses[(checkpoint.checkpoint_id, case.case_id)]
        if isinstance(value, Exception):
            raise value
        return value, {"inference_seconds": 0.001}


class MockNative:
    evidence_source = "simulation"
    def __init__(self, rows):
        self.rows = rows
    def execute(self, query, case):
        value = self.rows(query, case)
        if isinstance(value, Exception):
            raise value
        return {"rows": value, "columns": list(case.columns), "job_id": "simulation-owned-job", "elapsed_seconds": .001, "native_searches": 0}
