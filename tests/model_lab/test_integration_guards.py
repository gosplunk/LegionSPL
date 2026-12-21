"""Independent failure injection at lease, native truth, and transport boundaries.

All fixtures here are synthetic plumbing. No native-quality claim is derived
from these tests and no external service is contacted.
"""
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
import threading
from types import SimpleNamespace
from urllib.error import URLError
from unittest.mock import patch

import pytest

from spl_qlora_model_lab.contracts import ContractError, Receipt, compare_rows
from spl_qlora_model_lab.policy import UnsafeQuery, scoped_query
from spl_qlora_model_lab.store import Conflict, Ledger
from spl_qlora_model_lab.transports import (
    EvaluationFault, FrozenWorker, JsonTransport, NativeSplunk, SplJudge, decode_splunk_rows,
)


SHA = "a" * 64


def receipt(case_id="one", checkpoint_id="base"):
    return Receipt(
        receipt_id="receipt-" + case_id, checkpoint_id=checkpoint_id, case_id=case_id,
        benchmark_digest=SHA, inference_digest=SHA, fixture_digest=SHA,
        scenario_digest=SHA, oracle_digest=SHA, use_class="development",
        verdict="INCONCLUSIVE", evidence_source="controller",
        completed_at="2026-10-24T20:00:00Z", failure_category="RUNNER_FAILURE",
    ).to_dict()


def ledger(tmp_path, clock=lambda: 100.0):
    db = Ledger(tmp_path / "guards.sqlite3", clock=clock, min_free_bytes=0)
    db.create_run("run", "campaign", "base", ["one"])
    return db


def test_concurrent_claims_have_one_winner(tmp_path):
    db = ledger(tmp_path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        tasks = list(pool.map(lambda number: db.claim("worker-" + str(number)), range(8)))
    assert sum(task is not None for task in tasks) == 1
    assert db.run("run")["tasks"][0]["attempt"] == 1


def test_expired_worker_cannot_commit_after_new_lease(tmp_path):
    now = [100.0]
    db = ledger(tmp_path, lambda: now[0])
    stale = db.claim("old", lease_seconds=2)
    now[0] = 103.0
    current = db.claim("new", lease_seconds=2)
    with pytest.raises(Conflict):
        db.finish(stale, receipt())
    db.finish(current, receipt())
    assert db.run("run")["state"] == "COMPLETED"
    assert len(db.receipts("run")) == 1


@pytest.mark.parametrize("action", ["pause", "cancel"])
def test_pause_cancel_fence_outstanding_receipt(tmp_path, action):
    db = ledger(tmp_path)
    old = db.claim("old")
    db.action("run", action)
    with pytest.raises(Conflict):
        db.finish(old, receipt())
    assert db.receipts("run") == []


def test_completion_requires_actual_typed_receipt(tmp_path):
    db = ledger(tmp_path)
    task = db.claim("worker")
    with pytest.raises((ContractError, Conflict, ValueError)):
        db.finish(task, {"case_id": "one", "checkpoint_id": "base"})
    assert db.run("run")["state"] != "COMPLETED"
    assert db.receipts("run") == []


def test_expired_running_state_never_projected_live(tmp_path):
    now = [100.0]
    db = ledger(tmp_path, lambda: now[0])
    db.claim("worker", lease_seconds=1)
    now[0] = 102.0
    assert db.run("run")["state"] == "RECOVERY_REQUIRED"
    assert db.run("run")["tasks"][0]["state"] != "RUNNING"


def test_known_dead_owner_never_reports_running_before_lease_expiry(tmp_path):
    db = ledger(tmp_path)
    db.worker_heartbeat("dead-owner")
    db.claim("dead-owner", lease_seconds=120)
    with db.transaction() as connection:
        connection.execute("UPDATE workers SET pid=? WHERE id=?", (999999999, "dead-owner"))
    assert db.health()["worker_running"] is False
    assert db.run("run")["state"] == "RECOVERY_REQUIRED"
    assert db.run("run")["tasks"][0]["state"] == "RECOVERY_REQUIRED"


def scope_case():
    return SimpleNamespace(indexes=("lab_owned",), sourcetypes=("lab:auth",),
                           tenant_field="lab_run_id", tenant_value="owned-fixture")


@pytest.mark.parametrize("query", [
    "index=lab_owned OR index=customer",
    "index=lab_owned | append [search index=customer]",
    "index=lab_owned | collect index=customer",
    "index=lab_owned | map search=\"search index=customer\"",
    "index=lab_owned | rest /services/data/indexes",
    "index=lab_owned `private_macro`",
    "index=lab_owned earliest=-30d",
    "index=lab_owned; search index=customer",
    'index=lab_owned | eval secret=lookup("production_lookup",json_object("user",user),json_array("secret"))',
    'index=lab_owned | where isnotnull(lookup("production_lookup",json_object("user",user),json_array("secret")))',
])
def test_unqualified_or_escaping_scope_is_rejected(query):
    with pytest.raises((UnsafeQuery, ValueError)):
        scoped_query(query, scope_case(), {"lab_owned"})


def test_boolean_candidate_stays_inside_outer_tenant_and_source_guards():
    query = scoped_query('index=lab_owned user="x" OR user="y" | stats count',
                         scope_case(), {"lab_owned"})
    assert query.startswith('search ((index="lab_owned") AND lab_run_id="owned-fixture" AND (sourcetype="lab:auth")) AND (')
    assert query.endswith('| stats count')


@pytest.mark.parametrize("metadata", [
    {"tenant_value": "*"}, {"tenant_value": "owned*"},
    {"sourcetypes": ("lab:*",)},
])
def test_fixture_metadata_cannot_weaken_exact_scope_with_wildcards(metadata):
    case = scope_case()
    for key, value in metadata.items():
        setattr(case, key, value)
    with pytest.raises((UnsafeQuery, ValueError)):
        scoped_query("index=lab_owned | stats count", case, {"lab_owned"})


def native_case():
    return SimpleNamespace(ensure_live=lambda: None, splunk_version="test-version",
                           earliest=1, latest=2, columns=("n",), column_types={"n": "integer"})


class ScriptedSplunk:
    def __init__(self, *, count=1, rows=None, status_extra=None, result_extra=None, fail=None):
        self.calls = []
        self.count = count
        self.rows = [{"n": "1"}] if rows is None else rows
        self.status_extra = status_extra or {}
        self.result_extra = result_extra or {}
        self.fail = fail

    def request(self, method, path, payload=None, **kwargs):
        self.calls.append((method, path, payload))
        if path.endswith('/control'):
            return {}
        if path.startswith('/services/server/info'):
            return {"entry": [{"content": {"version": "test-version"}}]}
        if method == "POST" and path == "/services/search/jobs":
            return {"sid": "owned-job-1"}
        if self.fail:
            raise self.fail
        if '/results?' in path:
            return {"fields": [{"name": "n"}], "results": self.rows, **self.result_extra}
        return {"entry": [{"content": {"dispatchState": "DONE", "isDone": "1",
                                        "resultCount": str(self.count), **self.status_extra}}]}


@pytest.mark.parametrize("kwargs", [
    {"count": 2, "rows": [{"n": "1"}]},
    {"result_extra": {"preview": True}},
    {"result_extra": {"messages": [{"type": "WARN", "text": "partial results"}]}},
    {"status_extra": {"isFinalized": "1"}},
    {"status_extra": {"messages": [{"type": "ERROR", "text": "search failed"}]}},
])
def test_partial_native_results_never_become_authoritative(kwargs):
    transport = ScriptedSplunk(**kwargs)
    native = NativeSplunk(transport)
    with pytest.raises(EvaluationFault):
        native.execute("search index=lab_owned", native_case())
    controls = [call for call in transport.calls if call[1].endswith('/control')]
    assert len(controls) == 1
    assert controls[0][1] == '/services/search/jobs/owned-job-1/control'


def test_native_transport_outage_is_infrastructure_and_cancels_only_owned_job():
    transport = ScriptedSplunk(fail=EvaluationFault("TRANSPORT_UNAVAILABLE", retryable=True))
    with pytest.raises(EvaluationFault) as caught:
        NativeSplunk(transport).execute("search index=lab_owned", native_case())
    assert caught.value.category == "SPLUNK_UNAVAILABLE"
    assert caught.value.retryable is True
    assert [call[1] for call in transport.calls if call[1].endswith('/control')] == [
        '/services/search/jobs/owned-job-1/control']


def test_fixture_expiry_during_native_execution_preserves_cause():
    transport = ScriptedSplunk()
    case = native_case()
    checks = [0]
    def live():
        checks[0] += 1
        if checks[0] >= 2:
            raise ContractError("FIXTURE_EXPIRED")
    case.ensure_live = live
    with pytest.raises(ContractError, match="FIXTURE_EXPIRED"):
        NativeSplunk(transport).execute("search index=lab_owned", case)
    assert transport.calls[-1][1].endswith('/owned-job-1/control')


def test_native_clock_timeout_is_infrastructure_and_owned_job_is_cancelled():
    ticks = [0.0]
    transport = ScriptedSplunk(status_extra={"dispatchState": "RUNNING", "isDone": "0"})
    native = NativeSplunk(transport, max_seconds=1, clock=lambda: ticks[0],
                          sleep=lambda seconds: ticks.__setitem__(0, ticks[0] + seconds))
    with pytest.raises(EvaluationFault) as caught:
        native.execute("search index=lab_owned", native_case())
    assert caught.value.category == "TIMEOUT"
    assert transport.calls[-1][1].endswith('/owned-job-1/control')


@pytest.mark.parametrize("endpoint", [
    "http://192.0.2.173:11434", "https://user:secret@example.org",
    "https://example.org?token=secret", "https://example.org#fragment",
])
def test_untrusted_transport_endpoint_forms_fail_closed(endpoint):
    with pytest.raises(ValueError):
        JsonTransport(endpoint, "test-protected-token")


def test_tls_context_requires_ca_and_hostname_verification():
    with patch('spl_qlora_model_lab.transports.build_opener') as build:
        JsonTransport("https://example.org", "test-protected-token")
    context = next(handler._context for handler in build.call_args.args if hasattr(handler, '_context'))
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_transport_errors_do_not_echo_sensitive_upstream_messages():
    transport = JsonTransport("https://example.org", "test-protected-token")
    with patch.object(transport.opener, 'open', side_effect=URLError("secret in upstream error")):
        with pytest.raises(EvaluationFault) as caught:
            transport.request("GET", "/identity")
    assert str(caught.value) == "TRANSPORT_UNAVAILABLE"
    assert "secret" not in str(caught.value)


def test_http_redirect_cannot_forward_protected_authorization():
    observed = []
    class Redirector(BaseHTTPRequestHandler):
        def do_GET(self):
            observed.append(self.path)
            self.send_response(302)
            self.send_header("Location", "/credential-capture")
            self.send_header("Content-Length", "0")
            self.end_headers()
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        transport = JsonTransport("http://127.0.0.1:" + str(server.server_port),
                                  "test-protected-token", allow_loopback_http=True)
        with pytest.raises(EvaluationFault) as caught:
            transport.request("GET", "/identity")
        assert caught.value.category == "HTTP_302"
        assert observed == ["/identity"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


def test_transport_rejects_oversize_and_malformed_response():
    transport = JsonTransport("https://example.org", "test-protected-token", max_bytes=8)
    for raw in (b'{"oversized":true}', b'not json'):
        with patch.object(transport.opener, 'open', return_value=BytesIO(raw)):
            with pytest.raises(EvaluationFault):
                transport.request("GET", "/identity")


@pytest.mark.parametrize("raw", [b'[]', b'null', b'{"x":NaN}', b'{"x":1,"x":2}'])
def test_transport_ambiguous_or_nonobject_json_never_reaches_evaluator(raw):
    transport = JsonTransport("https://example.org", "test-protected-token")
    with patch.object(transport.opener, 'open', return_value=BytesIO(raw)):
        with pytest.raises(EvaluationFault) as caught:
            transport.request("GET", "/identity")
    assert caught.value.category == "TRANSPORT_PROTOCOL_INVALID"


def test_native_late_completion_does_not_override_wall_timeout():
    ticks = [0.0]
    class LateResult(ScriptedSplunk):
        def request(self, method, path, payload=None, **kwargs):
            result = super().request(method, path, payload, **kwargs)
            if '/results?' in path:
                ticks[0] = 2.0
            return result
    transport = LateResult()
    native = NativeSplunk(transport, max_seconds=1, clock=lambda: ticks[0], sleep=lambda seconds: None)
    with pytest.raises(EvaluationFault) as caught:
        native.execute("search index=lab_owned", native_case())
    assert caught.value.category == "TIMEOUT"
    assert transport.calls[-1][1].endswith('/owned-job-1/control')


def test_fast_judge_cannot_grant_native_success():
    from spl_qlora_model_lab.intake import JUDGE_SCHEMA_SHA256
    class Fast:
        def request(self, method, path, payload=None):
            if path == "/version":
                return {"schema_sha256": JUDGE_SCHEMA_SHA256, "judge_version": "fixture"}
            return ({"service": "SPLJudge", "native_authority": False} if path == "/health"
                    else {"verdict": "PASS_PROVEN", "requires_native": True,
                          "certification_status": "NOT_CERTIFIED"})
    result = SplJudge(Fast()).screen({}, "search index=lab_owned")
    assert result["verdict"] == "PASS"
    assert result["native_authority"] is False


def test_fast_judge_schema_identity_drift_blocks_before_screening():
    calls = []
    class ChangedJudge:
        def request(self, method, path, payload=None):
            calls.append(path)
            return ({"service": "SPLJudge", "native_authority": False} if path == "/health"
                    else {"schema_sha256": "b" * 64, "judge_version": "changed"})
    with pytest.raises(EvaluationFault) as caught:
        SplJudge(ChangedJudge()).screen({}, "search index=lab_owned")
    assert caught.value.category == "SCORER_CONFLICT"
    assert "/judge" not in calls


def test_worker_mismatched_identity_blocks_before_inference():
    calls = []
    class WorkerTransport:
        def request(self, method, path, payload=None):
            calls.append(path)
            return {"worker_identity": "impostor", "inference_digest": SHA}
    inference = SimpleNamespace(worker_identity="trusted-worker", digest=SHA)
    with pytest.raises(EvaluationFault) as caught:
        FrozenWorker(WorkerTransport()).infer(SimpleNamespace(), inference, SimpleNamespace())
    assert caught.value.category == "PROVENANCE_INVALID"
    assert calls == ["/identity"]


@pytest.mark.parametrize("checkpoints", [None, [], {"base": "not-a-receipt"}])
def test_malformed_worker_identity_is_runner_evidence_not_process_crash(checkpoints):
    class WorkerTransport:
        def request(self, method, path, payload=None):
            return {"worker_identity": "trusted-worker", "inference_digest": SHA,
                    "checkpoints": checkpoints}
    checkpoint = SimpleNamespace(checkpoint_id="base", digest=SHA)
    inference = SimpleNamespace(worker_identity="trusted-worker", digest=SHA)
    with pytest.raises(EvaluationFault) as caught:
        FrozenWorker(WorkerTransport()).infer(checkpoint, inference, SimpleNamespace())
    assert caught.value.category in {"RUNNER_FAILURE", "PROVENANCE_INVALID"}


@pytest.mark.parametrize("kwargs", [
    {"status_extra": {"messages": [None]}},
    {"result_extra": {"messages": ["not-a-message-object"]}},
])
def test_malformed_native_messages_never_crash_runner(kwargs):
    transport = ScriptedSplunk(**kwargs)
    with pytest.raises(EvaluationFault) as caught:
        NativeSplunk(transport).execute("search index=lab_owned", native_case())
    assert caught.value.category in {"SPLUNK_UNAVAILABLE", "RESOURCE"}
    assert transport.calls[-1][1].endswith('/owned-job-1/control')


@pytest.mark.parametrize("tolerance", [0, 0.5])
def test_large_integer_float_difference_never_rounds_to_false_native_pass(tolerance):
    result = compare_rows([{"n": 9007199254740992.0}], [{"n": 9007199254740993}],
                          columns=["n"], column_types={"n": "number"}, numeric_tolerance=tolerance)
    assert result.matched is False


def test_native_numeric_integer_serialization_preserves_all_bits():
    case = SimpleNamespace(columns=("n",), column_types={"n": "number"})
    rows = decode_splunk_rows({"fields": [{"name": "n"}], "results": [{"n": "9007199254740993"}]}, case)
    assert rows[0]["n"] == 9007199254740993
