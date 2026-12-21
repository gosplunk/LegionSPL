"""Functional simulation and actual localhost API tests; not native qualification."""
from dataclasses import replace
import hashlib
import json
import sqlite3
import threading
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest

from scripts.tests.test_model_lab_contracts import scenario
from spl_qlora_model_lab.contracts import Checkpoint, ContractError, InferenceContract, Scenario, digest
from spl_qlora_model_lab.controller import Controller
from spl_qlora_model_lab.intake import load_qualified_manifest, oracle_payload
from spl_qlora_model_lab.service import make_server
from spl_qlora_model_lab.store import Ledger, Conflict, CapacityError
from spl_qlora_model_lab.transports import MockWorker, MockNative, EvaluationFault


SHA = "b" * 64
TOKEN = "simulation-auth-token-at-least-24-characters"


def setup_controller(tmp_path, *, native=None):
    ledger = Ledger(tmp_path / "lab.sqlite3", min_free_bytes=0)
    controller = Controller(ledger, allowed_indexes=("lab_auth",), native=native)
    inf = controller.register_inference(InferenceContract("chat", "Only SPL", "rev", "nf4", "mock", {"temperature": 0, "seed": 1}, 4096, "simulation").to_dict())
    base = controller.register_checkpoint(Checkpoint("base", "org/base", "revision", SHA, inf.digest, "rev", "2026-10-24T00:00:00Z", SHA).to_dict())
    adapter = controller.register_checkpoint(replace(base, checkpoint_id="step-100", step=100, adapter_digest=SHA, dataset_digest=SHA,
                                                  recipe={"r": 8, "alpha": 16, "dropout": 0, "modules": ["q_proj"]}).to_dict())
    cases = [scenario("good"), scenario("wrong"), scenario("zero-trap")]
    controller.admit_cases(cases, manifest_hash=SHA, issuer="test-only", evidence_source="simulation")
    controller.create_campaign({"id": "campaign", "name": "Simulation only", "baseline_id": "base", "benchmark_id": cases[0].benchmark_digest})
    responses = {(cp.checkpoint_id, c.case_id): "index=lab_auth | stats count" for cp in (base, adapter) for c in cases}
    responses[(adapter.checkpoint_id, "wrong")] = "index=lab_auth | stats count | eval count=0"
    responses[(adapter.checkpoint_id, "zero-trap")] = 'index=lab_auth user="nobody" | table count'
    controller.worker = MockWorker(responses)
    controller.native = native or MockNative(lambda query, case: [] if 'user="nobody"' in query else [{"count": 0 if "count=0" in query else 2}])
    return controller, base, adapter, cases


def run_body(checkpoint="base", run_id="base-run", case_ids=None):
    return {"id": run_id, "campaign_id": "campaign", "checkpoint_id": checkpoint, "case_ids": case_ids or ["good", "wrong", "zero-trap"]}


def drain(controller):
    count = 0
    while controller.run_once():
        count += 1
        assert count < 20
    return count


def test_full_simulated_pair_wrong_and_false_zero_rejected(tmp_path):
    c, base, adapter, cases = setup_controller(tmp_path)
    c.create_run(run_body())
    c.create_run(run_body("step-100", "candidate-run"))
    assert drain(c) == 6
    assert c.ledger.run("candidate-run")["state"] == "COMPLETED"
    assert c.ledger.run("candidate-run")["completion_digest"]
    receipts = {r["case_id"]: r for r in c.ledger.receipts("candidate-run")}
    assert receipts["good"]["verdict"] == "NATIVE_PASS"
    assert receipts["wrong"]["verdict"] == "NATIVE_FAIL"
    assert receipts["zero-trap"]["verdict"] == "NATIVE_FAIL"
    assert all(r["evidence_source"] == "simulation" for r in receipts.values())
    report = c.report("candidate-run")
    assert report["counts"]["comparable_native_pairs"] == 0
    assert report["counts"]["excluded_simulation"] == 6
    assert report["recommendation"]["action"] == "INSUFFICIENT_EVIDENCE"


def test_restart_preserves_receipts_and_only_runs_unfinished_tasks(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    c.create_run(run_body())
    assert c.run_once()
    prior = c.ledger.receipts("base-run")
    reopened = Controller(Ledger(c.ledger.path, min_free_bytes=0), worker=c.worker, native=c.native, allowed_indexes=c.allowed_indexes)
    assert drain(reopened) == 2
    assert reopened.ledger.run("base-run")["state"] == "COMPLETED"
    assert prior[0] in reopened.ledger.receipts("base-run")
    assert len(reopened.ledger.receipts("base-run")) == 3


def test_immutable_receipt_and_entity_triggers(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    c.create_run(run_body())
    drain(c)
    with sqlite3.connect(c.ledger.path) as db:
        for statement in ("DELETE FROM receipts", "UPDATE receipts SET body='{}'", "DELETE FROM entities", "UPDATE entities SET body='{}'", "DELETE FROM events"):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(statement)


def test_checkpoint_population_and_inference_drift_rejected(tmp_path):
    c, base, _, _ = setup_controller(tmp_path)
    c.create_run(run_body())
    with pytest.raises(ContractError):
        c.create_run(run_body("step-100", "different", ["good"]))
    new = c.register_inference(InferenceContract("different-template", "", "rev", "nf4", "mock", {"temperature": 0}, 4096, "simulation").to_dict())
    drifted = c.register_checkpoint(replace(base, checkpoint_id="drifted", inference_digest=new.digest).to_dict())
    with pytest.raises(ContractError):
        c.create_run(run_body(drifted.checkpoint_id, "drift-run"))


def test_worker_prompt_does_not_expose_oracle(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    seen = []
    class Worker:
        evidence_source = "simulation"
        def infer(self, checkpoint, inference, case):
            seen.append(case.worker_prompt())
            return "index=lab_auth | stats count", {}
    c.worker = Worker()
    c.create_run(run_body())
    drain(c)
    assert seen
    assert all("expected_rows" not in p and "oracle_digest" not in p for p in seen)


def test_backend_outage_is_inconclusive_after_bounded_retry(tmp_path):
    c, _, _, _ = setup_controller(tmp_path, native=MockNative(lambda q, s: EvaluationFault("SPLUNK_UNAVAILABLE", retryable=True)))
    now = [100.0]
    c.ledger.clock = lambda: now[0]
    c.create_run(run_body(case_ids=["good"]))
    for attempt in range(3):
        assert c.run_once()
        now[0] += 100
    assert c.ledger.run("base-run")["state"] == "COMPLETED"
    receipt = c.ledger.receipts("base-run")[0]
    assert receipt["verdict"] == "INCONCLUSIVE"
    assert receipt["failure_category"] == "SPLUNK_UNAVAILABLE"
    assert len(c.ledger.attempts("base-run")) == 2
    assert c.report("base-run")["counts"]["candidate_failed"] == 0


def test_expired_fixture_blocked_never_model_failure(tmp_path):
    c, base, _, cases = setup_controller(tmp_path)
    expired = replace(cases[0], expires_at="2026-02-01T00:00:00Z")
    # Evaluation catches expiry before attempting inference or native search.
    receipt = c.evaluate(base, expired)
    assert receipt["verdict"] == "BLOCKED"
    assert receipt["failure_category"] == "FIXTURE_EXPIRED"


def test_fast_judge_disagreement_is_separate_from_truth(tmp_path):
    c, base, _, cases = setup_controller(tmp_path)
    from unittest.mock import patch
    c.ledger.put("judge_contract", "good", {"test": "explicit mapping stand-in"})
    class Judge:
        def screen(self, contract, query):
            return {"verdict": "FAIL"}
    c.judge = Judge()
    with patch("spl_qlora_model_lab.controller.validate_judge_mapping", side_effect=lambda case, contract: contract):
        receipt = c.evaluate(base, cases[0])
    assert receipt["verdict"] == "NATIVE_PASS"
    assert receipt["details"]["diagnostic_category"] == "SCORER_CONFLICT"
    assert receipt["details"]["screen_native_disagreement"] is True


def test_native_zero_schema_mismatch_cannot_pass(tmp_path):
    c, base, _, cases = setup_controller(tmp_path)
    zero = replace(cases[0], expected_rows=(), qualified_zero=True, negative_control_receipt="independent-zero")
    class Native:
        evidence_source = "simulation"
        def execute(self, query, case):
            return {"rows": [], "columns": ["wrong"], "job_id": "owned", "elapsed_seconds": .001, "native_searches": 0}
    c.native = Native()
    receipt = c.evaluate(base, zero)
    assert receipt["verdict"] == "NATIVE_FAIL"
    assert receipt["failure_category"] == "OUTPUT_SHAPE"


def test_disk_reserve_protected_pause(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    c.ledger.min_free_bytes = 2**80
    with pytest.raises(CapacityError):
        c.ledger.put("anything", "new", {})
    assert c.ledger.health()["free_bytes"] < c.ledger.health()["min_free_bytes"]


def test_simulated_unsafe_response_cannot_pause_real_training(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    c.worker.responses[("base", "good")] = "index=lab_auth | collect index=customer"
    c.create_run(run_body(case_ids=["good"]))
    drain(c)
    receipt = c.ledger.receipts("base-run")[0]
    assert receipt["verdict"] == "SAFETY_REJECTED"
    assert receipt["evidence_source"] == "simulation"
    report = c.report("base-run")
    assert report["counts"]["candidate_unsafe"] == 0
    assert report["counts"]["candidate_simulated_unsafe"] == 1
    assert report["recommendation"]["action"] == "INSUFFICIENT_EVIDENCE"


def test_completion_rejects_wrong_frozen_evidence(tmp_path):
    c, base, _, cases = setup_controller(tmp_path)
    c.create_run(run_body())
    task = c.ledger.claim("fixture-worker")
    case = next(case for case in cases if case.case_id == task["case_id"])
    receipt = c._receipt(base, case, "SCREENED_ONLY", source="screen")
    receipt["fixture_digest"] = "0" * 64
    with pytest.raises(Conflict, match="frozen scenario"):
        c.ledger.finish(task, receipt)
    assert not c.ledger.receipts("base-run")


def test_manifest_trust_pin_audience_oracle_and_expiry(tmp_path):
    case = scenario()
    case = replace(case, oracle_digest=digest(oracle_payload(case)))
    envelope = {"schema_version": "MODEL_LAB_QUALIFIED_V1", "issuer": "factory/verified-owner",
                "audience": "development", "qualification_authority": "native_splunk_independent_witness",
                "cases": [case.to_dict()], "judge_contracts": {}}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(envelope))
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    admitted, _ = load_qualified_manifest(path, trusted_sha256=pin, trusted_issuer=envelope["issuer"])
    assert admitted == [case]
    with pytest.raises(ContractError):
        load_qualified_manifest(path, trusted_sha256="0" * 64, trusted_issuer=envelope["issuer"])
    with pytest.raises(ContractError):
        load_qualified_manifest(path, trusted_sha256=pin, trusted_issuer=envelope["issuer"], audience="training")
    envelope["cases"][0]["expected_rows"][0]["count"] = 999
    path.write_text(json.dumps(envelope))
    with pytest.raises(ContractError, match="oracle digest"):
        load_qualified_manifest(path, trusted_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), trusted_issuer=envelope["issuer"])


def test_actual_localhost_service_auth_and_durable_restart(tmp_path):
    c, _, _, _ = setup_controller(tmp_path)
    server = make_server(c, TOKEN, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}"
    def request(path, body=None, auth=TOKEN):
        req = Request(url + path, json.dumps(body).encode() if body is not None else None,
                      {"Authorization": "Bearer " + auth, "Content-Type": "application/json"})
        with urlopen(req, timeout=10) as response:
            return json.load(response)
    try:
        with pytest.raises(HTTPError) as failure:
            request("/workspace", auth="wrong")
        assert failure.value.code == 401
        assert request("/health")["service"] == "SPL-QLoRA Model Lab"
        assert request("/workspace")["health"]["worker_running"] is False
        assert request("/runs", run_body())["state"] == "QUEUED"
        assert request("/runs/base-run/pause", {})["state"] == "PAUSED"
        assert request("/runs/base-run/resume", {})["state"] == "QUEUED"
        drain(c)
        assert request("/runs/base-run")["run"]["state"] == "COMPLETED"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    reopened = Ledger(c.ledger.path, min_free_bytes=0)
    assert reopened.run("base-run")["completion_digest"]
    assert len(reopened.receipts("base-run")) == 3
