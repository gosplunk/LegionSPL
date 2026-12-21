"""Reproducible simulation + real process crash/restart acceptance walkthrough.

No remote services, models or credentials required. Every result is explicitly
simulation evidence. It can validate plumbing, never a quality/native gate.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import selectors
import shutil
import subprocess
import sys
from urllib.request import Request, urlopen

from .contracts import Checkpoint, InferenceContract, Scenario, digest
from .controller import Controller
from .intake import oracle_payload
from .store import Ledger, Conflict
from .transports import MockWorker, MockNative


def atomic_json(path, value):
    if shutil.disk_usage(path.parent).free < 512*1024*1024:
        raise OSError("controller disk reserve exhausted")
    temp = path.with_suffix(path.suffix + ".tmp")
    with temp.open("w") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


def simulation_controller(path):
    ledger = Ledger(path)
    c = Controller(ledger, allowed_indexes=("lab_simulation_only",))
    inference = c.register_inference(InferenceContract("simulation-template", "SPL only", "simulation-tokenizer",
                     "simulation", "simulation", {"temperature": 0, "seed": 0}, 4096, "simulation-worker").to_dict())
    sha = digest("simulation-only-not-real-weights")
    base = c.register_checkpoint(Checkpoint("simulation-base", "simulation/base", "simulation-revision", sha, inference.digest,
                        "simulation-tokenizer", "2026-10-24T00:00:00Z", sha).to_dict())
    adapter = c.register_checkpoint(replace(base, checkpoint_id="simulation-step-100", adapter_digest=digest("simulation-adapter"),
                            step=100, dataset_digest=digest("simulation-training-pool"), recipe={"r": 8, "alpha": 16, "dropout": 0,
                            "modules": ["q_proj"]}).to_dict())
    cases = []
    for name in ("correct", "wrong", "false-zero"):
        case = Scenario(case_id="simulation-"+name, prompt="Count failed authentication events: " + name,
                    use_class="development", benchmark_digest=sha, fixture_digest=digest("simulation-fixture"), oracle_digest=sha,
                    qualification_receipt="SIMULATION_ONLY_NO_NATIVE_QUALIFICATION", qualified=True,
                    expires_at="2099-01-01T00:00:00Z", time_anchor="2026-01-01T00:00:00Z", earliest=1767225600, latest=1767312000,
                    indexes=("lab_simulation_only",), sourcetypes=("simulation:auth",), fields=("status", "user"),
                    operations=("stats", "boolean", "zero_result"), environment_family="SIMULATION",
                    environment_template="simulation-template-"+name, source_combination="simulation-source-"+name,
                    entity_graph="simulation-graph-"+name, seed=name, question_fingerprint=digest(name),
                    expected_rows=({"count": 2},), columns=("count",), column_types={"count": "integer"},
                    splunk_version="SIMULATION", ta_versions={"simulation": "1"}, tenant_value="simulation-owned-fixture")
        cases.append(replace(case, oracle_digest=digest(oracle_payload(case))))
    c.admit_cases(cases, manifest_hash=digest("simulation-pool"), issuer="SIMULATION_ONLY", evidence_source="simulation")
    c.create_campaign({"id": "simulation-campaign", "name": "SIMULATION ONLY — native acceptance blocked",
                       "baseline_id": base.checkpoint_id, "benchmark_id": sha})
    responses = {(cp.checkpoint_id, case.case_id): 'index=lab_simulation_only status="failed" | stats count'
                 for cp in (base, adapter) for case in cases}
    responses[(adapter.checkpoint_id, "simulation-wrong")] = 'index=lab_simulation_only status="success" | stats count'
    responses[(adapter.checkpoint_id, "simulation-false-zero")] = 'index=lab_simulation_only user="absent" | table count'
    events = [{"status": "failed", "user": "alice"}, {"status": "failed", "user": "bob"}, {"status": "success", "user": "bob"}]
    def execute(query, case):
        if 'user="absent"' in query:
            return []
        state = "success" if 'status="success"' in query else "failed"
        return [{"count": sum(e["status"] == state for e in events)}]
    c.worker, c.native = MockWorker(responses), MockNative(execute)
    return c, base, adapter, cases


def run_smoke(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    db_path = output / "simulation.sqlite3"
    if db_path.exists():
        raise Conflict("smoke evidence already exists; use a new output directory to preserve receipts")
    c, base, adapter, cases = simulation_controller(db_path)
    for cp in (base, adapter):
        c.create_run({"id": cp.checkpoint_id+"-run", "campaign_id": "simulation-campaign", "checkpoint_id": cp.checkpoint_id,
                      "case_ids": [case.case_id for case in cases]})
    assert c.run_once()
    first_receipt = c.ledger.receipts(base.checkpoint_id+"-run")[0]
    # Short-lived child claims a task and exits without finishing, reproducing a
    # worker crash with a still-future lease. Only this owned process is used.
    claim_code = """import sys,json
from spl_qlora_model_lab.store import Ledger
db=Ledger(sys.argv[1]);db.worker_heartbeat('smoke-crashed-worker')
print(json.dumps(db.claim('smoke-crashed-worker')),flush=True)
"""
    crashed = subprocess.run([sys.executable, "-c", claim_code, str(db_path)], capture_output=True, text=True, check=True, timeout=10)
    task = json.loads(crashed.stdout)
    assert c.ledger.run(task["run_id"])["state"] == "RECOVERY_REQUIRED"
    token = secrets.token_urlsafe(32)  # ephemeral in memory; never written/logged
    pids = []
    def start():
        env = dict(os.environ)
        for key in tuple(env):
            if key.startswith("MODEL_LAB_"):
                env.pop(key)
        env["MODEL_LAB_TOKEN"] = token
        process = subprocess.Popen([sys.executable, "-m", "spl_qlora_model_lab", "--db", str(db_path), "serve", "--port", "0"],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        pids.append(process.pid)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        try:
            if not selector.select(timeout=10):
                process.terminate()
                process.wait(timeout=5)
                raise RuntimeError("API startup did not publish readiness")
            readiness = json.loads(process.stdout.readline())
        finally:
            selector.close()
        return process, readiness["port"]
    def request(port, path):
        req = Request(f"http://127.0.0.1:{port}"+path, headers={"Authorization": "Bearer "+token})
        with urlopen(req, timeout=10) as response:
            return json.load(response)
    def stop(process):
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        assert process.returncode == 0
    process, port = start()
    try:
        assert request(port, "/health")["api_pid"] == process.pid
        recovered = request(port, "/runs/"+task["run_id"])
        assert all(t["state"] != "RUNNING" for t in recovered["run"]["tasks"])
        assert first_receipt in c.ledger.receipts(base.checkpoint_id+"-run")
        stale_case = next(case for case in cases if case.case_id == task["case_id"])
        stale_checkpoint = base if c.ledger.run(task["run_id"])["checkpoint_id"] == base.checkpoint_id else adapter
        stale_receipt = c._receipt(stale_checkpoint, stale_case, "SCREENED_ONLY", source="screen")
        with __import__("contextlib").suppress(Conflict):
            # A stale completion must never cross the replacement lease fence.
            c.ledger.finish(task, stale_receipt)
            raise AssertionError("stale worker committed")
    finally:
        stop(process)
    processed = 0
    while c.run_once():
        processed += 1
        assert processed <= 6
    reports = {cp.checkpoint_id: c.report(cp.checkpoint_id+"-run") for cp in (base, adapter)}
    receipts = c.ledger.receipts(adapter.checkpoint_id+"-run")
    results = {r["case_id"]: r["verdict"] for r in receipts}
    assert results == {"simulation-correct": "NATIVE_PASS", "simulation-wrong": "NATIVE_FAIL", "simulation-false-zero": "NATIVE_FAIL"}
    assert all(r["evidence_source"] == "simulation" for r in receipts)
    assert reports[adapter.checkpoint_id]["counts"]["comparable_native_pairs"] == 0
    before = [r["completion_digest"] for r in c.ledger.runs()]
    process, port = start()
    try:
        after = request(port, "/workspace")
        assert [r["completion_digest"] for r in after["runs"]] == before
        assert all(r["state"] == "COMPLETED" for r in after["runs"])
        assert len(request(port, "/runs/"+adapter.checkpoint_id+"-run")["receipts"]) == 3
    finally:
        stop(process)
    receipt_hashes = {cp.checkpoint_id: [digest(r) for r in c.ledger.receipts(cp.checkpoint_id+"-run")] for cp in (base, adapter)}
    evidence = {"as_of": datetime.now(timezone.utc).isoformat(), "status": "SIMULATION_ACCEPTANCE_PASS",
                "native_acceptance": "BLOCKED", "evidence_source": "simulation", "service_running": False,
                "api_processes_started_and_stopped": pids, "crashed_worker_lease_recovered": True,
                "immutable_receipts_preserved": True, "receipt_hashes": receipt_hashes, "case_results": results,
                "comparable_native_pairs": 0, "recommendation": reports[adapter.checkpoint_id]["recommendation"],
                "reports": reports}
    atomic_json(output / "acceptance.json", evidence)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    evidence = run_smoke(args.output)
    print(json.dumps({key: value for key, value in evidence.items() if key != "reports"}, indent=2))


if __name__ == "__main__":
    main()
