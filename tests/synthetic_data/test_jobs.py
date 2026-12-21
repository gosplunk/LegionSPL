import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from services.synthetic_data import admin, jobs, worker
from legionlab.factory.engine import Definition
from legionlab.factory.service import Consumer


class FakeBackend:
    def __init__(self, state=None, action=None):
        self.state = state
        self.action = action
        self.batches = []
        self.preflights = 0

    def preflight(self, job, manifest):
        self.preflights += 1
        return {"ready": True}

    def hec_batch(self, envelopes, channel):
        self.batches.append((envelopes, channel))
        if self.action and len(self.batches) == 1:
            jobs.control(self.state, self.action["job_id"], self.action["name"], "test-admin")
        return {"acknowledged": True, "ack_id": str(len(self.batches)), "events": len(envelopes)}

    def qualify(self, job, manifest, should_stop):
        should_stop()
        return {"status": "ADMITTED", "oracle_agreement": True, "mutation_kills": 2}


class DurableJobsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state = Path(self.temp.name)
        Consumer(self.state, {"retention": {"seconds": 172800, "run_ttl_seconds": 7200}}).register(
            Definition(seed=42, complexity="MODERATE", source_count=6))
        self.environment_id = Definition(seed=42, complexity="MODERATE", source_count=6).public_id()

    def tearDown(self):
        self.temp.cleanup()

    def queue(self):
        return jobs.enqueue(self.state, self.environment_id, "test-admin", "primary", "legionbench_dev")

    def test_safe_worker_requires_backend_and_complete_receipt_is_immutable(self):
        queued = self.queue()
        self.assertIsNone(worker.run_once(self.state))
        self.assertEqual("QUEUED", jobs.job_detail(self.state, queued["id"])["state"])
        backend = FakeBackend()
        result = worker.run_once(self.state, backend)
        self.assertEqual("COMPLETE", result["state"])
        self.assertEqual("ADMITTED", result["qualification_status"])
        self.assertEqual(result["events_total"], result["events_acked"])
        self.assertGreater(len(backend.batches), 1)
        self.assertEqual(len(backend.batches) + 2, backend.preflights)
        totals = jobs.aggregate(self.state)
        self.assertEqual(1, totals["qualified_runs"])
        self.assertEqual(result["events_acked"], totals["events_validated"])
        original = json.dumps(result["receipt"], sort_keys=True)
        self.assertEqual(original, json.dumps(jobs.job_detail(self.state, queued["id"])["receipt"], sort_keys=True))
        with self.assertRaisesRegex(jobs.JobError, "Immutable completion receipt conflict"):
            jobs._receipt(self.state, queued["id"], {**result["receipt"], "status": "REJECTED"})
        env = json.loads((self.state / "jobs/manifests" / (queued["id"] + ".json")).read_text())["source_manifest"]
        self.assertEqual(env["environment_hash"], admin.realize(Definition(seed=42, complexity="MODERATE", source_count=6),
            result["anchor"])["environment_hash"])

    def test_pause_resume_and_cancel_between_batches(self):
        queued = self.queue()
        backend = FakeBackend(self.state, {"job_id": queued["id"], "name": "PAUSE"})
        def resume():
            for _ in range(200):
                if jobs.job_detail(self.state, queued["id"])["state"] == "PAUSED":
                    jobs.control(self.state, queued["id"], "RESUME", "test-admin")
                    return
                time.sleep(0.01)
            self.fail("Worker never paused")
        thread = threading.Thread(target=resume)
        thread.start()
        result = worker.run_once(self.state, backend)
        thread.join(timeout=2)
        self.assertEqual("COMPLETE", result["state"])
        cancelled = self.queue()
        backend = FakeBackend(self.state, {"job_id": cancelled["id"], "name": "CANCEL"})
        result = worker.run_once(self.state, backend)
        self.assertEqual("CANCELLED", result["state"])
        self.assertLess(result["events_acked"], result["events_total"])
        self.assertEqual("CANCELLED", result["receipt"]["status"])
        with self.assertRaisesRegex(jobs.JobError, "indexed run cannot be retried"):
            jobs.control(self.state, cancelled["id"], "RETRY", "test-admin")
        pending = self.queue()
        immediate = jobs.control(self.state, pending["id"], "CANCEL", "test-admin")
        self.assertEqual("CANCELLED", immediate["state"])
        self.assertEqual("CANCELLED", immediate["receipt"]["status"])

    def test_recovery_never_replays_uncertain_batch(self):
        queued = self.queue()
        claimed = jobs._claim(self.state, "dead-worker")
        self.assertEqual(queued["id"], claimed["id"])
        jobs._batch(self.state, queued["id"], 0, "a" * 64, 1, 100)
        with jobs._db(self.state) as conn:
            conn.execute("UPDATE jobs SET lease_until=0 WHERE id=?", (queued["id"],))
        recovery = jobs.recover(self.state)
        self.assertEqual([queued["id"]], recovery["needs_reconciliation"])
        self.assertEqual("NEEDS_RECONCILIATION", jobs.job_detail(self.state, queued["id"])["state"])
        with self.assertRaises(jobs.JobError):
            jobs.control(self.state, queued["id"], "RETRY", "test-admin")

    def test_disk_floor_and_single_active_claim(self):
        with self.assertRaisesRegex(jobs.JobError, "DISK_PRESSURE"):
            jobs.resource_gate(self.state, free_override=jobs.MIN_FREE_BYTES - 1)
        first = self.queue()
        second = self.queue()
        self.assertEqual(first["id"], jobs._claim(self.state, "worker-one")["id"])
        self.assertIsNone(jobs._claim(self.state, "worker-two"))
        jobs._heartbeat(self.state, "worker-one", "INGESTING", first["id"])
        jobs._heartbeat(self.state, "worker-two", "IDLE")
        self.assertEqual("worker-one", jobs.worker_status(self.state)["worker_id"])
        self.assertEqual(1, jobs.worker_status(self.state)["active_runs"])
        with jobs._db(self.state) as conn:
            conn.execute("UPDATE jobs SET lease_until=0 WHERE id=?", (first["id"],))
        self.assertEqual([first["id"]], jobs.recover(self.state)["requeued"])
        self.assertEqual(first["id"], jobs._claim(self.state, "worker-two")["id"])
        self.assertEqual("QUEUED", jobs.job_detail(self.state, second["id"])["state"])

    def test_resource_pressure_backs_off_without_claiming_queued_run(self):
        queued = self.queue()
        with patch.object(jobs, "resource_gate", side_effect=jobs.JobError("DISK_PRESSURE")):
            self.assertIsNone(worker.run_once(self.state, FakeBackend()))
        self.assertEqual("QUEUED", jobs.job_detail(self.state, queued["id"])["state"])
        self.assertEqual("BLOCKED_RESOURCE_PRESSURE", jobs.worker_status(self.state)["state"])

    def test_idle_process_cannot_mask_live_worker_heartbeat(self):
        queued = self.queue()
        jobs._claim(self.state, "active-worker")
        jobs._heartbeat(self.state, "active-worker", "INGESTING", queued["id"])
        jobs._heartbeat(self.state, "second-worker", "BLOCKED_NO_SCOPED_TARGET")
        observed = jobs.worker_status(self.state)
        self.assertEqual("active-worker", observed["worker_id"])
        self.assertEqual("INGESTING", observed["state"])

    def test_receipt_crash_window_is_recovered_without_false_admission(self):
        queued = self.queue()
        jobs._update(self.state, queued["id"], state="COMPLETE", stage="COMPLETE",
                     finished_at=time.time(), qualification_status="ADMITTED")
        jobs.recover(self.state)
        result = jobs.job_detail(self.state, queued["id"])
        self.assertEqual("NEEDS_RECONCILIATION", result["state"])
        self.assertEqual("NOT_RUN_OR_RECEIPT_MISSING", result["receipt"]["qualification"]["status"])
        self.assertEqual("QUALIFICATION_RECEIPT_MISSING", result["error_code"])


if __name__ == "__main__":
    unittest.main()
