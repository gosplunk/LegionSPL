"""Browser acceptance of actual Admin routes with isolated simulated evidence.

No deployment, real inference, real SPL searches or production configuration.
Run: PYTHONPATH=.:scripts .venv/bin/python -m unittest scripts.tests.test_model_lab_browser -v
"""
from contextlib import ExitStack
import json
import os
import tempfile
from pathlib import Path
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from scripts.tests.test_model_lab_ui import controller, ControllerFixture, wus

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipUnless(sync_playwright, "Playwright is not installed")
class ModelLabBrowserTests(unittest.TestCase):
    def test_real_controller_queue_lifecycle_and_simulated_evidence(self):
        from dataclasses import replace
        from scripts.tests.test_model_lab_contracts import scenario, H
        from spl_qlora_model_lab.contracts import Checkpoint, InferenceContract
        from spl_qlora_model_lab.controller import Controller
        from spl_qlora_model_lab.service import make_server
        from spl_qlora_model_lab.store import Ledger
        from spl_qlora_model_lab.transports import MockNative, MockWorker

        class QuietHandler(wus.Handler):
            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            ledger_path = Path(directory) / "browser.sqlite3"
            ledger = Ledger(ledger_path)
            cases = [scenario(f"browser-case-{number}") for number in range(21)]
            case = cases[0]
            controller = Controller(ledger, allowed_indexes=case.indexes,
                worker=MockWorker({(checkpoint, item.case_id): "index=lab_auth | stats count"
                    for checkpoint in ("base-browser", "adapter-browser") for item in cases}),
                native=MockNative(lambda query, scenario: [{"count": 2}]))
            inference = controller.register_inference(InferenceContract("fixture-chat", "Write SPL.", "fixture-tokenizer", "fixture-quant", "fixture-engine", {"temperature": 0}, 2048, "simulated-browser-worker").to_dict())
            base = Checkpoint("base-browser", "fixture/repo", "fixture-revision", H,
                inference.digest, "fixture-tokenizer", "2026-10-24T00:00:00Z", H)
            adapter = replace(base, checkpoint_id="adapter-browser", step=100,
                adapter_digest=H, dataset_digest=H, recipe={"r": 8, "alpha": 16})
            controller.register_checkpoint(base.to_dict())
            controller.register_checkpoint(adapter.to_dict())
            controller.admit_cases(cases, manifest_hash=H, issuer="simulation-browser-fixture", evidence_source="simulation")
            token = "browser-fixture-service-credential-24"
            backend = make_server(controller, token, port=0)
            app = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
            threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (backend, app)]
            for thread in threads:
                thread.start()
            try:
                stack.enter_context(mock.patch.dict(os.environ, {"MODEL_LAB_URL": f"http://127.0.0.1:{backend.server_port}", "MODEL_LAB_TOKEN": token}))
                stack.enter_context(mock.patch.object(wus, "_first_run_setup_required", return_value=False))
                stack.enter_context(mock.patch.object(wus, "_auth_enabled", return_value=True))
                stack.enter_context(mock.patch.object(wus, "_session_timeout_seconds", return_value=3600))
                stack.enter_context(mock.patch.object(wus, "_admin_onboarding_modal", return_value=""))
                stack.enter_context(mock.patch.object(wus, "_runtime_rail_script", return_value=""))
                stack.enter_context(mock.patch.dict(wus.SESSIONS, {}, clear=True))
                session = wus._create_session("real-controller-browser-fixture", "admin")
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
                    context = browser.new_context(viewport={"width": 1440, "height": 1050})
                    url = f"http://127.0.0.1:{app.server_port}"
                    context.add_cookies([{"name": wus.SESSION_COOKIE_NAME, "value": session, "url": url}])
                    page = context.new_page()
                    errors = []
                    page.on("pageerror", lambda exc: errors.append(str(exc)))
                    page.goto(url + "/model-lab")
                    page.wait_for_function("document.getElementById('ml-checkpoint-count').textContent === '2'")
                    page.get_by_text("Create a campaign", exact=True).click()
                    campaign = page.locator("#ml-create-campaign")
                    campaign.locator('[name="id"]').fill("real-browser-campaign")
                    campaign.locator('[name="name"]').fill("Simulation browser acceptance")
                    campaign.locator('[name="baseline_id"]').select_option("base-browser")
                    campaign.locator('[name="benchmark_id"]').fill(H)
                    campaign.get_by_role("button", name="Create campaign", exact=True).click()
                    page.wait_for_function("document.getElementById('ml-campaign-count').textContent === '1'")
                    page.get_by_text("Queue a checkpoint evaluation", exact=True).click()
                    form = page.locator("#ml-create-run")
                    def queue(run_id, checkpoint):
                        form.locator('[name="id"]').fill(run_id)
                        form.locator('[name="campaign_id"]').select_option("real-browser-campaign")
                        form.locator('[name="checkpoint_id"]').select_option(checkpoint)
                        form.locator('[name="case_ids"]').fill("\n".join(item.case_id for item in cases))
                        form.get_by_role("button", name="Queue evaluation", exact=True).click()
                        page.locator("#ml-runs button").filter(has_text=run_id).wait_for()
                        page.locator("#ml-runs button").filter(has_text=run_id).click()
                        page.wait_for_function("document.querySelector('#ml-detail h2')?.textContent === " + json.dumps("Run " + run_id))
                    queue("base-browser-run", "base-browser")
                    page.get_by_role("button", name="Pause run", exact=True).click()
                    page.wait_for_function("document.querySelector('#ml-detail .ml-state')?.textContent === 'PAUSED'")
                    self.assertEqual(ledger.run("base-browser-run")["state"], "PAUSED")
                    page.get_by_role("button", name="Resume run", exact=True).click()
                    page.wait_for_function("document.querySelector('#ml-detail .ml-state')?.textContent === 'QUEUED'")
                    while controller.run_once():
                        pass
                    self.assertEqual(ledger.run("base-browser-run")["state"], "COMPLETED")
                    queue("adapter-browser-run", "adapter-browser")
                    while controller.run_once():
                        pass
                    page.locator("#ml-refresh").click()
                    page.wait_for_function("document.querySelector('#ml-detail .ml-state')?.textContent === 'COMPLETED'")
                    self.assertIn("SIMULATION_ONLY", page.locator("#ml-detail").inner_text())
                    self.assertIn("INSUFFICIENT_EVIDENCE", page.locator("#ml-detail").inner_text())
                    self.assertEqual(controller.report("adapter-browser-run")["counts"]["comparable_native_pairs"], 0)
                    self.assertEqual(controller.report("adapter-browser-run")["counts"]["excluded_simulation"], 42)
                    self.assertIn("Showing 20 of 21", page.locator("#ml-receipt-count").inner_text())
                    page.locator("#ml-next-receipts").click()
                    page.wait_for_function("document.getElementById('ml-receipt-count').textContent.startsWith('Showing 21 of 21')")
                    self.assertEqual(page.locator("#ml-receipt-list .ml-receipt").count(), 21)
                    self.assertFalse(page.locator("#ml-next-receipts").is_visible())
                    page.locator("#ml-receipt-list .ml-receipt summary").first.click()
                    receipt = json.loads(page.locator("#ml-receipt-list .ml-receipt pre").first.inner_text())
                    self.assertEqual(receipt["details"]["actual_row_count"], 1)
                    self.assertEqual(len(receipt["details"]["actual_rows_digest"]), 64)
                    self.assertFalse(receipt["details"]["actual_rows_truncated"])
                    # New Ledger instance proves the browser's completed run and
                    # immutable receipt survive controller object replacement.
                    restored = Ledger(ledger_path)
                    self.assertEqual(restored.run("adapter-browser-run")["state"], "COMPLETED")
                    self.assertEqual(len(restored.receipts("adapter-browser-run")), 21)
                    self.assertEqual(errors, [])
                    screenshot = os.environ.get("MODEL_LAB_BROWSER_SCREENSHOT")
                    if screenshot:
                        import shutil
                        target = Path(screenshot)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        if shutil.disk_usage(target.parent).free < 512 * 1024 * 1024:
                            raise OSError("Insufficient disk reserve for browser evidence")
                        page.screenshot(path=str(target), full_page=True)
                    browser.close()
            finally:
                for server in (app, backend):
                    server.shutdown()
                    server.server_close()
                for thread in threads:
                    thread.join()

    def test_authenticated_admin_render_and_receipt_xss_boundary(self):
        # This subclass suppresses access logs only; session, role and routing
        # implementations are the real Legion handler methods.
        class QuietHandler(wus.Handler):
            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with controller(), ExitStack() as stack:
                stack.enter_context(mock.patch.object(wus, "_first_run_setup_required", return_value=False))
                stack.enter_context(mock.patch.object(wus, "_auth_enabled", return_value=True))
                stack.enter_context(mock.patch.object(wus, "_session_timeout_seconds", return_value=3600))
                stack.enter_context(mock.patch.object(wus, "_admin_onboarding_modal", return_value=""))
                # Keep unrelated investigation telemetry out of this isolated
                # render. The Aurora shell and role-filtered nav remain real.
                stack.enter_context(mock.patch.object(wus, "_runtime_rail_script", return_value=""))
                stack.enter_context(mock.patch.dict(wus.SESSIONS, {}, clear=True))
                admin_token = wus._create_session("model-lab-browser-fixture", "admin")
                analyst_token = wus._create_session("model-lab-analyst-fixture", "analyst")
                ControllerFixture.result = {
                    "health": {"status": "healthy", "evidence_class": "SIMULATION_ONLY"},
                    "campaigns": [{"id": "browser-campaign", "name": "UI fixture · simulated", "baseline_id": "base-fixture", "benchmark_id": "simulated"}],
                    "checkpoints": [{"id": "base-fixture", "base_revision": "fixture-revision", "step": 0}, {"id": "adapter-fixture", "base_revision": "fixture-revision", "step": 100}],
                    "runs": [{"id": "browser-run", "campaign_id": "browser-campaign", "checkpoint_id": "adapter-fixture", "state": "BLOCKED"}],
                }
                evil = '<img src=x onerror="window.receiptXss=true">'
                ControllerFixture.response_by_path["/runs/browser-run"] = {
                    "run": {"id": "browser-run", "state": "BLOCKED", "use_class": "development"},
                    "report": {"counts": {"comparable_native_pairs": 0, "candidate_inconclusive": 1}, "recommendation": {"action": "INSUFFICIENT_EVIDENCE", "reasons": ["Simulated browser fixture; no native evaluation."]}, "coverage": {"stats": {"status": "UNTESTED", "native_pass": 0, "native_fail": 0}}},
                    "receipts": [{"case_id": "simulated-fixture", "evidence_class": "SIMULATION_ONLY", "query": evil}],
                    "receipt_page": {"total": 2, "page": 0, "page_size": 1, "has_more": True, "sealed": False},
                }
                ControllerFixture.response_by_path["/runs/browser-run/receipts/1"] = {"receipts": [{"case_id": "simulated-second-fixture", "verdict": "INCONCLUSIVE", "evidence_source": "simulation"}], "total": 2, "page": 1, "page_size": 1, "has_more": False, "sealed": False}
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
                    context = browser.new_context(viewport={"width": 1440, "height": 1050})
                    base = f"http://127.0.0.1:{server.server_port}"
                    anonymous = context.request.get(base + "/api/model-lab/workspace")
                    self.assertEqual(anonymous.status, 401)
                    context.add_cookies([{"name": wus.SESSION_COOKIE_NAME, "value": analyst_token, "url": base}])
                    self.assertEqual(context.request.get(base + "/api/model-lab/workspace").status, 403)
                    self.assertEqual(context.request.get(base + "/model-lab").status, 403)
                    context.clear_cookies()
                    context.add_cookies([{"name": wus.SESSION_COOKIE_NAME, "value": admin_token, "url": base}])
                    page = context.new_page()
                    errors = []
                    page.on("pageerror", lambda exc: errors.append(str(exc)))
                    response = page.goto(base + "/model-lab")
                    self.assertEqual(response.status, 200)
                    page.wait_for_function("document.getElementById('ml-health').textContent === 'healthy'")
                    self.assertEqual(page.locator("#ml-campaign-count").inner_text(), "1")
                    self.assertEqual(page.locator("#ml-active-count").inner_text(), "0")
                    page.locator("#ml-runs button").click()
                    page.wait_for_selector("#ml-detail .ml-decision")
                    self.assertIn("INSUFFICIENT_EVIDENCE", page.locator("#ml-detail").inner_text())
                    page.locator("#ml-detail .ml-receipt summary").click()
                    self.assertEqual(json.loads(page.locator("#ml-detail .ml-receipt pre").inner_text())["query"], evil)
                    self.assertFalse(page.evaluate("Boolean(window.receiptXss)"))
                    self.assertEqual(page.locator("#ml-detail img").count(), 0)
                    self.assertIn("Showing 1 of 2 completion receipts", page.locator("#ml-receipt-count").inner_text())
                    page.locator("#ml-next-receipts").click()
                    page.wait_for_function("document.getElementById('ml-receipt-count').textContent.startsWith('Showing 2 of 2')")
                    self.assertEqual(page.locator("#ml-receipt-list .ml-receipt").count(), 2)
                    self.assertFalse(page.locator("#ml-next-receipts").is_visible())
                    # Automatic refresh retains previously requested pages.
                    page.locator("#ml-refresh").click()
                    page.wait_for_function("!document.getElementById('ml-refresh').disabled")
                    self.assertIn("Showing 2 of 2", page.locator("#ml-receipt-count").inner_text())
                    ControllerFixture.response_by_path["/runs/browser-run"]["report"] = {"gates": {"protected": True}, "slices": {"private-pattern": {"answer": "private-answer"}}}
                    page.locator("#ml-refresh").click()
                    page.wait_for_function("document.querySelector('#ml-detail').textContent.includes('SEALED')")
                    self.assertEqual(page.locator("#ml-receipt-list").count(), 0)
                    self.assertEqual(page.locator("#ml-next-receipts").count(), 0)
                    self.assertNotIn("private-answer", page.locator("#ml-detail").inner_text())
                    self.assertEqual(errors, [])
                    # Verify unavailable transport does not produce a fake
                    # empty successful dashboard or stale RUNNING claim.
                    ControllerFixture.reply_code = 503
                    ControllerFixture.result = {"error": "fixture_outage", "detail": "Simulated backend outage"}
                    page.locator("#ml-refresh").click()
                    page.wait_for_function("document.getElementById('ml-health').textContent === 'UNAVAILABLE'")
                    self.assertIn("Simulated backend outage", page.locator("#ml-error").inner_text())
                    self.assertIn("liveness is unknown", page.locator("#ml-updated").inner_text())
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
