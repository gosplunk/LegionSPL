"""Verify compact model attribution against the real Chat rail and playbook in Chromium."""
import io
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from scripts.tests.test_web_ui_layout import wus

playwright = pytest.importorskip("playwright.sync_api")
ASSETS = Path(__file__).resolve().parents[2] / "assets" / "legion"
MODEL_ROW = '#runtime-journey .runtime-journey-step[data-kind="llm"]'


@pytest.fixture
def chat():
    handler = object.__new__(wus.Handler)
    handler.wfile = io.BytesIO()
    handler._authenticated_user = lambda: {"username": "fixture", "role": "admin", "onboarding_seen": True}
    handler.send_response = handler.send_header = handler.end_headers = lambda *args: None
    handler._html(200, wus._mcp_page_body(), title="Splunk MCP Chat", nav_active="mcp")
    html = handler.wfile.getvalue()

    def route(request):
        url = urlsplit(request.request.url)
        if url.hostname != "legion.test" or request.request.method != "GET":
            request.abort()
        elif url.path == "/mcp":
            request.fulfill(content_type="text/html", body=html)
        elif url.path.startswith("/brand/") and url.path[7:] in wus.LEGION_PUBLIC_ASSETS:
            name = url.path[7:]
            request.fulfill(content_type=wus.LEGION_PUBLIC_ASSETS[name], path=ASSETS / name)
        else:
            request.fulfill(json={"items": [], "values": {}, "models": []})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(args=["--no-sandbox"])
        try:
            page = browser.new_page(viewport={"width": 1600, "height": 1000}, reduced_motion="reduce")
            page.route("**/*", route)
            page.goto("http://legion.test/mcp")
            toggle = page.locator("#runtime-rail-toggle")
            if toggle.get_attribute("aria-expanded") != "true":
                toggle.click()
            page.locator("#runtime-journey-expand").click()
            page.evaluate("notifyRuntimeRailRunStart()")
            yield page
        finally:
            browser.close()


def row(page, node):
    return page.locator(f'#runtime-journey [data-node="{node}"]')


def test_live_operation_attribution_and_reset(chat):
    sequence = 0

    def emit(node, phase, **fields):
        nonlocal sequence
        sequence += 1
        receipt = {"id": f"test:{sequence}", "run_id": "test", "sequence": sequence, "kind": "node",
                   "confirmed": True, "attempt_id": node, "node": node, "phase": phase, **fields}
        chat.evaluate("event => updateRuntimeRailFromStage(event)", {
            "request_id": "run-a", "node": node, "phase": phase, "observation": receipt,
        })

    emit("planner", "enter")
    assert chat.locator(MODEL_ROW).count() == 0
    emit("planner", "enter", kind="operation", operation="rag", operation_id="lookup")
    assert chat.locator(MODEL_ROW).count() == 0
    emit("planner", "enter", kind="operation", operation="llm", operation_id="generate", model="requested-planner")
    assert row(chat, "planner").get_attribute("data-kind") == "llm"
    assert row(chat, "planner").get_attribute("data-state") == "running"
    emit("planner", "complete", kind="operation", operation="llm", operation_id="generate",
         model="requested-planner", serving_model="local-planner", duration_ms=375)
    emit("planner", "complete", duration_ms=520)
    assert "local-planner" in row(chat, "planner").locator(".runtime-journey-model").inner_text()
    assert row(chat, "planner").get_attribute("data-state") == "completed"
    chat.evaluate("notifyRuntimeRailRunStart()")
    assert chat.locator(MODEL_ROW).count() == 0
    assert "local-planner" not in row(chat, "planner").inner_text()
    emit("writer", "enter")
    emit("writer", "failed", kind="operation", operation="llm", operation_id="second", model="writer-fallback")
    emit("writer", "failed")
    assert row(chat, "writer").get_attribute("data-kind") == "llm"
    assert row(chat, "writer").locator(".runtime-journey-step-time").inner_text() == "failed"


def test_final_calls_map_to_separate_review_stages(chat):
    stages = {"planner": ("planner", "planner-local"),
              "security_review": ("security_review", "reviewer-local"),
              "evidence_review": ("security_evidence_review", "reviewer-local")}
    nodes = [node for node, _ in stages.values()] + ["writer"]
    events = [{"id": f"test:{i}", "run_id": "test", "sequence": i, "kind": "node",
               "confirmed": True, "attempt_id": node, "node": node, "phase": "complete", "duration_ms": 500}
              for i, node in enumerate(nodes, 1)]
    calls = [{"id": node, "dispatched": True, "success": True, "model": model, "metrics": {"graph_node": node}}
             for node, model in stages.values()]
    calls.append({"id": "declined", "dispatched": False, "model": "configured-writer", "metrics": {"graph_node": "writer"}})
    payload = {"request_id": "run-b", "execution_journal": {"version": "1.0", "events": events},
               "skipped_nodes": ["peer_review"], "actual_model_calls": calls,
               "playbook_writer": {"writer_path": "deterministic", "writer_source": "plan_compiler"}}
    chat.evaluate("data => applyRuntimeRailJourneyState({completed_nodes: [], skipped_nodes: []}, data)", payload)
    assert {item.get_attribute("data-node") for item in chat.locator(MODEL_ROW).all()} == set(stages)
    for compact, (graph_node, model) in stages.items():
        model_label = row(chat, compact).locator(".runtime-journey-model")
        assert model_label.is_visible() and model in model_label.inner_text()
        assert row(chat, compact).get_attribute("data-state") == "completed"
        tile = chat.locator(f'#legion-playbook-overlay-map .lr-step[data-node-id="{graph_node}"]')
        assert tile.get_attribute("data-kind") == "llm" and model in tile.inner_text()
        computed_color = "element => getComputedStyle(element).color"
        operation_color = tile.locator(".lr-icon").evaluate(computed_color)
        assert model_label.evaluate(computed_color) == operation_color
        assert row(chat, compact).locator(".runtime-journey-label").evaluate(computed_color) == operation_color
        assert row(chat, compact).locator(".runtime-journey-step-time").evaluate(computed_color) != operation_color
    assert row(chat, "writer").get_attribute("data-state") == "completed"
    assert chat.locator('#legion-playbook-overlay-map .lr-step[data-node-id="writer"]').get_attribute("data-kind") == "rule"
    assert row(chat, "peer_review").locator(".runtime-journey-step-time").inner_text() == "skipped"

    chat.locator("#runtime-journey-overlay-close").click()
    chat.evaluate("""payload => {
        LegionMcpResponse.begin();
        LegionMcpResponse.update({...payload, rows_returned: 1,
            result_rows: [{reading: "meter fixture"}]}, false);
    }""", payload)
    assert "meter fixture" in chat.locator("#mcp-results").inner_text()
    chat.get_by_role("button", name="Clear chat").click()
    assert chat.locator("#mcp-empty").is_visible()
    assert chat.locator(MODEL_ROW).count() == 0
    assert not chat.evaluate("LegionPlaybookRuntime.snapshot().run.hasRun")
