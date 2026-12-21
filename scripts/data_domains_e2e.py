#!/usr/bin/env python3
"""Playwright regression flow for the deployed Data Domains explorer."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = PROJECT_ROOT / "artifacts" / "data_domains_ui" / "e2e-report.json"
REVIEW_DIR = PROJECT_ROOT / "output" / "playwright" / "data-domains-category-column-20260818"

COLUMN_TOOLTIPS = {
    "field": "The field name extracted from events in this sourcetype.",
    "category": "Deterministic field classification such as identity, network, event, source, asset, process, or unclassified.",
    "samples": "Representative values observed for this field in the bounded sample.",
    "coverage": "Percentage of sampled events in this sourcetype that contain this field.",
    "signal": "How useful this field appears to be for hunting and grounded SPL based on deterministic profile evidence.",
    "description": "Known or deterministic explanation of what this field represents.",
}


def _reachable(base_url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/login", timeout=3) as response:
            return response.status < 500
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def _login(page, base_url: str, username: str, password: str) -> None:
    page.goto(f"{base_url.rstrip('/')}/login", wait_until="domcontentloaded")
    page.locator('input[name="username"]').fill(username)
    page.locator('input[name="password"]').fill(password)
    page.locator('button[type="submit"]').click()
    page.wait_for_load_state("networkidle")


def _assert_no_overflow(page, label: str) -> None:
    if page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth"):
        raise AssertionError(f"Data Domains has horizontal overflow at {label}")


def _assert_workspace_uses_viewport(page, label: str) -> None:
    workspace = page.locator(".envd-workspace").bounding_box()
    viewport = page.viewport_size
    if not workspace or not viewport:
        raise AssertionError(f"Data Domains workspace is unavailable at {label}")
    if workspace["height"] < viewport["height"] * 0.6:
        raise AssertionError(f"Data Domains workspace is too short at {label}")
    if workspace["y"] + workspace["height"] < viewport["height"] - 24:
        raise AssertionError(f"Data Domains leaves a large vertical void at {label}")
    surface_heights = [
        page.locator(selector).bounding_box()["height"]
        for selector in (".envd-explorer", ".envd-detail")
    ]
    if max(surface_heights) - min(surface_heights) > 1:
        raise AssertionError(f"Data Domains working surfaces are not vertically aligned at {label}")


def _assert_field_columns_and_tooltips(page, label: str) -> None:
    headers = page.locator(".envd-column-head")
    if headers.count() != len(COLUMN_TOOLTIPS):
        raise AssertionError(f"Data Domains field headers are incomplete at {label}")
    actual_order = [headers.nth(index).get_attribute("data-column") for index in range(headers.count())]
    if actual_order != list(COLUMN_TOOLTIPS):
        raise AssertionError(f"Data Domains field columns are out of order at {label}: {actual_order}")

    first_row = page.locator(".envd-field-row").first
    field_box = first_row.locator(".envd-field-identity").bounding_box()
    category_box = first_row.locator(".envd-field-category-cell").bounding_box()
    samples_box = first_row.locator(".envd-samples").bounding_box()
    if not field_box or not category_box or not samples_box or not (field_box["x"] < category_box["x"] < samples_box["x"]):
        raise AssertionError(f"Category is not a dedicated aligned column at {label}")
    category_x = [
        row.locator(".envd-field-category-cell").bounding_box()["x"]
        for row in page.locator(".envd-field-row").all()[:8]
    ]
    if category_x and max(category_x) - min(category_x) > 1:
        raise AssertionError(f"Category chips do not align vertically at {label}")

    for column, expected_copy in COLUMN_TOOLTIPS.items():
        header = page.locator(f'.envd-column-head[data-column="{column}"]')
        tooltip = page.locator(f"#envd-tip-{column}")
        if (tooltip.text_content() or "").strip() != expected_copy:
            raise AssertionError(f"{column} tooltip copy is incorrect at {label}")
        header.hover()
        tooltip.wait_for(state="visible")
        page.mouse.move(2, 2)
        header.focus()
        tooltip.wait_for(state="visible")
    page.mouse.move(2, 2)
    page.locator("#envd-field-search").focus()
    page.wait_for_timeout(160)


def _select_domain(page, index_name: str, sourcetype_name: str) -> None:
    search = page.locator("#envd-domain-search")
    search.fill(sourcetype_name)
    row = page.locator(
        f'.envd-st-row[data-index="{index_name}"][data-sourcetype="{sourcetype_name}"]'
    )
    if row.count() != 1:
        raise AssertionError(f"Data Domains is missing {index_name} / {sourcetype_name}")
    row.click()
    search.fill("")


def _show_all_fields(page) -> None:
    view_all = page.locator("#envd-view-fields")
    if view_all.count():
        view_all.click()


def _field_row(page, field_name: str):
    return page.locator(f'.envd-field-row[data-field="{field_name}"]')


def _select_field(page, field_name: str) -> None:
    inspector = page.locator("#envd-field-inspector")
    if (
        inspector.get_attribute("data-presentation") == "drawer"
        and "is-open" in (inspector.get_attribute("class") or "")
        and inspector.get_attribute("data-selected-field") != field_name
    ):
        inspector.locator('[data-action="close-inspector"]').click()
    row = _field_row(page, field_name)
    if row.count() != 1:
        raise AssertionError(f"Current field table is missing {field_name}")
    row.locator(".envd-field-name").click()
    if inspector.get_attribute("data-selected-field") != field_name:
        raise AssertionError(f"Field Insight did not update to {field_name}")
    if not row.get_attribute("class") or "is-selected" not in (row.get_attribute("class") or ""):
        raise AssertionError(f"Selected-row state did not move to {field_name}")


def main() -> int:
    base_url = os.environ.get("AGTSMITH_UI_URL", "http://127.0.0.1:8787").rstrip("/")
    username = os.environ.get("AGTSMITH_UI_USER", "").strip()
    password = os.environ.get("AGTSMITH_UI_PASS", "")
    if not _reachable(base_url):
        print(f"SKIP data-domains-e2e: sidecar unreachable at {base_url}")
        return 0
    if not username or not password:
        print("SKIP data-domains-e2e: AGTSMITH_UI_USER and AGTSMITH_UI_PASS required")
        return 0
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Install Playwright before running data-domains-e2e", file=sys.stderr)
        return 1

    report: dict[str, object] = {"route": "/environment", "steps": []}
    console_errors: list[str] = []
    field_insight_requests: list[str] = []
    exercise_local_model = os.environ.get("AGTSMITH_FIELD_INSIGHT_E2E", "").strip().lower() in {"1", "true", "yes"}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1920, "height": 1080})
        page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
        page.on(
            "request",
            lambda request: field_insight_requests.append(request.url)
            if "/api/environment/field-insight" in request.url
            else None,
        )
        _login(page, base_url, username, password)
        page.goto(f"{base_url}/environment", wait_until="networkidle")
        page.locator(".envd-page").wait_for(state="visible")
        _assert_no_overflow(page, "1920x1080")
        _assert_workspace_uses_viewport(page, "1920x1080")
        _assert_field_columns_and_tooltips(page, "1920x1080")
        REVIEW_DIR.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=REVIEW_DIR / "category-column-1920x1080.png")
        page.locator('.envd-column-head[data-column="category"]').hover()
        page.wait_for_timeout(160)
        page.screenshot(path=REVIEW_DIR / "category-tooltip-1920x1080.png")
        page.mouse.move(2, 2)

        if page.locator("#runtime-rail").count() != 1:
            raise AssertionError("Existing Runtime rail is missing from Data Domains")
        if page.locator(".envd-summary-item").count() != 6:
            raise AssertionError("Compact Data Domains summary strip is incomplete")
        if page.locator(".envd-index-group").count() == 0 or page.locator(".envd-field-row").count() == 0:
            raise AssertionError("Real index or field inventory did not render")
        if not page.locator("#envd-field-inspector").get_attribute("data-selected-field"):
            raise AssertionError("Desktop Data Domains did not select its deterministic highest-signal field")
        if field_insight_requests:
            raise AssertionError("Default deterministic field selection called the model")
        report["steps"].append({"default_explorer": True, "deterministic_default_field": True, "field_table_columns": list(COLUMN_TOOLTIPS), "header_tooltips_hover_focus": True})

        initial_group = page.locator(".envd-index-group.expanded").first
        initial_index = initial_group.get_attribute("data-index") or ""
        toggle = initial_group.locator('[data-action="toggle-index"]')
        toggle.click()
        toggle = page.locator(f'.envd-index-group[data-index="{initial_index}"] [data-action="toggle-index"]')
        if toggle.get_attribute("aria-expanded") != "false":
            raise AssertionError("Index did not collapse")
        toggle.click()
        toggle = page.locator(f'.envd-index-group[data-index="{initial_index}"] [data-action="toggle-index"]')
        if toggle.get_attribute("aria-expanded") != "true":
            raise AssertionError("Index did not expand")
        report["steps"].append({"index_expand_collapse": True})

        initial_fields = page.locator(".envd-field-row").count()
        _show_all_fields(page)
        if page.locator(".envd-field-row").count() < initial_fields:
            raise AssertionError("View all fields reduced the visible inventory")
        first_field = page.locator(".envd-field-name").first.inner_text()
        page.locator("#envd-field-search").fill(first_field)
        if page.locator(".envd-field-row").count() < 1:
            raise AssertionError("Field search removed the matching field")
        page.locator("#envd-field-search").fill("")
        report["steps"].append({"field_search": True, "view_all_fields": True})

        _select_domain(page, "enphase", "enphase:envoy:meter")
        _show_all_fields(page)
        field_list = page.locator(".envd-field-list")
        table_height_before = field_list.evaluate("element => element.scrollHeight")
        host_row = _field_row(page, "host")
        host_height_before = host_row.bounding_box()["height"]
        _select_field(page, "host")
        host_height_after = host_row.bounding_box()["height"]
        if host_height_before != host_height_after:
            raise AssertionError("Selecting host changed the compact field-row height")
        if field_list.evaluate("element => element.scrollHeight") != table_height_before:
            raise AssertionError("Selecting host changed the field-table layout height")
        inspector = page.locator("#envd-field-inspector")
        deterministic = inspector.locator(".envd-deterministic-insight")
        if "Host or device identity" not in deterministic.inner_text():
            raise AssertionError("Host deterministic description is missing from Field Insight")
        if inspector.locator('[data-action="explain-field"]').count() != 1:
            raise AssertionError("Field Insight is missing the explicit Explain with AI action")
        if page.locator(".envd-field-row .envd-field-insight").count():
            raise AssertionError("Field Insight still renders inside a field row")
        if page.locator(".envd-field-more, .envd-field-row.is-expanded, [data-action=toggle-field]").count():
            raise AssertionError("Rejected inline accordion markup remains in Data Domains")
        if field_insight_requests:
            raise AssertionError("Field selection called the model before Explain with AI")
        if host_row.get_attribute("data-category") != "Asset" or "cat-asset" not in (host_row.get_attribute("class") or ""):
            raise AssertionError("Asset category styling is missing from host")
        for selector in (".is-description", ".is-values", ".envd-insight-metrics", ".is-why", ".is-evidence", ".envd-ai-guidance"):
            if inspector.locator(selector).count() != 1:
                raise AssertionError(f"Sectioned Field Insight is missing {selector}")
        page.screenshot(path=REVIEW_DIR / "selected-field-inspector-1920x1080.png")

        _select_field(page, "source")
        if _field_row(page, "host").get_attribute("class") and "is-selected" in (_field_row(page, "host").get_attribute("class") or ""):
            raise AssertionError("Selected state remained on host after switching fields")
        if field_list.evaluate("element => element.scrollHeight") != table_height_before:
            raise AssertionError("Switching fields changed the field-table layout height")
        source_row = _field_row(page, "source")
        if source_row.get_attribute("data-category") != "Source" or "cat-source" not in (source_row.get_attribute("class") or ""):
            raise AssertionError("Source category styling is missing from source")
        page.screenshot(path=REVIEW_DIR / "selected-source-1920x1080.png")

        _select_field(page, "activePower")
        if inspector.locator(".envd-inspector-description").inner_text().strip() != "Unknown / unclassified field":
            raise AssertionError("Unknown field fallback is not useful in Field Insight")
        if inspector.locator(".envd-top-value").count() < 1:
            raise AssertionError("Unknown field representative values are missing from Field Insight")
        active_power_row = _field_row(page, "activePower")
        if active_power_row.get_attribute("data-category") != "Unclassified" or "cat-unclassified" not in (active_power_row.get_attribute("class") or ""):
            raise AssertionError("Unknown fields are missing their truthful unclassified styling")
        page.screenshot(path=REVIEW_DIR / "unknown-activePower-1920x1080.png")
        if field_insight_requests:
            raise AssertionError("Unknown field selection called the model")

        _select_field(page, "host")
        report["steps"].append(
            {
                "field_inspector": True,
                "row_height_stable": True,
                "table_height_stable": True,
                "field_switching": ["host", "source", "activePower"],
                "unknown_field_fallback": True,
            }
        )

        if exercise_local_model:
            inspector.locator('[data-action="explain-field"]').click()
            ai_result = inspector.locator(".envd-ai-result")
            ai_result.wait_for(state="visible", timeout=120000)
            if len(field_insight_requests) != 1:
                raise AssertionError("Explain with AI did not issue exactly one request")
            if page.locator(".envd-detail .envd-ai-result").count():
                raise AssertionError("AI guidance rendered outside the dedicated inspector")
            if inspector.locator(".envd-deterministic-insight").count() != 1:
                raise AssertionError("AI guidance replaced deterministic Field Insight")
            for pivot in inspector.locator(".envd-ai-pivot").all():
                pivot_name = pivot.get_attribute("data-field") or ""
                if _field_row(page, pivot_name).count() != 1:
                    raise AssertionError(f"AI suggested nonexistent pivot field {pivot_name}")
            ai_result.scroll_into_view_if_needed()
            page.screenshot(path=REVIEW_DIR / "ai-guidance-host-1920x1080.png")
            insight_pattern = "**/api/environment/field-insight"
            page.route(
                insight_pattern,
                lambda route: route.fulfill(
                    status=503,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "error": "field_insight_unavailable",
                            "detail": "AI guidance could not be generated. Deterministic field details remain available.",
                        }
                    ),
                ),
            )
            _select_field(page, "activePower")
            inspector.locator('[data-action="explain-field"]').click()
            inspector.locator(".envd-ai-status.error").wait_for(state="visible")
            if inspector.locator(".envd-deterministic-insight").count() != 1:
                raise AssertionError("AI failure removed deterministic Field Insight")
            page.unroute(insight_pattern)
            console_errors[:] = [
                message
                for message in console_errors
                if "503 (Service Unavailable)" not in message
            ]
            report["steps"].append(
                {
                    "field_insight_local_model": True,
                    "ai_guidance_in_inspector": True,
                    "ai_failure_preserves_deterministic": True,
                    "suggested_pivots_validated": True,
                }
            )

        sample_chip = page.locator(".envd-sample-chip").first
        if sample_chip.count() == 0 or not sample_chip.get_attribute("title"):
            raise AssertionError("Representative field values are not visible inline")
        page.locator("#envd-tab-samples").click()
        if page.locator(".envd-sample-card").count() == 0:
            raise AssertionError("Sample Events did not render bounded profile evidence")
        page.locator("#envd-tab-fields").click()
        report["steps"].append({"inline_samples": True, "sample_events": True})

        domain_search = page.locator("#envd-domain-search")
        domain_search.fill("XmlWinEventLog")
        matching_rows = page.locator('.envd-st-row[data-sourcetype*="XmlWinEventLog"]')
        if matching_rows.count() == 0:
            raise AssertionError("Sourcetype search did not preserve its parent index context")
        matching_rows.first.click()
        if "XmlWinEventLog" not in page.locator(".envd-breadcrumbs").inner_text():
            raise AssertionError("Selecting a searched sourcetype did not update details")
        domain_search.fill("")
        _show_all_fields(page)
        if page.locator(".envd-field-row").count() < 100:
            raise AssertionError("Large Windows field inventory did not remain usable")
        large_list_height = page.locator(".envd-field-list").evaluate("element => element.scrollHeight")
        _select_field(page, "EventCode")
        _select_field(page, "Image")
        if page.locator(".envd-field-list").evaluate("element => element.scrollHeight") != large_list_height:
            raise AssertionError("Inspector selection reflowed the large Windows field table")
        report["steps"].append({"domain_search": True, "sourcetype_selection": True, "large_field_set": True})

        windows_perf = page.locator('.envd-index-group[data-index="windows_perf"]')
        if windows_perf.count():
            windows_perf.locator('[data-action="toggle-index"]').click()
            choices = windows_perf.locator('[data-action="select-sourcetype"]')
            if choices.count() > 1:
                selected = choices.nth(1).get_attribute("data-sourcetype")
                choices.nth(1).click()
                if selected not in page.locator(".envd-breadcrumbs").inner_text():
                    raise AssertionError("Selecting another sourcetype did not update fields")
        report["steps"].append({"multiple_sourcetypes": True})

        run_href = page.locator("#envd-run-search").get_attribute("href") or ""
        parsed = urllib.parse.urlparse(run_href)
        query = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
        if "index=" not in query or "sourcetype=" not in query or "| head 100" not in query:
            raise AssertionError("Run in Search did not preserve a bounded index/sourcetype handoff")
        page.locator("#envd-maintenance > summary").click()
        if not page.locator("#envd-refresh").is_visible() or not page.locator("#envd-wipe-refresh").is_visible():
            raise AssertionError("Secondary refresh controls are unavailable")
        page.keyboard.press("Escape")
        report["steps"].append({"safe_search_handoff": True, "maintenance_menu": True})

        page.set_viewport_size({"width": 1440, "height": 900})
        page.goto(f"{base_url}/environment", wait_until="networkidle")
        _assert_no_overflow(page, "1440x900 full page")
        _assert_workspace_uses_viewport(page, "1440x900")
        _assert_field_columns_and_tooltips(page, "1440x900")
        page.screenshot(path=REVIEW_DIR / "category-column-1440x900.png")
        page.locator('.envd-column-head[data-column="category"]').hover()
        page.wait_for_timeout(160)
        page.screenshot(path=REVIEW_DIR / "category-tooltip-1440x900.png")
        page.mouse.move(2, 2)
        _select_domain(page, "enphase", "enphase:envoy:meter")
        _select_field(page, "host")
        inspector = page.locator("#envd-field-inspector")
        if inspector.get_attribute("data-presentation") != "drawer" or "is-open" not in (inspector.get_attribute("class") or ""):
            raise AssertionError("1440px Field Insight did not use the responsive drawer")
        _assert_no_overflow(page, "1440x900 host drawer")
        page.screenshot(path=REVIEW_DIR / "selected-field-inspector-1440x900.png")
        _select_field(page, "source")
        page.screenshot(path=REVIEW_DIR / "selected-source-1440x900.png")
        _select_field(page, "activePower")
        page.screenshot(path=REVIEW_DIR / "unknown-activePower-1440x900.png")
        if exercise_local_model:
            _select_field(page, "host")
            inspector.locator('[data-action="explain-field"]').click()
            ai_result = inspector.locator(".envd-ai-result")
            ai_result.wait_for(state="visible", timeout=30000)
            if "Generated previously" not in inspector.inner_text():
                raise AssertionError("Repeated explicit Field Insight request did not use the local cache")
            ai_result.scroll_into_view_if_needed()
            page.screenshot(path=REVIEW_DIR / "ai-guidance-host-1440x900.png")

        page.set_viewport_size({"width": 820, "height": 900})
        page.goto(f"{base_url}/environment", wait_until="networkidle")
        _select_domain(page, "enphase", "enphase:envoy:meter")
        _select_field(page, "host")
        inspector = page.locator("#envd-field-inspector")
        if inspector.get_attribute("data-presentation") != "drawer":
            raise AssertionError("Narrow Field Insight reverted to an inline layout")
        _assert_no_overflow(page, "820x900 host drawer")
        report["steps"].append(
            {
                "responsive_overflow": ["1920x1080", "1440x900", "820x900"],
                "responsive_inspector": {"1920x1080": "panel", "1440x900": "drawer", "820x900": "drawer"},
                "viewport_workspace": ["1920x1080", "1440x900"],
                "category_styles": ["Asset", "Source", "Unclassified"],
            }
        )

        if console_errors:
            raise AssertionError(f"Browser console errors: {console_errors}")
        report["console_errors"] = []
        browser.close()

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    REVIEW_DIR.mkdir(parents=True, exist_ok=True)
    (REVIEW_DIR / "verification.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"OK  data-domains-e2e report -> {REPORT_PATH.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
