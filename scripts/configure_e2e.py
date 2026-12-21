#!/usr/bin/env python3
"""Playwright E2E flow for Configuration Setup Lanes."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_ROOT = PROJECT_ROOT / "artifacts" / "configure_ui"


def _lab_up(base_url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/login", timeout=3) as resp:
            return resp.status < 500
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def _login(page, base_url: str, user: str, password: str) -> None:
    page.goto(f"{base_url.rstrip('/')}/login", wait_until="domcontentloaded")
    user_input = page.locator('input[name="username"], input[name="user"], #username')
    pass_input = page.locator('input[name="password"], #password')
    user_input.first.fill(user)
    pass_input.first.fill(password)
    submit = page.locator('button[type="submit"], input[type="submit"]')
    if submit.count():
        submit.first.click()
    else:
        page.keyboard.press("Enter")
    page.wait_for_load_state("networkidle")


def main() -> int:
    base_url = os.environ.get("AGTSMITH_UI_URL", "http://127.0.0.1:8787")
    user = os.environ.get("AGTSMITH_UI_USER", "")
    password = os.environ.get("AGTSMITH_UI_PASS", "")
    expected_tag = os.environ.get("CONFIGURE_UI_TAG", "configure-ui-p4")

    if not _lab_up(base_url):
        print(f"SKIP configure-e2e: sidecar unreachable at {base_url}")
        return 0

    if not user or not password:
        print("SKIP configure-e2e: AGTSMITH_UI_USER and AGTSMITH_UI_PASS required")
        return 0

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Install playwright: pip install -r .cursor/skills/agtsmith-screenshots/scripts/requirements.txt", file=sys.stderr)
        return 1

    report: dict[str, object] = {"configure_ui_tag": expected_tag, "steps": []}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1920, "height": 1080})
        _login(page, base_url, user, password)

        page.goto(f"{base_url.rstrip('/')}/configure#connect", wait_until="domcontentloaded")
        page.wait_for_timeout(1200)
        report["steps"].append({"lane": "connect", "url": page.url})

        if page.locator(".control-center-shell, .control-pane").count():
            raise AssertionError("Persistent Control Center navigation is still rendered")
        if page.locator("#cfg-progress-rail").count() != 1:
            raise AssertionError("Configuration setup progress rail is missing")
        if page.locator("#cfg-next-action, #cfg-lane-health").count():
            raise AssertionError("Obsolete Configuration status banners are still rendered")
        if page.locator(".cfg-service-block").count() != 2 or page.locator(".cfg-service-icon").count() != 2:
            raise AssertionError("Connect service cards do not match the approved composition")
        if page.locator("#cfg-progress-action").inner_text() != "Continue to Model Stack":
            raise AssertionError("Connect progress action is not aligned to the current step")
        settings_section = page.locator('.rail-item-flyout[data-rail-section="settings"]')
        settings_trigger = settings_section.locator(".rail-trigger")
        if not settings_section.count() or "active" not in (settings_section.get_attribute("class") or ""):
            raise AssertionError("Settings rail icon is not active on Configuration")
        if settings_section.locator('.rail-flyout-item.active[href="/configure"]').count() != 1:
            raise AssertionError("Configuration is not marked active in the Settings flyout")

        settings_trigger.click()
        if settings_trigger.get_attribute("aria-expanded") != "true":
            raise AssertionError("Settings flyout did not open on click")
        page.keyboard.press("Escape")
        if settings_trigger.get_attribute("aria-expanded") != "false":
            raise AssertionError("Settings flyout did not close on Escape")

        page.locator(".cfg-walkthrough-header h1").hover()
        settings_trigger.hover()
        page.wait_for_timeout(100)
        if settings_trigger.get_attribute("aria-expanded") != "true":
            raise AssertionError("Settings flyout did not open on hover")
        page.locator(".cfg-walkthrough-header h1").click()
        page.wait_for_timeout(180)
        if settings_trigger.get_attribute("aria-expanded") != "false":
            raise AssertionError("Settings flyout did not close after clicking outside")

        settings_trigger.focus()
        page.wait_for_timeout(50)
        if settings_trigger.get_attribute("aria-expanded") != "true":
            raise AssertionError("Settings flyout did not open on keyboard focus")
        page.keyboard.press("Escape")
        settings_trigger.press("Enter")
        page.wait_for_timeout(50)
        active_href = page.evaluate("document.activeElement && document.activeElement.getAttribute('href')")
        if active_href != "/configure":
            raise AssertionError("Keyboard activation did not move focus into the Settings menu")
        page.keyboard.press("Escape")
        report["steps"].append({"rail_flyout_interactions": True})

        tag_text = page.locator("#cfg-ui-tag").inner_text(timeout=5000)
        if expected_tag not in tag_text:
            raise AssertionError(f"Expected tag {expected_tag!r} in badge text {tag_text!r}")

        page.locator("#cfg-sticky-footer").wait_for(state="attached", timeout=5000)
        if not page.locator("#cfg-sticky-footer").is_visible():
            raise AssertionError("Desktop Configuration does not show the concept action rail")
        if not page.locator("#cfg-save-exit").is_visible():
            raise AssertionError("Configuration action rail does not expose Save and exit")
        if page.locator("#cfg-footer-connect").inner_text() != "Continue to Model Stack":
            raise AssertionError("Configuration action rail does not expose the Connect next step")
        report["steps"].append({"desktop_action_rail": True})

        page.goto(f"{base_url.rstrip('/')}/configure#models", wait_until="domcontentloaded")
        page.wait_for_timeout(800)
        page.locator("#cfg-family-grid").wait_for(state="attached", timeout=5000)
        report["steps"].append({"lane": "models", "family_tiles": page.locator(".cfg-family-tile").count()})
        models_back = page.locator("#cfg-back-models")
        if models_back.evaluate("el => el.tagName") != "BUTTON":
            raise AssertionError("Models Back control is not a button")
        models_back.click()
        page.wait_for_timeout(150)
        if not page.url.endswith("#connect"):
            raise AssertionError(f"Models Back button did not navigate to Connect: {page.url}")
        page.go_back()
        page.wait_for_timeout(150)
        if not page.url.endswith("#models"):
            raise AssertionError(f"Browser Back did not restore Models after using its Back button: {page.url}")
        reset = page.locator("#cfg-family-reset")
        page.wait_for_function(
            """() => {
              const button = document.getElementById('cfg-family-reset');
              const state = document.getElementById('cfg-recommended-state');
              return Boolean((button && !button.hidden && button.offsetParent) ||
                (state && state.textContent.includes('Recommended stack')));
            }""",
            timeout=5000,
        )
        pull_copy = page.locator(".cfg-pull-copy").first
        if pull_copy.count():
            pull_copy.click()
            if pull_copy.inner_text() != "Copied":
                raise AssertionError("Missing-model pull command was not copied")
            report["steps"].append({"model_pull_copy": True})
        if reset.is_visible():
            reset.click()
            if not page.locator("#cfg-draft-state").inner_text().startswith("Draft"):
                raise AssertionError("Applying the recommended stack did not mark configuration as draft")
        elif "Recommended stack" not in page.locator("#cfg-recommended-state").inner_text():
            raise AssertionError("Recommended stack is neither applicable nor active")

        if page.locator("#cfg-progress-action").inner_text() != "Continue to Validation":
            raise AssertionError("Models progress action is not aligned to the current step")
        page.locator("#cfg-progress-action").click()
        page.wait_for_timeout(300)
        if not page.url.endswith("#validate"):
            raise AssertionError(f"Expected validate hash after navigation, got {page.url}")
        page.go_back()
        page.wait_for_timeout(300)
        if not page.url.endswith("#models"):
            raise AssertionError(f"Browser Back did not restore models lane: {page.url}")
        page.go_forward()
        page.wait_for_timeout(300)

        validate_progress_action = page.locator("#cfg-progress-action").inner_text()
        if validate_progress_action not in {"Validate Configuration", "Save & Continue to Ground"}:
            raise AssertionError(
                f"Validate progress action is not aligned to the current state: {validate_progress_action}"
            )
        if page.locator("#cfg-back-validate").evaluate("el => el.tagName") != "BUTTON":
            raise AssertionError("Validate Back control is not a button")
        # Exercise validation without clicking the save-state CTA on an already
        # validated installation; review automation must not mutate operator config.
        page.locator("#cfg-validate").evaluate("el => el.click()")
        page.wait_for_timeout(2500)
        report["steps"].append({"lane": "validate", "validated": True})

        page.goto(f"{base_url.rstrip('/')}/configure#ground", wait_until="domcontentloaded")
        page.wait_for_timeout(800)
        report["steps"].append({"lane": "ground", "refresh_button": page.locator("#cfg-env-refresh").count() > 0})

        stage_rows = [
            {"id": "discover_indexes", "label": "Discover indexes", "status": "complete"},
            {"id": "discover_sourcetypes", "label": "Discover sourcetypes", "status": "complete", "current": 12, "total": 12},
            {"id": "learn_fields", "label": "Learn fields", "status": "complete", "current": 226, "total": 226},
            {"id": "learn_index_fields", "label": "Learn index-specific fields", "status": "running", "current": 12, "total": 240, "detail": "Inspecting main / access_combined."},
            {"id": "build_environment_profile", "label": "Build environment profile", "status": "waiting"},
            {"id": "validate_environment_profile", "label": "Validate environment profile", "status": "waiting"},
            {"id": "build_search_guidance", "label": "Build search guidance", "status": "waiting"},
            {"id": "finalize", "label": "Finalize Data Domains", "status": "waiting"},
        ]
        initial_log = "\n".join(f"[field-inventory] activity line {index:03d}" for index in range(140))
        running_meta = {
            "state": "in_progress",
            "overall_percent": 43,
            "current_stage": "learn_index_fields",
            "current_stage_label": "Learn index-specific fields",
            "current_stage_detail": "Field discovery is complete. Confirming fields for each index and sourcetype combination.",
            "latest_activity": "Inspected main / access_combined (12 of 240).",
            "elapsed_seconds": 84,
            "stages": stage_rows,
            "live_metrics": {"index_count": 12, "sourcetype_count": 226, "field_count": 4821},
            "output": initial_log,
            "summary": {"ready": False},
        }
        page.evaluate("meta => cfgRenderEnvRefresh(meta)", running_meta)
        if page.locator("#cfg-env-refresh-phase").inner_text() != "Learn index-specific fields":
            raise AssertionError("Ground did not transition beyond completed sourcetype field discovery")
        if "226 / 226" not in page.locator("#cfg-env-stage-list").inner_text():
            raise AssertionError("Ground stage list did not preserve the completed field counter")
        if page.locator("#cfg-overview-sourcetypes").inner_text() != "226 discovered":
            raise AssertionError("Environment overview did not render live sourcetype metrics")
        if page.locator("#cfg-overview-fields").inner_text() != "4821 discovered":
            raise AssertionError("Environment overview did not render live field metrics")

        page.locator("#cfg-env-log-details > summary").click()
        page.wait_for_timeout(100)
        log = page.locator("#cfg-env-refresh-log")
        at_latest = log.evaluate("el => el.scrollHeight - el.scrollTop - el.clientHeight <= 12")
        if not at_latest:
            raise AssertionError("Opening technical progress did not scroll to the latest activity")
        log.evaluate("el => { el.scrollTop = 0; el.dispatchEvent(new Event('scroll')); }")
        page.wait_for_timeout(50)
        if page.locator("#cfg-env-log-state").inner_text() != "Viewing history":
            raise AssertionError("Manual log scrolling did not pause live follow")
        updated_meta = dict(running_meta)
        updated_meta["output"] = initial_log + "\n[profile] newest activity"
        page.evaluate("meta => cfgRenderEnvRefresh(meta)", updated_meta)
        if log.evaluate("el => el.scrollTop") > 2:
            raise AssertionError("Live log yanked the operator to the bottom while viewing history")
        log.evaluate("el => { el.scrollTop = el.scrollHeight; el.dispatchEvent(new Event('scroll')); }")
        page.wait_for_timeout(50)
        if page.locator("#cfg-env-log-state").inner_text() != "Live":
            raise AssertionError("Manually returning to the bottom did not resume live follow")
        log.evaluate("el => { el.scrollTop = 0; el.dispatchEvent(new Event('scroll')); }")
        page.wait_for_timeout(50)
        page.locator("#cfg-env-log-latest").click()
        page.wait_for_timeout(50)
        if page.locator("#cfg-env-log-state").inner_text() != "Live":
            raise AssertionError("Jump to latest did not resume live follow")
        if not log.evaluate("el => el.scrollHeight - el.scrollTop - el.clientHeight <= 12"):
            raise AssertionError("Jump to latest did not reveal the newest log entry")
        completed_meta = {
            **running_meta,
            "state": "ready",
            "overall_percent": 100,
            "current_stage": "finalize",
            "current_stage_label": "Environment ready",
            "current_stage_detail": "Data Domains artifacts are saved and ready.",
            "latest_activity": "Data Domains build completed successfully.",
            "stages": [{**row, "status": "complete"} for row in stage_rows],
            "summary": {
                "ready": True,
                "index_count": 12,
                "sourcetype_count": 226,
                "field_count": 4821,
                "refreshed_at": "2026-08-17T12:00:00+00:00",
            },
        }
        page.evaluate("meta => cfgRenderEnvRefresh(meta)", completed_meta)
        if page.locator("#cfg-start-investigating").get_attribute("aria-disabled") != "false":
            raise AssertionError("Completed Ground state did not enable Start Investigating")
        if "Environment ready" not in page.locator("#cfg-env-refresh-phase").inner_text():
            raise AssertionError("Completed Ground state did not render the ready transition")
        report["steps"].append({"ground_structured_progress": True, "ground_log_follow": True, "ground_complete": True})

        page.set_viewport_size({"width": 820, "height": 900})
        page.goto(f"{base_url.rstrip('/')}/configure#connect", wait_until="domcontentloaded")
        page.wait_for_timeout(500)
        if page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth"):
            raise AssertionError("Configuration has horizontal overflow at 820x900")
        main_box = page.locator(".cfg-main-column").bounding_box()
        progress_box = page.locator("#cfg-progress-rail").bounding_box()
        if not main_box or not progress_box or progress_box["y"] <= main_box["y"]:
            raise AssertionError("Setup progress rail did not reflow below the main workspace at narrow width")
        if not page.locator("#cfg-sticky-footer").is_visible():
            raise AssertionError("Narrow Configuration did not expose the sticky next action")
        report["steps"].append({"responsive_820x900": True})

        page.set_viewport_size({"width": 1920, "height": 1080})

        page.goto(f"{base_url.rstrip('/')}/architecture", wait_until="domcontentloaded")
        page.wait_for_timeout(400)
        control_section = page.locator('.rail-item-flyout[data-rail-section="control"]')
        if page.locator(".control-center-shell, .control-pane").count():
            raise AssertionError("Control Center page still renders persistent secondary navigation")
        if "active" not in (control_section.get_attribute("class") or ""):
            raise AssertionError("Control Center rail icon is not active on Architecture")
        if control_section.locator('.rail-flyout-item.active[href="/architecture"]').count() != 1:
            raise AssertionError("Architecture is not marked active in the Control Center flyout")
        report["steps"].append({"control_center_single_rail": True})

        browser.close()

    out_dir = ARTIFACTS_ROOT / expected_tag
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "e2e-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"OK  configure-e2e report -> {report_path.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
