"""Ops-only field notes are authored as text and survive a round trip through the editor."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scripts.tests.test_web_ui_layout import wus

ASSET = Path(__file__).resolve().parents[2] / "assets" / "legion" / "domain-settings.js"
ROW = {"index": "audit", "sourcetype": "source", "enabled": True, "capability": "application",
       "source_aliases": ["local audit stream"],
       "field_notes": {"ActorID": {"description": "Owner <b>literal</b>", "aliases": ["customer rep"]}}}


@pytest.mark.parametrize(("allowed", "expect_notes"), [(True, True), (False, False)])
def test_authenticated_settings_get_restricts_notes(monkeypatch, allowed, expect_notes):
    import domain_investigation
    monkeypatch.setattr(domain_investigation, "load_domain_settings", lambda: [ROW])
    monkeypatch.setattr(wus, "role_allowed", lambda role: allowed)
    handler = SimpleNamespace(_require_auth=lambda **kw: True, _ops_role=lambda _: "fixture", _json=Mock())
    wus.Handler._api_environment_domain_settings(handler, write=False)
    status, result = handler._json.call_args.args
    assert status == 200 and result["can_edit"] is allowed
    assert ("field_notes" in result["domains"][0]) is expect_notes
    assert ("source_aliases" in result["domains"][0]) is expect_notes
    assert result["domains"][0]["index"] == "audit"


def test_edit_add_clear_and_preserve_unchanged_notes(tmp_path, monkeypatch):
    import domain_investigation
    from domain_catalog_context import planner_field_candidates

    playwright = pytest.importorskip("playwright.sync_api")
    inventory = {
        "indexes": [{"index": "audit", "sourcetypes": ["source"]}],
        "inventory_receipt": {"status": "observed", "authorization_refreshed": True, "identity": "test-tenant"},
    }
    monkeypatch.setattr(domain_investigation, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setattr(wus, "_load_environment_profile_payload", lambda: inventory)
    monkeypatch.setenv("AGTSMITH_DOMAIN_FIELD_CATALOG_DIR", str(tmp_path / "catalog"))
    domain_investigation.save_domain_setting(ROW, inventory)
    writes = []

    def respond(route):
        write = route.request.method == "POST"
        payload = route.request.post_data_json if write else None
        if write:
            writes.append(payload)
        handler = SimpleNamespace(
            _require_auth=lambda **kw: True, _require_ops_role=lambda _: True, _ops_role=lambda _: "ops",
            _read_json_body=lambda: payload, _json=Mock(),
        )
        wus.Handler._api_environment_domain_settings(handler, write=write)
        status, body = handler._json.call_args.args
        route.fulfill(status=int(status), json=body)

    with playwright.sync_playwright() as runner:
        browser = runner.chromium.launch()
        page = browser.new_page()
        page.route("http://local.test/", lambda route: route.fulfill(
            content_type="text/html", body='<main id="mapping"></main>'))
        page.route("**/api/environment/domain-settings", respond)
        page.goto("http://local.test/")
        page.add_script_tag(path=str(ASSET))
        def render():
            page.evaluate("() => LegionDomainSettings.render(document.querySelector('main'), 'audit', 'source')")
        def save():
            with page.expect_response(lambda res: res.request.method == "POST" and res.url.endswith("/domain-settings")):
                page.get_by_role("button", name="Save investigation mapping").click()
            page.get_by_text("Saved investigation mapping.", exact=True).wait_for()
        render()
        assert page.get_by_label("Meaning in this source").input_value() == "Owner <b>literal</b>"
        save()
        assert "field_notes" not in writes[-1] and "expected_field_notes" not in writes[-1]
        assert "source_aliases" not in writes[-1] and "expected_source_aliases" not in writes[-1]
        source_names = page.get_by_label("Names analysts use for this source")
        assert source_names.input_value() == "local audit stream"
        source_names.fill("local audit stream" + chr(10) + "operator changes")
        page.get_by_role("button", name="Add field definition").click()
        page.get_by_label("Field name (case-sensitive)").last.fill("ActorId")
        page.get_by_label("Meaning in this source").last.fill("Local approver")
        page.get_by_label("Aliases (one per line)").last.fill("reviewer" + chr(10) + "signer")
        save()
        assert writes[-1]["expected_field_notes"] == ROW["field_notes"]
        assert writes[-1]["expected_source_aliases"] == ROW["source_aliases"]
        assert writes[-1]["source_aliases"] == ["local audit stream", "operator changes"]
        assert writes[-1]["field_notes"]["ActorId"]["aliases"] == ["reviewer","signer"]
        cards = planner_field_candidates("Who was the local approver?", inventory)["candidates"]
        assert cards[0]["field"] == "ActorId" and cards[0]["provenance"] == "operator_field_note"
        render()
        assert "operator changes" in source_names.input_value()
        source_names.fill("")
        for _ in range(2):
            page.get_by_role("button", name="Remove definition").first.click()
        save()
        assert writes[-1]["field_notes"] == {}
        assert writes[-1]["source_aliases"] == []
        assert set(writes[-1]["expected_field_notes"]) == {"ActorId","ActorID"}
        assert planner_field_candidates("Who was the local approver?", inventory)["candidates"] == []
        browser.close()


def test_chat_measure_opens_observed_field_choices_with_an_explicit_save():
    playwright = pytest.importorskip("playwright.sync_api")
    writes = []
    with playwright.sync_playwright() as runner:
        browser = runner.chromium.launch()
        page = browser.new_page()
        page.route("http://site.test/environment?*", lambda route: route.fulfill(
            content_type="text/html", body="<main></main>"))
        def settings(route):
            if route.request.method == "POST":
                writes.append(route.request.post_data_json)
                route.fulfill(json={"status":"saved"})
            else:
                route.fulfill(json={"domains":[ROW], "can_edit":True})
        page.route("**/api/environment/domain-settings", settings)
        page.goto("http://site.test/environment?index=audit&sourcetype=source&tab=mapping#measure=reviewer")
        page.add_script_tag(path=str(ASSET))
        def render(index):
            page.evaluate("(index) => LegionDomainSettings.render(document.querySelector('main'), index, 'source', ['ActorID'])", index)
        render("another")
        assert page.get_by_role("button", name="Add this meaning").count() == 0
        render("audit")
        assert page.locator("datalist option").evaluate_all("items => items.map(o => o.value)") == ["ActorID"]
        page.get_by_label("Field that means").fill("ActorID")
        page.get_by_role("button", name="Add this meaning").click()
        assert not writes
        with page.expect_response(lambda r: r.request.method == "POST"):
            page.get_by_role("button", name="Save investigation mapping").click()
        assert writes[0]["field_notes"] == {"ActorID":{"description":"Owner <b>literal</b>", "aliases":["customer rep", "reviewer"]}}
        assert writes[0]["expected_field_notes"] == ROW["field_notes"]
        browser.close()
