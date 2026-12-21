"""Render synthetic public results with the real Chat template and response JS."""
from pathlib import Path

import pytest

from scripts.tests.test_web_ui_layout import wus

playwright = pytest.importorskip("playwright.sync_api")
ASSET = Path(__file__).resolve().parents[2] / "assets" / "legion" / "mcp-response.js"
SOURCE = {"index": "windows", "sourcetype": "XmlWinEventLog"}
CHOICE = {**SOURCE, "role": "event_id", "status": "proposed", "field": "EventCode",
          "rival": "EventID", "provenance": "operator_domain_setting",
          "reason": "<script>bad()</script> contains the provider event number."}
TRACE = {"authority": "advisory", "status": "model_proposed", "candidate_count": 3,
         "model": "fixture-planner", "choices": [CHOICE]}
CHECK = {"proposed_field": "EventCode", "rival_field": "EventID",
         "reference_count": 15, "proposed_agreement": 15, "rival_agreement": 12,
         "distinguishing_count": 3, "operation_id": "fixture-probe", "disposition": "confirmed"}


def comparison(check, dataset=SOURCE, dimension="event_id"):
    return {"requirement": {"dimension": dimension}, "verified_sources": [
        {"dataset": dataset, "field": "EventCode", "planner_field_check": check}]}


@pytest.fixture(scope="module")
def page():
    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(args=["--no-sandbox"])
        try:
            tab = browser.new_page()
            tab.route("**/*", lambda route: route.abort())
            tab.evaluate("""html => {
                const doc = new DOMParser().parseFromString(html, 'text/html');
                const layout = doc.getElementById('mcp-layout');
                layout.querySelectorAll('script, style, link, img, iframe').forEach(el => el.remove());
                document.body.replaceChildren(document.importNode(layout, true));
            }""", wus._mcp_page_body())
            tab.add_script_tag(path=str(ASSET))
            tab.evaluate("LegionMcpResponse.mount()")
            yield tab
        finally:
            browser.close()


def present(page, payload, *, preview=False):
    page.evaluate("([data, preview]) => LegionMcpResponse.update(data, preview)", [payload, preview])
    return page.locator("#mcp-source-checks")


def test_direct_and_nested_receipts_in_the_existing_evidence_panel(page):
    panel = present(page, {"result": {"domain_field_grounding": TRACE, "event_frequency": comparison(CHECK)}})
    panel.locator("summary").click()
    content = panel.inner_text()
    for expected in ("Why these fields?", "3 candidate fields", "windows / XmlWinEventLog",
                     "fixture-planner proposed EventCode", "Alternative: EventID", "operator mapping",
                     CHOICE["reason"], "Splunk confirmed", "fixture-probe", "15 of 15", "12 of 15"):
        assert expected in content
    assert panel.locator("script").count() == 0
    plain = present(page, {"domain_field_grounding": TRACE}).text_content()
    assert "fixture-planner proposed" in plain and "Splunk confirmed" not in plain


@pytest.mark.parametrize("frequency", [
    comparison(CHECK, dataset={**SOURCE, "index": "other"}),
    comparison(CHECK, dimension="channel"),
    comparison({**CHECK, "proposed_field": "eventcode"}),
    comparison({**CHECK, "rival_field": "Other"}),
    comparison({**CHECK, "operation_id": ""}),
    comparison({}),
])
def test_only_matching_native_evidence_is_rendered_as_confirmed(page, frequency):
    content = present(page, {"domain_field_grounding": TRACE, "event_frequency": frequency}).text_content()
    assert "proposed EventCode" in content
    assert "Splunk confirmed" not in content and "fixture-probe" not in content


@pytest.mark.parametrize(("disposition", "label"), [
    ("ambiguous", "inconclusive"), ("mismatch", "found a mismatch"), ("historical_only", "historical")])
def test_unconfirmed_dispositions_remain_visible_and_distinct(page, disposition, label):
    cf = {**CHECK, "disposition": disposition}
    if disposition == "historical_only":
        cf.pop("operation_id")
    content = present(page, {"domain_field_grounding": TRACE, "event_frequency": comparison(cf)}).text_content()
    assert label in content
    assert "Splunk confirmed" not in content


def test_model_abstention_retrieval_only_preview_and_reset(page):
    abstention = {**TRACE, "status": "model_abstained", "choices": [{**CHOICE, "status": "abstained"}]}
    content = present(page, {"domain_field_grounding": abstention}).text_content()
    assert "left this role unresolved" in content and "proposed EventCode" not in content
    lookup = present(page, {"domain_field_grounding": {**TRACE, "status": "no_model_choice"}}).text_content()
    assert "3 candidate fields" in lookup and "no usable field choice" in lookup and "proposed EventCode" not in lookup
    for data, preview in [({"domain_field_grounding": TRACE}, True), ({}, False),
                          ({"domain_field_grounding": {"authority": "advisory", "status": "empty"}}, False)]:
        panel = present(page, data, preview=preview)
        assert panel.is_hidden()
        assert panel.locator(".mcp-source-chain").text_content() == ""


def test_existing_source_checks_render_with_field_evidence(page):
    data = {"result": {"domain_field_grounding": TRACE, "authentication_sequence": {
        "unverified_sources": [{"dataset": SOURCE, "reason": "no independently verified binding"}]}}}
    text = present(page, data).text_content()
    assert "Why these fields?" in text and "Coverage gaps" in text


def test_public_projected_result_survives_saved_result_replay(page):
    from scripts.public_result_projection import project_public_result
    from scripts.tests.test_frequency_result_projection import frequency_result

    result = frequency_result()
    result["domain_field_grounding"] = TRACE
    source = result["event_frequency"]["verified_sources"][0]
    source.update(dataset=SOURCE, planner_field_check={**CHECK, "private_marker": "private-probe-data"})
    replay = project_public_result(project_public_result(result))
    assert "private-probe-data" not in str(replay)
    content = present(page, {"result": replay}).text_content()
    assert "fixture-planner proposed EventCode" in content
    assert "fixture-probe" in content and "15 of 15" in content


def test_native_rival_confirmation_credits_the_alternative_only_on_differential_evidence(page):
    check = dict(CHECK, disposition="rival_confirmed", proposed_agreement=12, rival_agreement=15,
                 distinguishing_count=0, rival_distinguishing_count=3)
    proof = comparison(check)
    proof["verified_sources"][0]["field"] = CHOICE["rival"]
    def render():
        return present(page, {"domain_field_grounding": TRACE, "event_frequency": proof}).text_content()
    text = render()
    assert "preferred field disagreed" in text and "Splunk verified the alternative EventID" in text
    assert "fixture-probe" in text and "Splunk confirmed the proposal" not in text
    check["rival_distinguishing_count"] = 0
    assert "Splunk verified the alternative" not in render()
    check.update(disposition="ambiguous", proposed_observed=12, rival_observed=15)
    text = render()
    assert "EventCode had a comparable value on 12 of 15 records" in text
    assert "inconclusive" in text


def test_source_scoped_numeric_check_separates_planner_and_qualifying_census(page):
    src = {"index":"south","sourcetype":"chiller"}
    proof = {"status":"verified", "dataset":src, "field":"pressure", "binding_basis":"exact_observed_measure_name",
             "receipts":[{"purpose":"scalar_average_numeric_census", "operation_id":"fixture-census"}],
             "request":{"measure":"pressure"}, "counts":{"events":10,"numeric":8,"missing":2,
                "min_cardinality":2,"max_cardinality":2,"duplicate_events":8,"conflicting_multivalue":0},
             "aggregation_semantics":"one_reading_per_event_collapsed_equal_copies",
             "planner_comparison":{"disposition":"selected_field_matches_reference", "reference_field":"pressure",
                "reference_count":8,"field":{"field":"pressure","comparable":8,"agreed":8}}}
    payload = {"scalar_average":proof,"domain_field_grounding":{**TRACE,"choices":[
        {**CHOICE, **src, "role":"pressure", "field":"pressure","rival":""}]}}
    content = present(page,payload).text_content()
    assert "fixture-planner proposed pressure" in content
    assert "matched the analyst’s requested measure name" in content
    assert "numeric check used the same field the planner proposed" in content
    assert "2 copies of the same numeric value" in content
    assert "8 readings and 2 missing values in 10 events" in content and "fixture-census" in content
    no_census = present(page,{"scalar_average":{**proof,"receipts":[]}}).text_content()
    assert "8 readings" not in no_census


def test_unresolved_measure_has_a_scoped_operator_handoff(page):
    from urllib.parse import parse_qs, urlsplit
    from scripts.public_result_projection import _average_projection
    evidence = {"status":"blocked", "recovery":"review_field_definition",
                "request":{"measure":"service potential"}, "dataset":SOURCE}
    view = {}
    _average_projection({"scalar_average":evidence}, view)
    link = present(page, view).get_by_role("link", name="Review the field definition", include_hidden=True)
    assert link.is_visible()
    url = urlsplit(link.get_attribute("href"))
    assert url.path == "/environment"
    assert parse_qs(url.query) == {"index":["windows"], "sourcetype":["XmlWinEventLog"], "tab":["mapping"]}
    assert parse_qs(url.fragment) == {"measure":["service potential"]}
    for change in ({"recovery":"other"}, {"dataset":{}}, {"status":"verified"}):
        view = {}
        _average_projection({"scalar_average":{**evidence, **change}}, view)
        assert present(page, view).get_by_role("link", name="Review the field definition", include_hidden=True).count() == 0


def test_environment_choice_and_verified_source_in_details(page):
    candidate = {"id": "source-1", "label": "North quay readers", "dataset": SOURCE,
                 "bindings": {"account": "badge_7", "realm": "site"}}
    decision = {"action": "choose_sources", "candidates": [candidate], "source_ids": ["source-1"],
                "model": "local-test-planner", "group_role": "account", "reason": "Badge holders are identified per site."}
    pending = present(page, {"environment_interpretation": decision}).text_content()
    assert "North quay readers" in pending and "Badge holders are identified per site." in pending
    assert "Mapping groups accounts by realm" in pending
    host_local = {**candidate, "bindings": {"account": "user", "destination": "server"}}
    host_details = present(page, {"environment_interpretation": {**decision, "candidates": [host_local]}}).text_content()
    assert "Mapping groups accounts by destination host" in host_details
    assert "Verified windows" not in pending and "Native answer receipt" not in pending

    source = {"dataset": SOURCE, "group_field": "badge_7", "realm_field": "site", "outcome_field": "status_3",
              "outcome_value": "denied", "context_predicates": [{"field": "reader", "value": "gate"}],
              "evidence": {"operation_id": "probe-1"}}
    proof = {"verified_sources": [source], "answer_receipt": {"operation_id": "answer-2"}}
    details = present(page, {"result": {"environment_interpretation": {**decision, "action": "verify"},
                                        "environment_verification": proof}})
    text = details.text_content()
    for expected in ["Selected for verification", "site, badge_7", "status_3 = denied", "reader = gate",
                     "Source verification receipt probe-1", "Native answer receipt answer-2"]:
        assert expected in text
    assert details.get_by_role("link", include_hidden=True).get_attribute("href").startswith("/environment?index=windows")


def test_family_evidence_distinguishes_proposal_reuse_and_member_verification(page):
    discovery = {"origin":"verified_mapping_reused", "fresh_model_call":False,
                 "sources":[{"index":"q", "sourcetype":"opaque", "status":"member_proposed",
                             "family_value":"kilns","measure_value":"temperature", "unit":"kelvin"}]}
    family = {"members":[{"index":"q","sourcetype":"opaque"},{"index":"q","sourcetype":"other"}],
              "verified":[{"index":"q","sourcetype":"opaque","field":"a","unit":"kelvin","class_field":"c",
                           "operation_id":"fixture-verification","counts":{"numeric":4}}],
              "gaps":[{"index":"q","sourcetype":"other","reason":"No unit witness."}]}
    evidence = present(page, {"result":{"scalar_family_discovery":discovery,
                                      "scalar_average":{"status":"verified","family":family}}}).text_content()
    for text in ["1 of 2 sources verified", "Reused the source interpretation",
                 "4 numeric observations", "Measure field a", "No unit witness.", "fixture-verification"]:
        assert text in evidence


def test_confirmed_choice_precedes_result_and_build_author_is_visible(page):
    payload = {"outcome": {"success": True, "code": "complete"},
               "clarification_history": [{"question": "Which readings?", "reply": "just the whole meter",
                                           "reply_label": "Whole-meter readings", "clarification_label": "Readings",
                                           "resolved": True}],
               "result": {"spl_authorship": "Full SPL written by recorded-writer"}}
    present(page, payload)
    choice = page.locator("#mcp-clarification-summary")
    assert choice.locator("strong").inner_text() == "Whole-meter readings"
    assert "You selected" in choice.inner_text()
    assert choice.evaluate("el => Boolean(el.compareDocumentPosition(document.querySelector('#mcp-summary-copy')) & Node.DOCUMENT_POSITION_FOLLOWING)")
    assert page.locator("#mcp-build-author").text_content() == "Full SPL written by recorded-writer"


def test_acknowledged_choice_survives_a_blocked_answer_search(page):
    data = {"request_id": "req_answer", "outcome": {"code": "failed", "success": False},
            "clarification_history": [{"question": "Which readings?", "reply": "just the whole meter",
                 "reply_label": "Whole-meter readings", "clarification_label": "Readings",
                 "resolved": True, "answer_request_id": "req_answer"}]}
    present(page, data)
    choice = page.locator("#mcp-clarification-summary")
    assert choice.is_visible()
    assert choice.locator("strong").inner_text() == "Whole-meter readings"
    assert "You selected" in choice.inner_text()



def test_confirmations_keep_full_choices_with_context_and_render_as_text(page):
    label = '<img src=x> ' + 'A very long analyst-facing display label ' * 6
    history = [
        {"question": "Which series?", "clarification_label": "Scope", "resolved": True,
         "reply": "first one", "reply_label": label},
        {"question": "Which instrument?", "clarification_label": "Scope", "resolved": True,
         "reply": "Calibration bench"},
        {"question": "Which series?", "resolved": False, "reply": "Still unsure"},
    ]
    present(page, {"outcome": {"success": True}, "clarification_history": history})
    choice = page.locator("#mcp-clarification-summary")
    assert choice.locator("strong").all_text_contents() == [label.strip(), "Calibration bench"]
    assert choice.locator(".mcp-confirmed-choice-context").all_text_contents() == [
        "Which series?", "Which instrument?"]
    assert choice.locator("img").count() == 0

    present(page, {"outcome": {"success": True}, "clarification_history": history[-1:]})
    assert choice.is_hidden()
    assert choice.locator("li").count() == 0


def test_quiet_mapping_displays_separate_visibility_and_activity_receipts(page):
    average = {"status": "verified_empty", "source_basis": "configured_mapping",
               "mapped_sources": [{"index": "opaque_71", "sourcetype": "sensor_98"}],
               "receipts": [{"purpose": "mapped_source_visibility", "operation_id": "native-scope"},
                            {"purpose": "mapped_source_window_activity", "operation_id": "native-window"}]}
    content = present(page, {"scalar_average": average}).text_content()
    for expected in ("Mapped source verification", "opaque_71 / sensor_98", "current access",
                     "native-scope", "requested window", "native-window"):
        assert expected in content
    assert "Measure field" not in content


def test_verified_observation_roles_render_as_text_and_reset_with_card(page):
    proof = {"status":"verified","source":{"index":"a17","sourcetype":"stream"},
             "population":"Original readings","bindings":{"n7":"Measured <pressure>"},
             "measures":[{"function":"count_period","period":"second_half","alias":"late"}],
             "calculations":[{"function":"difference","alias":"delta","minuend":"late","subtrahend":"early"}],
             "probes":{"observation_binding_census":"census-123"},
             "census":[{"native_population":4,"scanned":6,"invalid_roles":0}]}
    panel = present(page, {"result":{"observation_investigation":proof}})
    assert "Measured <pressure>" in panel.text_content()
    assert "4 matching original records out of 6" in panel.text_content()
    assert "census-123" in panel.text_content()
    assert "late counts events in the second half" in panel.text_content()
    assert "delta = late − early" in panel.text_content()
    assert not panel.locator("pressure").count()
    assert present(page, {}, preview=True).is_hidden()
