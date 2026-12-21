"""Exercise edit → authorized projection → lexical planner lookup on customer records."""
from copy import deepcopy
import json

import pytest

import domain_investigation as settings
from domain_catalog_context import planner_field_candidates


SOURCE = "fulfillment:v7"
QUESTION = "Which desk received the parcel?"
ROW = {
    "index": "warehouse", "sourcetype": SOURCE, "enabled": True,
    "capability": "application", "bindings": {"destination": "q17"},
    "context": [{"field": "stage", "value": "handoff"}], "outcomes": {},
    "field_notes": {"q17": {"description": "Desk that received the parcel", "aliases": ["intake desk"]}},
}


def inventory(*pairs, identity="fixture-effective-connection"):
    return {
        "indexes": [{"index": i, "sourcetypes": [st]} for i, st in pairs],
        "inventory_receipt": {"status": "observed", "authorization_refreshed": True, "identity": identity},
    }


@pytest.fixture
def sources(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SETTINGS_PATH", tmp_path / "settings.json")
    monkeypatch.setenv("AGTSMITH_DOMAIN_FIELD_CATALOG_DIR", str(tmp_path / "catalogs"))
    return inventory(("warehouse", SOURCE), ("neighbor", SOURCE))


def test_operator_edits_legacy_save_conflict_clear_and_disable(sources):
    original = settings.save_domain_setting(ROW, sources)
    a = planner_field_candidates(QUESTION, sources)
    assert a["status"] == "available"
    assert [(r["index"], r["field"], r["roles"]) for r in a["candidates"]] == [("warehouse", "q17", ["destination"])]
    rec = a["candidates"][0]
    assert rec["provenance"] == "operator_domain_setting" and rec["context"] == ROW["context"]
    assert settings.visible_settings("application activity", sources)[0].get("field_notes") is None

    notes = {"q56": {"description": "Desk that received the parcel", "aliases": ["intake desk"]}}
    changed = {**ROW, "bindings": {}, "field_notes": notes}
    written = settings.save_domain_setting({**changed, "expected_field_notes": original["field_notes"]}, sources)
    assert "expected_field_notes" not in written
    legacy = {k: v for k, v in changed.items() if k != "field_notes"}
    assert settings.save_domain_setting(legacy, sources)["field_notes"] == notes
    with pytest.raises(ValueError, match="Reload"):
        settings.save_domain_setting({**changed, "expected_field_notes": original["field_notes"]}, sources)
    b = planner_field_candidates(QUESTION, sources)
    assert a["revision"] != b["revision"]
    assert [(v["field"], v["provenance"]) for v in b["candidates"]] == [("q56", "operator_field_note")]
    assert planner_field_candidates(QUESTION, sources)["revision"] == b["revision"]
    settings.save_domain_setting({**legacy, "enabled": False}, sources)
    assert planner_field_candidates(QUESTION, sources)["candidates"] == []
    settings.save_domain_setting({**legacy, "field_notes": {}, "expected_field_notes": notes}, sources)
    assert settings.load_domain_settings()[0]["field_notes"] == {}
    assert planner_field_candidates(QUESTION, sources)["candidates"] == []


def test_pair_visibility_and_missing_acl_never_reuse_warm_results(sources):
    settings.save_domain_setting(ROW, sources)
    assert planner_field_candidates(QUESTION, sources)["candidates"]
    allowed = {("neighbor", SOURCE)}
    assert planner_field_candidates(QUESTION, sources, allowed_pairs=allowed)["candidates"] == []
    restricted = inventory(("neighbor", SOURCE))
    assert planner_field_candidates(QUESTION, restricted)["candidates"] == []
    assert planner_field_candidates(QUESTION, inventory(("neighbor", SOURCE), identity="second-user"))["candidates"] == []
    for invalid in [{}, {**sources, "inventory_receipt": {"status": "unavailable"}}, {**sources,
        "inventory_receipt": {"identity": "scope", "status": "observed", "authorization_refreshed": False}}]:
        assert planner_field_candidates(QUESTION, invalid)["status"] == "unavailable"
    settings.SETTINGS_PATH.write_text("{invalid")
    assert planner_field_candidates(QUESTION, sources)["candidates"] == []


def test_only_exact_field_names_from_request_inventory_and_no_sample_values(sources):
    name = "ProcessID"
    sources["index_sourcetype_field_inventory"] = {"warehouse": {SOURCE: {"fields": [
        {"field": name, "values": ["sensitive-example"]}, {"field": "ProcessId"},
        {"field": "heldout_label", "holdout_only": True}]}}}
    sources["sourcetype_field_inventory"] = {SOURCE: {"fields": [{"field": "global_specimen"}]}}
    a = planner_field_candidates("Which ProcessID or ProcessId?", sources)
    assert not a["candidates"]  # Legacy fields lack a matching live field-list receipt.
    assert "sensitive-example" not in json.dumps(a)
    assert not planner_field_candidates("global_specimen OR heldout_label?", sources)["candidates"]


def test_vendor_candidates_are_explicitly_only_suggestions(sources):
    visible = inventory(("web", "access_combined"))
    result = planner_field_candidates("What was the HTTP status code?", visible)
    assert any(c["field"] == "status" and c["provenance"] == "vendor_alias_hint" for c in result["candidates"])
    assert all(c["index"] == "web" for c in result["candidates"])


@pytest.mark.parametrize("notes", [
    {"q17": {"description": ""}}, {"q17": {"description": "x" * 513}}, {"q17": {"aliases": ["x", "x"]}},
    {"q17": {"aliases": "hello"}}, {"q17": {"q": "unexpected"}}, {"bad field": {"description": "X"}},
    {"q17": {"description": "null\0byte"}}, {"q17": {"aliases": ["x"] * 13}},
])
def test_invalid_notes_preserve_last_known_configuration(sources, notes):
    current = settings.save_domain_setting(ROW, sources)
    with pytest.raises(ValueError):
        settings.save_domain_setting({**ROW, "field_notes": notes}, sources)
    assert settings.load_domain_settings() == [current]



def test_assisted_inventory_observes_customer_fields_and_rechecks_after_same_source_change(sources, tmp_path, monkeypatch):
    import minimal_question_to_answer
    from source_inventory import inventory_scoped_node

    monkeypatch.setenv("AGTSMITH_SOURCE_INVENTORY_CACHE_DIR", str(tmp_path / "inventory"))
    monkeypatch.setenv("SPL_DOMAIN_FIELD_GROUNDING_ENABLED", "1")
    calls = []
    fields = ["ParcelReceiver", "ParcelReceiverID"]
    settings.save_domain_setting({**ROW, "bindings": {},
        "field_notes": {"queue_stage": {"description": "handoff lifecycle", "aliases": []}}}, sources)
    def run(args, **meta):
        calls.append((meta["intent"], args))
        if meta["intent"] == "source_inventory":
            rows = [{"index": "warehouse", "sourcetype": SOURCE}]
        else:
            assert meta["intent"] == "domain_catalog_field_discovery"
            assert 'search index="warehouse" sourcetype="fulfillment:v7"' in args["query"]
            assert "| fields field" in args["query"] and args["row_limit"] == 128
            rows = [{"field": f} for f in fields]
        return {"structured": {"results": rows, "truncated": False, "total_rows": len(rows)}}

    monkeypatch.setattr(minimal_question_to_answer, "run_splunk_query_args", run)
    question = "Which parcel receiver was recorded in the last hour?"
    state = {"question": question, "source_inventory_required": True}
    def inspect(state):
        return {"catalog": planner_field_candidates(state["question"], state["source_environment"])}
    planner = inventory_scoped_node("planner", inspect)
    first = planner(state)
    assert [name for name, _ in calls] == ["source_inventory", "domain_catalog_field_discovery"]
    assert first["query_budget_output"]["remaining"] == 3
    assert first["source_inventory_receipt"]["catalog_field_discovery"]["status"] == "observed"
    rows = first["catalog"]["candidates"]
    assert {f["field"] for f in rows if f["provenance"] == "observed_schema"} == set(fields)
    assert any(f["field"] == "queue_stage" and f["provenance"] == "operator_field_note" for f in rows)
    before = deepcopy(first["source_environment"])
    fields[:] = ["ParcelRecipient"]
    second = planner(state)
    assert [f["field"] for f in second["catalog"]["candidates"] if f["provenance"] == "observed_schema"] == fields
    assert second["catalog"]["revision"] != first["catalog"]["revision"]
    assert len(calls) == 4
    # A field list taken from another inventory receipt is ineligible, even for
    # the same credential and source pair.
    before["inventory_receipt"]["identity"] = "other-requester"
    assert not any(c["provenance"] == "observed_schema" for c in planner_field_candidates(question, before)["candidates"])
    before["inventory_receipt"]["identity"] = first["source_inventory_receipt"]["identity"]
    before["inventory_receipt"]["observed_at"] = "stale_observation"
    assert not any(c["provenance"] == "observed_schema" for c in planner_field_candidates(question, before)["candidates"])


@pytest.mark.parametrize("switch", ["OLLAMA_RAG_ENABLED", "SPL_DOMAIN_FIELD_GROUNDING_ENABLED"])
def test_disabled_grounding_and_ambiguous_sources_add_no_field_discovery(sources, monkeypatch, switch):
    from source_inventory import discover_inventory

    calls = []
    def run(args, **kw):
        calls.append(kw["intent"])
        return {"structured": {"truncated": False, "total_rows": 1,
                "results": [{"index": "warehouse", "sourcetypes": [SOURCE]}]}}
    state = {"question": "Which parcel receiver was recorded?"}
    monkeypatch.setenv(switch, "0")
    discover_inventory(state, runner=run, use_cache=False, planner_fields=True)
    assert calls == ["source_inventory"]
    monkeypatch.setenv(switch, "1")
    def ambiguous(args, **kw):
        assert kw["intent"] == "source_inventory"
        return {"structured": {"truncated": False, "total_rows": 1,
                "results": [{"index": "warehouse", "sourcetypes": ["unknown:a", "unknown:b"]}]}}
    discovered = discover_inventory(state, runner=ambiguous, use_cache=False, planner_fields=True)
    assert discovered["query_budget_output"]["remaining"] == 4
    assert not discovered["source_environment"].get("index_sourcetype_field_inventory")




def test_focused_retrieval_query_cannot_expand_requested_scope(sources):
    settings.save_domain_setting(ROW, sources)
    settings.save_domain_setting({**ROW, "index": "neighbor"}, sources)
    catalog = planner_field_candidates("Show registered field notes for index=warehouse", sources,
                                       retrieval_query="What parcel was accepted in index=neighbor?")
    assert {c["index"] for c in catalog["candidates"]} == {"warehouse"}




def test_operator_outcome_and_general_vendor_event_role_remain_independently_discoverable(sources):
    profile = inventory(("windows", "XmlWinEventLog"))
    setting = {**ROW, "index": "windows", "sourcetype": "XmlWinEventLog", "capability": "authentication",
               "bindings": {"outcome": "EventCode"},
               "context": [{"field": "Channel", "value": "Security"}],
               "outcomes": {"success": "4624", "failure": "4625"},
               "field_notes": {"EventCode": {"description": "Sign-in decision in the Security channel",
                                            "aliases": ["access verdict"]}}}
    settings.save_domain_setting(setting, profile)
    for q in ["List the most frequent Windows event codes", "What were the most common access verdicts?"]:
        result = planner_field_candidates(q, profile)
        card = next(c for c in result["candidates"] if c["field"] == "EventCode")
        assert card["provenance"] == "operator_domain_setting"
        assert card["roles"] == ["outcome"] and card["aliases"] == ["access verdict"]
        assert card["context"] == setting["context"] and card["outcomes"] == setting["outcomes"]
        assert card["vendor_meaning"]["provenance"] == "vendor_alias_hint"
        assert card["vendor_meaning"]["roles"] == ["event_code"]
        assert "context" not in card["vendor_meaning"] and "outcomes" not in card["vendor_meaning"]
    settings.save_domain_setting({**setting, "enabled": False}, profile)
    after = planner_field_candidates("most frequent Windows event codes", profile)
    original = next(c for c in after["candidates"] if c["field"] == "EventCode")
    assert original["provenance"] == "vendor_alias_hint" and not original["context"]
    assert "vendor_meaning" not in original




def test_documented_format_hints_follow_observed_producer_across_renamed_sources(sources):
    source = "opaque:input"
    profile = inventory(("custom-a", source), ("custom-b", source))
    profile["index_sourcetype_semantics"] = {"custom-a": {source: {
        "observed_source_labels": ["XmlWinEventLog:Security"]}}}
    for concept, expected in [("channel", {"Channel", "LogName"}),
                              ("provider", {"Provider_Name", "ProviderName", "SourceName", "Provider"})]:
        answer = planner_field_candidates("What were the most common " + concept + "s?", profile,
                                          retrieval_query=concept)
        matches = {r["field"] for r in answer["candidates"] if r["provenance"] == "native_format_hint"
                   and concept in r["roles"] and r["index"] == "custom-a"}
        assert matches == expected
        assert not [r for r in answer["candidates"] if r["index"] == "custom-b"]
    # Reuse the same access context after a producer change. A descriptive
    # index name and stale catalog cannot rehabilitate the former family hint.
    profile["index_sourcetype_semantics"]["custom-a"][source]["observed_source_labels"] = ["opaque:feed"]
    assert not planner_field_candidates("Which provider?", profile)["candidates"]


def test_channel_alias_from_native_dictionary_and_conditional_operator_role_coexist(sources):
    profile = inventory(("warehouse", "XmlWinEventLog"))
    setting = {**ROW, "sourcetype": "XmlWinEventLog", "bindings": {"destination": "LogName"},
               "field_notes": {}, "context": [{"field": "feed", "value": "isolated-test"}]}
    settings.save_domain_setting(setting, profile)
    result = planner_field_candidates("What Windows channels were present?", profile, retrieval_query="channel")
    cards = {c["field"]: c for c in result["candidates"]}
    assert cards["Channel"]["provenance"] == "native_format_hint" and cards["Channel"]["roles"] == ["channel"]
    collided = cards["LogName"]
    assert collided["roles"] == ["destination"] and collided["context"] == setting["context"]
    assert collided["format_meaning"]["roles"] == ["channel"]
    assert collided["format_meaning"]["provenance"] == "native_format_hint"
    assert "context" not in collided["format_meaning"]



@pytest.mark.parametrize(("question", "index", "sourcetype", "field"), [
    ("What was the average reported by my Enphase meters?", "enphase", "enphase:envoy:meter", "voltage"),
    ("What was the average recorded by the manifold?", "plant", "manifold:stream", "pressure"),
])
def test_unbound_average_preserves_existing_native_discovery_and_answer_capacity(
        sources, monkeypatch, question, index, sourcetype, field):
    from analyst_requirements import build_analyst_requirement_contract
    from semantic_candidate_select import new_query_budget
    from source_inventory import discover_inventory

    monkeypatch.setenv("SPL_DOMAIN_FIELD_GROUNDING_ENABLED", "1")
    monkeypatch.setenv("OLLAMA_RAG_ENABLED", "1")
    calls = []
    def run(args, **meta):
        calls.append(meta["intent"])
        rows = ([{"index": index, "sourcetype": sourcetype}]
                if meta["intent"] == "source_inventory" else [{"field": field}])
        return {"structured": {"results": rows, "truncated": False, "total_rows": len(rows)}}

    contract = build_analyst_requirement_contract(question).to_dict()
    state = {"question": question, "analyst_requirement_contract": contract}
    for limit, expected in [(5, ["source_inventory"]), (6, ["source_inventory", "domain_catalog_field_discovery"])]:
        calls.clear()
        state["query_budget_output"] = {**new_query_budget(), "limit": limit, "remaining": limit}
        result = discover_inventory(state, runner=run, use_cache=False, planner_fields=True)
        assert calls == expected
        assert result["query_budget_output"]["remaining"] == 4
        receipt = result["source_inventory_receipt"]["catalog_field_discovery"]
        if limit == 5:
            assert receipt["reason"] == "numeric_field_and_answer_capacity_reserved"
        else:
            assert receipt["status"] == "observed"


def test_warm_lookup_skips_projection_and_revalidates_vendor_and_access(sources, monkeypatch):
    import domain_catalog_context as context
    visible = inventory(("web", "access_combined"))
    vendor = deepcopy(context.KNOWN_SOURCETYPE_SEMANTICS["access_combined"])
    monkeypatch.setitem(context.KNOWN_SOURCETYPE_SEMANTICS, "access_combined", vendor)
    calls = []
    original = context.refresh_catalog
    def refresh(*args, **kw):
        calls.append(kw["inputs_revision"])
        return original(*args, **kw)
    monkeypatch.setattr(context, "refresh_catalog", refresh)
    first = planner_field_candidates("HTTP status?", visible)
    assert first["candidates"] and len(calls) == 1
    assert planner_field_candidates("HTTP status?", deepcopy(visible)) == first
    assert len(calls) == 1
    vendor["field_aliases"]["status_code"].append("UpstreamResponse")
    changed = planner_field_candidates("UpstreamResponse?", visible)
    assert changed["candidates"][0]["field"] == "UpstreamResponse"
    assert changed["revision"] != first["revision"]
    assert len(calls) == 2
    assert not planner_field_candidates("UpstreamResponse?", inventory())["candidates"]
    assert len(calls) == 3


def test_catalog_refresh_error_does_not_reuse_last_good_candidates(sources, monkeypatch):
    import domain_catalog_context as context
    import sqlite3
    settings.save_domain_setting(ROW, sources)
    first = planner_field_candidates(QUESTION, sources)
    assert first["candidates"]
    settings.save_domain_setting({**ROW, "enabled": False}, sources)
    def interrupted(*args, **kwargs):
        raise sqlite3.OperationalError("simulated interrupted I/O")
    monkeypatch.setattr(context, "refresh_catalog", interrupted)
    assert planner_field_candidates(QUESTION, sources) == {
        "status": "unavailable", "candidates": [], "revision": "", "reason": "domain_catalog_unavailable"}


def test_operator_source_aliases_require_whole_authorized_source_and_current_edit(sources):
    from domain_catalog_context import operator_source_aliases

    saved = {**ROW, "context": [], "source_aliases": ["warehouse parcel counters"]}
    settings.save_domain_setting(saved, sources)
    pair = ("warehouse", SOURCE)
    question = "What was the average weight from warehouse parcel counters?"
    assert operator_source_aliases(question, sources) == {pair: saved["source_aliases"]}
    assert not operator_source_aliases(question, sources, allowed_pairs={("neighbor", SOURCE)})
    assert not operator_source_aliases(question, inventory(("neighbor", SOURCE), identity="limited"))
    assert not operator_source_aliases(question, {"indexes": sources["indexes"]})
    assert "source_aliases" not in settings.visible_settings("application", sources)[0]
    assert operator_source_aliases("in index=neighbor", sources) == {}
    # Existing clients omit new keys. Two editors may change different
    # definitions; concurrent edits of the same source names must be detected.
    legacy = {k: v for k, v in saved.items() if k not in ("source_aliases", "field_notes")}
    assert settings.save_domain_setting(legacy, sources)["source_aliases"] == saved["source_aliases"]
    settings.save_domain_setting({**legacy, "source_aliases": ["dock observations"],
                                  "expected_source_aliases": saved["source_aliases"]}, sources)
    with pytest.raises(ValueError, match="Reload"):
        settings.save_domain_setting({**legacy, "source_aliases": [], "expected_source_aliases": saved["source_aliases"]}, sources)
    assert operator_source_aliases(question, sources) == {pair: ["dock observations"]}
    for change in ({"enabled": False}, {"context": [{"field": "phase", "value": "signed"}]},
                   {"outcomes": {"success": "arrived"}}, {"source_aliases": []}):
        settings.save_domain_setting({**saved, **change}, sources)
        assert operator_source_aliases(question, sources) == {}


@pytest.mark.parametrize("aliases", ["terminal metrics", [""], ["a\nb"], ["x"*81], ["alias"]*13,
                                     ["Desk  Counter", "desk counter"]])
def test_invalid_source_aliases_preserve_current_mapping(sources, aliases):
    current = settings.save_domain_setting({**ROW, "source_aliases": ["parcel counters"]}, sources)
    with pytest.raises(ValueError):
        settings.save_domain_setting({**ROW, "source_aliases": aliases}, sources)
    assert settings.load_domain_settings() == [current]
