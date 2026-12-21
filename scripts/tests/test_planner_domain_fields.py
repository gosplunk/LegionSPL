"""The assisted planner can nominate only source-qualified fields actually offered."""
import json

import pytest

from planner_domain_fields import compact_fields, grounding_receipt, public_grounding


QUESTION = "What were the five most common Windows event IDs in the last hour, and how many times did each occur?"


@pytest.fixture
def catalog():
    def card(index, field):
        return {"index": index, "sourcetype": "app", "field": field, "roles": ["event_id"],
                "description": "Producer identifier for the recorded event.", "provenance": "operator_field_note"}
    return {"status": "available", "revision": "fixture-r1", "candidates": [
        card("north", "ProcessId"), card("north", "ProcessID"), card("south", "ProcessID"),
    ]}


def proposal(ref="f1", rival="f2", status="proposed"):
    return {"ref": ref, "rival": rival, "status": status, "reason": "Compare to the producer's type identifier.",
            "role": "event_id"}


def test_normal_planner_consumes_catalog_before_call_and_returns_checked_source_fields(catalog, monkeypatch):
    import langgraph_multi_model_soc as flow
    import domain_catalog_context

    state = flow.ingest_question({"question": QUESTION})
    inventory = {"inventory_receipt": {"status": "observed", "authorization_refreshed": True, "identity": "test"}}
    state.update(question=QUESTION, source_environment=inventory)
    seen = []
    def retrieve(question, scope, **_):
        assert question == QUESTION and scope is inventory
        return catalog
    def answer(**call):
        fields = call["user_payload"]["domain_fields"]
        assert fields["f1"]["field"] == "ProcessId"
        assert fields["f2"]["field"] == "ProcessID"
        assert "domain_fields" in call["context_manifest"]["section_hashes"]
        assert call["strict_response"] is True
        schema = call["response_schema"]["properties"]["source_decisions"]
        assert schema["required"] == ["source_1", "source_2"]
        assert schema["properties"]["source_1"]["properties"]["rival"]["enum"] == ["f1","f2",""]
        assert "analytical_plan" not in call["system_prompt"]
        seen.append(call)
        return {"source_decisions":{
            "source_1":{"status":"proposed", "ref":"f1", "rival":"f2", "reason":proposal()["reason"]},
            "source_2":{"status":"abstained", "ref":"", "rival":"", "reason":"No usable definition."},
        }}
    monkeypatch.setattr(domain_catalog_context, "planner_field_candidates", retrieve)
    monkeypatch.setattr(flow, "_planner_role_candidates", lambda: [("fixture-planner", "planner")])
    monkeypatch.setattr(flow, "_call_ollama_json", answer)
    monkeypatch.setattr(flow, "RAG_ENABLED", True)
    result = flow.planner_node(state)["planner_output"]["domain_field_grounding"]
    assert len(seen) == 1
    assert result["status"] == "model_proposed" and result["model"] == "fixture-planner"
    assert result["authority"] == "advisory"
    assert result["choices"][1]["field"] == "" and result["choices"][1]["status"] == "abstained"
    assert result["choices"][:1] == [{"index": "north", "sourcetype": "app", "role": "event_id", "field": "ProcessId",
                                  "rival": "ProcessID", "status": "proposed", "reason": proposal()["reason"],
                                  "provenance": "operator_field_note"}]


@pytest.mark.parametrize("invalid", [
    [proposal("missing")], [proposal(rival="f3")], [proposal(rival="f1")], [proposal(ref=[])],
    [proposal(), proposal("f2", "f1")], [{"role": "event_id", "field": "rawSecret", "status": "proposed"}],
    [proposal()]*11,
])
def test_ungrounded_duplicate_or_cross_source_predictions_cannot_nominate(catalog, invalid):
    result = grounding_receipt(catalog, compact_fields(catalog), {"domain_field_choices": invalid}, "planner")
    assert result["choices"] == [] and result["status"] == "no_model_choice"


def test_explicit_abstention_and_no_model_response(catalog):
    fields = compact_fields(catalog)
    output = {"domain_field_choices": [proposal(status="abstained")]}
    abstain = grounding_receipt(catalog, fields, output, "planner")
    assert abstain["choices"][0]["field"] == "" and abstain["status"] == "model_abstained"
    fallback = grounding_receipt(catalog, fields, output, "")
    assert fallback["choices"] == [] and fallback["status"] == "no_model_response" and not fallback["model"]


def test_public_graph_receipt_is_bounded_and_advisory(catalog):
    from public_result_projection import project_public_result
    source = grounding_receipt(catalog, compact_fields(catalog), {"domain_field_choices": [proposal()]}, "planner")
    source["raw_payload"] = "private marker"
    source["choices"][0]["raw_example"] = "private marker"
    public = project_public_result({"question": QUESTION, "domain_field_grounding": source,
                                    "execution_status": "not_executed"})
    assert public["domain_field_grounding"]["choices"][0]["rival"] == "ProcessID"
    assert "private marker" not in json.dumps(public["domain_field_grounding"])
    assert public_grounding({"authority":"verified", "choices":[]}) == {}


def test_sequence_schema_allows_only_offered_ids_and_retains_operator_sequence_path(catalog, monkeypatch):
    import authentication_sequence
    import domain_investigation
    import domain_catalog_context
    from copy import deepcopy
    pair = {"index":"north", "sourcetype":"app"}
    def retrieve(question, inventory, *, allowed_pairs, limit):
        assert allowed_pairs == {("north", "app")}
        result = deepcopy(catalog)
        result["candidates"] = result["candidates"][:2]
        return result
    monkeypatch.setattr(domain_catalog_context, "planner_field_candidates", retrieve)
    monkeypatch.setattr(domain_investigation, "sequence_candidates", lambda *args: [{"dataset":pair}])
    def call(**kwargs):
        schema = kwargs["response_schema"]["properties"]["domain_field_choices"]["items"]["properties"]
        assert schema["ref"]["enum"] == ["f1","f2"]
        return {"selected":["source_1"], "reason":"Inspect this source.", "domain_field_choices":[proposal()]}
    result = authentication_sequence.plan_source_probes(
        {"question":"Which machines accepted sign-ins after repeated failures?",
         "analyst_requirement_contract":{"authentication_sequence":{}}, "source_environment":{"indexes":[]}},
        [("planner","planner")], call)
    assert result["selected_sources"] == [pair]
    assert result["domain_field_grounding"]["choices"][0]["field"] == "ProcessId"


@pytest.mark.parametrize("key", ["SPL_DOMAIN_FIELD_GROUNDING_ENABLED", "OLLAMA_RAG_ENABLED"])
def test_switch_preserves_existing_planner_without_catalog(monkeypatch, key):
    import langgraph_multi_model_soc as flow
    import domain_catalog_context
    from planner_domain_fields import domain_field_grounding_enabled
    monkeypatch.setenv("SPL_DOMAIN_FIELD_GROUNDING_ENABLED", "1")
    monkeypatch.setenv("OLLAMA_RAG_ENABLED", "1")
    monkeypatch.setenv(key, "off")
    assert not domain_field_grounding_enabled()
    monkeypatch.setattr(flow, "RAG_ENABLED", key != "OLLAMA_RAG_ENABLED")
    monkeypatch.setattr(domain_catalog_context, "planner_field_candidates",
                        lambda *args, **kwargs: pytest.fail("Catalog shouldn't be read"))
    monkeypatch.setattr(flow, "_planner_role_candidates", lambda: [("fixture-planner", "planner")])
    rag_calls = []
    def rag(*args, **kwargs):
        rag_calls.append(args)
        return "existing guidance"
    monkeypatch.setattr(flow, "build_role_rag_context", rag)
    def answer(**call):
        assert "domain_fields" not in call["user_payload"]
        assert "domain_field_choices" not in call["system_prompt"]
        return {"selected_tool": "splunk_get_metadata", "domain_field_choices": [proposal()]}
    monkeypatch.setattr(flow, "_call_ollama_json", answer)
    state = flow.ingest_question({"question": QUESTION})
    state.update(question=QUESTION, source_environment={"indexes": []})
    result = flow.planner_node(state)["planner_output"]
    assert "domain_field_grounding" not in result
    assert bool(rag_calls) == (key != "OLLAMA_RAG_ENABLED")


def test_population_hints_retain_rivals_in_renamed_sources_with_many_unrelated_collectors(monkeypatch):
    from planner_domain_fields import catalog_for_planner
    import domain_catalog_context
    observed = {"status":"observed","authorization_refreshed":True,"identity":"test-scrubbed"}
    event_pairs = [("north","opaque-a"),("south","opaque-b")]
    collectors = [("other" + str(i),"collector") for i in range(30)]
    inventory = {"indexes":[{"index":i,"sourcetypes":[st]} for i,st in [*collectors,*event_pairs]],
                 "inventory_receipt":observed, "index_sourcetype_semantics":{
                    i:{st:{"observed_source_labels":["XmlWinEventLog:Security"]}} for i,st in event_pairs}}
    def retrieve(question, profile, *, allowed_pairs, retrieval_query, limit):
        assert question == QUESTION and profile is inventory
        assert allowed_pairs == set(event_pairs)
        assert "event code" in retrieval_query
        return {"status":"available","revision":"r1","candidates":[
            {"index":i,"sourcetype":st,"field":field,"roles":["event_id"]} for i,st in sorted(allowed_pairs)
            for field in ("x17","x48")]}
    monkeypatch.setattr(domain_catalog_context, "planner_field_candidates", retrieve)
    fields = compact_fields(catalog_for_planner({"question":QUESTION,"source_environment":inventory},
                                              requested_frequency={"dimension":"event_id"}))
    assert [(f["index"],f["field"]) for f in fields.values()] == [
        ("north","x17"),("north","x48"),("south","x17"),("south","x48")]


def test_invalid_frequency_choice_never_becomes_a_synthetic_abstention(catalog):
    from planner_domain_fields import checked_source_decisions, field_comparison_task
    fields = compact_fields(catalog)
    payload, schema = field_comparison_task(QUESTION, {"dimension":"event_id"}, fields)
    sources = payload["sources_to_assess"]
    decisions = {"source_1":{"status":"proposed","ref":"f1","rival":"f3","reason":"Different source."},
                 "source_2":{"status":"abstained","ref":"","rival":"","reason":"Unknown."}}
    with pytest.raises(ValueError):
        checked_source_decisions({"source_decisions":decisions}, sources, "event_id")
    with pytest.raises(ValueError):
        checked_source_decisions({"source_decisions":{}}, sources, "event_id")


def test_two_meanings_preserve_conditions_provenance_and_attribution(catalog):
    from planner_domain_fields import checked_source_decisions, field_comparison_task
    first = catalog["candidates"][0]
    first.update(provenance="operator_domain_setting", roles=["outcome"],
                 context=[{"field":"feed","value":"security"}], outcomes={"success":"test-event"},
                 vendor_meaning={"roles":["event_code"],"description":"Vendor event identifier"})
    fields = compact_fields(catalog)
    primary = fields["f1"]
    assert primary["roles"] == ["outcome"] and primary["context"] == first["context"]
    assert primary["outcomes"] == first["outcomes"]
    vendor = primary["vendor_meaning"]
    assert vendor == {"provenance":"vendor_alias_hint","roles":["event_code"],"description":"Vendor event identifier"}
    payload, schema = field_comparison_task(QUESTION, {"dimension":"event_id"}, fields)
    assert "meaning_basis" in schema["properties"]["source_decisions"]["properties"]["source_1"]["required"]
    decisions = {"source_1":{"status":"proposed","ref":"f1","rival":"f2","reason":"Compare the vendor role.",
                             "meaning_basis":"vendor_alias_hint"},
                 "source_2":{"status":"abstained","ref":"","rival":"","reason":"Unknown."}}
    clean = checked_source_decisions({"source_decisions": decisions}, payload["sources_to_assess"], "event_id")
    trace = grounding_receipt(catalog, fields, {"domain_field_choices": clean}, "planner")
    assert trace["choices"][0]["provenance"] == "vendor_alias_hint"
    clean[0].pop("meaning_basis")
    unknown = grounding_receipt(catalog, fields, {"domain_field_choices": clean}, "planner")
    assert unknown["choices"][0]["provenance"] == ""


def test_format_prior_cannot_relabel_a_different_source_definition(catalog):
    from planner_domain_fields import field_comparison_task
    first = catalog["candidates"][0]
    first.update(provenance="operator_field_note", context=[{"field":"feed","value":"internal"}],
                 format_meaning={"roles":["provider"],"description":"Candidate from a producer format."})
    fields = compact_fields(catalog)
    assert fields["f1"]["format_meaning"]["provenance"] == "native_format_hint"
    role_schema = field_comparison_task(QUESTION, {"dimension":"provider"}, fields)[1]
    values = role_schema["properties"]["source_decisions"]["properties"]["source_1"]["properties"]["meaning_basis"]["enum"]
    assert set(values) == {"primary", "native_format_hint", "none"}
    source = {"domain_field_choices":[dict(proposal(), meaning_basis="native_format_hint")]}
    assert grounding_receipt(catalog, fields, source, "p")["choices"][0]["provenance"] == "native_format_hint"
    source["domain_field_choices"][0]["meaning_basis"] = "vendor_alias_hint"
    assert grounding_receipt(catalog, fields, source, "p")["choices"][0]["provenance"] == ""
