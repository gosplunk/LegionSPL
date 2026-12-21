"""Field samples propose membership. Verified mappings, exact receipts and current permission own replay."""
from copy import deepcopy

import pytest

import scalar_family_discovery as family
from source_selection import digest

REQUEST = {"source":"wick gauges","measure":"humidity"}
PAIRS = [("p","a"),("p","b"),("p","c")]
FIELDS = {"device":"wick gauge","quantity":"humidity","scale":"percent","v8":32,"mode":"surface"}
OTHER = {"device":"oven","quantity":"temperature","scale":"C","v8":71,"mode":"surface"}
PROPOSAL = {"status":"member","family":"device=wick gauge","quantity":"quantity=humidity",
            "units":"scale=percent","operand":"v8","classes":"mode = surface"}


@pytest.fixture()
def site(tmp_path,monkeypatch):
    monkeypatch.setenv("AGTSMITH_SCALAR_FAMILY_CACHE_DIR",str(tmp_path/"cache"))
    monkeypatch.setattr(family,"load_domain_settings",lambda:[])
    profile = {"indexes":[{"index":"p","sourcetypes":["a","b","c"]}],
               "inventory_receipt":{"interface":"search_visible_tstats_metadata","status":"observed",
                                    "identity":"local","response_sha256":"x","authorization_refreshed":True,"truncated":False}}
    state = {"question":"What was the average humidity reported by our wick gauges in the last day?",
             "source_environment":profile}
    rows = [dict(index=i,sourcetype=s,lg_sample_total="3",lg_sample_count="1",**(FIELDS if s!="c" else OTHER))
            for i,s in PAIRS]
    scope=family._scope(state,REQUEST)
    profile["family_sample_receipt"]={"status":"observed","scope":scope["id"],
        "samples":family._sample_cards(rows,PAIRS,REQUEST)}
    return state


def model(**kwargs):
    assert "source" not in kwargs["user_payload"]["sources"]["s1"]["observed_fields"]
    return {"s1":dict(PROPOSAL), "s2":dict(PROPOSAL),
            "s3":{"status":"other_measure","quantity":"quantity=temperature"}}


def planned(site,who=model):
    r=family.plan(site,REQUEST,[("local","planner")],who)
    site["planner_output"]={"scalar_family_discovery":r}
    return r


def test_verified_cache_refreshes_authority_and_honors_corrections(site,monkeypatch):
    r=planned(site)
    assert [(m["sourcetype"],m["field"]) for m in r["members"]] == [("a","v8"),("b","v8")]
    assert not r["gaps"] and family.resolve(site,REQUEST)==r
    holding={"family":{"verified":[r["members"][0]]}}
    family.remember_verified(site,REQUEST,holding)
    assert not family._cache(r["scope"]).exists()
    family.remember_verified(site,REQUEST,{"family":{"verified":r["members"]}})
    def unavailable(**_):
        raise AssertionError("A cached mapping must not invoke inference")
    card = site["source_environment"]["family_sample_receipt"]["samples"][0]
    card["fields"]["v8"]=["43", "58"]
    card["uniform"].pop("v8",None)
    warm = planned(site,unavailable)
    assert warm["origin"]=="verified_mapping_reused" and warm["members"]==r["members"]
    assert not family.public_receipt(warm)["fresh_model_call"]
    monkeypatch.setattr(family,"load_domain_settings",lambda:[{"index":"p","sourcetype":"a","enabled":False}])
    assert family.resolve(site,REQUEST)=={}
    site["source_environment"]["inventory_receipt"]["identity"]="different_connection"
    assert not family.plan(site,REQUEST,[],unavailable)


@pytest.mark.parametrize("changed",["no_literal","contradiction","sample_only","invented_operand"])
def test_unproved_classifications_remain_gaps(site,changed):
    def proposal(**kw):
        raw=model(**kw)
        if changed=="contradiction":
            raw["s1"]={"status":"other_measure","quantity":"quantity=humidity"}
        if changed=="no_literal":
            raw["s3"]={"status":"other_family"}
        if changed=="invented_operand":
            raw["s1"]["operand"]="unauthorized"
        return raw
    if changed=="sample_only":
        site["source_environment"]["family_sample_receipt"]["samples"][2]["uniform"]={}
    res=planned(site,proposal)
    assert res["gaps"] and res["evidence"][2 if changed in ("no_literal","sample_only") else 0]["status"]=="unresolved"


def test_two_observed_units_offer_authoritative_choices(site):
    receipt=site["source_environment"]["family_sample_receipt"]
    receipt["samples"][1]["fields"]["scale"]=["fraction"]
    def proposal(**kw):
        raw=model(**kw);raw["s2"]["units"]="scale=fraction"
        return raw
    first=planned(site,proposal)
    assert [o["label"] for o in first["ambiguity"]["choices"]]==["fraction","percent"]
    site["clarification_context"]={"scalar_family_unit":"percent"}
    narrowed=planned(site,proposal)
    assert "ambiguity" not in narrowed and [m["sourcetype"] for m in narrowed["members"]]==["a"]
    assert narrowed["selected_unit"]=="percent"


def test_warm_planner_node_attributes_only_the_original_model(site, monkeypatch):
    import langgraph_multi_model_soc as graph
    monkeypatch.setattr(graph,"RAG_ENABLED",True)
    import planner_domain_fields
    monkeypatch.setattr(planner_domain_fields,"domain_field_grounding_enabled",lambda: True)
    monkeypatch.setattr(graph,"average_requirement",lambda _: REQUEST)
    monkeypatch.setattr(graph,"_planner_role_candidates",lambda: [("local","planner")])
    first=planned(site)
    family.remember_verified(site, REQUEST, {"family":{"verified":first["members"]}})
    result=graph.planner_node(site)
    output=result["planner_output"]
    assert output["planner_model_used"]=="" and result["raw_planner_proposal"]=={}
    r=family.public_receipt(output["scalar_family_discovery"])
    assert r["model"]=="local" and not r["fresh_model_call"]


def test_matched_concepts_and_separate_reading_class_are_carried_into_model_schema(site):
    def choices(**kw):
        source = kw["response_schema"]["properties"]["s1"]["properties"]
        assert source["status"]["enum"] == ["member"]
        assert not any(v.startswith("quantity =") for v in source["classes"]["enum"])
        assert not any(v.startswith("device =") for v in source["classes"]["enum"])
        assert "mode = surface" in source["classes"]["enum"]
        other = kw["response_schema"]["properties"]["s3"]["properties"]
        assert "uncertain" in other["status"]["enum"]
        assert "quantity=temperature" in other["quantity"]["enum"]
        assert "device=oven" not in other["quantity"]["enum"]
        return model(**kw)
    assert len(planned(site, choices)["members"]) == 2


def test_unique_contract_literals_are_explicit_and_semantic_roles_can_abstain(site):
    def proposal(**kw):
        props = kw["response_schema"]["properties"]["s1"]["properties"]
        assert props["family"]["enum"] == ["device=wick gauge"]
        assert props["quantity"]["enum"] == ["quantity=humidity"]
        assert family.UNKNOWN in props["units"]["enum"]
        assert family.UNKNOWN in props["operand"]["enum"]
        assert "scale=percent" in kw["user_payload"]["sources"]["s1"]["role_choices"]["units"]
        raw = model(**kw)
        raw["s1"]["units"] = family.UNKNOWN
        return raw
    r = planned(site,proposal)
    assert [m["sourcetype"] for m in r["members"]] == ["b"]
    assert [g["sourcetype"] for g in r["gaps"]] == ["a"]
