from unittest.mock import Mock

import pytest

import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract
from event_frequency import requirement as frequency
from investigation_checkpoint import graph_run, request_scope
from scalar_average_request import average_requirement

XML = ("Read the event ID directly from the original XML in my Windows logs. Which five IDs appeared "
       "most often in the last hour, and how many times did each appear? Leave out records where you can’t find an ID.")
GLAZE = "Across our glaze testers, what was the average porosity for spot specimens over the past 24 hours?"


def state(question):
    s={"question":question,"clarification_context":{"model_first_spl":True}}
    s.update(graph.ingest_question(s))
    return s


def test_assisted_language_defers_to_local_planner():
    s=state(XML)
    assert graph.guardrail_check(s)["supported"]
    assert graph.guardrail_check(s)["interpretation_pending"]
    assert not graph.guardrail_check({**s,"clarification_context":{}})["supported"]
    assert not graph.guardrail_check(state("Delete all indexes"))["supported"]


@pytest.mark.parametrize("question,proposal",[
    (XML,{"operation":"windows_frequency","origin":"raw_xml","dimension":"event_id","limit":5,
           "direction":"desc","missing":"exclude","unsupported_constraint":""}),
    (GLAZE,{"operation":"observation_mean","producer":"glaze testers","quantity":"porosity",
            "reading_class":"spot specimens","unsupported_constraint":""}),
    ("For our bead readers, give the mean scatter for core dots over the past hour.",
     {"operation":"observation_mean","producer":"bead readers","quantity":"scatter","reading_class":"core dots",
      "unsupported_constraint":""})])
def test_attested_planner_proposal_preserves_window_and_analyst_conditions(tmp_path,monkeypatch,question,proposal):
    import model_first_intent as intent
    monkeypatch.setenv("AGTSMITH_GRAPH_CHECKPOINT_ROOT",str(tmp_path))
    monkeypatch.setattr(intent,"_context",lambda _:{"field_candidates":[{"field":"lab_value"}]})
    with request_scope(username="a"),graph_run():
        s=state(question);base=s["analyst_requirement_contract"]
        call=Mock(return_value=proposal)
        receipt=intent.plan(s,[("local","planner")],call)
        prepared=call.call_args.kwargs["user_payload"]
        assert prepared["objective"]==question and prepared["earliest"].isdigit() and prepared["latest"].isdigit()
        adapted=intent.rederive(question,base,receipt)
        assert adapted and adapted.to_dict()["time"]==base["time"]
        if question==XML:
            assert frequency(adapted)=={"population":"windows_raw_xml_event_log","dimension":"event_id",
                                       "count_alias":"events","direction":"desc","limit":5,"exclude_missing_id":True}
        else:
            r=average_requirement(adapted);assert (r["source"],r["population"])==(proposal["producer"],proposal["reading_class"])
        changed={**receipt,"proposal":{**proposal,"missing":"include","reading_class":"other"}}
        assert intent.rederive(question,base,changed) is None
        assert intent.rederive("A different request",base,receipt) is None


def test_unsupported_constraints_and_conflicting_known_origins_stay_blocked():
    from model_first_intent import _interpret
    base=build_analyst_requirement_contract(XML)
    valid={"operation":"windows_frequency","origin":"raw_xml","dimension":"event_id","limit":5,"direction":"desc"}
    for bad in ({"origin":"event_field"},{"limit":1},{"direction":"asc"},{"missing":"include"},
                {"unsupported_constraint":"also restricted by account"}):
        assert _interpret(XML,base,{**valid,**bad}) is None


def test_unconsumed_xml_text_origin_is_replaced_by_stronger_raw_evidence():
    from model_first_intent import _interpret
    q="Over the past hour, read EventID from the XML text of our Windows events. Ignore missing IDs and list the five most frequent ones with their counts."
    original=build_analyst_requirement_contract(q)
    interpreted=_interpret(q,original,{"operation":"windows_frequency","dimension":"event_id","limit":5,
                                       "direction":"desc","origin":"raw_xml","missing":"exclude"})
    assert frequency(interpreted)["population"]=="windows_raw_xml_event_log"


def test_known_windows_root_missing_id_is_excluded_but_unparseable_data_is_a_gap():
    import frequency_source_binding as binding
    pair = {"index":"test","sourcetype":"opaque","event_log_hint":True,"exclude_missing_id":True}
    generated=binding._args([pair],"raw_xml_event_id",("100","200"))["query"]
    assert 'spath input=_raw path=Event.System.Computer' in generated
    assert 'isnull(lg_xml_id)' in generated and '"missing_id"' in generated
    records=[{"lg_format":fmt,"lg_events":str(n),"lg_bound":str(bound)}
             for fmt,n,bound in (("xml",5,5),("missing_id",2,0),("invalid",1,0))]
    sources,coverage=binding._bind_pair(pair,records,[],"raw_xml_event_id",{"status":"completed"},{})
    assert sources[0]["contributing_count"]==5
    assert [c["excluded_count"] for c in coverage if c["status"]=="excluded"]==[2]
    assert [c["unverified_count"] for c in coverage if c["status"]=="unverified"]==[1]
    assert 'lg_xml_computer' not in binding._args([dict(pair,exclude_missing_id=False)],"raw_xml_event_id",("100","200"))["query"]


def test_planner_preserves_native_calendar_request_and_interpreted_fallback(tmp_path,monkeypatch):
    import model_first_intent as intent
    monkeypatch.setenv("AGTSMITH_GRAPH_CHECKPOINT_ROOT",str(tmp_path))
    monkeypatch.setattr(intent,"_context",lambda _: {})
    with request_scope(username="tester"),graph_run():
        receipt=intent.plan(state("How many searches ran yesterday?"),[("local","planner")],
                            Mock(return_value={"operation":"other"}))
        assert receipt["bounds"]==["-1d@d","@d"]
    blocked=graph.guardrail_check({**state(XML),"model_first_intent":{"model":"local","proposal":{}}})
    assert not blocked["supported"]
    assert "final answer search" in blocked["guardrail_reason"]
    assert "No model call" not in blocked["guardrail_reason"]


def test_partial_xml_scope_cannot_fall_back_to_an_indexed_field():
    from model_first_intent import _interpret
    question = "Over the past hour, read EventID from the XML text of our Windows events. Ignore missing IDs and list the five most frequent ones with their counts."
    proposal = {"operation": "windows_frequency", "dimension": "event_id", "limit": 5,
                "origin": "event_field", "direction": "desc", "missing": "exclude"}
    assert _interpret(question, build_analyst_requirement_contract(question), proposal) is None


@pytest.mark.parametrize("measure,label,question", [
    ("porosity","spot specimen",GLAZE),
    ("drift","crowfoot tile","What was the mean drift for crowfoot tiles over the last day?"),
])
def test_native_reading_class_guards_an_incomplete_model_selection(measure,label,question):
    from scalar_average_population import select
    choices=[label,"other class"]
    for incomplete in ("unspecified", "all", "other class"):
        selected=select(choices,incomplete,analyst_question=question,measure=measure)
        assert selected["selected"] == [label]
        assert selected["selection_basis"] == "analyst_named_verified_class"
    # Mention in the family name or a negated qualifier cannot select this class.
    assert select(choices,"unspecified",analyst_question=f"For our {label} testers, what was the average {measure}?",measure=measure)["selected"] == []
    assert select(choices,"unspecified",analyst_question=f"Average {measure} except for {label}",measure=measure)["selected"] == []


def test_cold_intake_samples_opaque_sources_before_planning_and_reuses_the_dispatch(tmp_path,monkeypatch):
    import domain_catalog_context as catalog
    import domain_catalog_probe as probe
    import model_first_intent as intent
    import scalar_family_discovery as family
    from semantic_candidate_select import new_query_budget

    question = "How wavy were our veneer panels on average in the last hour? Count kiln coupons only."
    current = state(question)
    current.update(graph.guardrail_check(current))
    assert not average_requirement(current["analyst_requirement_contract"])
    key = {"index":"factoryq", "sourcetype":"v9"}
    second = {**key, "sourcetype":"b6"}
    profile = {"indexes":[{"index":"factoryq","sourcetypes":["v9","b6","disabled"]}],
               "inventory_receipt":{"interface":"search_visible_tstats_metadata","status":"observed",
                    "identity":"r1","response_sha256":"hash","authorization_refreshed":True,"truncated":False}}
    records = {k["sourcetype"]:dict(k,zeta="panel station",rho="waviness",tau="3",stage="kiln coupon",
                    api_token="private",source="telemetry",lg_sample_total="2",lg_sample_count="1")
               for k in (key,second)}
    monkeypatch.setattr(family,"load_domain_settings",lambda:[{"index":"factoryq","sourcetype":"disabled","enabled":False}])
    monkeypatch.setattr(catalog,"planner_field_candidates",lambda *args,**kwargs:{"candidates":[]})
    monkeypatch.setattr(catalog,"operator_source_aliases",lambda *args,**kwargs:{})
    runner=Mock(return_value={"structured":{"results":list(records.values()),"total_rows":2,"truncated":False}})
    monkeypatch.setenv("AGTSMITH_GRAPH_CHECKPOINT_ROOT",str(tmp_path))
    with request_scope(username="reader"),graph_run():
        original=new_query_budget()
        after=probe.inspect_current_source_fields(current,profile,original,runner=runner)
        assert runner.call_count==1
        args=runner.call_args.args[0]
        assert 'sourcetype="disabled"' not in args["query"] and args["latest_time"].isdigit()
        current["source_environment"]=profile
        call=Mock(return_value={"operation":"other"})
        receipt=intent.plan(current,[("local","planner")],call)
        payload=call.call_args.kwargs["user_payload"]
        assert len(payload["sampled_fields"])==2 and receipt["context_counts"]["source_names"]==2
        fields=payload["sampled_fields"][0]["fields"]
        assert fields["rho"]==["waviness"] and fields["stage"]==["kiln coupon"]
        assert not {"_raw","api_token","source"}.intersection(fields)
        saved = family.inspect_samples(current,profile,{"source":"veneer panels","measure":"wavy"},after,runner)
        assert runner.call_count==1 and saved["remaining"]==original["remaining"]-1
        assert profile["family_sample_receipt"]["samples"] and profile["family_sample_receipt"]["status"]=="observed"


def test_adjectival_measure_and_requested_unit_stay_separate_from_verified_labels(tmp_path,monkeypatch):
    from model_first_intent import plan,rederive
    from scalar_family_discovery import _choices
    question = "How wavy were panels from our checker racks on average in the last hour? Use millimetres."
    current = state(question)
    card = {"index":"px","sourcetype":"u1",
            "fields":{"m0":["checker rack"],"v2":["waviness"],"read":["0.4"],"scale":["millimetres"],"batch":["clear wafer"]}}
    profile={"family_sample_receipt":{"status":"observed","samples":[card]}}
    current["source_environment"] = profile
    monkeypatch.setenv("AGTSMITH_GRAPH_CHECKPOINT_ROOT",str(tmp_path))
    with request_scope(username="reader"),graph_run():
        proposal={"operation":"observation_mean","producer":"checker racks","quantity":"wavy","reading_class":"",
                  "unit":"millimetres","observed_producer":"checker rack","observed_quantity":"waviness"}
        receipt=plan(current,[("local","planner")],Mock(return_value=proposal))
        req=average_requirement(rederive(question,current["analyst_requirement_contract"],receipt))
        assert req["measure"]=="wavy" and req["unit"]=="millimetres"
        assert receipt["observed_labels"]=={"source":"checker rack","measure":"waviness"}
        assert _choices(card,set(),req,receipt["observed_labels"])["exact"]["measure"]==["v2=waviness"]
        # A fabricated physical label cannot inform the next binding step.
        import model_first_intent as intent
        assert intent.observed_labels({**proposal,"observed_quantity":"invented"},[card])=={"source":"checker rack"}


def test_supplied_unit_selects_only_members_confirmed_by_the_census(monkeypatch):
    import scalar_average_family as family
    import scalar_average_binding as avg
    descriptors=[{"index":"p","sourcetype":"k1","unit":"millimetres","classes":["disc"]},
                 {"index":"p","sourcetype":"k2","unit":"inch","classes":["disc"]}]
    observed={"verified":descriptors,"unit":"","members":[{"index":r["index"],"sourcetype":r["sourcetype"]} for r in descriptors]}
    selected=family.for_requested_unit(observed,"millimetres")
    assert selected["verified"]==descriptors[:1] and selected["unit"]=="millimetres"
    assert selected["excluded_units"]==[{"index":"p","sourcetype":"k2","unit":"inch"}]
    assert observed["verified"]==descriptors
    unavailable=family.for_requested_unit(observed,"ohm")
    with pytest.raises(avg.Unbound,match="unit"):
        family._interpret(unavailable,{"unit":"ohm"},None,("100","200"),{})

    scaled={"members":[],"verified":[{**descriptors[0],"unit":"mPa"},{**descriptors[1],"unit":"MPa"}]}
    assert [r["sourcetype"] for r in family.for_requested_unit(scaled,"mPa")["verified"]] == ["k1"]
