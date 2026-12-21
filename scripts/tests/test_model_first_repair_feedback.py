from copy import deepcopy
import pytest

def packet(sources, query):
    from model_first_writer import repair_payload

    payload = {"grounded_operation": {"operation": "average", "sources": sources,
               "selected": ["whole"], "columns": ["average", "readings"]}, "original_question": "A mean?"}
    before = deepcopy(payload)
    repair = repair_payload(payload, query, "original error")
    assert payload == before
    assert repair["failed_candidate"] == query and repair["validation_error"] == "original error"
    return repair.get("verified_mismatches", [])


SRC = dict(index="a1", sourcetype="b1", field="v", class_field="kind",
           classes=["whole", "part"], cardinality=2, missing=0)
SEARCH = 'index=a1 sourcetype=b1 (kind="whole" OR kind="part")'


def test_class_and_count_are_independent():
    query = SEARCH + " | stats count as readings, avg(v) as average"
    facts = packet([SRC], query)
    assert [f["issue"] for f in facts] == ["reading_classes"]
    assert facts[0]["source"] == {"index":"a1", "sourcetype":"b1"}
    assert 'kind="whole" OR kind="part"' in facts[0]["expression"]
    assert "part" in facts[0]["effect"] and "whole" in facts[0]["requirement"]
    assert facts[0]["preserve_verbatim"] == "count as readings"
    assert "count(v)" in facts[0]["observation_count"] and "2" in facts[0]["observation_count"]

    copied = query.replace("count as", "count(v) as")
    facts = packet([SRC], copied)
    assert [f["issue"] for f in facts] == ["reading_classes", "observation_count"]
    assert "count(v)" in facts[1]["expression"] and "2" in facts[1]["effect"]
    narrowed = copied.replace(' (kind="whole" OR kind="part")', ' kind="whole"')
    assert [f["issue"] for f in packet([SRC], narrowed)] == ["observation_count"]
    assert packet([SRC], narrowed.replace("count(v)", "count")) == []


def test_source_local_filter_and_numeric_operand():
    b = dict(SRC, sourcetype="b2", field="vv", class_field="otherkind", measure_field="title2")
    a = dict(SRC, measure_field="title", measure_value="bend", cardinality=1)
    query = ('(index=a1 sourcetype=b1) OR (index=a1 sourcetype=b2)'
             ' | where kind="whole" OR otherkind="whole"'
             ' | eval angle=coalesce(title, vv) | stats avg(angle) AS average count(angle) AS readings')
    facts = packet([a, b], query)
    assert {f["source"]["sourcetype"] for f in facts if f["issue"] == "unverified_selector"} == {"b1", "b2"}
    operands = [f for f in facts if f["issue"] == "numeric_binding" and f["source"]["sourcetype"] == "b1"]
    assert operands and "coalesce(title, vv)" in operands[0]["expression"]
    assert "title" in operands[0]["effect"] and "bend" in operands[0]["effect"] and "'v'" in operands[0]["requirement"]
    other = [f for f in facts if f["issue"] == "numeric_binding" and f["source"]["sourcetype"] == "b2"]
    assert other and "'vv'" in other[0]["requirement"] and "bend" not in other[0]["effect"]


def test_unsupported_shapes_do_not_invent_a_correction():
    assert not packet([SRC], 'search index=a1 sourcetype=b1 | transaction field | stats count(v) as readings')
    assert not packet([SRC], 'search [ broken')
    query = SEARCH + ' | where kind="whole" | stats count as readings avg(v) as average | eval readings=count'
    facts = packet([SRC], query)
    assert [f["issue"] for f in facts] == ["output_overwrite"]
    assert facts[0]["expression"] == "readings=count" and "count" in facts[0]["effect"]


@pytest.mark.parametrize("wrapped",["mvindex(v,0)", "tonumber(mvindex(v,0))"])
def test_count_scalar_copy_is_valid(wrapped):
    q = f'search index=a1 sourcetype=b1 kind="whole" | eval a={wrapped} | stats avg(a) as average count(a) as readings'
    assert packet([SRC],q) == []


def test_frequency_group_lineage_is_source_specific():
    from model_first_repair_feedback import repair_mismatches
    spec = {"operation":"frequency", "sources":[dict(index="i", sourcetype=s, field=f, frequency_identity="category")
                                               for s, f in (("s", "module"), ("t", "component"))]}
    query = "search (index=i sourcetype=s) OR (index=i sourcetype=t) | eval key=module | stats count AS hits BY key"
    facts = repair_mismatches(query, spec)
    assert len(facts) == 1
    assert facts[0]["source"]["sourcetype"] == "t" and facts[0]["expression"] == "key=module"
    assert "'component'" in facts[0]["requirement"]


def test_xml_operand_and_path_are_checked_against_source_binding():
    from model_first_repair_feedback import repair_mismatches
    spec = {"operation":"frequency","raw_xml":True,"sources":[{"index":"i","sourcetype":"s","path":"Event.System.EventID"}]}
    base = "search index=i sourcetype=s | spath input=_raw path=Event.System.EventID output=k"
    assert not repair_mismatches(base + " | stats count AS hits BY k", spec)
    q = base + " | eval e=tonumber(EventCode) | stats count AS hits BY e"
    issue, = repair_mismatches(q, spec)
    assert issue["issue"] == "group_binding" and issue["expression"] == "e=tonumber(EventCode)"
    issue, = repair_mismatches(q.replace("Event.System.EventID", "Event.Other.Code"), spec)
    assert issue["issue"] == "xml_binding" and "Event.Other.Code" in issue["effect"]
    assert "Event.System.EventID" in issue["requirement"]
    assert not repair_mismatches(base + " | transaction k | stats count AS hits BY misc", spec)


@pytest.mark.parametrize("repair_is_valid", [True, False])
def test_generated_repair_receives_mismatch(repair_is_valid, monkeypatch):
    import model_first_writer as writer
    from spl_prompt_packets import make_prompt_packet

    spec = {"operation": "average", "sources": [SRC], "selected": ["whole"],
            "columns": ["average", "readings"], "earliest_time": "100", "latest_time": "200"}
    question = "What was the average reading for the whole instrument?"
    state = {"question": question, "analyst_requirement_contract": {},
             "result_collection_budget": {"version": 1, "owner": "native_request", "row_limit": 10, "operator_cap": 10}}
    transport = {"earliest_time": "100", "latest_time": "200", "row_limit": 10}
    expected = {"original_question": question, "effective_question": question,
                "grounded_operation": spec, "transport": transport}
    monkeypatch.setattr(writer, "operation", lambda *args, **kwargs: spec)
    monkeypatch.setattr("scripts.inference_tasks.query_repair_budget_available", lambda: True)
    first = SEARCH + " | stats count as readings avg(v) as average"
    corrected = 'search index=a1 sourcetype=b1 kind="whole" | stats count as readings avg(v) as average'
    calls = []

    def call(**kwargs):
        calls.append(kwargs)
        candidate = corrected if repair_is_valid and kwargs["call_role"] == "repair" else first
        return {"selected_tool": "splunk_run_query", "tool_args": {"query": candidate, **transport}}

    result, record, original = writer.generate(state, "configured-ct24", "configured-gemma", call,
                                                lambda _: {"passed": True})
    assert [(c["call_role"], c["model"]) for c in calls] == [("writer","configured-ct24"), ("repair","configured-gemma")]
    assert calls[0]["user_payload"] == expected
    assert calls[0]["context_manifest"]["packet_hash"] == make_prompt_packet("writer", writer.instructions(spec), expected).manifest["packet_hash"]
    assert original["tool_args"]["query"] == first
    repair = calls[1]["user_payload"]
    assert repair["failed_candidate"] == first
    assert repair["validation_error"] == "Preserve every verified source and exactly the selected reading classes."
    assert [row["issue"] for row in repair.get("verified_mismatches", [])] == ["reading_classes"]
    assert record["author"] == ("query_repair" if repair_is_valid else "none")
    assert result.get("tool_args", {}).get("query") == (corrected if repair_is_valid else None)


def test_presence_filter_and_unsupported_predicates_do_not_overstate_scope():
    data = dict(SRC, missing=1)
    q = "search index=a1 sourcetype=b1 | where kind=\"whole\" AND isnotnull(v) | stats count as readings avg(v) as average"
    assert not packet([data], q)
    q = q.replace('kind="whole" AND isnotnull(v)', "arbitrary(v)")
    assert not packet([data], q)


def test_missing_source_is_reported_without_diagnosing_its_absent_events():
    s2 = dict(SRC, sourcetype="renamed", cardinality=3)
    query = 'search index=a1 sourcetype=b1 kind="whole" | stats count(v) as readings avg(v) as average'
    issues = packet([dict(SRC,cardinality=1), s2], query)
    assert [issue["issue"] for issue in issues] == ["source_scope"]
    assert issues[0]["source"]["sourcetype"] == "renamed"


def test_unproved_case_explains_descriptive_operand_on_its_actual_source():
    left = {**SRC,"measure_field":"trait","measure_value":"length","family_field":"line","family_value":"scanner"}
    right = {**SRC,"sourcetype":"b2","field":"v2","measure_field":"target","measure_value":"length"}
    condition = 'line="scanner" AND target="length"'
    draft = ('search (index=a1 sourcetype=b1) OR (index=a1 sourcetype=b2) | eval a=case('
             + condition + ',trait,sourcetype="b2",v2) | where isnotnull(a) | stats count as readings avg(a) as average')
    issues = [f for f in packet([left,right],draft) if f["issue"]=="numeric_binding"]
    assert len(issues)==1
    issue = issues[0]
    assert issue["source"]=={"index":"a1","sourcetype":"b1"}
    assert condition in issue["expression"] and "trait" in issue["expression"]
    assert "describes" in issue["effect"] and "target" in issue["effect"]
    assert "'v'" in issue["requirement"]
    for foreign in ['sourcetype="b2" AND '+condition, 'line="other"', 'line="scanner" OR line="other"']:
        assert not [f for f in packet([left,right],draft.replace(condition,foreign)) if f["issue"]=="numeric_binding"]
