"""Discriminating grouped analyses, using field names invented for this test."""
import copy
import hashlib
import json
import sqlite3
from types import SimpleNamespace

import pytest

from model_first_semantics import Unproved, validate

QUESTION = "Which station served the widest variety of destinations? Show them and how many visits."
SCOPE = 'search index=site3 sourcetype="log:9" kind="visit"'
WINDOW = ["1700000000", "1700003600"]
AGGS = [
    {"function": "dc", "field": "e24", "alias": "variety"},
    {"function": "values", "field": "e24", "alias": "destinations"},
    {"function": "count", "field": "", "alias": "visits"},
]
PROOF = {
    "question_sha256": hashlib.sha256(QUESTION.encode()).hexdigest(),
    "bounds": WINDOW,
    "status": "verified",
    "source": {"index": "site3", "sourcetype": "log:9"},
    "bindings": {"p47": "Origin station", "e24": "Served destination", "kind": "record classification"},
    "evidence": {"source_probe": "retained-test-probe", "private_test_marker": "never passed to writer",
                 "display_requirements": {"required": {"member_names": True, "original_records": False,
                     "period_counts": False, "difference": False, "percentage": False}}},
    "filters": [{"field": "kind", "value": "visit"}],
    "group_by": ["p47"],
    "aggregates": AGGS,
    "limit": 1,
    "order": [{"field": "variety", "direction": "desc"}],
}
SPEC = {**PROOF, "operation": "grouped_observations", "earliest_time": WINDOW[0], "latest_time": WINDOW[1]}
STATS = "stats dc(e24) AS variety values(e24) AS destinations count AS visits BY p47"
QUERY = SCOPE + " | " + STATS + " | sort 0 -variety | head 1"


def test_composed_ranking_accepts_an_equivalent_draft():
    validate(QUERY, SPEC)
    equivalent = (SCOPE.replace(' kind="visit"', '') + ' | search kind="visit" | ' +
                  "stats count as n distinct_count(e24) AS x values(e24) AS dest BY p47"
                  " | rename x AS variety, n AS visits, dest AS destinations"
                  " | sort 1 - variety | table p47 variety visits destinations")
    validate(equivalent, SPEC)


@pytest.mark.parametrize("bad", [
    QUERY.replace("-variety", "-visits"),
    QUERY.replace("dc(e24)", "dc(p47)"),
    QUERY.replace("values(e24)", "values(p47)"),
    QUERY.replace("count AS visits", "dc(e24) AS visits"),
    QUERY.replace("BY p47", "BY e24"),
    QUERY.replace("head 1", "head 10"),
    QUERY.replace(' kind="visit"', ''),
    QUERY.replace("index=site3", "index=*"),
    QUERY.replace("stats dc", "dedup e24 | stats dc"),
    QUERY.replace("sort 0", "head 1 | sort 0"),
    QUERY.replace(" | sort", " | where visits>1 | sort"),
    QUERY + " | fields p47 visits",
    QUERY.replace("sort 0 -variety", "sort 0 str(variety)"),
    QUERY.replace("dc(e24)", "dc(e24)").replace(" | sort", " | eval variety=visits | sort"),
])
def test_native_executable_but_wrong_drafts_are_blocked(bad):
    with pytest.raises(Unproved):
        validate(bad, SPEC)


def test_percentage_keeps_requested_numerator_and_observation_denominator():
    qty = [{"function": "count_if", "field": "flag", "value": "on", "alias": "affected"},
           {"function": "count", "field": "", "alias": "visits"}]
    spec = {**SPEC, "bindings": {**SPEC["bindings"], "flag":"affected indicator"}, "group_by": [],
            "aggregates": qty, "order": [], "limit": 0, "calculations": [
                {"function": "percent", "numerator": "affected", "denominator": "visits", "alias": "pct"}]}
    search = SCOPE + ' | stats count AS visits count(eval(flag="on")) AS affected | eval pct=100*affected/visits'
    validate(search, spec)
    for bad in [search.replace("affected/visits", "visits/affected"),
                search.replace("count AS visits", "count(flag) AS visits"),
                search.replace('"on"', '"off"'), search.replace("100*", "")]:
        with pytest.raises(Unproved):
            validate(bad, spec)


def test_native_proof_is_bound_to_run_objective_window_and_not_exposed_wholesale(tmp_path, monkeypatch):
    from investigation_checkpoint import _digest
    from grouped_observations import attestation_key
    from model_first_writer import operation
    import investigation_checkpoint
    path = tmp_path / "real-operation-schema.sqlite"
    monkeypatch.setattr(investigation_checkpoint, "current_run", lambda: SimpleNamespace(path=path))
    key = attestation_key(QUESTION, WINDOW)
    kind = "grounded_grouped_operation"
    with sqlite3.connect(path) as db:
        db.execute("create table legion_operations (id text, kind text, status text, result_json text)")
        db.execute("insert into legion_operations values (?,?,?,?)", (_digest([kind,key]),kind,"completed",json.dumps(PROOF)))
    contract = {"time": {"earliest": WINDOW[0], "latest": WINDOW[1], "supported": True}}
    make = lambda proof, q: operation(contract, {"grouped_observations": proof}, question=q)
    result = make(PROOF, QUESTION)
    assert result["aggregates"] == AGGS and "never passed to writer" not in str(result)
    for bad in [{**PROOF, "bounds": [WINDOW[0], "1700007200"]}, {**PROOF, "source": {"index": "*","sourcetype":"log:9"}}]:
        with pytest.raises(Unproved):
            make(bad, QUESTION)
    with pytest.raises(Unproved):
        make(PROOF, "Different objective")
    legacy = copy.deepcopy(PROOF)
    del legacy["evidence"]["display_requirements"]
    with sqlite3.connect(path) as db:
        db.execute("update legion_operations set result_json=?", (json.dumps(legacy),))
    with pytest.raises(Unproved, match="answer form"):
        make(legacy, QUESTION)



def test_time_comparison_uses_half_open_windows_and_preserves_change_direction():
    from grouped_observations import period_bounds
    qty = [
        {"function":"count_period","field":"","period":"first_half","alias":"early"},
        {"function":"count_period","field":"","period":"second_half","alias":"late"},
    ]
    spec = {**SPEC, "group_by":[], "aggregates":qty, "order":[], "limit":0, "calculations":[
        {"function":"difference","minuend":"late","subtrahend":"early","alias":"change"}]}
    mid = period_bounds(*WINDOW)["first_half"][1]
    q = SCOPE + f" | stats count(eval(_time<{mid})) as early sum(eval(if(_time>={mid},1,0))) as late | eval change=late-early"
    validate(q,spec)
    for other in [q.replace("late-early","early-late"),q.replace(f"_time<{mid}",f"_time<={mid}"),
                  q.replace(f"_time>={mid}",f"_indextime>={mid}"),q.replace(str(mid),str(mid+1)),
                  q.replace("1,0","1,1")]:
        with pytest.raises(Unproved):
            validate(other,spec)


def test_member_evidence_and_count_must_correspond_in_native_row():
    from grouped_observations import result_gap
    row = {"p47":"A","variety":"2","destinations":["B","C"],"visits":"5"}
    assert result_gap([row],SPEC) == ""
    assert result_gap([{**row,"destinations":"B"}],SPEC)
    assert result_gap([{**row,"visits":1}],SPEC)
    assert result_gap([{**row,"destinations":["B","B"]}],SPEC)
    assert result_gap([],SPEC) == ""  # The caller must separately require a completed answer receipt.


def test_verified_duplicate_field_copies_must_be_normalized_before_counting_observations():
    spec = {**SPEC,"copy_fields":["e24"]}
    with pytest.raises(Unproved, match="one original observation"):
        validate(QUERY,spec)
    validate(QUERY.replace(" | stats"," | eval e24=mvindex(e24,0) | stats"),spec)
    for bad in ["eval e24=mvindex(p47,0)","eval e24=mvindex(e24,1)"]:
        with pytest.raises(Unproved):
            validate(QUERY.replace(" | stats"," | "+bad+" | stats"),spec)


def test_native_answer_reconciles_census_even_if_period_total_is_not_displayed():
    from grouped_observations import result_gap
    periods = [{"function":"count_period","period":p,"field":"","alias":a}
               for p,a in [("first_half","early"),("second_half","late")]]
    spec = {**SPEC, "group_by":[], "order":[], "limit":0, "aggregates":periods,
            "evidence":{"census":[{"native_population":"5"}]}}
    assert not result_gap([{"early":"1","late":"4"}],spec)
    assert result_gap([{"early":"1","late":"3"}],spec)
    assert result_gap([{"early":"2","late":"4"}],spec)
    spec["aggregates"] = [{"function":"count","field":"p47","alias":"visits"}]
    assert result_gap([{"visits":4}],spec)
    assert not result_gap([{"visits":5}],spec)


def test_native_census_applies_across_groups_and_rank_cutoff():
    from grouped_observations import result_gap
    row = {"p47":"A","variety":2,"destinations":["B","C"],"visits":4}
    peer = {**row,"p47":"X","visits":2}
    spec = {**SPEC, "evidence":{"census":[{"native_population":"6"}]}}
    assert not result_gap([row],spec)  # A different group can fall below the rank cutoff.
    assert result_gap([],spec)
    assert result_gap([{**row,"visits":7}],spec)
    spec = {**spec,"limit":2}
    assert result_gap([row],spec)  # Fewer rows than the cutoff must exhaust the groups.
    assert not result_gap([row,peer],spec)
    assert result_gap([row,{**peer,"visits":3}],spec)
    assert result_gap([row],{**spec,"limit":0})


def test_certified_zero_one_flags_can_be_summed_to_count_periods_or_categories():
    from grouped_observations import period_bounds
    first,mid=period_bounds(*WINDOW)["first_half"]
    last=int(WINDOW[1])
    aggs=[{"function":"count_period","field":"","period":p,"alias":a}
          for a,p in [("early","first_half"),("late","second_half")]]
    spec={**SPEC,"group_by":[],"aggregates":aggs,"order":[],"limit":0,"calculations":[
          {"function":"difference","minuend":"late","subtrahend":"early","alias":"delta"}]}
    q=(SCOPE+f" | eval early=if(_time >= {first} AND _time < {mid},1,0), late=if(_time >= {mid} AND _time < {last},1,0)"
       +" | stats sum(early) AS early sum(late) AS late | eval delta=late-early | table early, late, delta")
    validate(q,spec)
    for bad in [q.replace(f"< {mid}",f"<= {mid}"),q.replace("1,0","0,1",1),q.replace("1,0","1,2",1),
                q.replace("delta=late-early","delta=early-late"),q.replace("sum(late) AS late","sum(early) AS late"),
                q.replace("early=if","kind=if").replace("sum(early)","sum(kind)"),
                q.replace("early=if","_time=if").replace("sum(early)","sum(_time)"),
                q.replace("sum(early) AS early","count(early) AS early"),q.replace("_time >=", "time >=")]:
        with pytest.raises(Unproved):
            validate(bad,spec)
    pct_spec={**spec,"aggregates":[{"function":"count_if","field":"e24","value":"OK","alias":"reported"}],"calculations":[]}
    q=SCOPE+' | eval seen=if(e24="OK",1,0) | stats sum(seen) AS reported'
    validate(q,pct_spec)
    for bad in [q.replace('"OK"','"ok"'),q.replace('if(e24="OK",1,0)','if(e24="OK",1,null())'),
                q.replace('sum(seen)','count(seen)')]:
        with pytest.raises(Unproved):
            validate(bad,pct_spec)


def test_presence_and_field_count_require_a_scalar_populated_census():
    q=QUERY.replace(' | stats', ' | where isnotnull(e24) AND isnotnull(p47) | stats').replace('count AS visits','count(e24) AS visits')
    with pytest.raises(Unproved):
        validate(q,SPEC)
    attested={**SPEC,"single_value_fields":["p47","e24"]}
    validate(q,attested)
    validate(QUERY.replace(' kind="visit"',' kind="visit" e24=*').replace('count AS visits','count(e24) AS visits'),attested)
    for wrong in [q.replace('isnotnull(p47)','isnotnull(unknown)'),q.replace('isnotnull(p47)','isnum(p47)'),
                  q.replace('isnotnull(p47)','p47="A"'), q.replace("count(e24)","count(copy)"),
                  q.replace('kind="visit"','kind=*')]:
        with pytest.raises(Unproved):
            validate(wrong,attested)
    with pytest.raises(Unproved):
        validate(q,{**attested,"single_value_fields":["p47"],"copy_fields":["e24"]})


def test_only_census_proved_scalars_allow_identity_renames_and_redundant_normalization():
    pre = "rename p47 AS p47, e24 AS e24 | eval p47=mvindex(p47,0), e24=mvindex(e24,0)"
    spec = {**SPEC, "single_value_fields": ["p47","e24"]}
    def search(stage):
        return QUERY.replace(" | stats", " | "+stage+" | stats")
    validate(search(pre), spec)
    for altered in (pre.replace("p47 AS p47", "p47 AS e24"), pre.replace("e24 AS e24", "e24 AS E24"),
                    pre.replace("p47=mvindex(p47", "p47=mvindex(e24"),
                    pre.replace("mvindex(e24,0)", "mvindex(e24,1)"), "rename * AS *"):
        with pytest.raises(Unproved):
            validate(search(altered), spec)
    with pytest.raises(Unproved):
        validate(search(pre), SPEC)


def test_typed_comparison_needs_numeric_literal_and_a_verified_reference():
    from grouped_observations import _count_condition
    spec = {**SPEC, "numeric_comparison_fields":["v"]}
    for condition in ("v=0", "tonumber(v)=0"):
        assert _count_condition(condition,spec) == ("count_if","v","0")
    for condition in ('v="0"', 'tonumber(v)="0"', 'tonumber(other)=0', 'v=00'):
        with pytest.raises(Unproved):
            _count_condition(condition,spec)
    assert _count_condition('badge="01"',SPEC) == ("count_if","badge","01")


def test_numeric_percentage_requires_original_population_one_value_and_numeric_comparison():
    spec = {**SPEC, "bindings": {**SPEC["bindings"], "v":"Native JSON quantity."}, "group_by":[],
            "copy_fields":["v"], "numeric_comparison_fields":["v"], "aggregates":[
                {"function":"count_if","field":"v","value":"0","alias":"zeros"},
                {"function":"count","field":"v","alias":"eligible"}], "order":[], "limit":0,
            "calculations":[{"function":"percent","numerator":"zeros","denominator":"eligible","alias":"pct"}]}
    q = SCOPE+' | eval v=mvindex(v,0) | stats count as eligible count(eval(v=0)) as zeros | eval pct=100*zeros/eligible'
    validate(q,spec)
    validate(q.replace("v=0)", "tonumber(v)=0)"),spec)
    for invalid in (q.replace('v=0)','v="0")'),q.replace(' | eval v=mvindex(v,0)',''),
                    q.replace('100*zeros/eligible','100*eligible/zeros'),q.replace("mvindex(v,0)","mvindex(v,1)")):
        with pytest.raises(Unproved):
            validate(invalid,spec)
