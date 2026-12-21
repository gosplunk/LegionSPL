import pytest
from model_first_semantics import validate, Unproved
from model_first_writer import _adjudicate

BASE='search index=kiln (sourcetype=m2 OR sourcetype=m9)'
SCALAR={'operation':'average','sources':[{'index':'kiln','sourcetype':s,'field':'density','classes':['flake','ball'],
    'class_field':'kind','unit':'percent','unit_field':'unit','missing':0,'cardinality':1} for s in ['m2','m9']],
    'columns':['average','readings'],'selected':['flake'],'earliest_time':'100','latest_time':'200'}
MEAN=BASE+' kind="flake" | stats avg(density) AS average count(density) AS readings'
XML={'operation':'frequency','raw_xml':True,'sources':[{'index':'logs','sourcetype':'opaque','path':'Event.System.EventID','canonical_numeric_ids':True}],
     'columns':['event_id','events'],'limit':5,'direction':'desc'}
RANK=('search index=logs sourcetype=opaque | fields - identifier | spath input=_raw output=identifier path=Event.System.EventID'
      ' | where isnotnull(identifier) | eval event_id=tonumber(identifier) | stats count as events by event_id | sort 0 -events +event_id | head 5')

def test_weighted_observations_and_equivalents():
    validate(MEAN,SCALAR)
    validate('search (index=kiln sourcetype=m2) OR (index=kiln sourcetype=m9) | where kind="flake" | eval value=tonumber(density) | stats mean(value) as average, count as readings',SCALAR)

@pytest.mark.parametrize('bad',[MEAN.replace(' OR sourcetype=m9',''),MEAN.replace(' kind="flake"',''),MEAN.replace('flake','ball'),
    MEAN.replace('density','temperature'),MEAN.replace('| stats','| stats avg(density) AS density BY sourcetype | stats'),
    MEAN+' | head 0',MEAN.replace('sourcetype=m9','index=another sourcetype=m9'),MEAN.replace('kind="flake"','kind="flake" unit="kPa"')])
def test_wrong_scope_unit_class_or_weight_blocked(bad):
    with pytest.raises(Unproved):validate(bad,SCALAR)

def test_copied_values_counted_once():
    spec={**SCALAR,'sources':[{**s,'cardinality':2} for s in SCALAR['sources']]}
    with pytest.raises(Unproved):validate(MEAN,spec)
    validate(MEAN.replace('| stats','| eval v=tonumber(mvindex(density,0)) | stats').replace('avg(density)','avg(v)').replace('count(density)','count(v)'),spec)

def test_raw_xml_lineage_and_top_order():
    validate(RANK,XML)
    validate(RANK.replace('sort 0 -events +event_id | head 5','sort 5 -events, event_id'),XML)
    for bad in (RANK.replace('identifier) | stats','EventCode) | stats'),
                RANK.replace('Event.System.EventID','Event.EventData.EventID'),RANK.replace('-events','+events'),
                RANK.replace('+event_id','-event_id'),RANK.replace('head 5','head 6')):
        with pytest.raises(Unproved):validate(bad,XML)

def test_transport_null_cap_and_native_parse():
    transport={'earliest_time':'100','latest_time':'200','row_limit':100}
    proposal={'selected_tool':'splunk_run_query','tool_args':{'query':MEAN,**transport,'row_limit':None}}
    args,report=_adjudicate(proposal,SCALAR,transport,'What was the average density?',lambda _: {'passed':True})
    assert args=={'query':MEAN,**transport} and proposal['tool_args']['row_limit'] is None and report['passed']
    with pytest.raises(Unproved):_adjudicate(proposal,SCALAR,transport,'What was the average density?',lambda _: {'reason_code':'SPL_PARSE_FAILED'})

def test_structural_rex_and_implicit_search_equivalents():
    rex = 'rex field=_raw "(?s)<System>(?:(?!</System>).)*?<EventID(?:[[:space:]]+[^>]*)?>(?<identifier>[0-9]+)</EventID>"'
    with pytest.raises(Unproved,match='structural'):
        validate(RANK.replace('spath input=_raw output=identifier path=Event.System.EventID', rex), XML)
    with pytest.raises(Unproved):
        validate(RANK.replace('spath input=_raw output=identifier path=Event.System.EventID',
                              rex.replace('<System>(?:(?!</System>).)*?', '')), XML)
    transport={'earliest_time':'100','latest_time':'200','row_limit':100}
    proposal={'selected_tool':'splunk_run_query','tool_args':{'query':MEAN.removeprefix('search ')}}
    args,_=_adjudicate(proposal,SCALAR,transport,'Average density?',lambda _: {'passed':True})
    assert args['query']==MEAN

def test_xml_repair_from_live_writer_variants():
    repaired=RANK.replace('fields - identifier', 'eval identifier=null()').replace('eval event_id=tonumber(identifier)', 'rename identifier AS event_id').replace('-events +event_id','- events, event_id')
    validate(repaired, XML)
    validate(repaired.replace('null()', 'null'), XML)
    validate(RANK.replace('fields - identifier | ',''),XML)
    with pytest.raises(Unproved,match='overwrite'):
        validate(repaired.replace('identifier=null()', 'other=null'), XML)
    with pytest.raises(Unproved,match='absent XML IDs'):
        validate(repaired.replace('where isnotnull(identifier) | ', ''), XML)
    with pytest.raises(Unproved,match='cohorts'):
        validate(repaired, {**XML,'mixed_xml_cohorts':True})

def test_glaze_writer_must_count_raw_observations():
    # First and repair drafts in req_6e459a69 both copied the average into the
    # evidence count. A plausible-looking scalar cannot authorize the table.
    for extra in ('', ' | spath input=_raw'):
        bad = BASE + extra + ' kind="flake" | stats avg(density) AS average | eval readings=average | fields average readings'
        with pytest.raises(Unproved):
            validate(bad, SCALAR)
    from model_first_writer import instructions
    assert 'spath' not in instructions(SCALAR) and 'number of numeric observations' in instructions(SCALAR)
    assert 'reading classes' not in instructions(XML)

def test_scalar_equivalents_and_case_or_wildcard_distinctions():
    validate(BASE+' kind="flake" | stats mean(eval(tonumber(density))) AS v, count AS n | rename v AS average, n AS readings',SCALAR)
    with pytest.raises(Unproved):
        validate(BASE+' kind="flake" | stats avg(density) AS readings count AS average',SCALAR)
    with pytest.raises(Unproved):
        validate(RANK.replace('isnotnull(identifier)','identifier="*"'),XML)
    with pytest.raises(Unproved):
        validate(RANK.replace('tonumber(identifier)','tonumber(IDENTIFIER)'),XML)
    mixed_case={**SCALAR,'sources':[{**s,'classes':['flake','Flake','ball']} for s in SCALAR['sources']]}
    with pytest.raises(Unproved):
        validate(MEAN,mixed_case)
    validate(MEAN.replace(' kind="flake"',' | where kind="flake"'),mixed_case)

def test_authority_requires_matching_successful_role_model_and_query(tmp_path,monkeypatch):
    import json
    import sqlite3
    from types import SimpleNamespace
    import investigation_checkpoint
    from model_first_writer import _authored
    path=tmp_path/'journal.sqlite'
    db=sqlite3.connect(path)
    db.execute('CREATE TABLE legion_operations(kind, status, result_json)')
    model='configured-writer'
    receipt={'model':model,'attempts':[{'model':model,'role':'writer','query':MEAN}]}
    args={'query':MEAN}
    monkeypatch.setattr(investigation_checkpoint, 'current_run',lambda:SimpleNamespace(path=path))
    def save(text,role,success):
        db.execute('INSERT INTO legion_operations VALUES(?,?,?)',('model','completed',json.dumps({
            'receipts':[{'model':model,'role':role,'success':success}],
            'value':{'selected_tool':'splunk_run_query','tool_args':{'query':text}}})))
        db.commit()
    for text,role,success in [(MEAN,'planner',True),(MEAN+' | head 0','writer',True),(MEAN,'writer',False)]:
        save(text,role,success)
        assert not _authored(receipt,args)
    save(MEAN,'writer',True)
    assert _authored(receipt,args)
    assert not _authored({**receipt,'model':'unconfigured'},args)

def test_retained_xml_repair_is_proved_after_native_spath_overwrite_control():
    query=('search (index=windows sourcetype=XmlWinEventLog) OR (index=windows_sysmon sourcetype=XmlWinEventLog)'
           ' | eval temp_id=null | spath input=_raw path=Event.System.EventID output=temp_id | where isnotnull(temp_id)'
           ' | stats count as events by temp_id | rename temp_id as event_id | sort - events, event_id | head 5')
    source={'sourcetype':'XmlWinEventLog','path':'Event.System.EventID','canonical_numeric_ids':True}
    spec={**XML,'sources':[{**source,'index':name} for name in ['windows','windows_sysmon']]}
    validate(query,spec)
    with pytest.raises(Unproved):
        validate(query.replace('(index=windows sourcetype=XmlWinEventLog) OR (index=windows_sysmon sourcetype=XmlWinEventLog)',
                               'index=windows sourcetype=XmlWinEventLog OR index=windows_sysmon sourcetype=XmlWinEventLog'),spec)

def test_numeric_grouping_needs_conversion_or_canonical_native_census():
    from copy import deepcopy
    observed=deepcopy(XML)
    observed['sources'][0]['canonical_numeric_ids']=False
    lexical=RANK.replace('tonumber(identifier)','identifier')
    # Independent native control: lexical keys 001 and 1 make two rows;
    # their requested numeric interpretation is a single group of two.
    with pytest.raises(Unproved,match='numeric'):
        validate(lexical,observed)
    validate(RANK,observed)
    observed['sources'][0]['canonical_numeric_ids']=True
    validate(lexical,observed)
    observed['sources'][0].pop('canonical_numeric_ids')
    with pytest.raises(Unproved,match='numeric'):
        validate(lexical,observed)

def test_unproved_xml_rex_cannot_borrow_a_structural_source_census():
    rex='rex field=_raw "(?s)<System>(?:(?!</System>).)*?<EventID>(?<identifier>[0-9]+)</EventID>"'
    with pytest.raises(Unproved,match='structural'):
        validate(RANK.replace('spath input=_raw output=identifier path=Event.System.EventID',rex),XML)

def test_canonical_census_requires_every_event_and_exact_source():
    import frequency_source_binding as binding
    pair={'index':'i1','sourcetype':'kind'}
    source={'dataset':pair,'field':'EventCode','format':'xml'}
    counter='lg_canonical_0'
    query=binding._args([{**pair,'model_first_numeric_spelling':True}], 'raw_xml_event_id', ('100','200'))['query']
    assert counter in query and 'match(lg_xml_id,' in query
    assert counter not in binding._args([pair], 'raw_xml_event_id', ('100','200'))['query']
    row={**pair,'lg_format':'xml','lg_events':'2',counter:'1'}
    other={**row,'index':'i2',counter:'2'}
    proof={'verification':{'batches':[{'rows':[row,other]}]}}
    assert not binding.canonical_id_spelling(proof,source,'raw_xml_event_id')
    row[counter]='2'
    assert binding.canonical_id_spelling(proof,source,'raw_xml_event_id')
    del row[counter]
    assert not binding.canonical_id_spelling(proof,source,'raw_xml_event_id')

def test_event_field_numbers_and_categories_keep_distinct_semantics():
    src={'index':'logs','sourcetype':'opaque','field':'EventCode','frequency_identity':'numeric','canonical_numeric_ids':False}
    spec={**XML,'raw_xml':False,'sources':[src]}
    start='search index=logs sourcetype=opaque | eval event_id='
    tail=' | stats count as events by event_id | sort 5 -events +event_id'
    with pytest.raises(Unproved,match='numeric'):
        validate(start+'EventCode'+tail,spec)
    validate(start+'tonumber(EventCode)'+tail,spec)
    channel={**spec,'columns':['channel','events'],'sources':[{**src,'field':'Channel','frequency_identity':'category'}]}
    query=(start+'Channel'+tail).replace('event_id','channel')
    validate(query,channel)
    with pytest.raises(Unproved):
        validate(query.replace('=Channel','=tonumber(Channel)'),channel)

def test_uniform_copy_average_preserves_weights_and_plain_event_count():
    uniform={**SCALAR,'sources':[{**s,'cardinality':2} for s in SCALAR['sources']]}
    direct=MEAN.replace('count(density)','count')
    validate(direct,uniform)
    unequal={**SCALAR,'sources':[dict(s,cardinality=n) for s,n in zip(SCALAR['sources'],[3,2])]}
    with pytest.raises(Unproved):
        validate(direct,unequal)
    with pytest.raises(Unproved):
        validate(MEAN,uniform)
    with pytest.raises(Unproved):
        validate(direct.replace('avg(density)','avg(eval(tonumber(density)))'),uniform)
    with pytest.raises(Unproved):
        validate(direct,{**uniform,'sources':[dict(s,missing=1) for s in uniform['sources']]})


def test_family_case_uses_unique_verified_source_selectors_and_null_witness():
    from model_first_writer import _policy_query
    a = {**SCALAR["sources"][0],"field":"x","family_field":"ff","family_value":"wheel"}
    b = {**SCALAR["sources"][1],"field":"y","class_field":"type_b","measure_field":"qa","measure_value":"density"}
    spec={**SCALAR,"sources":[a,b]}
    pair='( (index="kiln" sourcetype="m2") OR (index="kiln" sourcetype="m9"))'
    arms='sourcetype="m2" AND ff="wheel" AND kind="flake",x, sourcetype="m9" AND qa="density" AND type_b="flake",y'
    q=lambda arms: _policy_query(pair+' | eval val=case('+arms+') | where isnotnull(val) | stats avg(val) as average count as readings')
    assert q(arms).startswith("search ( (index")
    validate(q(arms),spec)
    for wrong in [q(arms).replace('| where isnotnull(val)',''),
                  q(arms).replace('isnotnull(val)','isnotnull(x)'),
                  q(arms.replace(',x,',',ff,')),q(arms.replace('type_b="flake"','type_b="ball"')),
                  q(arms.replace('sourcetype="m2"','index="kiln"')),
                  q(arms+', sourcetype="m2" AND kind="flake",x'),q(arms+', sourcetype="m0",x'),
                  q(arms.replace('ff="wheel"','ff="other"')),q(arms.replace('qa="density"','ff="wheel"')),
                  q(arms).replace('sourcetype="m9"))','sourcetype="other"))'),
                  q(arms).replace('eval val=case','eval _time=case')]:
        with pytest.raises(Unproved):
            validate(wrong,spec)
    for missing_key in ("measure_value","cardinality","missing"):
        with pytest.raises(Unproved):
            validate(q(arms),{**spec,"sources":[a,{k:v for k,v in b.items() if k!=missing_key}]})
    with pytest.raises(Unproved):
        validate(q('index="kiln",density,sourcetype="m2" AND kind="flake",density'),
                 {**spec,"selected":[],"sources":[dict(a,field="density"),dict(b,field="density")]})
    validate(q(arms),{**spec,"sources":[dict(a,missing=2),b]})


def test_writer_is_given_one_operand_per_reading_and_the_transport_owns_time():
    from model_first_writer import instructions
    spec = {**SCALAR, 'sources': [{**SCALAR['sources'][0], 'cardinality': 2}],
            'selected': SCALAR['sources'][0]['classes']}
    prompt = instructions(spec)
    assert "reading=tonumber(mvindex('density',0))" in prompt
    assert "count(reading) AS readings" in prompt and "Include every class" in prompt
    assert "Do not compute or filter _time" in prompt


@pytest.mark.parametrize("allow_repair,repair_valid,roles,accepted", [
    (True, True, ["writer", "repair"], True),
    (True, False, ["writer", "repair"], False),
    (False, True, ["writer"], False),
])
def test_bad_selection_reaches_one_configured_repair_or_stops(
        monkeypatch, allow_repair, repair_valid, roles, accepted):
    import model_first_writer as writer
    from result_collection_budget import build_result_collection_budget

    scope = '(index="lab" sourcetype="meter")'
    transport = {"earliest_time": "1700000000", "latest_time": "1700003600", "row_limit": 100}
    spec = {"operation": "index_activity", "scope": scope, "authorized_index_count": 1, "columns": ["index", "count"],
            "earliest_time": transport["earliest_time"], "latest_time": transport["latest_time"]}
    monkeypatch.setattr(writer, "operation", lambda *args, **kwargs: spec)
    state = {"question": "Which indexes had events in the past hour?",
             "analyst_requirement_contract": {}, "result_collection_budget": build_result_collection_budget({})}
    valid = "search " + scope + " | stats count BY index"
    broken = valid.replace(" |", ") |")
    calls, parsed = [], []

    def respond(**kwargs):
        role = kwargs["call_role"]
        calls.append(role)
        packet = kwargs["user_payload"]
        assert packet["grounded_operation"] == spec and packet["transport"] == transport
        if role == "repair":
            assert packet["failed_candidate"] == broken and "unconsumed_selection" in packet["validation_error"]
            assert kwargs["model"] == "repair-fixture"
        return {"selected_tool": "splunk_run_query", "tool_args": {
            "query": valid if role == "repair" and repair_valid else broken, **transport}}

    def parse(query):
        parsed.append(query)
        return {"passed": True}

    plan, receipt, original = writer.generate(state, "writer-fixture", "repair-fixture", respond, parse,
                                               allow_repair=allow_repair)
    assert calls == roles
    first = receipt["attempts"][0]
    assert (first["reason_code"], first["failure_phase"], first["repairable"]) == (
        "unconsumed_selection", "semantic_validation", True)
    assert original["tool_args"]["query"] == broken
    assert len(receipt["private_attempts"]) == len(calls)
    if accepted:
        assert plan["tool_args"] == {"query": valid, **transport}
        assert parsed == [plan["tool_args"]["query"]]
        assert (receipt["author"], receipt["model"]) == ("query_repair", "repair-fixture")
    else:
        assert not plan and not parsed
        assert receipt["status"] == "blocked" and "unconsumed_selection" in receipt["reason"]
