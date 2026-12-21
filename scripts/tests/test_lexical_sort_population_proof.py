"""Full authorized populations prove auto/str equivalence; samples cannot."""
from copy import deepcopy
from unittest.mock import Mock, patch
import pytest
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from numeric_sort_proof import probe_spec, verify_numeric_sort, proven_lexical_fields

@pytest.fixture(autouse=True)
def native_binding():
    with patch('conditional_negation_proof._active_binding', return_value={'investigation_id': 'sort-unit', 'endpoint_sha256': 'sort-endpoint'}):
        yield

QUESTION = 'In index=alpha sourcetype=CaseType count events as EVENTS by host and literal Owner. Return host, Owner, EVENTS ordered alphabetically by host then Owner. Use the absolute time window from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.'
QUERY = 'search index=alpha sourcetype=CaseType | stats count as EVENTS by host Owner | sort 0 host Owner'
ARGS = {'query':QUERY,'earliest_time':'1790604000','latest_time':'1790690400','row_limit':100}

def state():
    contract=build_analyst_requirement_contract(QUESTION)
    return {'supported':True,'question':QUESTION,'analyst_requirement_contract':contract.to_dict(), 'final_plan':{'selected_tool':'splunk_run_query','intent':'search','source':'injected_control','tool_args':deepcopy(ARGS)},'field_strategy_output':{}}

def evidence():
    counts={'_ns_events':'6'}
    for i in range(2):counts.update({f'_ns_present_{i}':'6',f'_ns_multi_{i}':'0',f'_ns_lexical_{i}':'6'})
    return {'structured':{'results':[counts],'total_rows':1,'truncated':False}}

def test_full_scalar_domain_proves_unchanged_auto_and_binds_exact_authority():
    current=state();contract=build_analyst_requirement_contract(QUESTION)
    runner=Mock(return_value=evidence())
    with patch('environment_profile.validate_query_against_environment',return_value=(True,'ok')):
        update=verify_numeric_sort(current,runner)
        assert runner.call_count==1
        probe,timeout=runner.call_args.args
        assert probe['row_limit']==1 and timeout<=15
        assert probe['earliest_time']==ARGS['earliest_time'] and probe['latest_time']==ARGS['latest_time']
        assert "stats count(eval(isnotnull('host') AND isnotnull('Owner'))) as _ns_events" in probe['query']
        assert '^[A-Za-z_/]' in probe['query'] and 'NOT isnum' in probe['query']
        assert '^[A-Za-z]:[/\\\\\\\\]' in probe['query']
        assert current['final_plan']['tool_args']==ARGS
        strategy=update['field_strategy_output']
        assert proven_lexical_fields(contract,ARGS,strategy)=={'host','Owner'}
        assert evaluate_candidate_intent(contract,ARGS,field_strategy=strategy)['passed']
        assert verify_numeric_sort({**current,**update},runner)=={}
        for changed in [dict(ARGS,earliest_time='1790604001'),dict(ARGS,latest_time='1790690401'),dict(ARGS,query=QUERY.replace('alpha','other')),dict(ARGS,query=QUERY.replace('Owner','owner'))]:
            assert not proven_lexical_fields(contract,changed,strategy)
        other=build_analyst_requirement_contract(QUESTION+' Keep Owner=someone.')
        assert not proven_lexical_fields(other,ARGS,strategy)

@pytest.mark.parametrize('kind',['numeric_prefix','numeric','ipv6','ipv4','null','missing','multivalue','empty','incomplete','partial','malformed','backend_error'])
def test_nonlexical_or_unproved_populations_never_enable_complete_claim(kind):
    data=evidence();counts=data['structured']['results'][0]
    if kind in {'numeric_prefix','numeric','ipv6','ipv4'}:counts['_ns_lexical_0']='5'
    elif kind in {'null','missing'}:counts['_ns_present_0']='5'
    elif kind=='multivalue':counts['_ns_multi_0']='1'
    elif kind=='empty':counts['_ns_events']='0'
    elif kind=='incomplete':data['structured']['truncated']=True
    elif kind=='partial':data['structured']['total_rows']=2
    elif kind=='malformed':counts['_ns_lexical_0']=True
    else:data['error']='bounded backend error'
    with patch('environment_profile.validate_query_against_environment',return_value=(True,'ok')):
        update=verify_numeric_sort(state(),Mock(return_value=data))
    strategy=update.get('field_strategy_output',{})
    assert proven_lexical_fields(build_analyst_requirement_contract(QUESTION),ARGS,strategy) != {'host','Owner'}
    assert not evaluate_candidate_intent(build_analyst_requirement_contract(QUESTION),ARGS,field_strategy=strategy)['passed']


def test_lexical_writer_deferral_and_actual_native_validation_use_one_bounded_probe():
    import langgraph_multi_model_soc as graph
    current=state()
    with patch('environment_profile.validate_query_against_environment',return_value=(True,'ok')),patch.object(graph,'run_splunk_query_args',return_value=evidence()) as run,patch.object(graph,'_validate_final_plan_with_numeric_evidence',side_effect=lambda value:{'validation_ok':evaluate_candidate_intent(build_analyst_requirement_contract(QUESTION),ARGS,field_strategy=value['field_strategy_output'])['passed']}):
        output=graph.validate_final_plan_node(current)
    assert output['validation_ok'] and run.call_count==1
    assert run.call_args.kwargs['intent']=='sort_type_population_probe'
    assert run.call_args.kwargs['max_attempts']==1
    for wrong in (False,True):
        candidate=deepcopy(current['final_plan'])
        if wrong:candidate['tool_args']['query']=QUERY.replace('sort 0 host Owner','sort 0 -host Owner')
        with patch.object(graph,'_preferred_analytical_candidate',return_value=(None,{})),patch.object(graph,'_template_override_mode',return_value='never'),patch.object(graph,'retrieve_saved_query_shortcut',return_value={}),patch.object(graph,'RAG_ENABLED',False),patch.object(graph,'_call_ollama_json',return_value=candidate),patch.object(graph,'_revise_writer_if_invalid',side_effect=lambda question,proposal,**kwargs:proposal) as repair:
            result=graph.writer_node({**current,'planner_output':{'selected_tool':'splunk_run_query'}})
        assert repair.call_count==(1 if wrong else 0)
        assert bool(result['writer_output'].get('pending_native_verification')) is not wrong


def test_relative_intervals_and_non_source_group_lineage_remain_unproved():
    contract=build_analyst_requirement_contract(QUESTION)
    for changed in [dict(ARGS,earliest_time='-7d',latest_time='now'),dict(ARGS,query=QUERY.replace('| sort','| eval Owner=host | sort')),dict(ARGS,query=QUERY.replace('stats count as EVENTS by host Owner','stats count as EVENTS by host | eval Owner=host'))]:
        assert probe_spec(contract,changed) is None


def test_direction_keyword_can_be_literal_measure_and_tie_explanation_is_retained():
    from request_output_contract import requested_ordering, unsupported_ordering_clauses
    assert requested_ordering('Order by largest descending.')==[('largest','desc','auto')]
    clause='Sort by event count ascending, then ServiceName alphabetically ascending to break ties.'
    assert requested_ordering(clause)==[('event count','asc','auto'),('ServiceName','asc','str')]
    assert not unsupported_ordering_clauses(clause)


def test_generated_string_domain_excludes_numeric_and_ip_values_generally():
    import re
    query=probe_spec(build_analyst_requirement_contract(QUESTION),ARGS)['args']['query']
    # Decode SPL's escaped string into the regex interpreted by match().
    pattern=re.search(r'OR match\(\x27Owner\x27, "(\^\[A-Za-z\]:[^\"]+)"\)',query).group(1).replace('\\\\','\\')
    drive=re.compile(pattern)
    safe=lambda value:bool(re.match(r'^[A-Za-z_/]',value)) and (':' not in value or value.startswith('/') or bool(drive.match(value)))
    for value in ['alpha','Alpha22','_system','/a/10','/path:token','/metadata/macs/aa:bb:cc:dd:ee:ff/address','C:\\Program Files\\app.exe','d:/bin/app.exe']:
        assert safe(value),value
    for value in ['10','2a','10.0.0.1','2001:db8::1','fe80::a','a:b','C:relative','.5','-2','+3','',':/bad']:
        assert not safe(value),value
