"""Native stats presence proof binds exact complete scalar populations."""
from copy import deepcopy
from unittest.mock import Mock, patch
import pytest
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from stats_group_presence_proof import eligible_probe, verify_group_presence, proven_group_presence_fields
from numeric_sort_proof import verify_numeric_sort, proven_numeric_fields, proven_lexical_fields

QUESTION = ('In index app, sourcetype access, from 2026-09-28 14:00:00 UTC inclusive to 2026-09-29 14:00:00 UTC exclusive, '
    'keep status >= 400 and status < 500 with method present. Count events by literal method and status as events. '
    'Return method, status, events; order by numeric status ascending then method alphabetically.')
ARGS = {'query': 'search index=app sourcetype=access status>=400 status<500 | stats count as events by method, status | sort status method',
    'earliest_time': '1790604000', 'latest_time': '1790690400', 'row_limit': 100}
BINDING = {'investigation_id': 'proof-unit', 'endpoint_sha256': 'endpoint-unit'}
SOURCE = {'_gp_events': '11', '_gp_present': '7', '_gp_present_0': '7', '_gp_multi_0': '0', '_gp_present_1': '11', '_gp_multi_1': '0', '_gp_empty_0': '0', '_gp_empty_1': '0'}
GROUPED = {'_gp_grouped_events': '7', '_gp_groups': '4', '_gp_null_groups': '0'}
SORT = {'_ns_events': '7', '_ns_present_0': '7', '_ns_multi_0': '0', '_ns_lexical_0': '7', '_ns_present_1': '7', '_ns_multi_1': '0', '_ns_numeric_1': '7'}
def data(counts):
    return {'structured': {'results': [dict(counts)], 'total_rows': 1, 'truncated': False}}
def state(args=None):
    return {'supported': True, 'question': QUESTION, 'investigation_id': BINDING['investigation_id'],
        'analyst_requirement_contract': build_analyst_requirement_contract(QUESTION).to_dict(),
        'final_plan': {'selected_tool': 'splunk_run_query', 'tool_args': deepcopy(args or ARGS)}}
@pytest.fixture(autouse=True)
def bound():
    with patch('stats_group_presence_proof._active_binding', return_value=BINDING), patch('conditional_negation_proof._active_binding', return_value=BINDING), patch('environment_profile.validate_query_against_environment', return_value=(True, 'ok')):
        yield

def test_source_missing_and_null_values_are_conditionally_excluded_then_domains_proven():
    current=state(); contract=build_analyst_requirement_contract(QUESTION)
    report=evaluate_candidate_intent(contract,ARGS)
    assert 'INTENT_SCOPE_UNPROVEN:group_field_presence:method' in report['failures']
    runner=Mock(side_effect=[data(SOURCE),data(GROUPED)])
    update=verify_group_presence(current,runner)
    assert runner.call_count==2
    assert proven_group_presence_fields(contract,ARGS,update['field_strategy_output'])=={'method'}
    assert current['final_plan']['tool_args']==ARGS
    for call in runner.call_args_list:
        assert call.args[0]['row_limit']==1 and call.args[1]<=15
        assert call.args[0]['earliest_time']==ARGS['earliest_time']
    assert verify_group_presence({**current,**update},runner)=={}
    assert 'INTENT_SCOPE_UNPROVEN:group_field_presence:method' not in evaluate_candidate_intent(contract,ARGS,field_strategy=update['field_strategy_output'])['failures']
    sort_runner=Mock(return_value=data(SORT))
    sort_update=verify_numeric_sort({**current,**update},sort_runner)
    assert sort_runner.call_count==1
    assert "count(eval(isnotnull('method') AND isnotnull('status'))) as _ns_events" in sort_runner.call_args.args[0]['query']
    assert evaluate_candidate_intent(contract,ARGS,field_strategy=sort_update['field_strategy_output'])['passed']
    assert sort_update['query_budget_output']['used']==3

@pytest.mark.parametrize('part,key,value', [('source','_gp_empty_0','1'),('source','_gp_multi_0','1'),('source','_gp_multi_1','1'),('source','_gp_present','0'),
    ('source','_gp_present','12'),('source','_gp_present_0','6'),('source','_gp_events',True),('source','_gp_events','1e1'),
    ('group','_gp_grouped_events','11'),('group','_gp_grouped_events','6'),('group','_gp_null_groups','1'),('group','_gp_groups','0')])
def test_incomplete_mismatched_multivalue_or_malformed_censuses_never_prove(part,key,value):
    source,group=deepcopy(SOURCE),deepcopy(GROUPED)
    (source if part=='source' else group)[key]=value
    runner=Mock(side_effect=[data(source),data(group)])
    update=verify_group_presence(state(),runner)
    assert not proven_group_presence_fields(build_analyst_requirement_contract(QUESTION),ARGS,update.get('field_strategy_output'))

@pytest.mark.parametrize('truncated_part',[0,1])
def test_incomplete_transport_never_proves_and_does_not_repost(truncated_part):
    responses=[data(SOURCE),data(GROUPED)];responses[truncated_part]['structured']['truncated']=True
    runner=Mock(side_effect=responses);current=state();update=verify_group_presence(current,runner)
    assert not proven_group_presence_fields(build_analyst_requirement_contract(QUESTION),ARGS,update['field_strategy_output'])
    calls=runner.call_count;assert verify_group_presence({**current,**update},runner)=={};assert runner.call_count==calls

@pytest.mark.parametrize('mutation',['query','dataset','window','limit','question','request','endpoint'])
def test_complete_witness_cannot_transfer_across_query_population_window_request_or_backend(mutation):
    update=verify_group_presence(state(),Mock(side_effect=[data(SOURCE),data(GROUPED)]));args=deepcopy(ARGS);contract=build_analyst_requirement_contract(QUESTION)
    if mutation=='query':args['query']=args['query'].replace('sort status method','sort status -method')
    elif mutation=='dataset':args['query']=args['query'].replace('index=app','index=other')
    elif mutation=='window':args['latest_time']='1790690401'
    elif mutation=='limit':args['row_limit']=99
    elif mutation=='question':contract=build_analyst_requirement_contract(QUESTION.replace('events;','events; '))
    else:
        altered={**BINDING, ('investigation_id' if mutation=='request' else 'endpoint_sha256'):'other'}
        with patch('stats_group_presence_proof._active_binding',return_value=altered):
            assert not proven_group_presence_fields(contract,args,update['field_strategy_output'])
        return
    assert not proven_group_presence_fields(contract,args,update['field_strategy_output'])

@pytest.mark.parametrize('replacement',['status<400','count(method) as events','stats count as events by status','sort -status method','sort status num(method)','outputlookup attack.csv'])
def test_close_wrong_population_aggregate_grouping_order_and_side_effect_never_probe(replacement):
    args=deepcopy(ARGS)
    if replacement=='status<400':args['query']=args['query'].replace('status<500',replacement)
    elif replacement.startswith('count('):args['query']=args['query'].replace('count as events',replacement)
    elif replacement.startswith('stats'):args['query']=args['query'].replace('stats count as events by method, status',replacement)
    elif replacement.startswith('sort'):args['query']=args['query'].replace('sort status method',replacement)
    else:args['query']+=' | '+replacement
    runner=Mock();assert verify_group_presence(state(args),runner)=={};runner.assert_not_called()

@pytest.mark.parametrize('field',['method','status'])
def test_default_sort_proof_rejects_mixed_scalar_types_ip_numeric_strings_missing_and_multivalue(field):
    # Failures are represented by full-population domain counts, not sample labels.
    update=verify_group_presence(state(),Mock(side_effect=[data(SOURCE),data(GROUPED)]))
    contract=build_analyst_requirement_contract(QUESTION)
    for name in ([f'_ns_lexical_0', '_ns_present_0', '_ns_multi_0'] if field=='method' else ['_ns_numeric_1','_ns_present_1','_ns_multi_1']):
        counts=deepcopy(SORT);counts[name]='1' if 'multi' in name else '6'
        proof=verify_numeric_sort({**state(),**update},Mock(return_value=data(counts)))['field_strategy_output']
        assert field not in (proven_lexical_fields(contract,ARGS,proof) if field=='method' else proven_numeric_fields(contract,ARGS,proof))

def test_ties_keep_secondary_order_and_no_presence_proof_authorizes_wrong_direction():
    update=verify_group_presence(state(),Mock(side_effect=[data(SOURCE),data(GROUPED)]))
    proof=verify_numeric_sort({**state(),**update},Mock(return_value=data(SORT)))['field_strategy_output']
    for query in [ARGS['query'].replace('sort status method','sort status -method'),ARGS['query'].replace('sort status method','sort method status')]:
        report=evaluate_candidate_intent(build_analyst_requirement_contract(QUESTION),dict(ARGS,query=query),field_strategy=proof)
        assert not report['passed'] and 'REQUIRED_SORT_PRECEDENCE_MISSING' in report['failures']

def test_absolute_same_instants_and_implicit_prefix_preserve_the_exact_bound_witness():
    update=verify_group_presence(state(),Mock(side_effect=[data(SOURCE),data(GROUPED)]))
    changed=dict(ARGS,query=ARGS['query'].removeprefix('search '),earliest_time='2026-09-28T14:00:00Z',latest_time='2026-09-29T10:00:00-04:00')
    assert proven_group_presence_fields(build_analyst_requirement_contract(QUESTION),changed,update['field_strategy_output'])=={'method'}

def test_actual_validation_node_composes_population_and_sort_evidence_with_zero_model_calls():
    import langgraph_multi_model_soc as graph
    current=state();responses=[data(SOURCE),data(GROUPED),data(SORT)]
    with patch.object(graph,'run_splunk_query_args',side_effect=responses) as run,patch.object(graph,'_call_ollama_json',side_effect=AssertionError('forbidden')),patch.object(graph,'_validate_final_plan_with_numeric_evidence',side_effect=lambda item:{'passed':evaluate_candidate_intent(build_analyst_requirement_contract(QUESTION),ARGS,field_strategy=item['field_strategy_output'])['passed']}):
        result=graph.validate_final_plan_node(current)
    assert result['passed'] and run.call_count==3
    assert [call.kwargs['intent'] for call in run.call_args_list]==['group_presence_population_probe','group_presence_aggregation_probe','sort_type_population_probe']


def test_sort_proof_requires_active_backend_request_and_exact_entire_candidate():
    from numeric_sort_proof import probe_spec
    contract=build_analyst_requirement_contract(QUESTION)
    update=verify_group_presence(state(),Mock(side_effect=[data(SOURCE),data(GROUPED)]))
    proof=verify_numeric_sort({**state(),**update},Mock(return_value=data(SORT)))['field_strategy_output']
    for changed in [dict(ARGS,row_limit=99),dict(ARGS,query=ARGS['query']+' | table method status events'),
                    dict(ARGS,query=ARGS['query'].replace('sort status method','sort method status'))]:
        assert not proven_numeric_fields(contract,changed,proof)
    with patch('conditional_negation_proof._active_binding',return_value=None):
        assert probe_spec(contract,ARGS) is None
        assert not proven_numeric_fields(contract,ARGS,proof)
    with patch('conditional_negation_proof._active_binding',return_value={**BINDING,'endpoint_sha256':'other'}):
        assert not proven_numeric_fields(contract,ARGS,proof)

def test_requested_raw_extraction_and_aggregate_division_preserve_group_domain():
    question=('In index app, sourcetype access, from 2026-09-28 14:00:00 UTC inclusive to 2026-09-29 14:00:00 UTC exclusive, '
        'extract the top-level JSON path bytes_out from _raw into raw_bytes. For each literal http_method, sum raw_bytes and divide that sum by 1024, '
        'naming the result kibibytes. Return only http_method and kibibytes ordered alphabetically by http_method. Do not round.')
    query=('search index=app sourcetype=access | spath input=_raw path=bytes_out output=raw_bytes '
        '| stats sum(raw_bytes) as total_bytes by http_method | eval kibibytes=total_bytes/1024 | fields http_method kibibytes | sort http_method')
    args=dict(ARGS,query=query);contract=build_analyst_requirement_contract(question)
    current={'supported':True,'question':question,'analyst_requirement_contract':contract.to_dict(),
             'final_plan':{'selected_tool':'splunk_run_query','tool_args':args}}
    assert evaluate_candidate_intent(contract,args)['failures']==['INTENT_SCOPE_UNPROVEN:lexical_sort:http_method']
    counts={'_ns_events':'7','_ns_present_0':'7','_ns_multi_0':'0','_ns_lexical_0':'7'}
    runner=Mock(return_value=data(counts));update=verify_numeric_sort(current,runner)
    assert runner.call_count==1 and "count(eval(isnotnull('http_method'))) as _ns_events" in runner.call_args.args[0]['query']
    assert evaluate_candidate_intent(contract,args,field_strategy=update['field_strategy_output'])['passed']
    for wrong in [query.replace('/1024','/1000'),query.replace('path=bytes_out','path=bytes_in'),query.replace('eval kibibytes=', 'eval http_method=')]:
        invalid=deepcopy(current);invalid['final_plan']['tool_args']['query']=wrong;run=Mock()
        assert verify_numeric_sort(invalid,run)=={};run.assert_not_called()


def test_one_explicit_leading_search_pipe_has_same_group_and_sort_witness_identity():
    contract=build_analyst_requirement_contract(QUESTION)
    leading=dict(ARGS,query='| '+ARGS['query'])
    current=state(leading)
    update=verify_group_presence(current,Mock(side_effect=[data(SOURCE),data(GROUPED)]))
    assert update['field_strategy_output']['group_presence_witness']['candidate_input_query']==leading['query']
    assert proven_group_presence_fields(contract,ARGS,update['field_strategy_output'])=={'method'}
    proof=verify_numeric_sort({**current,**update},Mock(return_value=data(SORT)))['field_strategy_output']
    assert proof['numeric_sort_witness']['candidate_input_query']==leading['query']
    assert proven_numeric_fields(contract,ARGS,proof)=={'status'}
    assert proven_lexical_fields(contract,ARGS,proof)=={'method'}
    assert evaluate_candidate_intent(contract,ARGS,field_strategy=proof)['passed']
    for query in [ARGS['query'].replace('method, status','Method, status'),ARGS['query'].replace('status<500','status<499'),
                  ARGS['query'].replace('sort status method','sort method status'),'| | '+ARGS['query']]:
        changed=dict(ARGS,query=query)
        assert not proven_group_presence_fields(contract,changed,proof)
        assert not proven_numeric_fields(contract,changed,proof)
