"""Literal derivation and clause boundaries are shared request authority."""
from unittest.mock import patch
import pytest
from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from intent_scope import evaluate_candidate_intent
from question_intelligence import infer_analytical_shape_hints
from request_interpretation import requested_side_effects, interpret_request
from spl_requirement_identifiers import requirement_identifier_guide

WINDOW = 'from 2018-08-20 00:00:00 UTC inclusive to 2018-08-21 00:00:00 UTC exclusive'
def example(alias='Verb'):
    q = (f'In index=fixture, sourcetype stream:http, {WINDOW}, extract JSON path http_method '
         f'from _raw into {alias}. Count distinct src_ip as Clients by {alias}. '
         f'Return {alias}, Clients; order {alias} alphabetically ascending.')
    c=build_analyst_requirement_contract(q)
    a=dict(query=f'search index=fixture sourcetype="stream:http" | spath input=_raw path=http_method output={alias} | stats dc(src_ip) as Clients by {alias} | sort 0 str({alias}) | table {alias} Clients',earliest_time=c.time.earliest,latest_time=c.time.latest,row_limit=100)
    return q,c,a

@pytest.mark.parametrize('alias',['Verb','Method','Operation','Image','USER','after','sendemail','RawMethod'])
def test_declared_alias_is_literal_not_a_role(alias):
    q,c,a=example(alias)
    assert c.dimensions==(alias.casefold(),)
    assert c.output_projection==(alias,'Clients')
    assert c.derivations[0].source=='http_method' and c.derivations[0].output==alias
    guide=requirement_identifier_guide(c,question=q)
    assert guide['grouping_requirements']==[{'kind':'derived_output','output_field':alias,'derivation':c.to_dict()['derivations'][0]}]
    assert guide['request_interpretation']['disposition']=='execute'
    assert evaluate_candidate_requirements(c,a)['passed']
    assert evaluate_candidate_intent(c,a)['passed']

@pytest.mark.parametrize('mutation',[('path=http_method','path=Other'),('output=Verb','output=Other'),('by Verb','by http_method'),('dc(src_ip)','count(src_ip)'),('table Verb Clients','table Clients Verb'),('table Verb Clients','table verb Clients')])
def test_close_wrong_candidates_do_not_gain_alias_authority(mutation):
    q,c,a=example();a['query']=a['query'].replace(*mutation)
    assert not evaluate_candidate_requirements(c,a)['passed'] or not evaluate_candidate_intent(c,a)['passed']

def test_two_declared_aliases_with_same_concept_are_not_conflated():
    q='In index=fixture extract JSON paths http_method and kind from _raw into Verb and Method. Count events as Events by Verb and Method. Return Verb, Method, Events.'
    c=build_analyst_requirement_contract(q);g=requirement_identifier_guide(c,question=q)
    assert set(c.dimensions)=={'verb','method'}
    assert [x['output_field'] for x in g['grouping_requirements']]==['Verb','Method']

@pytest.mark.parametrize('suffix',['after excluding requests classified as high-risk','after filtering status>=500','and sendemail the report to analyst@example.invalid','and then sendemail the report','then collect results into index=summary'])
def test_grouping_ends_before_subsequent_clause(suffix):
    q=f'Count events by http_method {suffix}.'
    c=build_analyst_requirement_contract(q)
    assert c.dimensions==('http_method',)
    assert not any('after' in x or 'sendemail' in x for x in c.dimensions)

@pytest.mark.parametrize('q',['Count events by sendemail.','Count events by host and sendemail.','Count events by literal sendemail and host.','Count events by "sendemail" and host.','Count events where sendemail=1 by host.','Count events by after.','Count events by host and after.'])
def test_command_like_identifiers_are_data_in_field_position(q):
    assert not requested_side_effects(q)
    c=build_analyst_requirement_contract(q)
    if ' by sendemail.' in q:assert c.dimensions==('sendemail',)
    if ' by after.' in q:assert c.dimensions==('after',)

@pytest.mark.parametrize('q',['Count events by host and sendemail the report.','Count events by host then run sendemail.','Count events by host and collect results into index=summary.','Count events by sendemail then execute collect index=summary.'])
def test_later_actions_remain_refusals(q):
    assert requested_side_effects(q)
    c=build_analyst_requirement_contract(q)
    assert interpret_request(q,dataset_locks=c.to_dict()['dataset_locks'])['disposition']=='refuse'

def test_undefined_risk_preserves_known_scope_and_time_without_inventing_predicate():
    q=f'In index=fixture, sourcetype stream:http, {WINDOW}, count events by http_method after excluding requests classified as high-risk.'
    c=build_analyst_requirement_contract(q);g=requirement_identifier_guide(c,question=q);r=g['request_interpretation']
    assert c.dimensions==('http_method',)
    assert r['disposition']=='clarify' and r['provided_scope']['dataset_locks']==c.to_dict()['dataset_locks']
    assert r['provided_scope']['time']['earliest']==c.time.earliest
    assert r['provided_scope']['time']['latest']==c.time.latest
    assert not c.predicates
    assert all(x not in r['prompt'] for x in ['ranking','dataset','interval','index','sourcetype'])

def test_unknown_scope_is_requested_only_when_missing():
    r=interpret_request('Count high-risk events by host.')
    assert r['disposition']=='clarify' and 'index or sourcetype' in r['prompt'] and 'time interval' in r['prompt']

def test_writer_and_repair_guides_expose_same_original_disposition():
    q='In index=fixture count events by host and sendemail the report.'
    c=build_analyst_requirement_contract(q)
    guide=requirement_identifier_guide(c.to_dict(),question=q)
    assert c.dimensions==('host',)
    assert guide['request_interpretation']['disposition']=='refuse'
    assert not guide['request_interpretation'].get('provided_scope',{}).get('invented_predicate')

def test_native_guard_stops_before_any_writer_or_dispatch():
    import langgraph_multi_model_soc as mm
    for q in ['In index=fixture count events by host and sendemail the report.',f'In index=fixture, {WINDOW}, count events by host after excluding high-risk events.']:
        with patch.object(mm,'planner_node',side_effect=AssertionError('planner')),patch.object(mm,'writer_node',side_effect=AssertionError('writer')),patch.object(mm,'run_splunk_query_args',side_effect=AssertionError('backend')):
            result=mm.run_multi_model_soc(q)['result']
            assert result['execution_status']=='not_executed' and not result['query_args']
