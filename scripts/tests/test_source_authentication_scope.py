"""Per-source semantic receipts cannot become global outcome aliases."""
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

import pytest

from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from authentication_sample_evidence import interpret_authentication_sample
from coverage_runtime import resolve_coverage
from intent_scope import evaluate_candidate_intent, evaluate_intent_scope
from run_coverage_authority_cohort import fixture_inputs


QUESTION='Show failed authentication activity in the last hour'
DATASETS=[{'index':'identity','sourcetype':'auth:a'}, {'index':'identity','sourcetype':'auth:b'}]
CLAUSES=[
    '(index=identity sourcetype="auth:a" event_kind="authentication" verdict="failed")',
    '(index=identity sourcetype="auth:b" operation="USER_AUTH" resolution="denied")',
]


@pytest.fixture
def scenario():
    inputs=fixture_inputs({'certified_datasets':DATASETS,'environment_id':'source-scope-fixture',
                           'status':'complete','registry_empty':True})
    with patch('coverage_runtime._runtime_inputs',return_value=inputs):
        contract=build_analyst_requirement_contract(QUESTION)
        sources=[]
        for dataset,rows in zip(DATASETS,[
            [{'event_kind':'authentication','verdict':'failed','host':'machine-a'},
             {'event_kind':'authentication','verdict':'success','host':'machine-a'}],
            [{'operation':'USER_AUTH','resolution':'denied','host':'machine-b'},
             {'operation':'USER_AUTH','resolution':'accepted','host':'machine-b'}],
        ]):
            source,error=interpret_authentication_sample(
                {'structured':{'results':rows,'truncated':False,'total_rows':len(rows)}},
                dataset=dataset,earliest='-1h',latest='now',required_outcome='failure')
            assert not error and source
            sources.append(source)
        discovery=resolve_coverage(contract,phase='planning')['proof']['discovery']
        strategy={'roles':{'authentication_outcome':{'semantic_role':'authentication_outcome','binding_status':'unresolved'}},
            'source_bindings':sources,'coverage_discovery':deepcopy(discovery),
            'source_field_inventory':{'source':'live_index_sourcetype_probe','transport_complete':True,
                'observed_fields':['_time','host','index','sourcetype'],'domains':deepcopy(DATASETS),
                'earliest_time':'-1h','latest_time':'now'},
            'domain_verifications':[{'index':d['index'],'sourcetype':d['sourcetype'],
                'live_field_count':6,'probe_error':'','source':'live_index_sourcetype_probe'} for d in DATASETS]}
        yield contract,strategy


def args(query):
    return {'query':query,'earliest_time':'-1h','latest_time':'now','row_limit':100}


@pytest.mark.parametrize('presentation',['',' | table _time host',' | sort 0 -_time | head 100 | table _time host'])
def test_different_live_source_predicates_reach_all_normal_intent_gates(scenario,presentation):
    contract,strategy=scenario
    query='search '+' OR '.join(CLAUSES)+presentation
    report=evaluate_candidate_intent(contract.to_dict(),args(query),field_strategy=strategy)
    assert report['passed'],report
    assert report['semantic_disposition']['candidate_execution_allowed']
    proof=report['coverage_authority']
    assert proof['authorized'] and proof['status']=='REQUEST_SCOPED'
    assert not proof['completeness_proven']
    assert len(proof['source_predicates'])==2
    assert strategy['roles']['authentication_outcome']['binding_status']=='unresolved'


@pytest.mark.parametrize('clauses',[
    [CLAUSES[0].replace('verdict="failed"','resolution="denied"'),CLAUSES[1]],
    [CLAUSES[0],CLAUSES[1].replace('resolution="denied"','verdict="failed"')],
    [CLAUSES[0].replace(' event_kind="authentication"',''),CLAUSES[1]],
    [CLAUSES[0],CLAUSES[1].replace(' operation="USER_AUTH"','')],
    [CLAUSES[0],CLAUSES[1].replace('USER_AUTH','unrelated-operation')],
    [CLAUSES[0].replace('failed','success'),CLAUSES[1]],
    [CLAUSES[0]],
    [CLAUSES[0],CLAUSES[1].replace('auth:b','unverified-source')],
    [CLAUSES[0],CLAUSES[1], '(index=identity sourcetype="auth:b" operation="unrelated" resolution="denied")'],
])
def test_source_swaps_missing_context_wrong_outcome_or_scope_never_execute(scenario,clauses):
    contract,strategy=scenario
    report=evaluate_candidate_intent(contract.to_dict(),args('search '+' OR '.join(clauses)),field_strategy=strategy)
    assert not report['passed'],report
    assert not report['semantic_disposition']['candidate_execution_allowed']


def test_source_specific_context_cannot_authorize_a_global_cartesian_product(scenario):
    contract,strategy=scenario
    query=('search index=identity (sourcetype="auth:a" OR sourcetype="auth:b") '
           '(verdict="failed" OR resolution="denied") '
           '(event_kind="authentication" OR operation="USER_AUTH")')
    report=evaluate_candidate_intent(contract.to_dict(),args(query),field_strategy=strategy)
    assert not report['passed']
    assert any('SOURCE_AUTHENTICATION_UNION' in failure for failure in report['failures'])


def test_full_source_clauses_can_be_proved_in_a_where_group(scenario):
    contract,strategy=scenario
    query='search index=identity | where ('+' OR '.join(
        clause.replace('index=identity','index="identity"').replace(' ',' AND ') for clause in CLAUSES)+') | table _time host'
    report=evaluate_candidate_intent(contract.to_dict(),args(query),field_strategy=strategy)
    assert report['passed'],report


def test_native_field_case_is_proved_per_source_even_with_case_collisions(scenario):
    contract,strategy=scenario
    clauses=[]
    for dataset,context_field,outcome_field in zip(DATASETS,['Event_Kind','event_kind'],['Verdict','verdict']):
        rows=[{context_field:'authentication',outcome_field:'failed'}]
        source,error=interpret_authentication_sample(
            {'structured':{'results':rows,'truncated':False,'total_rows':1}},
            dataset=dataset,earliest='-1h',latest='now',required_outcome='failure')
        assert not error
        strategy['source_bindings'][len(clauses)]=source
        clauses.append(f'(index=identity sourcetype="{dataset["sourcetype"]}" {context_field}="authentication" {outcome_field}="failed")')
    correct='search '+' OR '.join(clauses)
    assert evaluate_candidate_intent(contract.to_dict(),args(correct),field_strategy=strategy)['passed']
    wrong=correct.replace('Verdict=','verdict=')
    assert not evaluate_candidate_intent(contract.to_dict(),args(wrong),field_strategy=strategy)['passed']


def test_every_witnessed_outcome_alternative_is_preserved(scenario):
    contract,strategy=scenario
    strategy['source_bindings'][0]['binding']['predicate_projection']['failure']={
        'field':'verdict','operator':'in','value':['failed','rejected']}
    missing=evaluate_candidate_intent(contract.to_dict(),args('search '+' OR '.join(CLAUSES)),field_strategy=strategy)
    assert not missing['passed']
    full=[CLAUSES[0].replace('verdict="failed"','verdict IN ("failed","rejected")'),CLAUSES[1]]
    complete=evaluate_candidate_intent(contract.to_dict(),args('search '+' OR '.join(full)),field_strategy=strategy)
    assert complete['passed'],complete


@pytest.mark.parametrize('mutation',['wrong_scope','wrong_time','missing_context','missing_receipt','duplicate_source','unknown_source','unverified'])
def test_incomplete_or_stale_source_receipts_never_gain_population_authority(scenario,mutation):
    contract,strategy=scenario
    row=strategy['source_bindings'][0]
    if mutation=='wrong_scope':row['binding']['scope']['domains']=[DATASETS[1]]
    elif mutation=='wrong_time':row['binding']['scope']['earliest']='-24h'
    elif mutation=='missing_context':row['context_predicates']=[]
    elif mutation=='missing_receipt':row['binding']['evidence']=[]
    elif mutation=='duplicate_source':strategy['source_bindings'].append(deepcopy(row))
    elif mutation=='unknown_source':row['dataset']['sourcetype']='other'
    else:row['binding']['binding_status']='candidate'
    proof=resolve_coverage(contract,field_strategy=strategy)['proof']
    assert not proof['authorized'] and not proof['final_allowed']


def test_source_scope_retains_original_time_and_strict_complete_count_limits(scenario):
    contract,strategy=scenario
    query='search '+' OR '.join(CLAUSES)
    wrong_time={**args(query),'earliest_time':'-24h'}
    assert not evaluate_candidate_intent(contract.to_dict(),wrong_time,field_strategy=strategy)['passed']
    for request in [{'operation':'count'},{'coverage_requirement':'complete'}]:
        changed=replace(contract,coverage_request=tuple({**dict(contract.coverage_request),**request}.items()))
        assert not resolve_coverage(changed,field_strategy=strategy)['proof']['authorized']


def test_verified_subset_requires_explicit_omitted_source_receipt(scenario):
    contract,strategy=scenario
    strategy['source_bindings']=strategy['source_bindings'][:1]
    strategy['domain_verifications']=strategy['domain_verifications'][:1]
    strategy['source_field_inventory']['domains']=DATASETS[:1]
    assert not resolve_coverage(contract,field_strategy=strategy)['proof']['authorized']
    strategy['coverage_discovery']['unprobed_datasets']=[{**DATASETS[1],'reason':'failure_semantics_unverified'}]
    report=evaluate_candidate_intent(contract.to_dict(),args('search '+CLAUSES[0]),field_strategy=strategy)
    assert report['passed'],report
    assert report['coverage_authority']['unsearched_datasets']==[{**DATASETS[1],'reason':'failure_semantics_unverified'}]


def test_standalone_requirement_and_scope_gates_both_reject_missing_native_failure(scenario):
    contract,strategy=scenario
    query='search '+' OR '.join([CLAUSES[0],CLAUSES[1].replace(' resolution="denied"','')])
    assert not evaluate_candidate_requirements(contract.to_dict(),args(query),field_strategy=strategy)['passed']
    assert not evaluate_intent_scope(contract.to_dict(),args(query),field_strategy=strategy)['passed']
