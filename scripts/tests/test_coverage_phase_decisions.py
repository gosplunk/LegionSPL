"""Named discovery and request-local scope fixtures are not COMPLETE claims."""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from analyst_requirements import build_analyst_requirement_contract
from coverage_runtime import resolve_coverage, prove_dataset_union
from run_coverage_authority_cohort import fixture_inputs
from semantic_disposition import classify_semantic_disposition


QUESTION='Show failed authentication activity in the last hour'
DATASETS=[{'index':'identity','sourcetype':'auth:a'}, {'index':'identity','sourcetype':'auth:b'}]


@pytest.fixture
def environment():
    inputs=fixture_inputs({'certified_datasets':DATASETS, 'environment_id':'fixture-environment',
                           'status':'complete', 'registry_empty':True})
    with patch('coverage_runtime._runtime_inputs',return_value=inputs):
        yield inputs


def strategy_for(contract):
    planning=resolve_coverage(contract,phase='planning')
    domains=DATASETS
    return {'coverage_discovery':deepcopy(planning['proof']['discovery']),
            'roles':{'authentication_outcome':{
                'binding_status':'verified','evidence_level':'live_verified',
                'mapping_fingerprint':'fixture-request-mapping', 'trusted_fields':['action'],
                'predicate_projection':{'failure':{'field':'action','operator':'eq','value':'failure'}},
                'scope':{'domains':deepcopy(domains),'earliest':'-1h','latest':'now'}}},
            'source_field_inventory':{'source':'live_index_sourcetype_probe','transport_complete':True,
                'domains':deepcopy(domains),'earliest_time':'-1h','latest_time':'now',
                'observed_fields':['action','user','host','_time']},
            'domain_verifications':[{'index':domain['index'],'sourcetype':domain['sourcetype'],
                'source':'live_index_sourcetype_probe','live_field_count':4,'probe_error':''} for domain in domains]}


def test_missing_reviewed_coverage_is_not_a_discovery_access_denial(environment):
    contract=build_analyst_requirement_contract(QUESTION)
    planning=resolve_coverage(contract,phase='planning')['proof']
    assert planning['planning_allowed'] and planning['can_probe']
    assert planning['metadata_discovery_allowed']
    assert not planning['authorized'] and not planning['final_allowed']
    assert not planning['completeness_proven']
    assert planning['registry_status']=='synthetic_reviewed_fixture'
    assert {(d['index'],d['sourcetype']) for d in planning['probe_datasets']}=={
        ('identity','auth:a'),('identity','auth:b')}
    assert planning['discovery']['authority'] is False
    assert planning['discovery']['question_sha256']==contract.population_authority.question_sha256
    assert planning['access_status']=='enforced_by_existing_mcp_transport'


def test_legacy_final_without_request_evidence_stays_unproven(environment):
    resolution=resolve_coverage(build_analyst_requirement_contract(QUESTION))
    assert not resolution['proof']['authorized']
    assert resolution['proof']['reason']=='per_dataset_qualifier_semantics_unproven'
    assert not resolution['proof']['final_allowed']


def test_verified_request_scope_adds_dataset_authority_without_changing_original_contract(environment):
    contract=build_analyst_requirement_contract(QUESTION)
    original=deepcopy(contract.to_dict())
    strategy=strategy_for(contract)
    args={'query':'search index=identity (sourcetype="auth:a" OR sourcetype="auth:b") action=failure',
          'earliest_time':'-1h','latest_time':'now','row_limit':100}
    resolution=resolve_coverage(contract,field_strategy=strategy,query_args=args)
    proof=resolution['proof']
    assert proof['authorized'] and proof['final_allowed']
    assert proof['status']=='REQUEST_SCOPED' and proof['authority']=='REQUEST_LOCAL_VERIFIED'
    assert not proof['completeness_proven']
    assert proof['unverified_candidate_count']==0
    assert 'certificate_id' not in proof
    assert proof['limitations']
    effective=resolution['effective_contract']
    assert effective.predicates==contract.predicates
    assert effective.time==contract.time and effective.coverage_request==contract.coverage_request
    assert not effective.population_authority.scalar_population_complete
    assert {p.authority for p in effective.population_authority.predicates}=={'REQUEST_LOCAL_VERIFIED'}
    assert contract.to_dict()==original
    assert prove_dataset_union(args['query'],resolution)==[]
    assert prove_dataset_union('search index=identity sourcetype="auth:b" action=failure',resolution)==['COVERAGE_UNION_NOT_EXACT']
    assert prove_dataset_union('search index=* action=failure',resolution)


@pytest.mark.parametrize('presentation',[
    'table _time host user action', 'fields + _time, host, user, action',
    'fields - _raw', 'sort 0 -_time, host', 'head 100',
    'sort - _time | head 100 | table _time host user action',
])
def test_request_scoped_activity_presentation_preserves_exact_source_population(environment,presentation):
    contract=build_analyst_requirement_contract(QUESTION)
    query='search index=identity (sourcetype="auth:a" OR sourcetype="auth:b") action=failure | '+presentation
    args={'query':query,'earliest_time':'-1h','latest_time':'now','row_limit':100}
    strategy=strategy_for(contract)
    resolution=resolve_coverage(contract,field_strategy=strategy,query_args=args)
    assert resolution['proof']['authorized']
    assert prove_dataset_union(query,resolution)==[]
    assert resolution['effective_contract'].predicates==contract.predicates
    assert resolution['effective_contract'].time==contract.time
    legacy=deepcopy(resolution)
    legacy['proof']['status']='COMPLETE'
    assert prove_dataset_union(query,legacy)==['COVERAGE_UNION_UNPROVEN_TRANSFORMATION']
    wrong_time={**args,'earliest_time':'-24h'}
    assert not resolve_coverage(contract,field_strategy=strategy,query_args=wrong_time)['proof']['authorized']


@pytest.mark.parametrize('suffix',[
    'table _time host | append [search index=other]',
    'head 100 | search index=other', 'fields host | where sourcetype="auth:a"',
    'sort -_time | join user [search index=other]',
    'table _time [search index=other]', 'table `unknown_macro`',
    'sort eval(random())', 'head limit=100', 'head 0', 'dedup user',
    'stats count | append [search index=other]',
])
def test_request_scoped_presentation_never_hides_new_sources_or_unproven_transforms(environment,suffix):
    contract=build_analyst_requirement_contract(QUESTION)
    query='search index=identity (sourcetype="auth:a" OR sourcetype="auth:b") action=failure | '+suffix
    resolution=resolve_coverage(contract,field_strategy=strategy_for(contract))
    assert prove_dataset_union(query,resolution)==['COVERAGE_UNION_UNPROVEN_TRANSFORMATION']


def test_activity_presentation_does_not_replace_authentication_predicate_validation(environment):
    from intent_scope import evaluate_candidate_intent
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    args={'query':'search index=identity (sourcetype="auth:a" OR sourcetype="auth:b") | table _time host action',
          'earliest_time':'-1h','latest_time':'now','row_limit':100}
    resolution=resolve_coverage(contract,field_strategy=strategy,query_args=args)
    # This helper establishes source identity only; the existing predicate gate
    # independently prevents a presentation of all records from answering failure.
    assert prove_dataset_union(args['query'],resolution)==[]
    report=evaluate_candidate_intent(contract.to_dict(),args,field_strategy=strategy)
    assert not report['passed']
    assert any('authentication_outcome' in failure for failure in report['failures'])


@pytest.mark.parametrize('change',['omit_known_source','unprobed_source'])
def test_final_scope_cannot_silently_drop_a_known_or_unexamined_candidate(environment,change):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    if change=='omit_known_source':
        strategy['roles']['authentication_outcome']['scope']['domains']=DATASETS[:1]
        strategy['source_field_inventory']['domains']=DATASETS[:1]
        strategy['domain_verifications']=strategy['domain_verifications'][:1]
    else:strategy['coverage_discovery']['unprobed_datasets']=[DATASETS[1]]
    result=resolve_coverage(contract,field_strategy=strategy)
    assert not result['proof']['authorized']
    assert result['proof']['reason']=='request_scoped_sources_unresolved'


@pytest.mark.parametrize('nested',[False,True])
def test_explicitly_disclosed_unsearched_sources_allow_only_limited_scoped_answer(environment,nested):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    strategy['roles']['authentication_outcome']['scope']['domains']=DATASETS[:1]
    strategy['source_field_inventory']['domains']=DATASETS[:1]
    strategy['domain_verifications']=strategy['domain_verifications'][:1]
    row={'dataset':DATASETS[1]} if nested else deepcopy(DATASETS[1])
    row['reason']='not_selected_budget'
    strategy['coverage_discovery']['unprobed_datasets']=[row]
    proof=resolve_coverage(contract,field_strategy=strategy)['proof']
    assert proof['authorized'] and proof['status']=='REQUEST_SCOPED'
    assert not proof['completeness_proven']
    assert proof['datasets']==[{**DATASETS[0],'source':'','datamodel':''}]
    assert proof['unsearched_datasets']==[{**DATASETS[1],'reason':'not_selected_budget'}]
    assert proof['unverified_candidate_count']==1
    assert any('unsearched_datasets' in text for text in proof['limitations'])


@pytest.mark.parametrize('count',[None,7])
def test_truncated_inventory_is_disclosed_without_claiming_complete_coverage(environment,count):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    strategy['coverage_discovery'].update(candidates_truncated=True,truncated_candidate_count=count)
    proof=resolve_coverage(contract,field_strategy=strategy)['proof']
    assert proof['authorized'] and not proof['completeness_proven']
    assert proof['candidates_truncated'] is True
    assert proof['truncated_candidate_count']==count
    assert any('truncated' in text for text in proof['limitations'])


@pytest.mark.parametrize('bad_rows',[
    [{'index':'identity','sourcetype':'auth:b','reason':''}],
    [{'index':'identity','sourcetype':'auth:b','reason':None}],
    [{'index':'identity','sourcetype':'not-discovered','reason':'not_selected_budget'}],
    [{'index':'identity','sourcetype':'auth:a','reason':'not_selected_budget'}],
    [{'index':'identity','sourcetype':'auth:b','reason':'not_selected_budget'}]*2,
])
def test_unsearched_source_disclosure_must_exactly_describe_omissions(environment,bad_rows):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    strategy['roles']['authentication_outcome']['scope']['domains']=DATASETS[:1]
    strategy['source_field_inventory']['domains']=DATASETS[:1]
    strategy['domain_verifications']=strategy['domain_verifications'][:1]
    strategy['coverage_discovery']['unprobed_datasets']=bad_rows
    proof=resolve_coverage(contract,field_strategy=strategy)['proof']
    assert not proof['authorized'] and proof['reason']=='request_scoped_sources_unresolved'


@pytest.mark.parametrize('phase',['planning','final'])
@pytest.mark.parametrize('restriction',[{'access_allowed':False},{'policy_allowed':False}])
def test_actual_access_or_administrative_policy_denial_wins(environment,phase,restriction):
    contract=build_analyst_requirement_contract(QUESTION)
    result=resolve_coverage(contract,phase=phase,field_strategy=strategy_for(contract),**restriction)
    assert not result['proof']['authorized'] and not result['proof']['final_allowed']
    assert not result['proof'].get('planning_allowed',False)
    assert not result['proof'].get('can_probe',False)
    assert result['proof']['reason'] in {'coverage_access_denied','coverage_policy_denied'}


def test_stale_profile_is_only_a_candidate_for_live_discovery_not_complete_authority(environment):
    stale=deepcopy(environment.profile)
    stale['timestamp_utc']=(datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
    with patch('coverage_runtime._runtime_inputs',return_value=replace(environment,profile=stale)):
        planning=resolve_coverage(build_analyst_requirement_contract(QUESTION),phase='planning')['proof']
    assert planning['planning_allowed'] and planning['can_probe']
    assert not planning['authorized'] and not planning['completeness_proven']


def test_unknown_named_source_can_be_assessed_without_certifying_relevance(environment):
    profile={**environment.profile,'indexes':[{'index':'unrelated','sourcetypes':['misc']}],
             'sourcetype_field_inventory':{}}
    with patch('coverage_runtime._runtime_inputs',return_value=replace(environment,profile=profile)):
        proof=resolve_coverage(build_analyst_requirement_contract(QUESTION),phase='planning')['proof']
    assert proof['planning_allowed'] and proof['metadata_discovery_allowed']
    assert proof['can_probe']
    assert [(d['index'], d['sourcetype']) for d in proof['probe_datasets']] == [('unrelated', 'misc')]
    assert not proof['authorized'] and not proof['completeness_proven']


@pytest.mark.parametrize('profile',[
    None,{},[],{'indexes':None},{'indexes':[None]},
    {'indexes':[{'index':'identity','sourcetypes':None}]},
    {'indexes':[{'index':'identity','sourcetypes':'auth:a'}]},
    {'indexes':[],'sourcetype_semantics':['bad']},
    {'indexes':[],'sourcetype_field_inventory':['bad']},
])
def test_malformed_profile_is_reported_without_crashing_or_authorizing_a_probe(environment,profile):
    with patch('coverage_runtime._runtime_inputs',return_value=replace(environment,profile=profile)):
        proof=resolve_coverage(build_analyst_requirement_contract(QUESTION),phase='planning')['proof']
    assert proof['reason']=='profile_inventory_invalid'
    assert not proof['planning_allowed'] and not proof['can_probe']
    assert not proof['authorized'] and not proof['final_allowed']


def test_empty_valid_profile_retains_metadata_discovery_without_event_authority(environment):
    with patch('coverage_runtime._runtime_inputs',return_value=replace(environment,profile={'indexes':[]})):
        proof=resolve_coverage(build_analyst_requirement_contract(QUESTION),phase='planning')['proof']
    assert proof['planning_allowed'] and proof['metadata_discovery_allowed']
    assert not proof['can_probe'] and not proof['authorized']


@pytest.mark.parametrize('mutation',[
    'binding_unverified','mapping_missing','projection_missing','binding_time','query_time',
    'domain_not_discovered','inventory_incomplete','inventory_time','inventory_domains',
    'probe_access_error','probe_source_not_live','probe_fields_absent',
    'discovery_question','discovery_environment','discovery_profile','discovery_time','discovery_missing',
])
def test_request_local_scope_requires_actual_same_request_semantic_and_access_receipts(environment,mutation):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    binding=strategy['roles']['authentication_outcome']
    args={'earliest_time':'-1h','latest_time':'now'}
    if mutation=='binding_unverified':binding['binding_status']='candidate'
    elif mutation=='mapping_missing':binding['mapping_fingerprint']=''
    elif mutation=='projection_missing':binding['predicate_projection']['failure']={}
    elif mutation=='binding_time':binding['scope']['earliest']='-24h'
    elif mutation=='query_time':args['earliest_time']='-24h'
    elif mutation=='domain_not_discovered':binding['scope']['domains'][0]['index']='sample-data'
    elif mutation=='inventory_incomplete':strategy['source_field_inventory']['transport_complete']=False
    elif mutation=='inventory_time':strategy['source_field_inventory']['earliest_time']='-24h'
    elif mutation=='inventory_domains':strategy['source_field_inventory']['domains']=[DATASETS[1]]
    elif mutation=='probe_access_error':strategy['domain_verifications'][0]['probe_error']='access_denied'
    elif mutation=='probe_source_not_live':strategy['domain_verifications'][0]['source']='model_proposal'
    elif mutation=='probe_fields_absent':strategy['domain_verifications'][0]['live_field_count']=0
    elif mutation=='discovery_question':strategy['coverage_discovery']['question_sha256']='different-question'
    elif mutation=='discovery_environment':strategy['coverage_discovery']['environment_id']='other-endpoint'
    elif mutation=='discovery_profile':strategy['coverage_discovery']['profile_revision']='different-profile'
    elif mutation=='discovery_time':strategy['coverage_discovery']['earliest_time']='-24h'
    elif mutation=='discovery_missing':strategy.pop('coverage_discovery')
    result=resolve_coverage(contract,field_strategy=strategy,query_args=args)
    assert not result['proof']['authorized'],mutation
    assert not result['proof']['final_allowed']
    assert not result['proof']['completeness_proven']


@pytest.mark.parametrize('change', [{'operation':'count'},{'coverage_requirement':'complete'}])
def test_request_local_evidence_never_certifies_scalar_or_complete_environment_coverage(environment,change):
    original=build_analyst_requirement_contract(QUESTION)
    contract=replace(original,coverage_request=tuple({**dict(original.coverage_request),**change}.items()))
    strategy=strategy_for(contract)
    result=resolve_coverage(contract,field_strategy=strategy)
    assert not result['proof']['authorized']
    assert result['proof']['reason']=='complete_coverage_required'


def test_phase_specific_disposition_allows_only_the_authorized_bounded_discovery(environment):
    planning=resolve_coverage(build_analyst_requirement_contract(QUESTION),phase='planning')
    final=classify_semantic_disposition(['COVERAGE_AUTHORITY_REQUIRED'])
    assert not final['can_probe'] and final['disposition']=='clarification_required'
    discovery=classify_semantic_disposition(['COVERAGE_AUTHORITY_REQUIRED'],phase='planning',coverage_decision=planning)
    assert discovery['can_probe'] and discovery['metadata_discovery_allowed']
    assert discovery['disposition']=='bounded_recovery'
    assert not discovery['final_query_allowed'] and not discovery['candidate_execution_allowed']
    exhausted=classify_semantic_disposition(['COVERAGE_AUTHORITY_REQUIRED'],phase='planning',coverage_decision=planning,after_recovery=True)
    assert not exhausted['can_probe'] and not exhausted['metadata_discovery_allowed']


@pytest.mark.parametrize('failure',['EXPLICIT_INDEX_LOCK_VIOLATED','policy:blocked_command:delete',
                                    'MULTI_DATASET_SCOPE_UNRESOLVED'])
def test_scoped_planning_permission_cannot_override_other_material_or_safety_failures(environment,failure):
    proof=resolve_coverage(build_analyst_requirement_contract(QUESTION),phase='planning')['proof']
    result=classify_semantic_disposition(['COVERAGE_AUTHORITY_REQUIRED',failure],phase='planning',coverage_decision=proof)
    assert not result['can_probe'] and not result['metadata_discovery_allowed']
    assert not result['final_query_allowed']


def test_access_denial_from_the_coverage_decision_is_classified_as_authority_block(environment):
    resolution=resolve_coverage(build_analyst_requirement_contract(QUESTION),phase='planning',access_allowed=False)
    result=classify_semantic_disposition(['COVERAGE_AUTHORITY_REQUIRED'],phase='planning',coverage_decision=resolution)
    assert result['guardrail_disposition']=='authority_block'
    assert result['disposition']=='hard_block'
    assert not result['can_probe']
