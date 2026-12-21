"""Authority, disclosure and metamorphic source-selection contracts."""
from copy import deepcopy
from unittest.mock import patch
import pytest
from source_selection import evidence_requirements, order_candidates
from analyst_requirements import build_analyst_requirement_contract
from public_result_projection import project_public_result


def test_lowercase_question_keeps_phenomenon_despite_time_parser_sentence_span():
    q='show failed authentication activity in the last hour'
    r=evidence_requirements(q,build_analyst_requirement_contract(q))
    assert set(r['phenomenon']['terms']) == {'authentication','failure'}


def test_reprojection_retains_inventory_limitations_and_omissions():
    source={'candidate':{'index':'allowed','sourcetype':'custom'},'status':'selected','reason':'native_verified'}
    r={'question':'Show DNS queries in the last hour','discovery':{
        'inventory_receipt':{'status':'observed','limitations':['Only seven days inventoried.'], 'authorization_refreshed':True},
        'source_decisions':[deepcopy(source) for _ in range(300)]}}
    one=project_public_result(r);two=project_public_result(one)
    assert two['discovery']['inventory'] == one['discovery']['inventory']
    assert two['discovery']['decisions_omitted'] == 44


def test_reordering_and_irrelevant_addition_do_not_displace_complementary_evidence():
    q='Show DNS queries in the last hour';req=evidence_requirements(q)
    profile={'sourcetype_semantics':{'a':{'description':'DNS query observations'},'b':{'description':'DNS query response records'},
        **{str(i):{'description':'Temperature metrics'} for i in range(300)}}}
    candidates=[{'dataset':{'index':'opaque','sourcetype':s}} for s in profile['sourcetype_semantics']]
    forward=order_candidates(candidates,profile,req);reverse=order_candidates(candidates[::-1],profile,req)
    assert [r['dataset'] for r in forward] == [r['dataset'] for r in reverse]
    assert {r['dataset']['sourcetype'] for r in forward[:2]} == {'a','b'}
    renamed=[{'dataset':{**r['dataset'],'index':'renamed'}} for r in candidates]
    assert {r['dataset']['sourcetype'] for r in order_candidates(renamed,profile,req)[:2]} == {'a','b'}


def test_native_windows_evidence_does_not_cross_connection_or_identity():
    from native_authentication_evidence import interpret, validate
    from test_source_selection_generalization import windows_event
    with patch('source_inventory.context_identity',return_value='environment-a-user-a'):
        source=interpret([windows_event('proof',4624)],{'index':'opaque','sourcetype':'custom'},'-1h','now')
        assert validate(source)
    for identity in ['environment-b-user-a','environment-a-user-b']:
        with patch('source_inventory.context_identity',return_value=identity): assert not validate(source)


def test_generic_receipt_rejects_stale_and_changed_schema_and_identity():
    from evidence_source_plan import request_spec, interpret_sample, compile_query, source_plan_proof
    from test_source_selection_generalization import json_event
    q='Show DNS queries in the last hour';contract=build_analyst_requirement_contract(q);spec=request_spec(q,contract)
    d={'index':'opaque','sourcetype':'custom'}
    with patch('source_inventory.context_identity',return_value='env-a'),patch('environment_profile.load_environment_profile',return_value={'indexes':[{'index':'opaque','sourcetypes':['custom']}]}):
        source,_=interpret_sample(spec,d,[json_event('e','dns_query')]);args={'query':compile_query(spec,[source]),'earliest_time':'-1h','latest_time':'now','row_limit':100}
        strategy={'evidence_source_plan':True,'source_evidence_request':spec,'generic_source_bindings':[source]}
        assert source_plan_proof(contract,args,strategy)
        for mutation in ['stale','schema','context']:
            changed=deepcopy(strategy);s=changed['generic_source_bindings'][0]
            if mutation=='stale':s['verified_at']-=3601
            elif mutation=='schema':s['native_witness_rows'][0]['_raw']='{"event_type":"temperature"}'
            else:s['context_identity']='env-b'
            assert not source_plan_proof(contract,args,changed)


@pytest.mark.parametrize('question,platform',[
 ('Show failed Linux authentication activity in the last hour','linux'),
 ('Show successful Windows authentication activity in the last hour','windows'),
 ('Show Linux failed authentication activity in the last hour','linux')])
def test_explicit_platform_adjective_order_preserves_authentication_scope(question,platform):
    c=build_analyst_requirement_contract(question).to_dict()
    assert c['coverage_request']['source_context'].casefold()==platform
    assert c['coverage_request']['concept_id']=='AUTHENTICATION_ACTIVITY'


def test_fresh_inventory_never_reinterprets_linux_as_the_only_visible_index():
    from environment_profile import infer_index_aliases_from_profile
    profile={'indexes':[{'index':'opaque','sourcetypes':['custom']}],
        'inventory_receipt':{'version':'source-inventory/2'}}
    assert infer_index_aliases_from_profile(profile)=={}


def test_index_name_does_not_establish_historical_or_synthetic_origin():
    from investigation_discovery import permitted_candidates
    profile={'indexes':[{'index':'botsv3','sourcetypes':['custom']}],
        'sourcetype_semantics':{'custom':{'description':'Authentication audit'}}}
    proof={'discovery':{'concept_id':'AUTHENTICATION_ACTIVITY','candidates':[
        {'dataset':{'index':'botsv3','sourcetype':'custom'}}]}}
    with patch('environment_profile.load_dataset_provenance_registry',return_value={'status':'missing','records':[]}):
        result=permitted_candidates('Show failed authentication activity in the last hour',proof,profile=profile)
    assert [r['dataset']['index'] for r in result['candidates']]==['botsv3']


def test_budget_omission_without_probe_is_not_assessed():
    from source_selection import decision_receipts
    dataset = {'index': 'allowed', 'sourcetype': 'candidate'}
    cursor = {'discovery': {'candidates': [{'dataset': dataset}]}, 'decisions': [
        {'dataset': dataset, 'reason': 'discovery_budget_exhausted', 'verification_performed': False}]}
    assert decision_receipts(cursor, [])[0]['status'] == 'not_assessed'
    cursor['decisions'][0]['verification_performed'] = True
    assert decision_receipts(cursor, [])[0]['status'] == 'unresolved'
