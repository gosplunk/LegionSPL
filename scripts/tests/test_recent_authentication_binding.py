"""Semantic validity may outlive a sample; occurrence always needs its own search."""
from copy import deepcopy
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT, interpret_authentication_sample
from coverage_runtime import resolve_coverage, verified_source_authentication_bindings
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from run_coverage_authority_cohort import fixture_inputs
import spl_field_strategy as strategy

DATASET={'index':'identity','sourcetype':'auth:a'}
QUESTION='Show failed authentication activity in the last hour'


def documented_source():
    row={'type':'USER_AUTH','res':'success',
         '_raw': 'type=USER_AUTH msg=audit(1729000000.123:1234): pid=42 uid=0 auid=1000 msg=\'op=PAM:authentication exe="/usr/sbin/sshd" res=success\''}
    source,error=interpret_authentication_sample({'structured':{'results':[row],'total_rows':1,'truncated':False}},
        dataset=DATASET,earliest='-24h',latest='now',required_outcome='failure')
    assert source and not error,error
    source['binding']['verified_at'] = datetime.fromtimestamp(strategy.time.time(), timezone.utc).isoformat()
    return source


@pytest.fixture
def isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_TTL_SECONDS', '3600')  # Explicit finite-policy regression.
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'semantics.json'))
    yield
    strategy.clear_field_verification_cache()


@pytest.fixture(autouse=True)
def semantic_cache_sandbox(isolated_cache):
    pass


@pytest.fixture
def cache_context():
    strategy.clear_field_verification_cache()
    inputs=fixture_inputs({'certified_datasets':[DATASET],'environment_id':'recent-semantic-fixture',
                           'status':'complete','registry_empty':True})
    inputs.profile['indexes'][0]['sourcetypes']=['auth:a']
    with patch('spl_field_strategy._verification_connection_identity',return_value='test-connection'), \
         patch('spl_field_strategy.load_environment_profile',return_value=inputs.profile), \
         patch('spl_field_strategy.time.monotonic',return_value=100), \
         patch('spl_field_strategy.time.time',return_value=1700000000), \
         patch('coverage_runtime._runtime_inputs',return_value=inputs):
        yield inputs
    strategy.clear_field_verification_cache()


def remember(source,profile,**kwargs):
    return strategy.remember_verified_authentication_source(source,profile=profile,
        definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,**kwargs)


def reuse(profile,**kwargs):
    return strategy.reuse_verified_authentication_source(DATASET,earliest='-1h',latest='now',profile=profile,
        definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,current_window_empty=True,**kwargs)


def test_documented_success_only_support_does_not_claim_failure_occurrence(cache_context):
    source=documented_source()
    assert not source['binding']['occurrence_evidence']['failure_observed']
    assert source['binding']['semantic_support']['failure_predicate_supported']
    assert verified_source_authentication_bindings({'source_bindings':[source]})


@pytest.mark.parametrize('mutation',['support','fingerprint','definition','context','predicate','provenance','version'])
def test_documented_receipt_requires_applicable_versioned_definition(cache_context,mutation):
    source=documented_source(); binding=source['binding']
    if mutation=='support':binding['semantic_support']['format_identified']=False
    elif mutation=='fingerprint':binding['mapping_fingerprint']='bogus'
    elif mutation=='definition':binding['semantic_support']['definition_fingerprint']='0'*64
    elif mutation=='context':source['context_predicates'][0]['value']='USER_ACCT'
    elif mutation=='predicate':binding['predicate_projection']['failure']['value']='success'
    elif mutation=='provenance':binding['evidence'][0]['provenance']=['https://example.com/unrelated']
    elif mutation=='version':binding['evidence'][0]['definition_version']='next'
    with pytest.raises(ValueError):verified_source_authentication_bindings({'source_bindings':[source]})
    assert not remember(source,cache_context.profile)


def test_recent_cache_copies_and_separates_prior_meaning_from_current_occurrence(cache_context):
    source=documented_source(); original=deepcopy(source)
    assert remember(source,cache_context.profile)
    recent=reuse(cache_context.profile)
    assert source==original
    binding=recent['binding']
    assert binding['scope']['earliest']=='-1h'
    assert binding['semantic_support']['reuse']['prior_verified_scope']['earliest']=='-24h'
    assert binding['evidence_level']=='recent_verified'
    assert not binding['occurrence_evidence']['failure_observed']
    assert binding['observed_values']==[]
    assert strategy.validate_recent_authentication_source(recent,profile=cache_context.profile)
    assert verified_source_authentication_bindings({'source_bindings':[recent]})
    recent['binding']['predicate_projection']['failure']['value']='success'
    assert not strategy.validate_recent_authentication_source(recent,profile=cache_context.profile)
    with pytest.raises(ValueError):verified_source_authentication_bindings({'source_bindings':[recent]})


def test_reuse_does_not_refresh_expiration_or_recache_itself(cache_context):
    assert remember(documented_source(),cache_context.profile,now_monotonic=100)
    recent=reuse(cache_context.profile,now_monotonic=3699)
    assert recent
    assert not remember(recent,cache_context.profile,now_monotonic=3699)
    assert reuse(cache_context.profile,now_monotonic=3700) is None
    assert not strategy.validate_recent_authentication_source(recent,profile=cache_context.profile,now_monotonic=3700)


@pytest.mark.parametrize('change',['endpoint','credential','profile','definition','dataset','clock_rollback'])
def test_recent_cache_identity_and_freshness_are_exact(cache_context,change):
    source=documented_source();assert remember(source,cache_context.profile)
    if change in {'endpoint','credential'}:
        with patch('spl_field_strategy._verification_connection_identity',return_value='changed-'+change):
            assert reuse(cache_context.profile) is None
    elif change=='profile':
        profile=deepcopy(cache_context.profile);profile['aliases']['actor']='changed'
        assert reuse(profile) is None
    elif change in {'definition','dataset'}:
        kwargs={'dataset':DATASET,'earliest':'-1h','latest':'now','profile':cache_context.profile,
                'definition_fingerprint':AUTHENTICATION_DEFINITION_FINGERPRINT,'current_window_empty':True}
        if change=='definition':kwargs['definition_fingerprint']='another-definition'
        else:kwargs['dataset']={**DATASET,'sourcetype':'auth:b'}
        assert strategy.reuse_verified_authentication_source(**kwargs) is None
    else:assert reuse(cache_context.profile,now_monotonic=99) is None


def test_connection_fingerprint_changes_for_endpoint_and_auth_without_exposing_either():
    with patch('runtime_config.get_splunk_mcp_url',return_value='https://example.invalid/services/mcp'), \
         patch('minimal_question_to_answer._mcp_headers',return_value={'Authorization':'Bearer secret-a'}):
        first=strategy._verification_connection_identity()
        with patch('minimal_question_to_answer._mcp_headers',return_value={'Authorization':'Bearer secret-b'}):
            assert strategy._verification_connection_identity()!=first
        with patch('runtime_config.get_splunk_mcp_url',return_value='https://another.invalid/services/mcp'):
            assert strategy._verification_connection_identity()!=first
    assert len(first)==64 and 'secret' not in first and 'example' not in first


@pytest.mark.parametrize('empty',[False,None,0,'true'])
def test_only_explicit_complete_empty_window_may_request_reuse(cache_context,empty):
    assert remember(documented_source(),cache_context.profile)
    assert strategy.reuse_verified_authentication_source(DATASET,earliest='-1h',latest='now',profile=cache_context.profile,
        definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,current_window_empty=empty) is None


def test_contradiction_invalidates_prior_receipt(cache_context):
    assert remember(documented_source(),cache_context.profile)
    assert reuse(cache_context.profile,contradiction=True) is None
    assert reuse(cache_context.profile) is None


def empty_strategy(contract,inputs,recent):
    discovery=resolve_coverage(contract,phase='planning')['proof']['discovery']
    return {'source_bindings':[recent],'coverage_discovery':discovery,
        'source_field_inventory':{'source':'live_index_sourcetype_probe','transport_complete':True,
            'observed_fields':[],'domains':[DATASET],'earliest_time':'-1h','latest_time':'now'},
        'domain_verifications':[dict(DATASET,source='live_index_sourcetype_probe',probe_error='',live_field_count=0,
            transport_complete=True,current_window_empty=True)]}


def test_authenticated_recent_semantics_allow_empty_window_through_real_final_gates(cache_context):
    assert remember(documented_source(),cache_context.profile)
    contract=build_analyst_requirement_contract(QUESTION)
    field_strategy=empty_strategy(contract,cache_context,reuse(cache_context.profile))
    args={'query':'search index=identity sourcetype="auth:a" type="USER_AUTH" res="failed" | table _time host',
          'earliest_time':'-1h','latest_time':'now','row_limit':100}
    report=evaluate_candidate_intent(contract.to_dict(),args,field_strategy=field_strategy)
    assert report['passed'],report
    proof=report['coverage_authority']
    assert proof['status']=='REQUEST_SCOPED' and not proof['completeness_proven']
    assert proof['source_predicates'][0]['occurrence_evidence']['current_window_empty']
    # This is permission for the independently executed final query, not a zero-result claim.
    assert not proof['source_predicates'][0]['occurrence_evidence']['failure_observed']


@pytest.mark.parametrize('mutation',['incomplete','not_empty','probe_error','fake_receipt','expired','wrong_time','failure_dropped'])
def test_empty_window_flags_cannot_replace_actual_recent_authority(cache_context,mutation):
    assert remember(documented_source(),cache_context.profile)
    contract=build_analyst_requirement_contract(QUESTION)
    field_strategy=empty_strategy(contract,cache_context,reuse(cache_context.profile))
    verification=field_strategy['domain_verifications'][0]
    args={'query':'search index=identity sourcetype="auth:a" type="USER_AUTH" res="failed"',
          'earliest_time':'-1h','latest_time':'now','row_limit':100}
    if mutation=='incomplete':verification['transport_complete']=False
    elif mutation=='not_empty':verification['current_window_empty']=False
    elif mutation=='probe_error':verification['probe_error']='access denied'
    elif mutation=='fake_receipt':field_strategy['source_bindings'][0]['binding']['semantic_support']['reuse']['receipt_sha256']='0'*64
    elif mutation=='expired':strategy.clear_field_verification_cache()
    elif mutation=='wrong_time':args['earliest_time']='-7d'
    elif mutation=='failure_dropped':args['query']=args['query'].replace(' res="failed"','')
    report=evaluate_candidate_intent(contract.to_dict(),args,field_strategy=field_strategy)
    assert not report['passed'],report


def test_registered_success_only_mapping_reports_support_separately():
    from test_authentication_outcome_binding import _resolve, _mapping, _evidence
    result=_resolve('Show failed logins in the last 7 days',mapping=_mapping('result'),
        evidence=_evidence(distinct=1,values=('Success',),hits=0))
    binding=result['roles']['authentication_outcome']
    assert binding['binding_status']=='verified'
    assert binding['semantic_support']['kind']=='registered_semantic_mapping'
    assert binding['semantic_support']['failure_predicate_supported']
    assert not binding['occurrence_evidence']['failure_observed']
    assert binding['occurrence_evidence']['sampled_records']==20


@pytest.mark.parametrize('mutation',['unverified','metadata','name_hint','unknown_kind'])
def test_only_real_verified_semantic_receipts_can_enter_cache(cache_context,mutation):
    source=documented_source()
    if mutation=='unverified':source['binding']['binding_status']='unresolved'
    elif mutation=='metadata':source['binding']['evidence_level']='profile_known'
    elif mutation=='name_hint':source['binding']['evidence_level']='name_hint'
    elif mutation=='unknown_kind':source['binding']['binding_kind']='native'
    assert not remember(source,cache_context.profile)
    assert reuse(cache_context.profile) is None


def test_existing_field_cache_is_also_scoped_to_effective_connection(cache_context):
    calls=[]
    def verify(*args):
        calls.append(args)
        return {'native_a'} if len(calls)==1 else {'native_b'}
    common=dict(verifier=verify,cache_ttl_seconds=300)
    first=strategy._verify_domain_fields('identity','auth:a','-1h','now',**common)
    cached=strategy._verify_domain_fields('identity','auth:a','-1h','now',**common)
    assert first[0]==cached[0]=={'native_a'} and cached[2]
    with patch('spl_field_strategy._verification_connection_identity',return_value='another-principal'):
        different=strategy._verify_domain_fields('identity','auth:a','-1h','now',**common)
    assert different[0]=={'native_b'} and not different[2]
    assert len(calls)==2


@pytest.mark.parametrize('native_records_empty',[True,False])
def test_registered_mapping_empty_reuse_requires_native_window_confirmation(native_records_empty):
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario, assert_executed
    import langgraph_multi_model_soc as graph
    class RegisteredWindow(IndependentScenario):
        empty_inventory=False
        def probe(self,args,**kwargs):
            data=super().probe(args,**kwargs)
            if self.empty_inventory:
                if 'fieldsummary' in args['query'] or native_records_empty:
                    data['structured'].update(results=[],total_rows=0,truncated=False)
                elif 'table *' in args['query']:
                    data['structured'].update(results=[{'_raw':'opaque current record'}],total_rows=1,truncated=False)
            return data
    scenario=RegisteredWindow()
    strategy.clear_field_verification_cache()
    with scenario.patched():
        first=graph.build_graph().invoke({'question':QUESTION},{'recursion_limit':60})
        assert first['field_strategy_output']['source_bindings'][0]['binding']['evidence_level']=='live_verified'
        scenario.model_roles.clear();scenario.probes.clear();scenario.searches.clear()
        scenario.empty_inventory=True
        current=graph.build_graph().invoke({'question':QUESTION},{'recursion_limit':60})
    assert any('fieldsummary' in call['args']['query'] for call in scenario.probes)
    assert any('table *' in call['args']['query'] for call in scenario.probes)
    if native_records_empty:
        assert_executed(scenario,current,set())
        binding=current['field_strategy_output']['source_bindings'][0]['binding']
        assert binding['evidence_level']=='recent_verified'
        assert binding['semantic_support']['kind']=='registered_semantic_mapping'
    else:
        assert not scenario.searches
        assert current['output']['execution_status']=='not_executed'
        assert current['semantic_clarification']['required'] is False
        assert current['validation_reason'].startswith('discovery_incomplete:')
    strategy.clear_field_verification_cache()


def test_writer_prompt_separates_support_occurrence_and_bounded_provenance(cache_context):
    source=documented_source()
    source['binding']['evidence'][0]['raw_rows']=[{'secret_event_field':'must not appear'}]
    payload=strategy.strategy_prompt_payload({'source_bindings':[source]})['source_bindings'][0]
    assert payload['semantic_support']['failure_predicate_supported']
    assert payload['occurrence_evidence']['failure_observed'] is False
    assert payload['provenance'][0]['sources']
    assert 'must not appear' not in str(payload) and 'raw_rows' not in str(payload)


@pytest.mark.parametrize('documented',[False,True])
def test_contradictory_current_verification_invalidates_reuse_in_real_graph(documented):
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario
    import langgraph_multi_model_soc as graph
    class ChangingSource(IndependentScenario):
        phase='verified'
        def probe(self,args,**kwargs):
            data=super().probe(args,**kwargs)
            if self.phase=='contradictory' and not self.documented and 'sampled_events' in args['query']:
                data['structured']['results'][0].update(recognized_events=0,recognized_distinct=0,observed_values=['opaque'])
            if self.phase=='empty' and any(stage in args['query'] for stage in ('fieldsummary','table *')):
                data['structured'].update(results=[],total_rows=0,truncated=False)
            return data
    scenario=ChangingSource(documented=documented)
    strategy.clear_field_verification_cache()
    with scenario.patched():
        first=graph.build_graph().invoke({'question':QUESTION},{'recursion_limit':60})
        assert first['output']['execution_status']=='complete'
        scenario.phase='contradictory'
        if documented:scenario.sample_rows[0]['res']='failed' # Native raw still says success.
        scenario.model_roles.clear();scenario.probes.clear();scenario.searches.clear()
        conflict=graph.build_graph().invoke({'question':QUESTION},{'recursion_limit':60})
        assert not scenario.searches and conflict['output']['execution_status']=='not_executed'
        scenario.phase='empty'
        scenario.model_roles.clear();scenario.probes.clear();scenario.searches.clear()
        empty=graph.build_graph().invoke({'question':QUESTION},{'recursion_limit':60})
        assert not scenario.searches and empty['output']['execution_status']=='not_executed'
    strategy.clear_field_verification_cache()
