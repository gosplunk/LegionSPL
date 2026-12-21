"""Prior source semantics survives unrelated native record schemas.

Independent fixture: ten non-authentication audit records, including records
whose envelope correctly has no pid/uid/auid or outcome. Targeted discovery is
empty. A previously verified mapping, never source names, supplies meaning.
"""
from copy import deepcopy
from unittest.mock import patch

import pytest

import spl_field_strategy as strategy
from authentication_sample_evidence import (interpret_authentication_sample,
    assess_nonmatching_authentication_sample)
from coverage_runtime import verified_source_authentication_bindings
from scripts.tests.test_durable_authentication_semantics import durable
from scripts.tests.test_authentication_compatible_sample_reuse import current_semantics, authentication_row, response
from scripts.tests.test_recent_authentication_binding import DATASET, documented_source, remember


def mixed_rows():
    kinds = ['BPF','SERVICE_STOP','SERVICE_START','BPF','BPF',
             'SERVICE_STOP','SERVICE_START','BPF','SERVICE_STOP','SERVICE_START']
    rows = []
    for i, kind in enumerate(kinds):
        prefix = f'type={kind} msg=audit(1792699200.123:{100+i}): '
        if kind == 'BPF':
            rows.append({'type':kind, '_raw':prefix+'prog-id=7 op=UNLOAD'})
        else:
            rows.append({'type':kind,'res':'success', '_raw':prefix+
                'pid=42 uid=0 auid=1000 msg=\'unit=fixture comm="systemd" exe="/usr/bin/systemd" res=success\''})
    return rows


def interpret(data, **kwargs):
    return interpret_authentication_sample(data, dataset=DATASET,
        earliest='1792699200', latest='1792702800', required_outcome='failure', **kwargs)


def test_actual_definition_compatibility_does_not_require_target_schema_on_other_types(current_semantics):
    source = documented_source()
    evidence, reason = assess_nonmatching_authentication_sample(response(mixed_rows()), source)
    assert evidence and not reason
    assert evidence['sampled_records'] == 10 and evidence['authentication_records_observed'] == 0
    assert evidence['failure_observed'] is False and evidence['current_window_empty'] is False


def test_current_shared_schema_establishes_meaning_without_refreshing_prior_receipt(current_semantics):
    inputs, path, _ = current_semantics
    assert remember(documented_source(), inputs.profile)
    before = path.read_bytes()
    source, reason = interpret(response(mixed_rows()))
    assert source and not reason
    assert source['binding']['evidence_level'] == 'live_verified'
    assert source['binding']['semantic_support']['applicability_basis'] == 'shared_native_schema'
    assert source['binding']['scope']['earliest'] == '1792699200'
    assert source['binding']['scope']['latest'] == '1792702800'
    assert source['binding']['occurrence_evidence']['sampled_records'] == 10
    assert source['binding']['occurrence_evidence']['applicable_records'] == 0
    assert source['binding']['occurrence_evidence']['family_schema_records'] == 6
    assert verified_source_authentication_bindings({'source_bindings':[source]})
    assert path.read_bytes() == before


def test_empty_target_probe_retains_prior_family_sample_and_mapping(current_semantics):
    inputs, path, _ = current_semantics
    assert remember(documented_source(), inputs.profile)
    before = path.read_bytes()
    source, reason = interpret(response([]), applicability_sample=response(mixed_rows()))
    assert source and not reason
    occurrence = source['binding']['occurrence_evidence']
    assert occurrence['sampled_records'] == 10 and occurrence['current_window_empty'] is False
    assert occurrence['authentication_records_observed'] == 0 and occurrence['failure_observed'] is False
    assert verified_source_authentication_bindings({'source_bindings':[source]})
    assert path.read_bytes() == before


@pytest.mark.parametrize('mode', ['no_prior_mapping','expired','wrong_principal','wrong_schema','wrong_definition'])
def test_family_grammar_or_empty_target_never_invents_an_applicable_mapping(current_semantics, mode):
    inputs, _, clock = current_semantics
    if mode != 'no_prior_mapping':assert remember(documented_source(), inputs.profile)
    if mode == 'expired':clock[0] += 3601
    if mode == 'wrong_schema':inputs.profile['sourcetype_field_inventory']['auth:a']['fields'].append('changed_schema')
    target = 'spl_field_strategy._verification_connection_identity' if mode=='wrong_principal' else 'authentication_sample_evidence.AUTHENTICATION_DEFINITION_FINGERPRINT'
    replacement = 'different-identity' if mode in {'wrong_principal','wrong_definition'} else None
    from contextlib import nullcontext
    with patch(target, replacement if mode=='wrong_definition' else lambda:'different-identity') if replacement else nullcontext():
        source, reason = interpret(response([]), applicability_sample=response(mixed_rows()))
    assert not source and reason == 'authentication_context_empty_mapping_unverified'


@pytest.mark.parametrize('mutation', ['native_discriminator','target_outcome','target_schema','opaque_row','truncated_family','truncated_target'])
def test_contradictions_and_incomplete_transport_cannot_be_erased_by_empty_context(current_semantics, mutation):
    inputs, _, _ = current_semantics
    assert remember(documented_source(), inputs.profile)
    family, target = response(mixed_rows()), response([])
    if mutation == 'native_discriminator':family['structured']['results'][0]['type']='USER_AUTH'
    elif mutation == 'target_outcome':
        target=response([authentication_row()]);target['structured']['results'][0]['res']='failed'
    elif mutation == 'target_schema':target=response([{'type':'USER_AUTH','res':'success','_raw':'type=USER_AUTH msg=audit(1792699200:2): op=UNLOAD'}])
    elif mutation == 'opaque_row':family['structured']['results'][0]['_raw']='opaque data'
    elif mutation == 'truncated_family':family['structured']['truncated']=True
    else:target['structured']['truncated']=True
    source, reason=interpret(target, applicability_sample=family)
    assert not source and reason


@pytest.mark.parametrize('has_failure', [False, True])
def test_real_graph_with_prior_definition_executes_final_search_after_ten_other_contexts(tmp_path, monkeypatch, has_failure):
    import langgraph_multi_model_soc as graph
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario, event, assert_executed
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path/'observations.json'))
    scenario=IndependentScenario(documented=True)
    original_probe=scenario.probe
    def transport(args, **kwargs):
        result=original_probe(args, **kwargs)
        if kwargs.get('intent')=='authentication_documented_context_sample':
            result['structured'].update(results=[],total_rows=0,truncated=False)
        return result
    scenario.probe=transport
    strategy.clear_field_verification_cache()
    with scenario.patched():
        parent=graph.build_graph().invoke({'question':'Show failed authentication activity in the last hour'}, {'recursion_limit':60})
        assert parent['output']['execution_status']=='complete'
        scenario.sample_rows=mixed_rows()
        scenario.records=[event('independent-rare-failure',type='USER_AUTH',res='failed')] if has_failure else []
        scenario.probes.clear();scenario.searches.clear();scenario.model_roles.clear()
        state=graph.build_graph().invoke({'question':'Have there been any failed logons in the last hour?'}, {'recursion_limit':60})
    assert_executed(scenario,state,{'independent-rare-failure'} if has_failure else set())
    assert len(scenario.probes)==1, 'A sufficient compatible sample must not trigger an uninformative context search.'
    assert state['field_strategy_output']['source_bindings'][0]['binding']['occurrence_evidence']['sampled_records']==10
    assert 'type=USER_AUTH' in scenario.searches[0]['query'] and 'res=failed' in scenario.searches[0]['query']
    assert state['field_strategy_output']['source_bindings'][0]['binding']['occurrence_evidence']['failure_observed'] is False
    strategy.clear_field_verification_cache()


@pytest.mark.parametrize('has_failure', [False, True])
def test_fixed_absolute_window_final_query_uses_prior_meaning_and_independent_population(tmp_path, monkeypatch, has_failure):
    from datetime import datetime, timedelta
    import langgraph_multi_model_soc as graph
    from intent_scope import selection_atoms
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario, event, WINDOW_END
    bounds={'earliest_time':'2026-10-22T20:00:00Z','latest_time':'2026-10-22T21:00:00Z'}
    class FixedScenario(IndependentScenario):
        def __init__(self):
            super().__init__(documented=True)
            self.args.update(bounds)
        def probe(self, args, **kwargs):
            assert {k:args[k] for k in bounds}==bounds
            assert args['row_limit']<=50
            self.probes.append({'args':deepcopy(args),'intent':kwargs.get('intent')})
            rows=[] if kwargs.get('intent')=='authentication_documented_context_sample' else deepcopy(self.sample_rows)
            return response(rows)
        def search(self, args, **kwargs):
            assert {k:args[k] for k in bounds}==bounds
            self.searches.append(deepcopy(args))
            branches=selection_atoms(args['query'].removeprefix('search').strip(),branches=True)
            assert branches and all(op=='=' for branch in branches for _,op,_ in branch)
            self.returned_records=[deepcopy(row) for row in self.records
                if WINDOW_END-timedelta(hours=1)<=datetime.fromisoformat(row['_time'])<=WINDOW_END
                and any(all(str(row.get(field,''))==value for field,op,value in branch) for branch in branches)]
            return response(self.returned_records)
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH',str(tmp_path/'fixed-observations.json'))
    scenario=FixedScenario()
    question='Show failed authentication activity.'
    strategy.clear_field_verification_cache()
    from request_time_contract import request_time_bounds
    with scenario.patched(), request_time_bounds(bounds):
        first=graph.build_graph().invoke({'question':question,'request_time_bounds':bounds},{'recursion_limit':60})
        assert first['output']['execution_status']=='complete', {k:first.get(k) for k in ('validation_reason','field_strategy_output','semantic_clarification','analyst_requirement_contract')}
        scenario.sample_rows=mixed_rows()
        scenario.records=[event('success-control',type='USER_AUTH',res='success'),
            event('outside-window-failure',minutes_ago=120,type='USER_AUTH',res='failed'),
            event('other-source-failure',source='unselected',type='USER_AUTH',res='failed'),
            event('other-context-failure',type='USER_ACCT',res='failed')]
        if has_failure:scenario.records.append(event('actual-current-failure',type='USER_AUTH',res='failed'))
        scenario.probes.clear();scenario.searches.clear();scenario.model_roles.clear()
        state=graph.build_graph().invoke({'question':question,'request_time_bounds':bounds},{'recursion_limit':60})
    assert state['output']['execution_status']=='complete' and state['output']['supported'] is True
    assert {row['record_id'] for row in scenario.returned_records}==({'actual-current-failure'} if has_failure else set())
    assert len(scenario.probes)==1 and len(scenario.searches)==1
    assert state['field_strategy_output']['source_bindings'][0]['binding']['occurrence_evidence']['failure_observed'] is False
    assert state['intent_scope_validation']['coverage_authority']['completeness_proven'] is False
    strategy.clear_field_verification_cache()


def test_real_cold_graph_uses_shared_schema_without_an_uninformative_target_probe(tmp_path, monkeypatch):
    import langgraph_multi_model_soc as graph
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH',str(tmp_path/'cold-observations.json'))
    scenario=IndependentScenario(documented=True)
    scenario.sample_rows=mixed_rows()
    original=scenario.probe
    def transport(args, **kwargs):
        result=original(args, **kwargs)
        if kwargs.get('intent')=='authentication_documented_context_sample':
            result['structured'].update(results=[],total_rows=0,truncated=False)
        return result
    scenario.probe=transport
    strategy.clear_field_verification_cache()
    state=scenario.run('Have there been any failed logons in the last hour?')
    from scripts.tests.test_authentication_evidence_independence import assert_executed
    assert_executed(scenario,state,set())
    assert len(scenario.searches)==1
    assert [p['rows_returned'] for p in state['field_strategy_output']['coverage_discovery']['probes']]==[10]
    binding=state['field_strategy_output']['source_bindings'][0]['binding']
    assert binding['semantic_support']['applicability_basis']=='shared_native_schema'
    assert binding['occurrence_evidence']['applicable_records']==0
    assert not (tmp_path/'cold-observations.json').exists()
    strategy.clear_field_verification_cache()
