"""Cold discovery: real semantic producer, coverage gates and graph decisions.

Only transport/model responses are synthetic; no approved binding or answer is
injected. Native family records contain no authentication or failure examples.
"""
from copy import deepcopy
import pytest
from authentication_sample_evidence import interpret_authentication_sample
from coverage_runtime import verified_source_authentication_bindings
from test_investigation_discovery_gate import Scenario

DATASET = {'index': 'renamed_records', 'sourcetype': 'unfamiliar:producer'}

def family_rows():
    return [{'type': kind, 'res': 'success', '_raw':
        f'type={kind} msg=audit(1729000000.123:42): pid=1 uid=0 auid=1000 msg=\'unit=maintenance exe="/usr/lib/systemd/systemd" res=success\''}
        for kind in ('SERVICE_START', 'SERVICE_STOP')]

def interpret(rows, **metadata):
    return interpret_authentication_sample({'structured': {'results': rows, 'total_rows': len(rows),
        'truncated': False, **metadata}}, dataset=DATASET, earliest='-1h', latest='now', required_outcome='failure')

@pytest.fixture(autouse=True)
def cold_cache(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path/'empty.json'))


def test_native_shared_schema_supplies_meaning_without_target_occurrence():
    source, reason = interpret(family_rows())
    assert source and not reason
    binding = source['binding']
    assert binding['evidence_level'] == 'live_verified'
    assert binding['semantic_support']['applicability_basis'] == 'shared_native_schema'
    assert binding['sample_stats']['applicable_records'] == 0
    assert binding['occurrence_evidence']['failure_observed'] is False
    assert binding['predicate_projection']['failure']['value'] == 'failed'
    assert verified_source_authentication_bindings({'source_bindings': [source]})


def test_native_kernel_subschemas_do_not_erase_shared_user_schema_evidence():
    rows=family_rows()+[{'type':'SYSCALL','_raw':'type=SYSCALL msg=audit(1729000000:44): arch=c000003e syscall=1 success=yes exit=0 pid=42 uid=0 auid=1000'}]
    source,reason=interpret(rows)
    assert source and not reason
    assert source['binding']['sample_stats']['family_schema_records']==2
    assert source['binding']['sample_stats']['sampled_records']==3
    assert verified_source_authentication_bindings({'source_bindings':[source]})


@pytest.mark.parametrize('mutation', ['missing_raw', 'wrong_context', 'wrong_outcome', 'opaque_outcome',
    'missing_extraction', 'missing_envelope', 'quoted_prose', 'duplicate_key', 'mixed_format', 'empty', 'truncated'])
def test_names_or_family_header_alone_cannot_authorize_a_mapping(mutation):
    rows=family_rows(); metadata={}
    if mutation=='missing_raw':rows[0].pop('_raw')
    elif mutation=='wrong_context':rows[0]['type']='USER_AUTH'
    elif mutation=='wrong_outcome':rows[0]['res']='failed'
    elif mutation=='opaque_outcome':
        for row in rows:row['_raw']=row['_raw'].replace('res=success','res=0');row['res']='0'
    elif mutation=='missing_extraction':rows[0].pop('res')
    elif mutation=='missing_envelope':
        for row in rows:row['_raw']=row['_raw'].replace('pid=1 ','')
    elif mutation=='quoted_prose':rows[0]['_raw']='message="'+rows[0]['_raw']+'"'
    elif mutation=='duplicate_key':rows[0]['_raw']=rows[0]['_raw'].replace('res=success','res=success res=failed')
    elif mutation=='mixed_format':rows.append({'_raw':'unrelated data'})
    elif mutation=='empty':rows=[]
    else:metadata['truncated']=True
    source, reason=interpret(rows, **metadata)
    assert not source and reason


@pytest.mark.parametrize('mutation', ['scope','count','receipt','version','predicate','basis'])
def test_family_receipt_is_checked_by_final_authority(mutation):
    source,_=interpret(family_rows());binding=source['binding']
    if mutation=='scope':binding['scope']['earliest']='-48h'
    elif mutation=='count':binding['sample_stats']['family_schema_records']=0
    elif mutation=='receipt':binding['evidence'][0]['applicability_receipt']['sample_row_sha256']=['0'*64]
    elif mutation=='version':binding['semantic_support']['family_schema_version']='invented'
    elif mutation=='basis':binding['semantic_support']['applicability_basis']='target_record_schema'
    else:binding['predicate_projection']['failure']['value']='success'
    with pytest.raises(ValueError):verified_source_authentication_bindings({'source_bindings':[source]})


class ColdScenario(Scenario):
    def __init__(self, zero):
        super().__init__(alternate=True, zero=zero)
        for semantic in self.inputs.profile['sourcetype_semantics'].values():semantic.pop('semantic_mappings',None)
        for inventory in self.inputs.profile['sourcetype_field_inventory'].values():
            inventory['fields']=[{'field':field} for field in ('type','res','pid','uid','auid','exe','op','_raw','host','_time')]
        self.args['query']=f'search index="{self.index}" sourcetype="{self.sources[0]}" type=USER_AUTH res=failed'

    def probe(self,args,**kwargs):
        self.probes.append({'args':deepcopy(args),'intent':kwargs.get('intent')})
        assert kwargs.get('intent')=='authentication_semantic_sample'
        rows=family_rows()
        return {'structured':{'results':rows,'total_rows':len(rows),'truncated':False}}

    def search(self,args,**kwargs):
        # Base fixture asserts actual selected predicate and bounds. Its event
        # response is replaced with the independent rare-target fixture.
        super().search(args,**kwargs)
        rows=[] if self.zero else [{'type':'USER_AUTH','res':'failed','_raw':
            'type=USER_AUTH msg=audit(1729000001:43): pid=42 uid=0 auid=1000 msg=\'op=PAM:authentication exe="/usr/sbin/sshd" res=failed\''}]
        return {'structured':{'results':rows,'total_rows':len(rows),'truncated':False}}


@pytest.mark.parametrize('zero',[True,False])
def test_cold_graph_executes_zero_or_rare_failure_outside_initial_sample(zero):
    scenario=ColdScenario(zero);state=scenario.run()
    assert state['output']['execution_status']=='complete',state.get('validation_reason')
    assert len(scenario.probes)==1 and len(scenario.searches)==1
    assert state['field_strategy_output']['source_bindings'][0]['binding']['semantic_support']['applicability_basis']=='shared_native_schema'
    assert state['output']['rows_returned']==(0 if zero else 1)
    assert state['intent_scope_validation']['coverage_authority']['status']=='REQUEST_SCOPED'
    assert scenario.searches[0]['earliest_time']=='-1h'
    import os
    from pathlib import Path
    assert not Path(os.environ['AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH']).exists()
    assert not state['semantic_clarification']['required'] if 'semantic_clarification' in state else True

@pytest.mark.parametrize('condition,remaining,spent', [('answer_search_reserved',1,15.7),('discovery_runtime_exhausted',4,45.1)])
def test_actual_cursor_distinguishes_search_reservation_from_runtime(condition,remaining,spent):
    from investigation_discovery import initialize_discovery, _prepare_discovery_action, finalize_discovery, discovery_clarification
    from analyst_requirements import build_analyst_requirement_contract
    import time
    scenario=ColdScenario(True)
    domain={'index':scenario.index,'sourcetype':scenario.sources[0]}
    state={'question':'Show failed authentication activity in the last hour',
        'analyst_requirement_contract':build_analyst_requirement_contract('Show failed authentication activity in the last hour').to_dict()}
    discovery={'candidates':[{'dataset':domain}], 'concept_id':'AUTHENTICATION_ACTIVITY'}
    with scenario.patched():
        cursor=initialize_discovery(state,{'candidate_domains':[domain]},discovery)
        cursor['budget'].update(remaining=remaining,evidence_probe_seconds=spent)
        _prepare_discovery_action(state,cursor)
        assert cursor['stop_condition']==condition
        strategy=finalize_discovery(state,cursor)
        state['field_strategy_output']=strategy
        result=discovery_clarification(state,{},time.monotonic())
    assert not scenario.probes and not scenario.searches
    assert 'Inspected sources:' not in result['guardrail_reason']
    assert ('one search remained reserved' if remaining==1 else 'runtime allowance') in result['guardrail_reason']
    assert 'Review the source diagnostics' in result['guardrail_reason']


def test_non_kv_native_bodies_do_not_erase_independently_verified_shared_schema():
    from scripts.tests.test_adaptive_investigation_discovery import AVC
    rows = family_rows() + [AVC]
    source, reason = interpret(rows)
    assert source and not reason
    binding = source['binding']
    assert binding['semantic_support']['applicability_basis'] == 'shared_native_schema'
    assert binding['sample_stats']['family_schema_records'] == 2
    assert binding['sample_stats']['uninterpreted_nonmatching_bodies'] == 1
    assert binding['occurrence_evidence']['failure_observed'] is False
    assert verified_source_authentication_bindings({'source_bindings': [source]})
    for mutation in [{**AVC, 'type': 'USER_AUTH'},
                     {'type': 'USER_AUTH', '_raw': AVC['_raw'].replace('type=AVC', 'type=USER_AUTH')},
                     {'type': 'SERVICE_START', '_raw': family_rows()[0]['_raw'].replace('pid=1', 'pid=1 pid=2')}]:
        rejected, reason = interpret(family_rows() + [mutation])
        assert not rejected and reason
