"""Current scope policy is independent of old discovery and COMPLETE review."""
from copy import deepcopy
import hashlib
import json
from unittest.mock import patch

import pytest

from analyst_requirements import build_analyst_requirement_contract
from coverage_runtime import environment_identity, resolve_coverage
from run_coverage_authority_cohort import fixture_inputs
from scripts.tests.test_coverage_phase_decisions import strategy_for, QUESTION, DATASETS

ENVIRONMENT=environment_identity('https://fixture-splunk.invalid:8089/services/mcp')


@pytest.fixture
def context(tmp_path,monkeypatch):
    policy=tmp_path/'dataset_provenance.json'
    manifest=tmp_path/'manifest.json'
    manifest.write_text('{"purpose":"synthetic fixture dataset ownership"}')
    monkeypatch.setenv('AGTSMITH_DATASET_PROVENANCE_PATH',str(policy))
    inputs=fixture_inputs({'certified_datasets':DATASETS,'environment_id':ENVIRONMENT,
                           'status':'complete','registry_empty':True})
    with patch('coverage_runtime._runtime_inputs',return_value=inputs):
        yield inputs,policy,manifest


def write_policy(context,kind='synthetic'):
    _,policy,manifest=context
    policy.write_text(json.dumps({'version':'1.0','environment_id':ENVIRONMENT,
        'manifests':[{'id':'fixture','path':manifest.name,'sha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),
                      'source':'fixture generator ownership manifest'}],
        'records':[{'index':'identity','dedicated_index':True,'kind':kind,'manifest_id':'fixture'}]}))


def query_args():
    return {'query':'search index=identity (sourcetype="auth:a" OR sourcetype="auth:b") action=failure',
            'earliest_time':'-1h','latest_time':'now','row_limit':100}


def test_supplied_discovery_and_live_semantics_do_not_pin_old_provenance(context):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    original=deepcopy(strategy)
    assert resolve_coverage(contract,field_strategy=strategy,query_args=query_args())['proof']['authorized']
    write_policy(context)
    planning=resolve_coverage(contract,phase='planning',discovery=strategy['coverage_discovery'])['proof']
    assert not planning['can_probe']
    assert planning['discovery']['excluded_candidates']
    final=resolve_coverage(contract,field_strategy=strategy,query_args=query_args())
    assert not final['proof']['authorized'] and not final['proof']['final_allowed']
    assert strategy==original
    assert final['datasets']==()


@pytest.mark.parametrize('failure',['malformed','changed_manifest','wrong_endpoint'])
def test_current_invalid_scope_policy_blocks_even_previous_good_discovery(context,failure):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    write_policy(context,'operational')
    _,policy,manifest=context
    if failure=='malformed':policy.write_text('{bad json')
    elif failure=='changed_manifest':manifest.write_text('changed definition')
    else:
        payload=json.loads(policy.read_text());payload['environment_id']=environment_identity('https://other.invalid/services/mcp')
        policy.write_text(json.dumps(payload))
    initial=resolve_coverage(contract,phase='planning')['proof']
    resumed=resolve_coverage(contract,phase='planning',discovery=strategy['coverage_discovery'])['proof']
    for proof in (initial,resumed):
        assert proof['reason']=='dataset_scope_configuration_invalid'
        assert not proof['planning_allowed'] and not proof['can_probe']
        assert not proof['metadata_discovery_allowed']
    final=resolve_coverage(contract,field_strategy=strategy,query_args=query_args())['proof']
    assert not final['authorized'] and final['reason']=='dataset_scope_configuration_invalid'


def test_reviewed_complete_union_does_not_implicitly_authorize_synthetic_scope(context):
    inputs,_,_=context
    reviewed=fixture_inputs({'certified_datasets':DATASETS,'environment_id':ENVIRONMENT,'status':'complete'})
    # Use the exact same environment/profile revision that the review covered.
    with patch('coverage_runtime._runtime_inputs',return_value=reviewed):
        contract=build_analyst_requirement_contract('Count authentication events in the last hour')
        assert resolve_coverage(contract)['proof']['authorized']
        write_policy(context)
        denied=resolve_coverage(contract)
    assert not denied['proof']['authorized'] and not denied['proof']['final_allowed']
    assert denied['proof']['reason']=='dataset_scope_not_permitted'
    assert denied['datasets']==() and denied['proof']['excluded_datasets']
    # No silent subset of the certificate is substituted into the query.
    assert denied['effective_contract']==contract


def test_reviewed_union_retains_operational_provenance_without_changing_its_scope(context):
    reviewed=fixture_inputs({'certified_datasets':DATASETS,'environment_id':ENVIRONMENT,'status':'complete'})
    write_policy(context,'operational')
    contract=build_analyst_requirement_contract('Count authentication events in the last hour')
    with patch('coverage_runtime._runtime_inputs',return_value=reviewed):
        result=resolve_coverage(contract)
    assert result['proof']['authorized'] and result['proof']['final_allowed']
    assert result['proof']['status']=='COMPLETE'
    assert {row['kind'] for row in result['proof']['dataset_provenance']}=={'operational'}
    assert {(d.index,d.sourcetype) for d in result['datasets']}=={('identity','auth:a'),('identity','auth:b')}
    assert result['effective_contract'].time==contract.time


def test_reviewed_union_cannot_bypass_invalid_current_registry(context):
    reviewed=fixture_inputs({'certified_datasets':DATASETS,'environment_id':ENVIRONMENT,'status':'complete'})
    context[1].write_text('{bad policy')
    contract=build_analyst_requirement_contract('Count authentication events in the last hour')
    with patch('coverage_runtime._runtime_inputs',return_value=reviewed):
        proof=resolve_coverage(contract)['proof']
    assert not proof['authorized'] and proof['reason']=='dataset_scope_configuration_invalid'


def test_current_missing_policy_stays_unknown_with_explicit_receipt(context):
    contract=build_analyst_requirement_contract(QUESTION)
    strategy=strategy_for(contract)
    final=resolve_coverage(contract,field_strategy=strategy,query_args=query_args())['proof']
    assert final['authorized']
    assert {row['kind'] for row in final['dataset_provenance']}=={'unknown'}
