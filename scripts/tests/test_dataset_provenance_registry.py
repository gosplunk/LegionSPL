"""Configured manifest provenance is not inferred from dataset spelling."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

import environment_profile as profile
from coverage_runtime import environment_identity

ENDPOINT='https://fixture-splunk.invalid:8089/services/mcp'
ENVIRONMENT=environment_identity(ENDPOINT)


@pytest.fixture
def files(tmp_path,monkeypatch):
    manifest=tmp_path/'generator-owned-datasets.json'
    manifest.write_text(json.dumps({'purpose':'fictional fixture data','dedicated_indexes':['neutral_name']}))
    path=tmp_path/'dataset_provenance.json'
    config={'version':'1.0','environment_id':ENVIRONMENT,
        'manifests':[{'id':'source-v1','path':manifest.name,
            'sha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),'source':'fixture generator-owned dataset manifest'}],
        'records':[{'index':'neutral_name','dedicated_index':True,'kind':'synthetic','manifest_id':'source-v1'},
                   {'index':'mixed','sourcetype':'ordinary:auth','kind':'operational','manifest_id':'source-v1'}]}
    path.write_text(json.dumps(config))
    monkeypatch.setenv('AGTSMITH_DATASET_PROVENANCE_PATH',str(path))
    return path,manifest,config


def load(files):
    return profile.load_dataset_provenance_registry(ENVIRONMENT)


def classify(registry,index='neutral_name',sourcetype='ordinary:auth'):
    return profile.classify_dataset_provenance({'index':index,'sourcetype':sourcetype},registry)


def test_exact_and_explicitly_dedicated_scopes_are_manifest_bound(files):
    registry=load(files)
    assert registry['status']=='available'
    receipt=classify(registry)
    assert receipt['kind']=='synthetic' and receipt['scope']=='dedicated_index'
    assert receipt['provenance'][0]['sha256']==files[2]['manifests'][0]['sha256']
    assert 'path' not in receipt['provenance'][0]
    assert classify(registry,'mixed')['kind']=='operational'
    assert classify(registry,'mixed','other:source')['kind']=='unknown'
    assert classify(registry,'neutral_name','another:source')['kind']=='synthetic'


def test_familiar_synthetic_or_operational_names_are_not_authority(files):
    registry=load(files)
    for name in ['legionbench_dev','botsv3','agtsmith_test','synthetic','production','linux']:
        receipt=classify(registry,name)
        assert receipt['kind']=='unknown' and not receipt['provenance']


def test_current_configured_endpoint_is_used_when_identity_not_passed(files,monkeypatch):
    monkeypatch.setattr('runtime_config.get_splunk_mcp_url',lambda:ENDPOINT)
    assert profile.load_dataset_provenance_registry()['status']=='available'
    monkeypatch.setattr('runtime_config.get_splunk_mcp_url',lambda:'https://another.invalid/services/mcp')
    registry=profile.load_dataset_provenance_registry()
    assert registry['status']=='environment_mismatch'
    assert classify(registry)['kind']=='unknown'


def test_missing_registry_is_explicit_unknown_not_operational(files):
    files[0].unlink()
    registry=load(files)
    assert registry['status']=='missing'
    receipt=classify(registry)
    assert receipt['kind']=='unknown' and receipt['reason']=='dataset_provenance_not_configured'


def test_changed_manifest_bytes_fail_closed_and_recover_only_after_explicit_config_change(files):
    path,manifest,config=files
    manifest.write_text('changed source claims')
    registry=load(files)
    assert registry['status']=='invalid' and registry['reason']=='dataset_provenance_manifest_hash_mismatch'
    assert classify(registry)['kind']=='unknown'
    config['manifests'][0]['sha256']=hashlib.sha256(manifest.read_bytes()).hexdigest()
    path.write_text(json.dumps(config))
    assert load(files)['status']=='available'


@pytest.mark.parametrize('mutation',[
    'version','environment','manifest_missing','hash','source','wildcard_index','wildcard_source',
    'not_dedicated','ambiguous_scope','unknown_kind','unreferenced','duplicate_manifest',
    'unexpected_field','records_shape','manifest_shape',
])
def test_invalid_policy_cannot_silently_become_a_missing_or_operational_registry(files,mutation):
    path,manifest,config=files
    if mutation=='version':config['version']='2.0'
    elif mutation=='environment':config['environment_id']='other'
    elif mutation=='manifest_missing':manifest.unlink()
    elif mutation=='hash':config['manifests'][0]['sha256']='not-a-hash'
    elif mutation=='source':config['manifests'][0]['source']=''
    elif mutation=='wildcard_index':config['records'][0]['index']='*'
    elif mutation=='wildcard_source':config['records'][1]['sourcetype']='ordinary:*'
    elif mutation=='not_dedicated':config['records'][0]['dedicated_index']=False
    elif mutation=='ambiguous_scope':config['records'][0]['sourcetype']='ordinary:auth'
    elif mutation=='unknown_kind':config['records'][0]['kind']='unknown'
    elif mutation=='unreferenced':config['records'][0]['manifest_id']='absent'
    elif mutation=='duplicate_manifest':config['manifests']*=2
    elif mutation=='unexpected_field':config['allow_unverified']=True
    elif mutation=='records_shape':config['records']={}
    elif mutation=='manifest_shape':config['manifests']=[]
    path.write_text(json.dumps(config))
    registry=load(files)
    assert registry['status'] in {'invalid','environment_mismatch'}
    assert classify(registry)['kind']=='unknown'
    assert registry['records']==[]


def test_duplicate_json_kind_does_not_override_synthetic_claim(files):
    files[0].write_text('{"version":"1.0","version":"1.0"}')
    registry=load(files)
    assert registry['status']=='invalid' and registry['reason']=='dataset_provenance_duplicate_key'


@pytest.mark.parametrize('order',[False,True])
def test_conflicting_exact_and_index_scopes_remain_unknown_independent_of_order(files,order):
    path,manifest,config=files
    config['records'].append({'index':'neutral_name','sourcetype':'ordinary:auth','kind':'operational','manifest_id':'source-v1'})
    if order:config['records'].reverse()
    path.write_text(json.dumps(config))
    registry=load(files)
    assert registry['status']=='available'
    receipt=classify(registry)
    assert receipt['kind']=='unknown' and receipt['reason']=='dataset_provenance_conflict'
    assert len(receipt['provenance'])==2
    assert classify(registry,'neutral_name','unrelated')['kind']=='synthetic'


def test_absolute_manifest_reference_supported_without_copying_or_modifying_source(files):
    path,manifest,config=files
    original=manifest.read_bytes()
    config['manifests'][0]['path']=str(manifest)
    path.write_text(json.dumps(config))
    assert load(files)['status']=='available'
    assert manifest.read_bytes()==original


def test_manifest_symlink_is_not_a_trust_root(files):
    path,manifest,config=files
    link=manifest.parent/'linked-manifest.json';link.symlink_to(manifest)
    config['manifests'][0]['path']=link.name
    path.write_text(json.dumps(config))
    assert load(files)['status']=='invalid'


def test_classification_does_not_mutate_registry_or_dataset(files):
    registry=load(files);snapshot=deepcopy(registry)
    dataset={'index':'neutral_name','sourcetype':'ordinary:auth'}
    receipt=profile.classify_dataset_provenance(dataset,registry)
    receipt['provenance'][0]['source']='changed caller copy'
    assert registry==snapshot and dataset=={'index':'neutral_name','sourcetype':'ordinary:auth'}


@pytest.mark.parametrize('suffix',['',' | table _time host',' | stats count',' | stats count by host | sort -count'])
def test_query_metadata_labels_exact_input_sources_without_asserting_event_meaning(files,suffix):
    query='search index=neutral_name sourcetype="ordinary:auth" outcome=failed'+suffix
    result=profile.query_dataset_provenance(query,environment_id=ENVIRONMENT)
    assert result['status']=='available'
    assert result['datasets'][0]['kind']=='synthetic'
    assert result['datasets'][0]['dataset']=={'index':'neutral_name','sourcetype':'ordinary:auth'}
    assert not any(key in result for key in ['authorized','final_allowed','execution_status'])


def test_query_metadata_preserves_exact_branches_instead_of_cross_pairing(files):
    query='search (index=neutral_name sourcetype="ordinary:auth") OR (index=mixed sourcetype="ordinary:auth")'
    result=profile.query_dataset_provenance(query,environment_id=ENVIRONMENT)
    assert result['status']=='available'
    assert {(r['dataset']['index'],r['kind']) for r in result['datasets']}=={('neutral_name','synthetic'),('mixed','operational')}


@pytest.mark.parametrize('query',[
    'search index=neutral_name',
    'search sourcetype="ordinary:auth"',
    'search index=* sourcetype="ordinary:auth"',
    'search index=neutral_name sourcetype="ordinary:*"',
    'search index=neutral_name index=mixed sourcetype="ordinary:auth"',
    'search (index=neutral_name sourcetype="ordinary:auth") OR index=mixed',
    'search index=neutral_name sourcetype="ordinary:auth" | append [search index=mixed sourcetype=x]',
    'search index=neutral_name sourcetype="ordinary:auth" | appendpipe [stats count]',
    'search index=neutral_name sourcetype="ordinary:auth" | join user [search index=mixed sourcetype=x]',
    'search index=neutral_name sourcetype="ordinary:auth" | inputlookup other.csv',
    'search index=neutral_name sourcetype="ordinary:auth" | lookup other.csv user',
    'search index=neutral_name sourcetype="ordinary:auth" `hidden_scope`',
    '| tstats count where index=neutral_name sourcetype="ordinary:auth"',
])
def test_complex_or_nonliteral_query_input_scope_does_not_gain_a_provenance_label(files,query):
    result=profile.query_dataset_provenance(query,environment_id=ENVIRONMENT)
    assert result['status']=='unresolved' and result['datasets']==[]


def test_explicit_query_unknown_provenance_is_disclosed_not_promoted(files):
    result=profile.query_dataset_provenance('search index=unknown sourcetype=auth',environment_id=ENVIRONMENT)
    assert result['status']=='available' and result['datasets'][0]['kind']=='unknown'


def test_query_metadata_does_not_hide_invalid_current_policy(files):
    files[1].write_text('changed manifest')
    result=profile.query_dataset_provenance('search index=neutral_name sourcetype=auth',environment_id=ENVIRONMENT)
    assert result['registry_status']=='invalid' and result['datasets']==[]
    assert result['reason']=='dataset_provenance_manifest_hash_mismatch'
