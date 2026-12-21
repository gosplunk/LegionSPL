"""Independent offline fixtures: catalog identity is not proof of an attack."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import attack_catalog as catalog

COMMIT='a'*40
URL=f'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{COMMIT}/enterprise-attack/enterprise-attack-20.0.json'
LICENSE_HASH=hashlib.sha256(b'fixture license').hexdigest()
PARENT='attack-pattern--00000000-0000-4000-8000-000000000001'
CHILD='attack-pattern--00000000-0000-4000-8000-000000000002'


def stix_fixture():
    def technique(identifier,stix_id,**changes):
        return {'type':'attack-pattern','id':stix_id,'name':'Fixture '+identifier,
                'modified':'2026-10-01T00:00:00.000Z','x_mitre_domains':['enterprise-attack'],
                'external_references':[{'source_name':'mitre-attack','external_id':identifier}],
                'kill_chain_phases':[{'kill_chain_name':'mitre-attack','phase_name':'credential-access'}],
                'x_mitre_is_subtechnique':'.' in identifier,**changes}
    return {'type':'bundle','id':'bundle--00000000-0000-4000-8000-000000000000','objects':[
        {'type':'x-mitre-collection','id':'x-mitre-collection--00000000-0000-4000-8000-000000000000',
         'name':'Enterprise ATT&CK','x_mitre_version':'20.0','created':'2026-10-01T00:00:00Z','modified':'2026-10-01T00:00:00Z'},
        {'type':'x-mitre-tactic','id':'x-mitre-tactic--00000000-0000-4000-8000-000000000000',
         'name':'Fixture Credential Access','x_mitre_shortname':'credential-access','modified':'2026-10-01T00:00:00Z',
         'external_references':[{'source_name':'mitre-attack','external_id':'TA0006'}]},
        technique('T1110',PARENT), technique('T1110.001',CHILD),
        technique('T9998','attack-pattern--00000000-0000-4000-8000-000000000003',revoked=True),
        technique('T9999','attack-pattern--00000000-0000-4000-8000-000000000004',x_mitre_deprecated=True),
        {'type':'relationship','id':'relationship--00000000-0000-4000-8000-000000000001',
         'relationship_type':'subtechnique-of','source_ref':CHILD,'target_ref':PARENT,'modified':'2026-10-01T00:00:00Z'}]}


def normalize(obj=None,**kwargs):
    return catalog.normalize_attack_stix(json.dumps(obj or stix_fixture()).encode(),
        release=kwargs.get('release','20.0'),source_url=kwargs.get('source_url',URL),license_sha256=LICENSE_HASH)


@pytest.fixture
def installed(tmp_path):
    path=tmp_path/'catalog.json'
    payload=normalize()
    path.write_bytes(catalog.canonical_bytes(payload))
    path.with_name('LICENSE.MITRE.txt').write_bytes(b'fixture license')
    return path,catalog.load_attack_catalog(path)


def packet():
    return {'version':'1.0','packet_id':'packet-1',
        'query':{'id':'query-1','execution_status':'complete','scope':{},'time':{},'completeness':{}},
        'facts':[{'id':'fact-1','kind':'observed_record','value':{},'source_refs':['record-1']}],
        'records':[{'id':'record-1','fields':{'outcome':'failure'}}]}


def proposal(**changes):
    return {'technique_id':'T1110.001','evidence_refs':['fact-1'],'rationale':'A candidate explanation to investigate.',**changes}


def test_normalized_catalog_has_active_official_identifiers_tactics_and_parent(installed):
    path,loaded=installed
    assert loaded['status']=='available' and loaded['release']=='20.0'
    assert set(loaded['techniques'])=={'T1110','T1110.001'}
    child=loaded['techniques']['T1110.001']
    assert child['parent_id']=='T1110' and child['tactics']==['TA0006']
    assert child['url']=='https://attack.mitre.org/techniques/T1110/001/'
    assert loaded['source']['url']==URL and loaded['source']['commit']==COMMIT
    assert loaded['source']['license_sha256']==LICENSE_HASH
    assert loaded['catalog_sha256']==hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize('mutation',['release','source_unpinned','source_host','source_query','wrong_domain','orphan','no_tactic','duplicate_id'])
def test_import_rejects_unverifiable_collection_or_references(mutation):
    data=stix_fixture();kwargs={}
    if mutation=='release':kwargs['release']='19.2'
    elif mutation=='source_unpinned':kwargs['source_url']=URL.replace(COMMIT,'master')
    elif mutation=='source_host':kwargs['source_url']=URL.replace('raw.githubusercontent.com','example.com')
    elif mutation=='source_query':kwargs['source_url']=URL+'?token=example'
    elif mutation=='wrong_domain':data['objects'][0]['name']='Mobile ATT&CK'
    elif mutation=='orphan':data['objects'][-1]['target_ref']='attack-pattern--not-present'
    elif mutation=='no_tactic':data['objects'][2]['kill_chain_phases'][0]['phase_name']='nonexistent'
    elif mutation=='duplicate_id':
        duplicate=deepcopy(data['objects'][2]);duplicate['name']='conflicting same version'
        data['objects'].append(duplicate)
    with pytest.raises(ValueError):normalize(data,**kwargs)


def test_newer_revocation_cannot_reactivate_an_older_definition():
    data=stix_fixture();new=deepcopy(data['objects'][2]);new.update(revoked=True,modified='2026-10-02T00:00:00Z')
    # Child must be removed too for a consistent active fixture.
    data['objects'][3]['revoked']=True;data['objects'].append(new)
    other=deepcopy(data['objects'][2]);other.update(id='attack-pattern--00000000-0000-4000-8000-000000000005',name='Another',
        external_references=[{'source_name':'mitre-attack','external_id':'T2222'}])
    data['objects'].append(other)
    result=normalize(data)
    assert 'T1110' not in result['techniques'] and 'T1110.001' not in result['techniques']


@pytest.mark.parametrize('mutation',['missing','malformed','version','hash','unknown_tactic','bad_parent'])
def test_loader_status_and_integrity_are_explicit(installed,mutation):
    path,_=installed
    if mutation=='missing':path.unlink()
    elif mutation=='malformed':path.write_text('{broken')
    else:
        data=json.loads(path.read_text())
        if mutation=='version':data['schema_version']='2.0'
        elif mutation=='hash':data['techniques']['T1110']['name']='tampered'
        elif mutation=='unknown_tactic':data['techniques']['T1110']['tactics']=['TA9999']
        elif mutation=='bad_parent':data['techniques']['T1110.001']['parent_id']='T9999'
        if mutation in {'unknown_tactic','bad_parent'}:
            body={k:v for k,v in data.items() if k!='content_sha256'}
            data['content_sha256']=hashlib.sha256(catalog.canonical_bytes(body)).hexdigest()
        path.write_text(json.dumps(data))
    result=catalog.load_attack_catalog(path)
    assert result['status']==('missing' if mutation=='missing' else 'invalid')
    assert result['techniques']=={}


def test_valid_catalog_reference_and_actual_fact_ref_remain_only_a_hypothesis(installed):
    _,loaded=installed;facts=packet();original=deepcopy(facts)
    result=catalog.validate_attack_mappings([proposal()],facts,loaded)
    assert not result['rejected'] and len(result['accepted'])==1
    accepted=result['accepted'][0]
    assert accepted['evidence_status']=='hypothesis' and accepted['validated'] is False
    assert accepted['evidence_refs']==['fact-1'] and accepted['packet_id']=='packet-1'
    assert accepted['name']=='Fixture T1110.001' and accepted['parent_id']=='T1110'
    assert facts==original


@pytest.mark.parametrize('changes,reason',[
    ({'technique_id':'T0000'},'unsupported_or_inactive_attack_id'),
    ({'technique_id':'T9998'},'unsupported_or_inactive_attack_id'),
    ({'technique_id':'T9999'},'unsupported_or_inactive_attack_id'),
    ({'evidence_refs':['record-1']},'mapping_evidence_reference_invalid'),
    ({'evidence_refs':['query-1']},'mapping_evidence_reference_invalid'),
    ({'evidence_refs':['invented']},'mapping_evidence_reference_invalid'),
    ({'evidence_refs':[]},'mapping_evidence_reference_invalid'),
    ({'evidence_refs':['fact-1','fact-1']},'mapping_evidence_reference_invalid'),
    ({'rationale':''},'mapping_rationale_invalid'),
    ({'validated':True},'mapping_proposal_schema_invalid'),
])
def test_invalid_ids_or_ungrounded_model_claims_are_rejected(installed,changes,reason):
    result=catalog.validate_attack_mappings([proposal(**changes)],packet(),installed[1])
    assert not result['accepted'] and result['rejected'][0]['reason']==reason


def test_duplicate_fact_ids_and_wrong_packet_version_cannot_ground_mapping(installed):
    for facts in [dict(packet(),version='wrong'),dict(packet(),facts=packet()['facts']*2),
                  dict(packet(),query={'id':'query-1','execution_status':'not_executed'})]:
        result=catalog.validate_attack_mappings([proposal()],facts,installed[1])
        assert not result['accepted'] and result['rejected'][0]['reason']=='evidence_packet_invalid'


def test_missing_catalog_never_silently_uses_embedded_topic_mapping(tmp_path):
    missing=catalog.load_attack_catalog(tmp_path/'absent')
    result=catalog.validate_attack_mappings([proposal()],packet(),missing)
    assert result['catalog']['status']=='missing'
    assert not result['accepted'] and result['rejected'][0]['reason']=='attack_catalog_unavailable'


def test_runtime_loading_and_validation_are_offline(installed):
    with patch('urllib.request.urlopen',side_effect=AssertionError('runtime network prohibited')):
        loaded=catalog.load_attack_catalog(installed[0])
        assert catalog.validate_attack_mappings([proposal()],packet(),loaded)['accepted']


def test_explicit_local_cli_import_is_hash_bound_and_reproducible(tmp_path):
    source=tmp_path/'source.json';source.write_text(json.dumps(stix_fixture()))
    license_file=tmp_path/'LICENSE.txt';license_file.write_bytes(b'fixture license')
    output=tmp_path/'result/catalog.json'
    args=['import','--stix-file',str(source),'--release','20.0','--source-url',URL,
          '--expected-sha256',hashlib.sha256(source.read_bytes()).hexdigest(),
          '--license-file',str(license_file),'--output',str(output)]
    with patch('urllib.request.urlopen',side_effect=AssertionError('import must remain local')):
        assert catalog.main(args)==0
    first=output.read_bytes()
    assert catalog.main(args)==0 and output.read_bytes()==first
    assert output.with_name('LICENSE.MITRE.txt').read_bytes()==license_file.read_bytes()
    args[args.index('--expected-sha256')+1]='0'*64
    with pytest.raises(SystemExit):catalog.main(args)
    assert output.read_bytes()==first


def test_license_integrity_is_part_of_the_local_snapshot(installed):
    path,_=installed
    path.with_name('LICENSE.MITRE.txt').write_text('changed license')
    assert catalog.load_attack_catalog(path)['status']=='invalid'


def test_bundled_official_snapshot_has_audited_release_identity():
    loaded=catalog.load_attack_catalog(catalog.DEFAULT_CATALOG_PATH)
    assert loaded['status']=='available'
    assert loaded['release']=='20.0' and loaded['source']['commit']=='c2494b29dd268c46a5d0ea0990553e4327cd2253'
    assert loaded['source']['sha256']=='81113ba98afa2928f3dcff62022539f7ce30c315c32e14422f11ff95ce534352'
    assert len(loaded['techniques'])==706 and len(loaded['tactics'])==15
    assert loaded['techniques']['T1110']['url']=='https://attack.mitre.org/techniques/T1110/'
    assert loaded['techniques']['T1110.001']['parent_id']=='T1110'


def test_injected_available_label_cannot_bypass_catalog_definition_integrity(installed):
    loaded=deepcopy(installed[1])
    loaded['techniques']['T1110.001']['name']='unaudited model-supplied definition'
    result=catalog.validate_attack_mappings([proposal()],packet(),loaded)
    assert result['catalog']['status']=='invalid' and not result['accepted']
