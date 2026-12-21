from pathlib import Path
import json
import sys
import pytest
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
import integrations.legion_companion
from integrations.legion_companion.configuration import Configuration
from legion_companion import contracts as c


@pytest.fixture
def manager(tmp_path):
    calls=[]
    class Transport:
        def __init__(self,base,token,**kwargs):
            assert base=='https://splunk.example:9444' and token=='Basic test-only'
        def request(self,method,path):
            calls.append((method,path))
            return {'schema_version':c.PROTOCOL,'workspace_id':'workspace','instance_id':'splunk',
                'origin_instances':['legion'],'principal_mappings_sha256':c.digest({'alice':'analyst'}),'version':'1.1.0','capabilities':['legion_case_read','legion_case_publish'],
                'features':{'images':True},'legion':{'available':True,'workspace_id':'workspace','origin_instance_id':'legion',
                'features':{'import_case':True,'collect_evidence':True,'review_case':True,'vision':False,'analyze_attachments':False}}}
    manager=Configuration(tmp_path/'private',http_factory=Transport)
    manager._write('managed.json',{'api_url':'https://splunk.example:9444','web_url':'https://splunk.example:9444',
        'ca_bundle':'managed-test-ca','workspace_id':'workspace','instance_id':'splunk','origin_instance_id':'legion',
        'principal_mappings':{'alice':'analyst'}})
    return manager,calls


def candidate():
    return {'enabled':True,'display_name':'Test workspace','api_url':'https://splunk.example:9444',
        'web_url':'https://splunk.example:9444','principal_mappings':{'alice':'analyst'},
        'credential':'Basic test-only','rotate_credential':True}


def test_bidirectional_check_never_executes_and_secret_is_write_only(manager):
    manager,calls=manager
    result=manager.update(candidate())
    assert result['status']['state']=='linked_limited'
    assert result['status']['capabilities']['case_review'] is True
    assert result['status']['capabilities']['image_analysis'] is False
    assert set(result['status']['directions'].values())=={'authenticated'}
    assert calls==[('GET','/services/legion_companion/v1/capabilities')]
    assert 'Basic test-only' not in json.dumps(result)
    assert 'Basic test-only' not in (manager.root/'settings.json').read_text()
    assert manager.secret('splunk')=='Basic test-only'
    assert (manager.root/'secrets.key').stat().st_mode & 0o077==0


def test_arbitrary_destination_rejected_before_credentials_are_sent(manager):
    manager,calls=manager
    for destination in ['https://attacker.invalid','http://splunk.example:9444','https://splunk.example:9444/path',
                        'https://user:password@splunk.example:9444','https://splunk.example:9444/?next=evil']:
        with pytest.raises(c.Error):manager.update(dict(candidate(),api_url=destination))
    assert calls==[]


def test_failed_candidate_preserves_working_configuration(manager):
    manager,calls=manager
    manager.update(candidate());before=(manager.root/'settings.json').read_bytes()
    class Broken:
        def request(self,*args):raise c.Error('tls_validation_failed','Certificate validation failed.',503)
    manager.http_factory=lambda *a,**k:Broken()
    with pytest.raises(c.Error) as error:manager.update(candidate())
    assert error.value.code=='tls_validation_failed'
    assert (manager.root/'settings.json').read_bytes()==before
    status=manager.check(force=True)
    assert status['state']=='tls_validation_failed'
    assert status['last_success']


def test_disable_is_local_even_when_remote_is_unavailable(manager):
    manager,calls=manager
    manager.update(candidate());calls.clear()
    result=manager.update({'enabled':False})
    assert result['status']['state']=='disabled' and calls==[]
    assert manager.secret('splunk')=='Basic test-only'


def test_csrf_is_bound_to_normal_user_and_session(manager):
    manager,_=manager
    token=manager.csrf('alice','session=one')
    manager.verify_csrf('alice','session=one',token)
    for user,cookie in [('bob','session=one'),('alice','session=two')]:
        with pytest.raises(c.Error):manager.verify_csrf(user,cookie,token)


def test_mapping_changes_require_managed_approval(manager):
    manager,calls=manager
    with pytest.raises(c.Error):manager.update(dict(candidate(),principal_mappings={'alice':'someone-else'}))
    assert calls==[]


def test_test_connection_does_not_promote_candidate(manager):
    manager,calls=manager
    result=manager.update(candidate(),test_only=True)
    assert result['saved'] is False
    assert not (manager.root/'settings.json').exists()
