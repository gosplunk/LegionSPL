import copy
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from urllib.parse import urlencode
import uuid
import pytest
from conftest import ALICE,ADMIN,base,publication,configuration,ALL
from legion_companion import contracts as c
from legion_companion.service import Principal
from integrations.legion_companion.exchange import Exchange
from integrations.legion_companion.endpoint import Endpoint
from integrations.legion_companion.mount import handle
from integrations.legion_companion.publisher import PublisherClient


class Form(HTMLParser):
 def __init__(self):super().__init__();self.fields={}
 def handle_starttag(self,tag,attrs):
  values=dict(attrs)
  if tag=='input':self.fields[values['name']]=values['value']


class Handler:
 def __init__(self,endpoint,path,user='legion-alice',body=None,origin='https://legion.example'):
  self.server=SimpleNamespace(companion_endpoint=endpoint);self.path=path;self.user=user;self.result=None;self.status=None
  raw=urlencode(body).encode() if body is not None else b''
  self.headers={'Origin':origin,'Content-Length':str(len(raw))};self.rfile=io.BytesIO(raw);self.connection=None
 def _require_auth(self,api_mode=False):
  if not self.user:self._json(401,{'message':'Login required.'});return False
  return True
 def _authenticated_user(self):return {'username':self.user} if self.user else None
 def _json(self,status,payload):self.status,self.result=status,payload
 def _html(self,status,body,**kwargs):self.status,self.result=status,body


def test_real_save_form_outbox_and_optional_mount(env,tmp_path):
 service,_,_=env;bundle=publication('local-original-case');projection={k:bundle[k] for k in ['manifest','evidence','history','policy']}
 def authorized(principal,case,revision):return copy.deepcopy(projection) if principal=='legion-alice' and case=='local-original-case' and revision==1 else None
 exchange=Exchange(tmp_path/'exchange.db',dict(workspace_id='isolated-lab',origin_instance_id=bundle['manifest']['origin_instance_id'],principal_mappings={'alice':'legion-alice'}),lambda *args:None,load_local_authorized=authorized)
 endpoint=Endpoint(exchange,'x'*48);endpoint.public_origin='https://legion.example'
 service.principal_resolver=lambda subject:Principal(subject,ALL)
 class Broker:
  def request(self,method,path,envelope):return service.delegated_publish(Principal('integration',{'legion_case_publish'}),envelope)
 endpoint.broker_for_principal=lambda principal:PublisherClient(Broker(),principal)
 get=Handler(endpoint,'/companion/publish?case_id=local-original-case&revision=1')
 assert handle(get,'GET') and get.status==200 and 'Save to Splunk' in get.result
 with exchange.db() as db:assert db.execute('SELECT count(*) FROM outbox').fetchone()[0]==0
 form=Form();form.feed(get.result)
 post=Handler(endpoint,'/companion/save',body=form.fields);assert handle(post,'POST')
 assert post.status==200 and 'Saved in Splunk' in post.result
 assert service.list_cases(ALICE)['total']==1
 assert service.detail(ALICE,c.case_key(bundle['manifest']))['evidence']==bundle['evidence']
 duplicate=Handler(endpoint,'/companion/save',body=form.fields);handle(duplicate,'POST')
 assert duplicate.status==200 and service.list_cases(ALICE)['total']==1
 privacy=Handler(endpoint,'/companion/save',body=form.fields,origin='null');handle(privacy,'POST')
 assert privacy.status==200 and service.list_cases(ALICE)['total']==1
 invalid=Handler(endpoint,'/companion/save',body={**form.fields,'csrf':'invalid'},origin='null');handle(invalid,'POST')
 assert invalid.status==403 and service.list_cases(ALICE)['total']==1
 reopened=Handler(endpoint,'/companion/publish?case_id=local-original-case&revision=1');handle(reopened,'GET')
 reopened_form=Form();reopened_form.feed(reopened.result)
 assert reopened_form.fields['operation_id']==form.fields['operation_id']
 denied=Handler(endpoint,'/companion/save',body=form.fields,origin='https://other.example');handle(denied,'POST');assert denied.status==403
 denied=Handler(endpoint,'/companion/publish?case_id=local-original-case&revision=1',user='legion-bob');handle(denied,'GET');assert denied.status==404
 unauth=Handler(endpoint,'/companion/publish?case_id=local-original-case&revision=1',user=None);handle(unauth,'GET');assert unauth.status==401
 absent=Handler(None,'/anything');assert handle(absent,'GET') is False


def test_runtime_is_mounted_without_replacing_guided_workspace():
 root=Path(__file__).resolve().parents[2]
 source=(root/'scripts/web_ui_server.py').read_text()
 assert 'initialize_companion(httpd, sys.modules[__name__])' in source
 assert 'companion.handle(self, "GET")' in source
 assert 'companion.handle(self, "POST")' in source
 assert 'case_workspace as workspace' in source
 assert 'companion-actions.js' in source


def test_retention_and_interrupted_purge_recovery(saved):
 s,bundle,key=saved;s.note(ALICE,key,base(s,key,text='Retained note'))
 original=s.store.delete;count=[0]
 def interrupted(collection,k):
  original(collection,k);count[0]+=1
  if count[0]==1:raise RuntimeError('Interrupted purge')
 s.store.delete=interrupted
 with pytest.raises(RuntimeError):s.purge(ADMIN,key)
 assert s.list_cases(ALICE)['total']==0
 s.store.delete=original
 assert s.purge(ADMIN,key)['state']=='purged'
 assert len(list(s.store.scan('cases',{'case_key':key})))==1
 assert not list(s.store.scan('activity',{'case_key':key}))
 assert s.purge(ADMIN,key)['state']=='purged'


def test_expired_retention_maintenance_purges_only_expired(saved):
 s,bundle,key=saved;s.clock=lambda:'2099-01-01T00:00:00Z'
 result=s.maintenance(ADMIN)
 assert result['purged_case_keys']==[key] and result['execution']=='not_dispatched'
 assert s._value('cases','tombstone-'+key)


def test_legion_adapter_does_not_shadow_image_or_other_runtime_dependencies():
 import os,sys
 root=Path(__file__).resolve().parents[2]
 source='''import importlib.util,sys
before=list(sys.path)
pil_before=importlib.util.find_spec('PIL')
import integrations.legion_companion
assert sys.path==before
assert importlib.util.find_spec('PIL')==pil_before
from integrations.legion_companion.exchange import Exchange
print('Pure companion import leaves Legion dependency paths unchanged')
'''
 subprocess.run([sys.executable,'-c',source],cwd=root,check=True,env=dict(os.environ,PYTHONPATH=str(root)))


def test_publication_csrf_is_purpose_user_and_session_bound():
 endpoint=Endpoint(SimpleNamespace(),'x'*48)
 value=endpoint.publication_csrf('legion-alice','normal-session-cookie')
 endpoint.verify_publication_csrf('legion-alice','normal-session-cookie',value)
 for user,cookie,token in [('legion-bob','normal-session-cookie',value),('legion-alice','another-session',value),('legion-alice','normal-session-cookie','')]:
  with pytest.raises(c.Error) as error:endpoint.verify_publication_csrf(user,cookie,token)
  assert error.value.status==403
