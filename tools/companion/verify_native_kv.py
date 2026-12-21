#!/usr/bin/env python3
"""Bounded native KV qualification using three temporary collections in Search.
Does not install an app, alter agent_smith, create users, dispatch searches or restart.
The broker Principal objects are isolated fixtures; native analyst ACL is NOT qualified.
"""
import base64
import copy
import hashlib
import http.client
import json
from pathlib import Path
import shlex
import socket
import ssl
import sys
import uuid
from urllib.parse import urlencode
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'splunk_app/agent_smith/bin'),str(ROOT/'splunk_app/agent_smith/bin/vendor'),str(ROOT/'tests/companion')]
from conftest import ALICE,BOB,base,publication,configuration
from legion_companion import contracts as c
from legion_companion.storage import KVStore,ProtectedFiles
from legion_companion.service import Companion
from legion_companion.transport import HTTPSJSON

OUT=ROOT/'artifacts/companion';OUT.mkdir(parents=True,exist_ok=True)
credential={}
for line in Path('/home/devbot/.splunk_agent_creds').read_text().splitlines():
 if '=' in line:
  k,v=line.removeprefix('export ').split('=',1);credential[k]=shlex.split(v)[0]
token='Basic '+base64.b64encode((credential['SPLUNK_USER']+':'+credential['SPLUNK_PASS']).encode()).decode()
native=HTTPSJSON('https://127.0.0.1:8089',token,ca_bundle='/opt/splunk/etc/auth/cacert.pem',local_tls_name='SplunkServerDefaultCert')
report={'validation':'actual Splunk 10.0.1 KV REST backend with synthetic broker principals; not installed native app or lower-privilege native ACL proof',
 'tls':'CA and SplunkServerDefaultCert name verified, explicit loopback routing; LAN hostname trust remains unqualified',
 'checks':[],'resources':[],'cleanup':{}}

def check(value,label):
 if not value:raise AssertionError(label)
 report['checks'].append(label)

def app_fingerprint():
 root=Path('/opt/splunk/etc/apps/agent_smith')
 return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}

def form(method,path,data=None):
 conn=http.client.HTTPSConnection('SplunkServerDefaultCert',8089,context=native.context,timeout=15)
 conn._create_connection=lambda addr,timeout,*a,**kw:socket.create_connection(('127.0.0.1',8089),timeout)
 try:
  conn.request(method,path,body=urlencode(data).encode() if data else None,headers={'Authorization':token,'Content-Type':'application/x-www-form-urlencoded'})
  response=conn.getresponse();raw=response.read()
  c.require(response.status<300,'Native test resource request returned HTTP %d.'%response.status,'native_resource',response.status)
  return json.loads(raw) if raw else {}
 finally:conn.close()

before=app_fingerprint();names={x:'legion_companion_qa_'+uuid.uuid4().hex[:12]+'_'+x for x in ['cases','evidence','activity']}
created=[]
try:
 for name in names.values():
  form('POST','/servicesNS/nobody/search/storage/collections/config?output_mode=json',{'name':name})
  created.append(name);report['resources'].append(name)
  form('POST','/servicesNS/nobody/search/storage/collections/config/'+name+'/acl?output_mode=json',{'perms.read':'admin','perms.write':'admin','sharing':'app','owner':'nobody'})
  meta=native.request('GET','/servicesNS/nobody/search/storage/collections/config/'+name+'?output_mode=json')['entry'][0]
  acl=meta.get('acl') or meta.get('content',{}).get('eai:acl') or {}
  check(acl.get('perms',{}).get('read')==['admin'] and acl.get('perms',{}).get('write')==['admin'],'Native effective collection ACL representation verified: '+name.rsplit('_',1)[-1])
 store=KVStore(native,prefix='/servicesNS/nobody/search/storage/collections/data/',collections=names)
 files=ProtectedFiles(OUT/'native-kv-files')
 service=Companion(store,files,configuration())
 bundle=publication('case-native-kv-isolated-'+uuid.uuid4().hex[:8]);result=service.publish(ALICE,bundle);key=result['case_key']
 check(service.detail(ALICE,key)['evidence']==bundle['evidence'],'Native KV publication read-back preserves exact original evidence')
 check(service.publish(ALICE,bundle)==result,'Native KV identical publication replay returns original receipt')
 note=base(service,key,text='Native KV isolated qualification note. Synthetic evidence only.');first=service.note(ALICE,key,note)
 check(service.note(ALICE,key,note)==first,'Native KV append-only note retry prevents duplication')
 check(len(service.detail(ALICE,key)['activities'])==1,'One durable native KV annotation')
 check(service.list_cases(BOB)['total']==0,'Application authorization filters native KV-backed case list')
 changed=copy.deepcopy(bundle);changed['manifest']['title']='Changed body'
 try:service.publish(ALICE,changed);raise AssertionError('changed digest accepted')
 except c.Error as exc:check(exc.code=='idempotency_conflict','Native KV operation digest conflict rejected')
 # An actual partial native publication, then restart broker object and recover.
 partial=publication('case-native-kv-crash-'+uuid.uuid4().hex[:8]);partial_key=c.case_key(partial['manifest'])
 service.fault=lambda k:(_ for _ in ()).throw(RuntimeError('isolated interruption')) if k.startswith('evidence-') else None
 try:service.publish(ALICE,partial)
 except RuntimeError:pass
 service=Companion(store,files,configuration())
 check(service.list_cases(ALICE)['total']==1,'Staged native KV evidence is hidden without committed manifest')
 check(service.publish(ALICE,partial)['state']=='committed','Native KV staged publication recovers with the same operation ID')
 check(service.list_cases(ALICE)['total']==2,'Native KV committed-only reads expose two complete revisions')
 # Verify native insert endpoint rejects duplicate _key instead of silently overwriting.
 collection=names['activity'];path='/servicesNS/nobody/search/storage/collections/data/'+collection
 doc={'_key':'unique-key-probe','value':{'kind':'probe'}}
 native.request('POST',path,doc)
 try:native.request('POST',path,dict(doc,value={'kind':'changed'}));raise AssertionError('Duplicate insert overwritten')
 except c.Error as exc:check(exc.status in [409,502],'Native duplicate-key insert rejects overwrite')
 check(native.request('GET',path+'/unique-key-probe')['value']==doc['value'],'Native duplicate-key conflict leaves original document intact')
finally:
 for name in created:
  try:form('DELETE','/servicesNS/nobody/search/storage/collections/config/'+name+'?output_mode=json');report['cleanup'][name]='deleted'
  except Exception as exc:report['cleanup'][name]=type(exc).__name__
 report['installed_agent_smith_unchanged']=app_fingerprint()==before
 (OUT/'native-kv-verification.json').write_text(json.dumps(report,indent=2))
check(report['installed_agent_smith_unchanged'],'Installed agent_smith content remains byte-identical')
(OUT/'native-kv-verification.json').write_text(json.dumps(report,indent=2))
print(json.dumps(dict(checks=len(report['checks']),cleanup=report['cleanup'],installed_app_unchanged=report['installed_agent_smith_unchanged']),indent=2))
