#!/usr/bin/env python3
"""Launch one immutable Docker review worker and verify bounded readiness.

No production/ordinary service modifications. Withdrawal: docker stop/rm NAME.
All credentials remain in the existing read-only config volume/private copy.
"""
import argparse,json,pathlib,socket,subprocess,time

def verify_image_identity(image, image_id, source):
 if image['Id']!=image_id:raise ValueError('immutable_image_ID_mismatch')
 env=dict(x.split('=',1)for x in image['Config'].get('Env',[])if '='in x)
 if env.get('AGTSMITH_IMAGE_SOURCE_REVISION')!=source:raise ValueError('image_source_mismatch')

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument('--image',required=True);ap.add_argument('--image-id',required=True);ap.add_argument('--source',required=True)
 ap.add_argument('--writer',required=True);ap.add_argument('--runtime',required=True)
 ap.add_argument('--config-volume',required=True);ap.add_argument('--corpus',required=True)
 ap.add_argument('--name',default='smith-review-candidate');ap.add_argument('--port',type=int,default=19879)
 ap.add_argument('--external-http-cap',type=int,default=200);a=ap.parse_args()
 if not 1<=a.external_http_cap<=200:raise SystemExit('invalid_external_HTTP_cap')
 image=json.loads(subprocess.check_output(['docker','image','inspect',a.image]))[0]
 verify_image_identity(image,a.image_id,a.source)
 with socket.socket()as sock:
  if sock.connect_ex(('127.0.0.1',a.port))==0:raise SystemExit('review_port_already_in_use')
 runtime=pathlib.Path(a.runtime).resolve();runtime.mkdir(parents=True,exist_ok=True)
 if any(runtime.iterdir()):raise SystemExit('review_runtime_must_be_new_empty_directory')
 if not pathlib.Path(a.corpus).is_dir():raise SystemExit('approved_corpus_missing')
 subprocess.run(['docker','run','--detach','--name',a.name,'--network','host','-e','AGTSMITH_SOURCE_REVISION='+a.source,'-e','AGTSMITH_QUERY_REPAIR_LIMIT=1','-e','AGTSMITH_VERIFY_INSTALLED_MODELS=1','-e','SMITH_REVIEW_EXTERNAL_HTTP_CAP='+str(a.external_http_cap),'-v',a.config_volume+':/app/config:ro','-v',str(pathlib.Path(a.corpus).resolve())+':/app/artifacts:ro','-v',str(runtime)+':/review','--entrypoint','python',a.image,'/app/scripts/review_worker.py','--writer',a.writer,'--port',str(a.port)],check=True,stdout=subprocess.DEVNULL)
 # Only an authenticated runtime read; no investigation/model generation.
 code=r'''
import json,pathlib,sys,time,httpx
p=pathlib.Path('/review/worker_identity.json')
for _ in range(60):
 if p.exists():break
 time.sleep(1)
assert p.exists(),'worker_identity_missing'
i=json.loads(p.read_text());root=pathlib.Path(i['private_application_root']);sys.path[:0]=[str(root/'scripts'),str(root)]
import os;os.chdir(root)
from runtime_config import get_runtime_secret,resolve_effective_model_assignments,get_model_assignment,MODEL_ASSIGNMENT_KEYS
from runtime_config import get_ollama_host,get_runtime_setting,investigation_model_assignments,bound_investigation_timeout
from ollama_client import bounded_generation_options
# Use native consumers before any investigation, rather than duplicate their
# defaults or let malformed budgets surface as provider retries.
with investigation_model_assignments():
 request_budget=bound_investigation_timeout(21600)
options={role:bounded_generation_options(role) for role in ('writer','repair')}
assert all(int(v['num_ctx'])>0 and int(v['num_predict'])>0 for v in options.values()),'unbounded_review_generation_budget'
assert get_runtime_setting('AGTSMITH_QUERY_REPAIR_LIMIT','0')=='1','native_repair_limit_not_configured'
assert get_runtime_setting('AGTSMITH_VERIFY_INSTALLED_MODELS','0')=='1','native_tag_validation_not_configured'
expected=i['assignments']
with httpx.Client(base_url='http://127.0.0.1:'+str(i['port']),timeout=8,follow_redirects=True)as c:
 for attempt in range(30):
  try:
   r=c.post('/login',data={'username':get_runtime_secret('SOC_UI_AUTH_USERNAME',''),'password':get_runtime_secret('SOC_UI_AUTH_PASSWORD','')})
   if r.status_code==200 and '/login'not in str(r.url) and '/setup'not in str(r.url):break
  except httpx.HTTPError:pass
  time.sleep(1)
 else:raise RuntimeError('authenticated_review_readiness_failed')
 r=c.get('/api/config/runtime');r.raise_for_status();d=r.json()
 actual=d.get('effective_model_assignments')or resolve_effective_model_assignments({k:get_model_assignment(k)for k in MODEL_ASSIGNMENT_KEYS})
 assert all(actual.get(k)==v for k,v in expected.items()),'effective_model_assignment_mismatch'
 tags=httpx.get(get_ollama_host().rstrip('/')+'/api/tags',timeout=8).json()['models'];names={x['name']for x in tags}
 assert all(v in names for v in set(expected.values())if v),'configured_model_not_installed'
 receipt={'status':'PASS','login':200,'authenticated_runtime':200,'source':i['source'],'effective_assignments':actual,'installed_digests':{x['name']:x['digest']for x in tags if x['name']in set(expected.values())},'native_repair_limit':1,'native_request_budget_seconds':round(request_budget,2),'native_generation_options':options,'external_HTTP_cap':i['external_campaign_HTTP_cap'],'investigations_submitted':0,'model_calls':0}
 pathlib.Path('/review/readiness.json').write_text(json.dumps(receipt,indent=2)+'\n')
 print(json.dumps({'status':'PASS','source':i['source'],'native_repair_limit':1,'authentication':200,'model_calls':0}))
'''
 try:subprocess.run(['docker','exec',a.name,'python','-c',code],check=True,timeout=100)
 except BaseException:
  # Preserve diagnostic runtime, withdraw only this owned worker.
  subprocess.run(['docker','stop','--timeout','10',a.name],stdout=subprocess.DEVNULL);raise
 print('Review worker available at http://127.0.0.1:'+str(a.port)+'; withdraw with docker stop --timeout 10 '+a.name+' && docker rm '+a.name)
if __name__=='__main__':main()
