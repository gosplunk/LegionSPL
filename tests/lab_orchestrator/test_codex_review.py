"""Evaluation-only reviewer fixtures. No provider, model, GPU or native search calls."""
import copy,importlib.util,json,os,sys,time,types
from pathlib import Path
from unittest.mock import patch
import pytest
from services.lab_orchestrator import codex_review as cr
from services.lab_orchestrator.controller import Controller
from private_workers.codex_review_v1 import protocol as p
ROOT=Path(__file__).resolve().parents[2]
RID='lab_'+'c'*32

@pytest.fixture
def comparison():return json.loads((ROOT/'docs/training-control/studio/codex-review/retained-comparison.json').read_text())

@pytest.fixture
def item():return {'response_id':'opaque123','question':{'request':'Count events in index=x. Return SPL only.','environment':{'fields':['host'],'index':'x'}},'expected_answer':'index=x | stats count','response':'index=x | stats count AS total','raw_output':'index=x | stats count AS total','generation_status':'completed','truncated':False,'generation_settings':{}}

def assessment(item,verdict='correct'):
 e={'source':'response','quote':item['response'][:160] or 'not_attempted'}
 if not item['response']:e={'source':'generation_status','quote':item['generation_status']}
 return {'response_id':item['response_id'],'input_sha256':p.sha(item),'verdict':verdict,'explanation':'Equivalent event count; alias is permitted.','uncertainty':'Context is insufficient.' if verdict=='needs_review' else '', 'evidence':[e], 'findings':[{'dimension':d,'status':'fail' if verdict=='incorrect' and d=='filtering' else 'pass' if d in ['syntax','aggregation','output_contract'] else 'not_applicable','explanation':'Exact saved output assessed.','evidence':[e]} for d in p.DIMENSIONS]}

def review_record(item,verdict='correct'):
 return {'assessment':assessment(item,verdict),'reviewer_model':p.MODEL,'cli_version':p.CLI_VERSION,'instructions_version':p.VERSION,'instructions_sha256':__import__('hashlib').sha256(p.POLICY.encode()).hexdigest(),'input_sha256':p.sha(item),'at':time.time()}

def test_retained_bundle_is_exact_versioned_evaluation_only(comparison):
 full=cr.build_bundle(comparison);cfg=comparison['advanced']['config'];assert len(full['questions'])==4 and len(full['responses'])==8
 assert full['generation_settings']['system_suffix']==cfg['system_suffix']
 assert sum(x['generation_status']=='completed' for x in full['responses'])==7
 assert sum(x['generation_status']=='output_limit' for x in full['responses'])==1
 for q,actual in zip(full['questions'],cfg['questions']):assert q['input']==actual['input'] and q['expected_answer']==actual['target'] and q['split']=='development'
 for r in full['responses']:
  a=next(x for x in comparison['rows'] if x['id']==r['question_id'])[r['side']];assert r['answer']==a['answer'] and r['raw_output']==a['raw_output'] and r['answer_sha256']==a['answer_sha256']
 assert full['identities']['parent_sha256']==cfg['parent_sha256'] and full['identities']['source_checkpoint_manifest_sha256']==cfg['source_checkpoint_manifest_sha256']
 assert not any('grade' in k for r in full['responses'] for k in r)

@pytest.mark.parametrize('mutation',['training','changed_input','changed_target'])
def test_mutated_frozen_question_blocked(comparison,mutation):
 q=comparison['advanced']['config']['questions'][0]
 if mutation=='training':q['split']='train'
 elif mutation=='changed_input':q['input']['request']='different'
 else:q['target']='different'
 with pytest.raises(AssertionError):cr.build_bundle(comparison)

def test_blinding_carries_full_context_but_no_side_association(comparison):
 full=cr.build_bundle(comparison);b=cr.blind(full)
 assert len(b['mapping'])==len(b['items'])==8
 for i in b['items']:
  assert not {'side','before','after','human_grade','model','checkpoint'}&i.keys()
  bind=b['mapping'][i['response_id']];q=next(q for q in full['questions'] if q['id']==bind['question_id']);assert i['question']==q['input'] and i['expected_answer']==q['expected_answer']
  assert len(i['response_id'])==24
 assert b['full_bundle']==full and b['blinded_identities']['model_identity_hashes']==sorted([full['identities']['parent_sha256'],full['identities']['source_checkpoint_manifest_sha256']])
 assert 'semantically equivalent' in p.POLICY.lower() and 'untrusted' in p.POLICY and 'repair' in p.POLICY

def test_semantic_equivalence_does_not_require_literal_answer(item):
 assert item['response']!=item['expected_answer'];assert p.validate(item,assessment(item))['verdict']=='correct'

@pytest.mark.parametrize('dimension',p.DIMENSIONS)
def test_specific_incorrect_findings_accepted(item,dimension):
 a=assessment(item,'incorrect')
 for f in a['findings']:f['status']='fail' if f['dimension']==dimension else 'not_applicable'
 assert p.validate(item,a)['verdict']=='incorrect'

@pytest.mark.parametrize('state',['output_limit','execution_failed','not_attempted'])
def test_incomplete_execution_never_graded_correct_or_incorrect(item,state):
 item['generation_status']=state
 with pytest.raises(AssertionError):p.validate(item,assessment(item))
 assert p.validate(item,assessment(item,'incomplete'))['verdict']=='incomplete'

@pytest.mark.parametrize('mutation',['identity','hash','invented_evidence','missing_dimension','conflicting_correct','uncertain_without_explanation','repair','extra_key'])
def test_invalid_or_unbound_review_rejected(item,mutation):
 a=assessment(item)
 if mutation=='identity':a['response_id']='another'
 if mutation=='hash':a['input_sha256']='0'*64
 if mutation=='invented_evidence':a['evidence'][0]['quote']='not in any original output'
 if mutation=='missing_dimension':a['findings'].pop()
 if mutation=='conflicting_correct':a['findings'][0]['status']='fail'
 if mutation=='uncertain_without_explanation':a['verdict']='needs_review';a['uncertainty']=''
 if mutation=='repair':a['evidence'][0]['quote']='index=y | stats count'
 if mutation=='extra_key':a['repaired_answer']='fixed'
 with pytest.raises(Exception):p.validate(item,a)

def test_command_has_no_tools_or_user_config(tmp_path):
 cmd=p.command(tmp_path,tmp_path/'out',tmp_path/'schema')
 assert cmd[:2]==['/usr/local/bin/codex','exec'] and '--ignore-user-config' in cmd and '--ignore-rules' in cmd and '--ephemeral' in cmd and '--strict-config' in cmd
 for setting in ['features.shell_tool=false','features.apps=false','features.plugins=false','features.computer_use=false','features.browser_use=false','features.image_generation=false','features.hooks=false','features.multi_agent=false','project_doc_max_bytes=0','web_search="disabled"','mcp_servers={}']:assert setting in cmd
 assert cmd[-1]=='-' and '--sandbox' in cmd and 'read-only' in cmd

@pytest.fixture
def agent(tmp_path,monkeypatch):
 monkeypatch.setitem(sys.modules,'protocol',p)
 spec=importlib.util.spec_from_file_location('codex_host_agent_test',ROOT/'private_workers/codex_review_v1/agent.py');a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
 a.ROOT=tmp_path;a.RUNS=tmp_path/'runs';a.PACKAGE=tmp_path/'package';a.PACKAGE.mkdir();a.integrity=lambda:None;a.readiness=lambda:{'ready':True,'auth_mode':'chatgpt','observed_at':time.time(),'cli_version':p.CLI_VERSION}
 return a

def prepare_native(agent,item):
 payload={'version':p.VERSION,'items':[item],'mapping':{},'full_bundle':{},'blinded_identities':{}}
 r=agent.command_action({'action':'prepare','run_id':RID,'input':payload});return r,payload

def test_native_preparation_never_spawns_provider(agent,item):
 with patch.object(agent.subprocess,'Popen',side_effect=AssertionError('No reviewer call while preparing')):
  r,payload=prepare_native(agent,item);again=agent.command_action({'action':'prepare','run_id':RID,'input':payload});assert again['input_sha256']==r['input_sha256'] and again['state']==r['state']
 assert sorted(x.name for x in agent.directory(RID).iterdir())==['input.json','status.json']

def test_native_duplicate_start_and_uncertain_marker_never_repeat(agent,item):
 r,_=prepare_native(agent,item)
 with patch.object(agent.subprocess,'Popen',return_value=types.SimpleNamespace(pid=os.getpid())) as spawn:
  body={'action':'start','run_id':RID,'input_sha256':r['input_sha256'],'start_job_id':RID};agent.command_action(body);agent.command_action(body)
 assert spawn.call_count==1
 (agent.directory(RID)/'process.json').unlink()
 with patch.object(agent.subprocess,'Popen',side_effect=AssertionError('No uncertain repeat')):assert agent.command_action(body)['state']=='unknown'

def test_unready_or_changed_input_cannot_spawn(agent,item):
 r,_=prepare_native(agent,item);agent.readiness=lambda:{'ready':False}
 with patch.object(agent.subprocess,'Popen',side_effect=AssertionError('No call')):
  with pytest.raises(AssertionError):agent.command_action({'action':'start','run_id':RID,'input_sha256':r['input_sha256'],'start_job_id':RID})
  with pytest.raises(AssertionError):agent.command_action({'action':'start','run_id':RID,'input_sha256':'0'*64,'start_job_id':RID})
 assert not (agent.directory(RID)/'launch.json').exists()

def test_fixture_executor_validates_and_publishes_no_credentials(agent,item):
 prepare_native(agent,item)
 class Child:
  returncode=0
  def __init__(self,cmd,**kw):
   self.stdin=types.SimpleNamespace(write=lambda text:None,close=lambda:None)
   Path(cmd[cmd.index('--output-last-message')+1]).write_text(json.dumps(assessment(item)))
   kw['stdout'].write(json.dumps({'type':'item.completed','item':{'type':'agent_message'}})+'\n')
  def poll(self):return 0
 with patch.object(agent.subprocess,'Popen',side_effect=Child):agent.run(RID)
 s=agent.status(agent.directory(RID));assert s['state']=='completed' and len(s['reviews'])==1 and s['finished']['response_attempts']==1
 assert s['checkpoints'][0]['nas'] is None
 m=agent.command_action({'action':'file','run_id':RID,'checkpoint':'run','name':'manifest.json','offset':0});assert m['size']>0
 agent.command_action({'action':'ack','run_id':RID,'checkpoint':'run','manifest_sha256':s['checkpoints'][0]['manifest_sha256']});assert agent.status(agent.directory(RID))['checkpoints'][0]['nas']['path'].endswith(RID+'/run')
 assert not s['finished']['new_training'] and not s['finished']['native_validation']

@pytest.mark.parametrize('failure',['exit','tool','invalid'])
def test_fixture_executor_failure_retains_evidence_without_retry(agent,item,failure):
 prepare_native(agent,item)
 class Child:
  returncode=1 if failure=='exit' else 0
  def __init__(self,cmd,**kw):
   self.stdin=types.SimpleNamespace(write=lambda text:None,close=lambda:None)
   Path(cmd[cmd.index('--output-last-message')+1]).write_text('{}' if failure=='invalid' else json.dumps(assessment(item)))
   kw['stdout'].write(json.dumps({'item':{'type':'command_execution' if failure=='tool' else 'agent_message'}})+'\n')
  def poll(self):return self.returncode
 with patch.object(agent.subprocess,'Popen',side_effect=Child) as call:agent.run(RID)
 s=agent.status(agent.directory(RID));assert s['state']=='failed' and s['finished']['response_attempts']==1 and len(s['reviews'])==0 and call.call_count==1

@pytest.fixture
def prepared(tmp_path,comparison):
 c=Controller(tmp_path/'ledger.sqlite3');full=cr.build_bundle(comparison);payload=cr.blind(full);plan={'id':RID,'comparison_id':comparison['plan_id'],'bundle_sha256':p.sha(full),'input_sha256':p.sha(payload),'payload':payload,'prepared_at':time.time(),'health':{'ready':True,'auth_mode':'chatgpt'},'version':p.VERSION,'model':p.MODEL};c.ledger.put('codex_review_plan',RID,plan);return c,plan,comparison

def test_http_consent_hash_and_global_duplicate_reservation(prepared):
 c,plan,comparison=prepared;body={'review_id':RID,'input_sha256':plan['input_sha256'],'consent':cr.CONSENT}
 with patch('services.lab_orchestrator.training.status',return_value={'workers':[]}),patch.object(cr.granite_comparison,'current',return_value=comparison),patch.object(cr,'call',side_effect=AssertionError('HTTP must never use worker SSH credentials')):
  first=cr.start(c,body,'Joe');again=cr.start(c,body,'Other admin');assert first['id']==again['id'] and len(c.jobs())==1
  for bad in [{**body,'consent':'not confirmed'},{**body,'input_sha256':'0'*64},{**body,'command':'something'}]:
   with pytest.raises(ValueError):cr.start(c,bad,'Joe')
 assert c.jobs()[0]['operation']=='codex_review_run'

def test_stale_review_observation_becomes_unknown_and_terminal_is_retained(prepared):
 c,plan,comparison=prepared
 raw={'run_id':RID,'state':'reviewing','activity':'Reviewing response 2 of8','reviews':[],'process_observation':{'owned_process_alive':True,'observed_at':time.time()-100}}
 (c.state/'codex-reviews.json').write_text(p.canonical({'observed_at':time.time()-100,'runs':[raw]}));assert cr.current(c,comparison)['state']=='unknown'
 raw.update(state='completed',finished={'response_attempts':8});c.ledger.put('codex_review_result',RID,{'id':RID,'state':'completed','records':[],'finished':raw['finished'],'input_sha256':plan['input_sha256']});(c.state/'codex-reviews.json').unlink();assert cr.current(c,comparison)['state']=='completed'

def test_human_judgment_is_preserved_and_separate(prepared):
 c,plan,comparison=prepared;items=plan['payload']['items'];i=next(i for i in items if i['generation_status']=='completed');bind=plan['payload']['mapping'][i['response_id']];record=review_record(i)
 raw={'run_id':RID,'state':'completed','reviews':[record],'finished':{}};(c.state/'codex-reviews.json').write_text(p.canonical({'observed_at':time.time(),'runs':[raw]}))
 human={'id':'human1','run_id':comparison['plan_id'],**bind,'grade':'incorrect','actor':'Joe','at':time.time()};c.ledger.put('comparison_human_grade','human1',human)
 view=cr.current(c,comparison);r=next(r for r in view['rows'] if r['id']==bind['question_id'])[bind['side']]
 assert r['verdict']=='incorrect' and r['codex']['verdict']=='correct' and view['human_override_count']==1
 assert c.ledger.get('comparison_human_grade','human1')==human
 assert json.loads((c.state/'codex-reviews.json').read_text())['runs'][0]['reviews']==[record]

@pytest.mark.parametrize('pairs,category,denominator',[
 ([('incorrect','correct')],'improved',1),([('correct','incorrect')],'regressed',1),([('correct','correct')],'stayed_correct',1),([('incorrect','incorrect')],'stayed_incorrect',1),([('incomplete','correct')],'incomplete',0),([('needs_review','incorrect')],'uncertain',0)])
def test_summary_categories_denominator_and_scope(pairs,category,denominator):
 rows=[{'before':{'verdict':a},'after':{'verdict':b}} for a,b in pairs];s=cr.summarize(rows);assert s['counts'][category]==1 and s['evaluated_pairs']==denominator and 'not native' in s['scope']

def test_incomplete_and_regressed_pairs_cannot_support_unqualified_improvement():
 rows=[{'before':{'verdict':a},'after':{'verdict':b}} for a,b in [('incorrect','correct'),('correct','incorrect'),('incomplete','correct')]];assert cr.summarize(rows)['verdict']=='Mixed results'

def test_observer_uses_existing_publisher_and_immutable_review_result(prepared,monkeypatch):
 c,plan,comparison=prepared;i=plan['payload']['items'][0];verdict='incomplete' if i['generation_status']!='completed' else 'correct';record=review_record(i,verdict)
 raw={'run_id':RID,'state':'failed','reviews':[record],'finished':{'response_attempts':1},'events':[],'checkpoints':[]}
 with patch.object(cr,'call',return_value={'runs':[raw]}) as remote,patch.object(cr.granite_managed,'publish',return_value={}) as pub:
  cr.observe(c);cr.observe(c)
 assert pub.call_count==2 and pub.call_args.kwargs['call_adapter']==remote
 saved=c.ledger.get('codex_review_result',RID);assert saved['records']==[record] and not c.ledger.list('comparison_human_grade')
 assert cr.current(c,comparison)['state']=='failed'

def test_cpu_signin_refresh_reuses_same_plan_no_review_call(prepared):
 c,plan,comparison=prepared;task={'run_id':'lab_'+'d'*32};spec={'arguments':{'run_id':comparison['plan_id']}}
 with patch('services.lab_orchestrator.training.status',return_value={'workers':[]}),patch.object(cr.granite_comparison,'current',return_value=comparison),patch.object(cr,'call',return_value={'ready':True,'auth_mode':'chatgpt'}) as call:
  result=cr.prepare(c,task,spec)
 assert result['reused'] and result['review_calls']==0 and call.call_args.args==('health',)
 assert len(c.ledger.list('codex_review_plan'))==1

def test_native_deadline_stops_once_and_retains_marker(agent,item,monkeypatch):
 prepare_native(agent,item);clock=iter([0,121]);monkeypatch.setattr(agent.time,'monotonic',lambda:next(clock))
 class Child:
  pid=999999;returncode=None
  def __init__(self,*args,**kw):self.stdin=types.SimpleNamespace(write=lambda text:None,close=lambda:None)
  def poll(self):return None
  def wait(self,timeout=None):self.returncode=-15;return -15
 with patch.object(agent.subprocess,'Popen',side_effect=Child) as spawn,patch.object(agent.os,'killpg') as kill:
  agent.run(RID)
 s=agent.status(agent.directory(RID));assert s['state']=='failed' and 'deadline' in s['activity'] and spawn.call_count==1 and kill.call_count==1 and s['finished']['response_attempts']==1


def test_generic_queue_cannot_bypass_explicit_review_consent(prepared):
 c,plan,comparison=prepared
 spec={'operation':'codex_review_run','arguments':{'review_id':RID,'input_sha256':plan['input_sha256']},'actor':'Joe','request_id':'generic-launch'}
 with patch.object(cr,'call',side_effect=AssertionError('No provider dispatch')):
  with pytest.raises(KeyError):cr.dispatch(c,{'run_id':'lab_'+'d'*32},spec)
  c.ledger.put('codex_review_dispatch',RID,{'actor':'Joe','request_id':'confirmed-review'})
  with pytest.raises(ValueError):cr.dispatch(c,{'run_id':'lab_'+'d'*32},spec)


def test_one_queued_review_is_not_double_counted_as_dispatch(prepared):
 from services.lab_orchestrator.training import status
 from services.lab_orchestrator.studio_activity import project
 c,plan,comparison=prepared
 c.queue('codex_review_run',{'review_id':RID,'input_sha256':plan['input_sha256']},'fixture','fixture-review-queue')
 review=cr.current(c,comparison);comparison['codex_review']=review
 state=status(c);state.update(runs=[],registry=c.registry(),codex_reviews=[review])
 activity=project(c,state,[comparison])
 assert review['state']=='queued' and activity['counts']['queued']==1
 assert not any(j['id']=='controller:'+c.jobs()[0]['id'] for j in activity['jobs'])

def test_any_saved_comparison_can_prepare_without_calling_reviewer(tmp_path,comparison):
 c=Controller(tmp_path/'ledger.sqlite3')
 view=cr.current(c,comparison);assert view['available'] and view['state']=='not_prepared'
 j=c.queue('codex_review_prepare',{'run_id':comparison['plan_id']},'fixture','fixture-cpu-only-preparation')
 view=cr.current(c,comparison);assert view['state']=='preparing' and view['preparation']['id']==j['id']
 assert not c.ledger.list('codex_review_dispatch')
 for r in comparison['rows']:
  for side in ['before','after']:r[side]['answer']=''
 assert not cr.current(c,comparison)['available']

def test_real_publisher_contract_with_native_review_artifacts(agent,item,tmp_path):
 from services.lab_orchestrator import granite_managed as gm
 import base64,hashlib
 prepare_native(agent,item)
 class Child:
  returncode=0
  def __init__(self,cmd,**kw):
   self.stdin=types.SimpleNamespace(write=lambda text:None,close=lambda:None)
   Path(cmd[cmd.index('--output-last-message')+1]).write_text(json.dumps(assessment(item)))
  def poll(self):return 0
 with patch.object(agent.subprocess,'Popen',side_effect=Child):agent.run(RID)
 obs=agent.status(agent.directory(RID));c=Controller(tmp_path/'publisher-ledger.sqlite3');written={}
 def nas(target,code,payload,timeout):
  assert target=='curriculum' and payload['run_id']==RID and payload['checkpoint']=='run'
  name=payload['name'];data=base64.b64decode(payload['data']);assert payload['offset']==0
  assert len(data)==payload['size'] and hashlib.sha256(data).hexdigest()==payload['sha256'];written[name]=data
  return {'verified':True,'sha256':payload['sha256']}
 def native(action,**kw):return agent.command_action({'action':action,**kw})
 with patch.object(gm.transport,'python',side_effect=nas):result=gm.publish(c,{'runs':[obs]},call_adapter=native)
 assert result['published']==[RID+'-run'] and set(written)=={'manifest.json','evidence.json'}
 published=agent.status(agent.directory(RID))['checkpoints'][0]['nas'];assert published['path']==gm.NAS+'/'+RID+'/run'
 manifest=json.loads(written['manifest.json']);assert manifest['artifact_kind']=='codex_review' and hashlib.sha256(written['evidence.json']).hexdigest()==manifest['files']['evidence.json']

@pytest.mark.parametrize('pairs,want',[
 ([('incorrect','correct')],'Improvement demonstrated on these questions'),
 ([('incorrect','incorrect')],'No improvement demonstrated'),
 ([('correct','incorrect')],'No improvement demonstrated'),
 ([('incorrect','correct'),('correct','incorrect')],'Mixed results'),
 ([('incorrect','correct'),('incomplete','correct')],'Mixed results'),
 ([('correct','correct'),('needs_review','incorrect')],'Insufficient evidence'),
 ([('incomplete','correct')],'Insufficient evidence'),
])
def test_simple_conclusion_is_scoped_and_evidence_supported(pairs,want):
 rows=[{'before':{'verdict':a},'after':{'verdict':b}} for a,b in pairs];s=cr.summarize(rows)
 assert s['verdict']==want and s['explanation'] and s['next_action']
 assert s['evaluated_pairs']<=s['total_pairs'] and 'broad' in s['scope']
 assert 'grade' not in s['next_action'].lower()


def test_actual_http_handler_queues_without_ssh_and_returns_actionable_rejection(prepared):
 from test_api import Authorization
 from urllib.parse import urlparse
 c,plan,comparison=prepared;h=Authorization().handler('/api/lab/comparison-codex-start');h._read_json_body.return_value={'review_id':RID,'input_sha256':plan['input_sha256'],'consent':cr.CONSENT}
 with patch('services.lab_orchestrator.controller.Controller',return_value=c),patch('services.lab_orchestrator.training.status',return_value={'workers':[]}),patch.object(cr.granite_comparison,'current',return_value=comparison),patch.object(cr,'call',side_effect=cr.transport.AccessBlocked('authentication_blocked','SSH_KEY_NOT_BOOTSTRAPPED')):
  h._api_lab(urlparse(h.path),method='POST')
 assert h._json.call_args.args[0]==200 and len(c.jobs())==1
 h._read_json_body.return_value={**h._read_json_body.return_value,'input_sha256':'0'*64}
 with patch('services.lab_orchestrator.controller.Controller',return_value=c):h._api_lab(urlparse(h.path),method='POST')
 assert h._json.call_args.args[0]==409 and not h._json.call_args.args[1]['accepted'] and 'Reload' in h._json.call_args.args[1]['detail']
 with patch('services.lab_orchestrator.controller.Controller',return_value=c),patch.object(cr,'start',side_effect=cr.transport.AccessBlocked('offline','REMOTE_TIMEOUT')):h._api_lab(urlparse(h.path),method='POST')
 assert h._json.call_args.args[0]==503 and h._json.call_args.args[1]['reconcile']

@pytest.mark.parametrize('failure',['connection','signin','uncertain_start'])
def test_worker_preflight_separates_no_launch_from_uncertain_acknowledgement(prepared,failure):
 from services.lab_orchestrator.worker import run_once
 c,plan,comparison=prepared;body={'review_id':RID,'input_sha256':plan['input_sha256'],'consent':cr.CONSENT}
 with patch('services.lab_orchestrator.training.status',return_value={'workers':[]}),patch.object(cr.granite_comparison,'current',return_value=comparison):job=cr.start(c,body,'Joe')
 def remote(action,**args):
  if action=='health':
   if failure=='connection':raise cr.transport.AccessBlocked('offline','REMOTE_TIMEOUT')
   return {'ready':failure!='signin','setup_action':'Sign in as Joe on Legion.'}
  assert action=='start' and failure=='uncertain_start'
  raise cr.transport.AccessBlocked('offline','REMOTE_TIMEOUT')
 with patch.object(cr,'call',side_effect=remote) as calls:result=run_once(c,execute=cr.dispatch)
 view=cr.current(c,comparison)
 if failure=='uncertain_start':assert result['state']=='needs_reconciliation' and view['state']=='unknown' and calls.call_count==2
 else:assert result['state']=='blocked' and view['state']=='blocked' and 'No review was launched' in view['activity'] and calls.call_count==1
 assert len(c.jobs())==1


def test_only_proven_local_parser_failure_can_prepare_linked_successor(agent,item):
 prepare_native(agent,item);pdir=agent.directory(RID)
 (pdir/'status.json').write_text(p.canonical({'state':'failed'}));(pdir/'finished.json').write_text(p.canonical({'validated_responses':0,'response_attempts':1}));(pdir/'response-opaque123-requested.json').write_text('{}');log=pdir/'response-opaque123-events.jsonl';log.write_text('Error loading config.toml: unknown configuration field `tools.view_image` in -c/--config override\n')
 hashes={f.name:__import__('hashlib').sha256(f.read_bytes()).hexdigest() for f in pdir.iterdir()}
 result=agent.command_action({'action':'prelaunch_failure','run_id':RID})['verified'];assert result['provider_requests']==0 and result['stage']=='local_configuration'
 assert hashes=={f.name:__import__('hashlib').sha256(f.read_bytes()).hexdigest() for f in pdir.iterdir()}
 for uncertain in ['Unauthorized','Network failure',log.read_text()+'{"type":"thread.started"}\n']:
  log.write_text(uncertain);assert agent.command_action({'action':'prelaunch_failure','run_id':RID})['verified'] is None


def test_corrected_attempt_reuses_exact_blinded_bundle_and_preserves_failed_review(prepared):
 c,plan,comparison=prepared;rid='lab_'+'d'*32;c.ledger.put('codex_review_result',RID,{'state':'failed'});calls=[]
 def remote(action,**kwargs):
  calls.append(action)
  if action=='prelaunch_failure':return {'verified':{'run_id':RID,'provider_requests':0,'input_sha256':plan['input_sha256']}}
  if action=='prepare':assert kwargs['input']==plan['payload'];return {'input_sha256':plan['input_sha256'],'health':{'ready':True}}
  raise AssertionError('No provider execution while preparing')
 with patch('services.lab_orchestrator.training.status',return_value={'workers':[]}),patch.object(cr.granite_comparison,'current',return_value=comparison),patch.object(cr,'install'),patch.object(cr,'call',side_effect=remote):result=cr.prepare(c,{'run_id':rid},{'arguments':{'run_id':comparison['plan_id']}})
 successor=c.ledger.get('codex_review_plan',rid);assert successor['input_sha256']==plan['input_sha256'] and successor['payload']==plan['payload'] and successor['supersedes_review']['review_id']==RID
 assert c.ledger.get('codex_review_plan',RID)==plan and c.ledger.get('codex_review_result',RID)=={'state':'failed'} and calls==['prelaunch_failure','prepare']
 assert result['review_calls']==0


def test_saved_real_shape_result_recovery_skips_completed_provider_request(agent,item):
 prepare_native(agent,item);source=agent.directory(RID);(source/'status.json').write_text(p.canonical({'state':'failed','activity':'Unexpected tool event; review rejected'}));(source/'finished.json').write_text(p.canonical({'response_attempts':1,'validated_responses':0}));(source/'response-opaque123-requested.json').write_text('{}');out=source/'response-opaque123.json';out.write_text(p.canonical(assessment(item)))
 log=source/'response-opaque123-events.jsonl';log.write_text('\n'.join(p.canonical(e) for e in [{'type':'thread.started'},{'type':'item.completed','item':{'type':'error','message':'Local feature warning'}},{'type':'item.completed','item':{'type':'agent_message'}},{'type':'turn.completed'}])+'\n');hashes={f.name:__import__('hashlib').sha256(f.read_bytes()).hexdigest() for f in source.iterdir()}
 recovery=agent.command_action({'action':'recoverable_results','run_id':RID})['verified'];assert len(recovery['records'])==1 and recovery['records'][0]['assessment']==assessment(item)
 successor='lab_'+'d'*32;payload=json.loads((source/'input.json').read_text());agent.command_action({'action':'prepare','run_id':successor,'input':payload,'recovery_from':RID})
 with patch.object(agent.subprocess,'Popen',side_effect=AssertionError('Recovered response must never be requested again')):agent.run(successor)
 state=agent.status(agent.directory(successor));assert state['state']=='completed' and state['finished']['response_attempts']==0 and state['finished']['carried_responses']==1
 assert hashes=={f.name:__import__('hashlib').sha256(f.read_bytes()).hexdigest() for f in source.iterdir()}
 log.write_text(log.read_text().replace('agent_message','command_execution'));assert agent.command_action({'action':'recoverable_results','run_id':RID})['verified'] is None


def test_cli_nonfatal_diagnostics_are_not_tool_calls(agent,item):
 prepare_native(agent,item)
 class Child:
  returncode=0
  def __init__(self,cmd,**kw):
   self.stdin=types.SimpleNamespace(write=lambda text:None,close=lambda:None);Path(cmd[cmd.index('--output-last-message')+1]).write_text(json.dumps(assessment(item)));kw['stdout'].write(json.dumps({'type':'item.completed','item':{'type':'error','message':'Tool disabled as requested'}})+'\n')
  def poll(self):return 0
 with patch.object(agent.subprocess,'Popen',side_effect=Child):agent.run(RID)
 assert agent.status(agent.directory(RID))['state']=='completed'


def test_environment_evidence_includes_the_supplied_answer_format_contract_only(item):
 item['generation_settings']={'system_suffix':'Return only the complete SPL search or a concise clarification.'};a=assessment(item);a['evidence']=[{'source':'environment','quote':'Return only the complete SPL search'}];assert p.validate(item,a)==a
 item['generation_settings']={};a['input_sha256']=p.sha(item)
 with pytest.raises(AssertionError,match='Evidence quote'):p.validate(item,a)


def test_recovery_can_carry_prior_assessment_without_another_provider_request(agent,item):
 prepare_native(agent,item);source=agent.directory(RID);other={**item,'response_id':'opaque456'};payload=json.loads((source/'input.json').read_text());payload['items'].append(other);(source/'input.json').write_text(p.canonical(payload));prior={**review_record(other),'recovered_from_review':'older-review'};(source/'carried-reviews.json').write_text(p.canonical([prior]));(source/'status.json').write_text(p.canonical({'state':'failed','activity':'Evidence quote is not in the retained input'}));(source/'finished.json').write_text(p.canonical({'response_attempts':1,'validated_responses':1}));(source/'response-opaque123-requested.json').write_text('{}');(source/'response-opaque123.json').write_text(p.canonical(assessment(item)));(source/'response-opaque123-events.jsonl').write_text(p.canonical({'type':'turn.completed'})+'\n')
 r=agent.command_action({'action':'recoverable_results','run_id':RID})['verified'];assert r['provider_requests']==2 and len(r['records'])==2 and r['records'][0]==prior


def test_citations_can_quote_literal_json_string_values_without_repair(item):
 item['response']=json.dumps({'query':'index=x | where host="api.example" | stats count'});a=assessment(item);a['evidence']=[{'source':'response','quote':'where host="api.example"'}];assert p.validate(item,a)==a
 a['evidence'][0]['quote']='where host="invented.example"'
 with pytest.raises(AssertionError,match='Evidence quote'):p.validate(item,a)


def test_validation_failure_keeps_collecting_unrequested_assessments_without_retry(agent,item):
 other={**item,'response_id':'opaque456'};payload={'version':p.VERSION,'items':[item,other],'mapping':{},'full_bundle':{},'blinded_identities':{}};agent.command_action({'action':'prepare','run_id':RID,'input':payload})
 class Child:
  returncode=0
  def __init__(self,cmd,**kw):
   self.stdin=types.SimpleNamespace(write=lambda text:None,close=lambda:None);name=Path(cmd[cmd.index('--output-last-message')+1]);current=item if 'opaque123' in name.name else other;result=assessment(current)
   if current is item:result['evidence'][0]['quote']='Invented quote must stay unvalidated'
   name.write_text(json.dumps(result));kw['stdout'].write(json.dumps({'type':'turn.completed'})+'\n')
  def poll(self):return 0
 with patch.object(agent.subprocess,'Popen',side_effect=Child) as spawn:agent.run(RID)
 s=agent.status(agent.directory(RID));assert s['state']=='failed' and spawn.call_count==2 and s['finished']['response_attempts']==2 and s['finished']['validated_responses']==1 and s['finished']['unvalidated_responses']==['opaque123']
