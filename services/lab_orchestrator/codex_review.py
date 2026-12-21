"""Codex assessment of retained comparisons: existing ledger, SSH, worker and NAS publisher."""
import hashlib,json,secrets,time
from pathlib import Path
from . import transport,granite_comparison,granite_managed
from .ornith_comparison import resolve as comparison_current
from spl_qlora_model_lab.store import Conflict
from private_workers.codex_review_v1.protocol import VERSION,MODEL,CLI_VERSION,POLICY,canonical,sha,validate,validate_record
PACKAGE='/home/operator/.local/state/legion-orchestrator/codex-review/packages/v1.0.4'
SOURCE=Path(__file__).resolve().parents[2]/'private_workers/codex_review_v1'
CONSENT='send-evaluation-bundle-to-openai-codex-v1'

class ReviewRequestError(ValueError):
 """Safe, actionable rejection before a review request is accepted."""

def review_error(message):
 raise ReviewRequestError(message)


def historical_call(action,**args):
 from .root_codex import HISTORICAL_ACTIONS
 if action not in HISTORICAL_ACTIONS:raise ValueError('Historical executor is read/publication-only')
 code='import sys,json;sys.path.insert(0,'+repr(PACKAGE)+');import agent;print(json.dumps(agent.command_action(json.load(sys.stdin))))'
 return transport.python('legion',code,payload={'action':action,**args},timeout=32)


def call(action, **args):
    from .root_codex import call as root_call
    return root_call('saved', historical_call, action, **args)


def install():
    from .root_codex import installed
    return installed()


def build_bundle(comparison):
 cfg=comparison['advanced']['config'];raw=comparison['advanced']['native'];rows=comparison['rows'];assert comparison['state'] in {'completed','failed','cancelled','stopped'},'Wait until the comparison stops before reviewing saved output'
 assert any(r[s].get('answer') for r in rows for s in ['before','after']),'No saved answers to review'
 questions=cfg['questions'];assert len(questions)==4
 full={'version':VERSION,'comparison_id':comparison['plan_id'],'configuration_sha256':comparison['configuration_sha256'],'review_instructions_version':VERSION,'review_instructions_sha256':hashlib.sha256(POLICY.encode()).hexdigest(),'reviewer_model':MODEL,'cli_version':CLI_VERSION,'identities':{k:cfg.get(k) for k in ['parent_sha256','source_run','source_checkpoint','source_checkpoint_manifest_sha256','release','release_sha256']},'generation_settings':{k:cfg.get(k) for k in ['max_new_tokens','max_context_tokens','response_seconds','do_sample','num_beams','limits','system_suffix']},'questions':[],'responses':[]}
 if cfg.get('system_instruction') is not None:full['generation_settings']['system_instruction']=cfg['system_instruction']
 if cfg.get('comparison_kind')=='same_checkpoint_prompt_ab':
  full['generation_settings'].update(comparison_kind=cfg['comparison_kind'],prompt_arms=cfg['prompt_arms'],checkpoint_for_both_arms=cfg['source_checkpoint_manifest_sha256'])
 for q in questions:
  assert q['split']=='development' and sha({k:q[k] for k in ['id','input','target']})==q['model_sha256'],'Frozen question identity differs'
  full['questions'].append({'id':q['id'],'input':q['input'],'expected_answer':q['target'],'model_sha256':q['model_sha256'],'split':q['split'],'grading_criteria':{'authority':'Exact frozen request and environment/schema, with the expected answer as reference implementation. Semantically equivalent SPL is allowed.','separate_frozen_rubric':'No separate grading rubric is supplied by this reviewed frozen question configuration.'}})
 for row in rows:
  for side in ['before','after']:
   a=row[side];full['responses'].append({'question_id':row['id'],'side':side,'answer':a.get('answer',''),'raw_output':a.get('raw_output',a.get('answer','')),'generation_status':a['state'],'truncated':bool(a.get('truncated')),'answer_sha256':a['answer_sha256'],'generated_tokens':a.get('generated_tokens'),'elapsed_seconds':a.get('elapsed_seconds')})
 assert len(canonical(full).encode())<=256*1024,'Review bundle exceeds the supported bound; nothing was truncated'
 return full

def blind(full):
 items=[];mapping={};questions={q['id']:q for q in full['questions']}
 for response in full['responses']:
  rid=secrets.token_hex(12);q=questions[response['question_id']];mapping[rid]={'question_id':response['question_id'],'side':response['side'],'answer_sha256':response['answer_sha256']}
  items.append({'response_id':rid,'question_id':q['id'],'question':q['input'],'expected_answer':q['expected_answer'],'grading_criteria':q['grading_criteria'],'response':response['answer'],'raw_output':response['raw_output'],'generation_status':response['generation_status'],'truncated':response['truncated'],'generation_settings':full['generation_settings']})
 secrets.SystemRandom().shuffle(items)
 # Neither response ids nor ordering encode before/after/model association.
 identities={'comparison_id':full['comparison_id'],'curriculum_release':full['identities']['release'],'curriculum_sha256':full['identities']['release_sha256'],'model_identity_hashes':sorted([full['identities']['parent_sha256'],full['identities']['source_checkpoint_manifest_sha256']]),'checkpoint_identity':full['identities']['source_checkpoint']}
 return {'version':VERSION,'items':items,'mapping':mapping,'full_bundle':full,'blinded_identities':identities}

def prepare(c,task,spec):
 from .training import status
 cmp=comparison_current(c,status(c)['workers'],spec['arguments']['run_id']);full=build_bundle(cmp)
 candidates=[p for p in c.ledger.list('codex_review_plan') if p['comparison_id']==cmp['plan_id'] and p['bundle_sha256']==sha(full)]
 existing=max(candidates,key=lambda p:p['prepared_at']) if candidates else None;repair=None
 if existing:
  try:retained=c.ledger.get('codex_review_result',existing['id'])
  except KeyError:retained=None
  if retained and retained['state']=='failed':
   install();repair=call('prelaunch_failure',run_id=existing['id']).get('verified')
   if not repair:repair=call('recoverable_results',run_id=existing['id']).get('verified')
  if not repair:
   health=call('health');(c.state/'codex-health.json').write_text(canonical(health))
   return {'outcome':'completed','review_id':existing['id'],'reused':True,'auth':health,'review_calls':0}
  assert (repair['provider_requests']==0 or len(repair.get('records',[]))==repair['provider_requests']) and repair['input_sha256']==existing['input_sha256']
 install();payload=existing['payload'] if repair else blind(full);rid=task['run_id'];r=call('prepare',run_id=rid,input=payload,**({'recovery_from':existing['id']} if repair and repair.get('records') else {}));assert r['input_sha256']==sha(payload)
 plan={'id':rid,'comparison_id':cmp['plan_id'],'bundle_sha256':sha(full),'input_sha256':sha(payload),'payload':payload,'prepared_at':time.time(),'health':r['health'],'version':VERSION,'model':MODEL}
 if repair:plan['supersedes_review']={'review_id':existing['id'],'reason':'Recover saved assessments without repeating requests' if repair.get('records') else 'Verified local configuration failure before any provider request','evidence':{k:v for k,v in repair.items() if k!='records'}}
 c.ledger.put('codex_review_plan',rid,plan)
 return {'outcome':'completed','review_id':rid,'input_sha256':plan['input_sha256'],'auth':r['health'],'review_calls':0,'training_started':False}

def start(c,body,actor):
 if not isinstance(body,dict) or set(body)!={'review_id','input_sha256','consent'} or body['consent']!=CONSENT:review_error('Confirm the saved-results review before submitting. Nothing has been sent to Codex.')
 plan=c.ledger.get('codex_review_plan',body['review_id'])
 if body['input_sha256']!=plan['input_sha256']:review_error('The prepared review identity changed. Reload this comparison and review the current plan before confirming.')
 from .training import status
 cmp=comparison_current(c,status(c)['workers'],plan['comparison_id']);
 if sha(build_bundle(cmp))!=plan['bundle_sha256']:review_error('The saved comparison changed. Prepare a new review of its current saved answers before confirming.')
 # HTTP only validates the immutable bundle and queues work. SSH credentials
 # deliberately exist in the lab worker, never in the UI container.
 # Global immutable dispatch identity: another administrator cannot duplicate a review.
 reservation={'id':plan['id'],'actor':actor,'request_id':'codex-review-'+plan['id']}
 try:c.ledger.put('codex_review_dispatch',plan['id'],reservation)
 except Conflict:reservation=c.ledger.get('codex_review_dispatch',plan['id'])
 return c.queue('codex_review_run',{'review_id':plan['id'],'input_sha256':plan['input_sha256']},reservation['actor'],reservation['request_id'])

def dispatch(c,task,spec):
 a=spec['arguments'];p=c.ledger.get('codex_review_plan',a['review_id']);assert p['input_sha256']==a['input_sha256']
 reservation=c.ledger.get('codex_review_dispatch',p['id'])
 if spec['actor']!=reservation['actor'] or spec['request_id']!=reservation['request_id']:raise ValueError('Use the disclosed, explicitly confirmed Codex review action')
 # This check has no provider side effect and runs only in the credentialed worker.
 try:health=call('health')
 except transport.AccessBlocked as exc:
  return {'outcome':'blocked','review_id':p['id'],'before_launch':True,'code':exc.code,'diagnostic':'The lab worker could not reach the Codex executor on Legion. No review was launched.','next_action':'Restore the existing Legion worker connection, then reconcile this saved review before retrying.'}
 if not health['ready']:
  return {'outcome':'blocked','review_id':p['id'],'before_launch':True,'diagnostic':'Codex is not ready on Legion. No review was launched.','next_action':health['setup_action']}
 try:r=call('start',run_id=p['id'],input_sha256=p['input_sha256'],start_job_id=task['run_id'])
 except transport.AccessBlocked:return {'outcome':'needs_reconciliation','review_id':p['id'],'message':'Dispatch acknowledgement is unknown. Existing review will be reconciled; do not resubmit.'}
 return {'outcome':'completed','review_id':p['id'],'dispatch_only':True,'review_state':r['state'],'training_started':False}

def observe(c):
 if not c.ledger.list('codex_review_plan'):return
 try:
  obs=call('observe');granite_managed.publish(c,obs,call_adapter=call)
  temp=c.state/'codex-reviews.tmp';temp.write_text(canonical({'observed_at':time.time(),**obs}));temp.replace(c.state/'codex-reviews.json')
  for r in obs.get('runs',[]):
   if r['state'] in {'completed','failed'} and r.get('finished'):
    plan=c.ledger.get('codex_review_plan',r['run_id']);items={i['response_id']:i for i in plan['payload']['items']}
    for record in r['reviews']:validate_record(items[record['assessment']['response_id']],record)
    if r['state']=='completed':assert len(r['reviews'])==len(items)
    c.ledger.put('codex_review_result',r['run_id'],{'id':r['run_id'],'state':r['state'],'records':r['reviews'],'finished':r['finished'],'input_sha256':plan['input_sha256']})
 except (transport.AccessBlocked,ValueError,OSError,KeyError,AssertionError,Conflict):return

def summarize(rows):
 counts={k:0 for k in ['improved','regressed','stayed_correct','stayed_incorrect','incomplete','uncertain']};before=after=denominator=0
 for row in rows:
  a=row['before']['verdict'];b=row['after']['verdict']
  if 'incomplete' in {a,b}:category='incomplete'
  elif 'needs_review' in {a,b}:category='uncertain'
  else:
   denominator+=1;before+=a=='correct';after+=b=='correct';category='improved' if a=='incorrect' and b=='correct' else 'regressed' if a=='correct' and b=='incorrect' else 'stayed_correct' if a==b=='correct' else 'stayed_incorrect'
  row['category']=category;counts[category]+=1
 unresolved=counts['incomplete']+counts['uncertain']
 verdict=('Insufficient evidence' if not denominator else
          'Mixed results' if counts['improved'] and (unresolved or counts['regressed']) else
          'Insufficient evidence' if unresolved else
          'Improvement demonstrated on these questions' if counts['improved'] else 'No improvement demonstrated')
 if not denominator:explanation='The saved answers do not yet provide a complete, confident before/after comparison.'
 elif counts['improved']:explanation=f"{counts['improved']} of {denominator} comparable question pairs improved; {counts['regressed']} got worse."
 elif counts['regressed']:explanation=f"None of the {denominator} comparable question pairs improved; {counts['regressed']} got worse."
 else:explanation=f"No answer improved across {denominator} comparable question pairs. Both versions stayed correct on {counts['stayed_correct']} and incorrect on {counts['stayed_incorrect']}."
 if unresolved:explanation+=f" {unresolved} incomplete or uncertain {'pair is' if unresolved==1 else 'pairs are'} excluded."
 next_action=('Inspect the incomplete answer before choosing the next comparison.' if counts['incomplete'] else
              'Read the missing-context findings.' if counts['uncertain'] else
              'Inspect the answers that got worse.' if counts['regressed'] else
              'Validate these improved answers in Splunk.' if counts['improved'] else
              'Choose one targeted lesson for the answers that stayed incorrect.' if counts['stayed_incorrect'] else
              'Choose a new development question set.')
 return {'verdict':verdict,'explanation':explanation,'counts':counts,'before_correct':before,'after_correct':after,'evaluated_pairs':denominator,'total_pairs':len(rows),'next_action':next_action,'scope':'Advisory Codex review of these four development questions; not native Splunk validation or broad model quality.'}

def current(c,comparison):
 plans=[p for p in c.ledger.list('codex_review_plan') if p['comparison_id']==comparison['plan_id']]
 if not plans:
  available=comparison['state'] in {'completed','failed','cancelled','stopped'} and any(r[s].get('answer') for r in comparison['rows'] for s in ['before','after'])
  preparations=[c.inspect(o['id']) for o in c.ledger.list('lab_operation') if o['operation']=='codex_review_prepare' and o['arguments']['run_id']==comparison['plan_id']]
  job=preparations[-1] if preparations else None
  return {'state':'preparing' if job and job['state'] in {'queued','running'} else 'not_prepared','available':available,'ready':False,'preparation':job,'requirement':'The saved responses will be copied into a private, hash-bound evaluation bundle on Legion. Nothing is sent to OpenAI until the separate confirmation.'}
 p=max(plans,key=lambda v:v['prepared_at']);f=c.state/'codex-reviews.json';cache=json.loads(f.read_text()) if f.exists() else {};raw=next((r for r in cache.get('runs',[]) if r['run_id']==p['id']),{'state':'prepared','completed':0,'total':len(p['payload']['items']),'activity':'Saved responses are ready for Codex review'})
 dispatches=[j for j in c.ledger.list('lab_operation') if j['operation']=='codex_review_run' and j['arguments']['review_id']==p['id']];job=c.inspect(dispatches[-1]['id']) if dispatches else None;state=raw['state']
 if state=='prepared' and job:
  failure=(job.get('receipts') or [{}])[0].get('result',{})
  if failure.get('before_launch'):
   state='blocked';raw={**raw,'activity':failure['diagnostic']+' '+failure['next_action']}
  else:state='queued' if job['state'] in {'queued','running'} else 'unknown'
 proc=raw.get('process_observation',{});observed=cache.get('observed_at')
 if state in {'launching','reviewing','saving'} and (not observed or time.time()-observed>35 or not proc.get('owned_process_alive') or time.time()-proc.get('observed_at',0)>35):state='unknown'
 try:
  retained=c.ledger.get('codex_review_result',p['id'])
  if retained['state'] in {'completed','failed'}:raw={**raw,'state':retained['state'],'reviews':retained['records'],'finished':retained['finished']};state=retained['state']
 except KeyError:pass
 records={r['assessment']['response_id']:r for r in raw.get('reviews',[])};mapped={};human=c.ledger.list('comparison_human_grade')
 for alias,record in records.items():
  binding=p['payload']['mapping'][alias];assessment=record['assessment'];item=next(i for i in p['payload']['items'] if i['response_id']==alias);validate_record(item,record);entry={'codex':assessment,'verdict':assessment['verdict'],'provenance':{k:v for k,v in record.items() if k!='assessment'},'human_override':None}
  for grade in human:
   if grade['run_id']==p['comparison_id'] and grade['question_id']==binding['question_id'] and grade['side']==binding['side'] and grade['answer_sha256']==binding['answer_sha256']:
    entry['human_override']={'grade':grade['grade'],'actor':grade['actor'],'at':grade.get('at')}
    entry['verdict']={'correct':'correct','incorrect':'incorrect','ungraded':'needs_review'}[grade['grade']] if item['generation_status']=='completed' else 'incomplete'
  mapped[(binding['question_id'],binding['side'])]=entry
 rows=[]
 for q in p['payload']['full_bundle']['questions']:
  rows.append({'id':q['id'],'request':q['input']['request'],**{side:mapped.get((q['id'],side),{'verdict':'incomplete' if next(x for x in p['payload']['full_bundle']['responses'] if x['question_id']==q['id'] and x['side']==side)['generation_status']!='completed' else 'needs_review','codex':None,'human_override':None}) for side in ['before','after']}})
 codex_rows=[{**row,**{side:{**row[side],'verdict':(row[side]['codex'] or {}).get('verdict','needs_review')} for side in ['before','after']}} for row in rows]
 health=json.loads((c.state/'codex-health.json').read_text()) if (c.state/'codex-health.json').exists() else p['health'];ready=state=='prepared' and not job and health['ready'];summary=summarize(rows) if state in {'completed','failed'} else None
 if state=='failed':summary.update(verdict='Review incomplete — insufficient evidence',next_action=raw.get('activity','Inspect retained review details before another review.'))
 return {'id':p['id'],'state':state,'last_confirmed_state':raw.get('last_confirmed_state',raw['state']),'ready':ready,'recovered_assessments':p.get('supersedes_review',{}).get('evidence',{}).get('provider_requests',0) if p.get('supersedes_review',{}).get('evidence',{}).get('stage')=='saved_assessments_recovered' else 0,'input_sha256':p['input_sha256'],'bundle_sha256':p['bundle_sha256'],'version':VERSION,'reviewer_model':MODEL,'cli_version':CLI_VERSION,'prepared_at':p['prepared_at'],'health':health,'setup_action':health.get('setup_action'),'activity':'Codex review is queued for the existing controller' if state=='queued' else raw.get('activity'),'completed':len(records),'total':len(p['payload']['items']),'observed_at':observed,'process_observation':proc,'events':raw.get('events',[]),'rows':rows,'summary':summary,'codex_summary':summarize(codex_rows) if state=='completed' else None,'human_override_count':sum(bool(r[s]['human_override']) for r in rows for s in ['before','after']),'publication':raw.get('checkpoints',[]),'dispatch':job,'destination':'OpenAI Codex service, using Linux root’s existing authenticated Codex CLI through the dedicated Legion launcher on .247','sent':'Exact development questions, full schema/context, expected answers, original saved responses and completion/generation metadata, and model/checkpoint/curriculum identity hashes. The review content excludes credentials, unrelated logs, human grades and training examples.','limits':'At most eight independent Codex assessments, one attempt per saved response; 120 seconds per assessment and 20 minutes overall. No application retries or automatic re-review. Codex may reconnect after transport errors within the time bound. Account usage limits apply.','consent':CONSENT,'blinding':'Before/after labels, model association and human grades are withheld during independent assessment; the controller maps opaque ids back afterward.','native_validation':False,'lineage':p['payload']['full_bundle']['identities'],'details':{'supersedes_review':p.get('supersedes_review'),'executor_package':PACKAGE,'job':job,'finished':raw.get('finished'),'note':'Requested reviewer model and CLI version are recorded. Underlying model snapshot is not reported by Codex exec unless emitted in trusted runtime metadata.'}}
