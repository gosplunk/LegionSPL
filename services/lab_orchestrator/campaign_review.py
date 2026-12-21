"""Three independent reviewer contexts on the existing Codex executor and publisher."""
import base64,hashlib,json,time
from pathlib import Path
from . import codex_review,transport,granite_managed
from spl_qlora_model_lab.store import canonical,digest
PACKAGE='/home/operator/.local/state/legion-orchestrator/codex-review/packages/campaign-v1.0.2'
SOURCE=codex_review.SOURCE
VERSION='legion-campaign-review-v1.0.0'

def historical_call(action,**args):
 from .root_codex import HISTORICAL_ACTIONS
 if action not in HISTORICAL_ACTIONS:raise ValueError('Historical executor is read/publication-only')
 code='import sys,json;sys.path.insert(0,'+repr(PACKAGE)+');import campaign_agent;print(json.dumps(campaign_agent.action(json.load(sys.stdin))))'
 return transport.python('legion',code,payload={'action':action,**args},timeout=32)


def call(action, **args):
    from .root_codex import call as root_call
    return root_call('campaign', historical_call, action, **args)


def install():
    from .root_codex import installed
    return installed()


def prepare_panel(c,comparison,campaign,cycle,diagnostic):
 full=codex_review.build_bundle(comparison);identity=digest({'campaign':campaign['id'],'cycle':cycle,'comparison':comparison['plan_id'],'version':VERSION})
 panel_id='lab_'+identity[:32]
 try:return c.ledger.get('campaign_panel',panel_id)
 except KeyError:pass
 blinded=codex_review.blind(full)
 # Commit all independent inputs together BEFORE any reviewer execution or verdict exists.
 inputs={}
 for role in 'ABC':
  payload={'version':VERSION,'role':role,'items':blinded['items'],'identities':blinded['blinded_identities'],'experiment':{'generation_settings':full['generation_settings'],'execution':{'state':comparison['state'],'coverage':comparison['coverage'],'native_validation':'Not performed for these generated answers'},'training':diagnostic,'protected_evaluation':'No protected final-test set in release; no promotion authorized'}}
  if role=='B':
   payload['experiment']['lineage']=full['identities']
   payload['experiment']['response_provenance']=blinded['mapping']
  if role in {'B','C'}:
   cfg=comparison['advanced']['config'];raw=comparison['advanced']['native']
   payload['experiment']['training_evidence_scope']='Retained training/baseline evidence. Any older rendered prompts in this section do not describe the current comparison.'
   payload['experiment']['current_execution']={'comparison_id':comparison['plan_id'],'configuration_sha256':comparison['configuration_sha256'],'comparison_kind':cfg.get('comparison_kind','parent_versus_trained'),'source_checkpoint_manifest_sha256':cfg['source_checkpoint_manifest_sha256'],'rendered_prompts':[{'question_id':q['id'],'rendered_prompt':q.get('rendered_prompt'),'prompt_ids':q.get('prompt_ids')} for q in cfg['questions']],'events':[e for e in raw.get('events',[]) if e.get('event') in {'prompt_validated','adapter_loaded','adapter_load_completed','model_load_completed','comparison_completed'}],'attempts':raw.get('attempts',[]),'publication':comparison['publication']}
  if role=='C':
   payload['history']=campaign.get('history',[])
   historical=codex_review.current(c,comparison) if campaign.get('retained_single_review') else {}
   payload['retained_single_review']={'identity':historical.get('id'),'state':historical.get('state'),'summary':historical.get('codex_summary'),'scope':'Historical single-review assessment only; not a three-reviewer panel.'} if historical.get('id')==campaign.get('retained_single_review') else None
  payload['experiment']['prior_comparison']=comparison['advanced']['config'].get('supersedes')
  inputs[role]=payload
 p={'id':panel_id,'campaign_id':campaign['id'],'cycle':cycle,'comparison_id':comparison['plan_id'],'bundle_sha256':codex_review.sha(full),'mapping':blinded['mapping'],'inputs':inputs,'created_at':time.time(),'rubric_version':VERSION,'blinding':'Opaque response ids; A receives no model association. B receives lineage for fairness. C receives earlier decisions only. Separate contexts, same model; no statistical independence claim.'}
 c.ledger.put('campaign_panel',panel_id,p);return p

def dispatch(c,task,op):
 args=op['arguments'];reservation=c.ledger.get('campaign_review_plan',args['review_id']);payload=reservation['input']
 assert reservation['input_sha256']==codex_review.sha(payload)==args['input_sha256']
 from .campaigns import reserved_operation
 assert reserved_operation(c,task['run_id']),'Campaign allowance must be reserved before dispatch'
 install();prepared=call('prepare',run_id=reservation['id'],input=payload);assert prepared['input_sha256']==reservation['input_sha256']
 health=call('health')
 if not health['ready']:return {'outcome':'blocked','before_launch':True,'code':'CODEX_SIGN_IN_REQUIRED','next_action':health['setup_action']}
 try:r=call('start',run_id=reservation['id'],input_sha256=reservation['input_sha256'],start_job_id=task['run_id'])
 except transport.AccessBlocked as e:return {'outcome':'needs_reconciliation','code':e.code,'review_id':reservation['id']}
 return {'outcome':'completed','review_id':reservation['id'],'dispatch_only':True,'state':r['state']}

def observe(c):
 if not c.ledger.list('campaign_review_plan'):return
 try:
  v=call('observe');granite_managed.publish(c,v,call_adapter=call)
  temp=c.state/'campaign-review-observations.tmp';temp.write_text(canonical({'observed_at':time.time(),**v}));temp.replace(c.state/'campaign-review-observations.json')
  for r in v['runs']:
   if r.get('finished') and r['state'] in {'completed','failed'}:
    p=c.ledger.get('campaign_review_plan',r['run_id'])
    if r.get('result'):validate_result(p,r['result'])
    c.ledger.put('campaign_review_result',r['run_id'],{'id':r['run_id'],'state':r['state'],'result':r.get('result'),'finished':r['finished'],'activity':r['activity']})
 except (transport.AccessBlocked,ValueError,OSError,KeyError,AssertionError):return

def validate_result(plan,result):
 # Use the identical pure protocol on controller and executor; no native imports/tools.
 from private_workers.codex_review_v1.campaign_protocol import validate
 validate(plan['input'],result['assessment'])
 assert result['input_sha256']==plan['input_sha256'] and result['rubric_version']==VERSION
 return result

def current(c,rid):
 p=c.state/'campaign-review-observations.json';v=json.loads(p.read_text()) if p.exists() else {};r=next((r for r in v.get('runs',[]) if r['run_id']==rid),{'run_id':rid,'state':'queued' if any(x['id']==rid for x in c.ledger.list('campaign_review_plan')) else 'pending','activity':'Waiting for this independent reviewer'})
 try:terminal=effective_result(c,rid);r={**r,**terminal}
 except KeyError:pass
 proc=r.get('process_observation') or {};observed=proc.get('observed_at');r['observed_at']=observed;r['last_confirmed_state']=r['state']
 if r['state'] in {'launching','reviewing'} and (not observed or time.time()-observed>35 or not proc.get('owned_process_alive')):r={**r,'state':'unknown','activity':'Reviewer observation lost; accepted request will not be repeated'}
 return r

def effective_result(c,rid):
 try:return c.ledger.get('campaign_review_recovery',rid)
 except KeyError:return c.ledger.get('campaign_review_result',rid)

def recover_saved(c,rid):
 """Revalidate an exact saved output after a validator repair, without provider execution."""
 plan=c.ledger.get('campaign_review_plan',rid);prior=c.ledger.get('campaign_review_result',rid)
 assert prior['state']=='failed' and prior['activity']=='Citation absent from exact input'
 part=call('file',run_id=rid,checkpoint='run',name='evidence.json',offset=0)
 raw=base64.b64decode(part['data']);assert len(raw)==part['size'] and hashlib.sha256(raw).hexdigest()==part['sha256']
 evidence=json.loads(raw);payload=json.loads(evidence['input.json']);finished=json.loads(evidence['finished.json'])
 assert payload==plan['input'] and finished['exit_code']==0 and finished['invocations']==1
 from private_workers.codex_review_v1.campaign_protocol import validate,POLICIES
 from private_workers.codex_review_v1.protocol import MODEL,CLI_VERSION
 assessment=validate(payload,json.loads(evidence['raw-result.json']))
 result={'assessment':assessment,'input_sha256':plan['input_sha256'],'rubric_version':VERSION,'rubric_sha256':hashlib.sha256(POLICIES[plan['role']].encode()).hexdigest(),'reviewer_model':MODEL,'cli_version':CLI_VERSION,'started_at':finished['started_at'],'finished_at':finished['finished_at'],'native_validation':False,'validation_recovery':{'version':'literal-json-citations-v1','original_artifact_sha256':part['sha256'],'raw_output_sha256':hashlib.sha256(evidence['raw-result.json'].encode()).hexdigest(),'at':time.time(),'new_invocations':0,'original_failure_preserved':True}}
 value={'id':rid,'state':'completed','result':result,'finished':finished,'activity':'Reviewer '+plan['role']+' completed; saved output recovered without another invocation'}
 c.ledger.put('campaign_review_recovery',rid,value);return value

def adjudicate(panel,records):
 assert set(records)==set('ABC')
 a,b,c=(records[k]['assessment'] for k in 'ABC')
 assessments={x['response_id']:x for x in a['assessments']};by_question={}
 for alias,binding in panel['mapping'].items():by_question.setdefault(binding['question_id'],{})[binding['side']]=assessments[alias]
 counts={k:0 for k in ['improved','regressed','stayed_correct','stayed_incorrect','incomplete','uncertain']};before=after=0
 for sides in by_question.values():
  x,y=sides['before']['verdict'],sides['after']['verdict']
  if 'incomplete' in {x,y}:kind='incomplete'
  elif 'needs_review' in {x,y}:kind='uncertain'
  else:
   before+=x=='correct';after+=y=='correct';kind='improved' if x=='incorrect' and y=='correct' else 'regressed' if x=='correct' and y=='incorrect' else 'stayed_correct' if x==y=='correct' else 'stayed_incorrect'
  counts[kind]+=1
 comparable=sum(counts[k] for k in ['improved','regressed','stayed_correct','stayed_incorrect'])
 invalid=any(r['assessment']['experiment_validity']=='invalid' for r in records.values());uncertain=any(r['assessment']['experiment_validity']=='uncertain' for r in records.values())
 objection=any(r['assessment']['verdict']=='objection' for r in records.values())
 quality='Insufficient evidence' if not comparable or invalid or uncertain else 'Mixed results' if counts['improved'] and counts['regressed'] else 'Improvement demonstrated on these questions' if counts['improved'] else 'No improvement demonstrated'
 # No majority overrides a material objection, regression, invalid evidence or incomplete required validation.
 accepted=bool(counts['improved'] and not counts['regressed'] and not invalid and not uncertain and not objection and not counts['uncertain'])
 return {'quality':quality,'counts':counts,'comparable':comparable,'questions':len(by_question),'before_correct':before,'after_correct':after,'candidate_accepted':accepted,'invalid_comparison':invalid,'unresolved_validity':uncertain,'material_objection':objection,'decision':'accept' if accepted else 'diagnose','reason':('Invalid comparison; retain baseline and resolve validity before any new model work.' if invalid else 'Material disagreement or missing evidence must be resolved before advancement.' if uncertain or objection else 'Review complete. '+quality+' on '+str(comparable)+' comparable questions. '+str(counts['incomplete'])+' pair incomplete.'),'reviewer_recommendations':{k:r['assessment']['recommendation'] for k,r in records.items()},'hypotheses':{k:r['assessment']['hypothesis'] for k,r in records.items()},'native_validation':'Not measured for generated answers','promotion_authorized':False}

def correction_outcome(c,s,panel,records,decision,comparison):
 """Measure a prompt diagnostic against its frozen earlier answers, separately from training."""
 if not s.get('candidate') or not s['history']:return decision
 if comparison.get('advanced',{}).get('config',{}).get('comparison_kind')=='same_checkpoint_prompt_ab':
  passed=comparison['coverage']['complete']==8 and decision['after_correct']==4 and decision['counts']['improved']>0 and decision['counts']['regressed']==0
  value={**decision,'quality_scope':'Same saved checkpoint, current versus candidate prompt; not a training effect.','prompt_diagnostic':{'counts':{'improved':decision['counts']['improved'],'regressed':decision['counts']['regressed'],'unchanged':decision['counts']['stayed_correct']+decision['counts']['stayed_incorrect'],'incomplete_or_uncertain':decision['counts']['incomplete']+decision['counts']['uncertain']},'complete_responses':comparison['coverage']['complete'],'required_complete_responses':8,'criteria_met':passed,'source_comparison':s['candidate']['source_comparison'],'scope':'Same checkpoint on both arms; only the evaluation instruction changes.'}}
  if not passed:value.update(candidate_accepted=False,decision='diagnose',reason=decision['reason']+' The prompt diagnostic did not meet its frozen completion and correctness criteria.')
  return value
 previous=c.ledger.get('campaign_panel',s['history'][-1]['panel_id'])
 prior=effective_result(c,'lab_'+digest({'panel':previous['id'],'role':'A'})[:32])['result']['assessment']['assessments']
 def mapped(p,rows):return {(p['mapping'][r['response_id']]['question_id'],p['mapping'][r['response_id']]['side']):r['verdict'] for r in rows}
 old=mapped(previous,prior);new=mapped(panel,records['A']['assessment']['assessments'])
 counts={'improved':0,'regressed':0,'unchanged':0,'incomplete_or_uncertain':0}
 for key,before in old.items():
  after=new.get(key,'needs_review')
  category='incomplete_or_uncertain' if before not in {'correct','incorrect'} or after not in {'correct','incorrect'} else 'improved' if before=='incorrect' and after=='correct' else 'regressed' if before=='correct' and after=='incorrect' else 'unchanged'
  counts[category]+=1
 passed=comparison['coverage']['complete']==8 and counts['improved']>0 and counts['regressed']==0
 value={**decision,'prompt_diagnostic':{'counts':counts,'complete_responses':comparison['coverage']['complete'],'required_complete_responses':8,'criteria_met':passed,'source_comparison':previous['comparison_id'],'scope':'Same model/checkpoint answers under the prior versus candidate instruction; not an additional training effect.'}}
 if not passed:value.update(candidate_accepted=False,decision='diagnose',reason=decision['reason']+' The prompt diagnostic did not meet its frozen completion and correctness criteria.')
 return value

def comparison_panel(c,comparison_id,campaigns):
 owner=next((s for s in campaigns if s.get('comparison_id')==comparison_id or any(h['comparison_id']==comparison_id for h in s['history'])),None)
 if not owner:return None
 panels=[p for p in c.ledger.list('campaign_panel') if p['comparison_id']==comparison_id]
 panel=panels[-1] if panels else None;reviewers=[];assessments={};decision=None
 if panel:
  for role in 'ABC':
   rid='lab_'+digest({'panel':panel['id'],'role':role})[:32];r=current(c,rid)
   reviewers.append({'id':rid,'role':role,'state':r['state'],'activity':r['activity'],'result':r.get('result'),'publication':r.get('checkpoints',[])})
   if role=='A' and r.get('result'):
    for a in r['result']['assessment']['assessments']:
     binding=panel['mapping'][a['response_id']];assessments.setdefault(binding['question_id'],{})[binding['side']]=a
  try:decision=c.ledger.get('campaign_decision',panel['id'])['decision']
  except KeyError:pass
 completed=sum(r['state']=='completed' for r in reviewers)
 return {'campaign_id':owner['id'],'panel_id':panel['id'] if panel else None,'state':'completed' if decision else 'failed' if any(r['state']=='failed' for r in reviewers) else 'reviewing' if any(r['state'] in {'reviewing','launching'} for r in reviewers) else 'unknown' if any(r['state']=='unknown' for r in reviewers) else 'pending','completed':completed,'total':3,'decision':decision,'assessments':assessments,'reviewers':reviewers,'next_action':owner['next_action'],'campaign_phase':owner['phase'],'active_review':owner.get('active_review') if owner.get('comparison_id')==comparison_id else None,'blinding':panel['blinding'] if panel else 'Three separate reviewer contexts; no shared initial verdicts.','scope':'Advisory development review. Native Splunk correctness and broad model quality are not established.'}


def cancel(c,task,op):
 from .campaigns import reserved_operation,get
 assert reserved_operation(c,task['run_id']), 'Cancellation must belong to the campaign'
 rid=op['arguments']['review_id'];p=c.ledger.get('campaign_review_plan',rid);s=get(c,p['campaign_id'])
 assert s['intent']=='stop' and s.get('active_review')==rid, 'Only the selected owned reviewer can be stopped'
 jobs=[c.inspect(x['id']) for x in c.ledger.list('lab_operation') if x['operation']=='campaign_review_run' and x['arguments']['review_id']==rid]
 for j in jobs:
  if j['state']=='queued':c.control(j['id'],'cancel',s['actor'])
 v=call('observe');r=next((x for x in v['runs'] if x['run_id']==rid),None)
 if r and r['state'] not in {'completed','failed'}:r=call('cancel',run_id=rid)
 return {'outcome':'completed','review_id':rid,'cancellation_requested':True,'exit_confirmed':bool(r and r['state'] in {'completed','failed'}),'no_native_record':r is None}
