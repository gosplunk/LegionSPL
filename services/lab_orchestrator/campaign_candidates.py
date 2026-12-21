"""Narrow candidate policy. Generated text never becomes executable application code."""
import hashlib,json
from pathlib import Path
from . import transport,granite_comparison,campaigns
from spl_qlora_model_lab.store import canonical,digest
PACKAGE='/home/operator/legionspl-amd-worker/managed-training/comparison-packages/v1.2.0'
SOURCE=Path(__file__).resolve().parents[2]/'private_workers/granite_comparison_v1_2'

def validate_provenance(c,s,cmp):
 """Resolve withheld-label uncertainty from immutable mappings, not another opinion."""
 from . import codex_review
 panel=c.ledger.get('campaign_panel',s['panel_id']);full=codex_review.build_bundle(cmp)
 assert codex_review.sha(full)==panel['bundle_sha256'],'Saved evidence changed'
 by_key={(x['question_id'],x['side']):x for x in full['responses']};items={x['response_id']:x for x in panel['inputs']['A']['items']}
 assert len(panel['mapping'])==len(items)==len(by_key)==8
 for alias,b in panel['mapping'].items():
  response=by_key[(b['question_id'],b['side'])];item=items[alias]
  assert b['answer_sha256']==response['answer_sha256'] and item['response']==response['answer'] and item['generation_status']==response['generation_status']
 assert full['identities']==panel['inputs']['B']['experiment']['lineage']
 assert cmp['state']=='completed' and cmp['publication'] and all(x.get('nas') for x in cmp['publication']),'Published terminal evidence required'
 return {'verified':True,'comparison_id':cmp['plan_id'],'bundle_sha256':panel['bundle_sha256'],'mapping_sha256':digest(panel['mapping']),'response_bindings_checked':8,'source_identities':full['identities'],'scope':'Resolves response-side/checkpoint attribution withheld by blinding. Does not resolve ambiguous task semantics or establish native correctness.','promotion_authorized':False}

def validate_candidate(c,s):
 proposal=s['proposal'];decision=s['decision'];base={'valid':False,'reason':'','hypothesis':proposal['hypothesis'],'kind':proposal['next_action'],'criteria':proposal['correction'],'proposal_sha256':digest(proposal)}
 if decision['invalid_comparison'] or decision['unresolved_validity']:
  return {**base,'reason':'A material validity/correctness objection needs decisive evidence before another experiment. '+proposal['recommendation']}
 if decision['material_objection']:
  # A bounded diagnostic may investigate an objection; it cannot accept/promote
  # the rejected candidate. Require the separate proposal and exact provenance.
  if proposal.get('verdict')!='supported' or proposal['next_action']!='prompt_contract':return {**base,'reason':'Resolve the material objection before another experiment. '+proposal['recommendation']}
  try:proof=validate_provenance(c,s,campaigns.comparison(c,s))
  except (KeyError,ValueError,AssertionError) as e:return {**base,'reason':'Response provenance requires reconciliation: '+str(e)[:180]}
  c.ledger.put('campaign_evidence_check',s['panel_id'],{'id':s['panel_id'],**proof})
  base.update(diagnostic_only=True,provenance=proof,unresolved_semantic_uncertainty_retained=True)
 if proposal['next_action'] in {'pause','accept'}:return {**base,'reason':proposal['recommendation']}
 if len(s['history'])>=2:
  prior=s['history'][-2]['decision']
  if prior['counts']['improved']==0 and decision['counts']['improved']==0 and proposal['hypothesis']==s.get('candidate',{}).get('hypothesis'):return {**base,'reason':'Two trials did not improve quality; an equivalent hypothesis will not be repeated.'}
 if proposal['next_action']=='training_selection':return {**base,'reason':'The proposed lesson selection needs an admitted, model-compatible candidate configuration. '+proposal['recommendation']}
 instruction=proposal['correction']['system_instruction'];cmp=campaigns.comparison(c,s)
 if not 20<=len(instruction)<=1200 or proposal['correction']['selected_training_ids']:return {**base,'reason':'Correction must contain one bounded system instruction, with no training-data change.'}
 if not proposal['correction']['success_criteria'] or not proposal['correction']['regression_criteria']:return {**base,'reason':'Success and regression criteria must be frozen before execution.'}
 for q in cmp['advanced']['config']['questions']:
  # No question-specific examples or evaluation targets in a reusable system policy.
  for value in [q['target'],q['input']['request']]:
   if any(value[i:i+48] in instruction for i in range(max(0,len(value)-47))):return {**base,'reason':'Candidate includes evaluation-specific content; it cannot be used as a reusable correction.'}
 if instruction.strip()==cmp['advanced']['config'].get('system_instruction',cmp['advanced']['config'].get('system_suffix','')).strip():return {**base,'reason':'The proposed instruction is unchanged; equivalent experiments do not reset progress history.'}
 if s['worker']=='jupiter':
  if cmp['advanced']['config']['schema']!='ORNITH_COMPARISON_V1':return {**base,'reason':'The bounded same-checkpoint diagnostic has already run; no equivalent prompt retry is permitted.'}
  return {**base,'valid':True,'reason':'Same saved checkpoint on both prompt arms; full-context native preparation required before dispatch.','comparison_kind':'same_checkpoint_prompt_ab','system_instruction':instruction,'source_comparison':cmp['plan_id'],'candidate_sha256':digest({'instruction':instruction,'source':cmp['configuration_sha256'],'criteria':proposal['correction'],'kind':'same_checkpoint_prompt_ab'})}
 return {**base,'valid':True,'reason':'Scoped evaluation instruction candidate; full-context tokenization and source pins must also pass native preparation before dispatch.','system_instruction':instruction,'source_comparison':cmp['plan_id'],'source_configuration_sha256':cmp['configuration_sha256'],'source_run':cmp['advanced']['config']['source_run'],'source_checkpoint_manifest_sha256':cmp['advanced']['config']['source_checkpoint_manifest_sha256'],'candidate_sha256':digest({'instruction':instruction,'source':cmp['configuration_sha256'],'criteria':proposal['correction']})}

def install():
 files={n:(SOURCE/n).read_text() for n in ['agent.py','trainer.py','supervisor.py','grader.py']};files['package.json']=canonical({n:hashlib.sha256(v.encode()).hexdigest() for n,v in files.items()})
 code='import sys,json\nfrom pathlib import Path\np=Path('+repr(PACKAGE)+');p.mkdir(parents=True,exist_ok=True)\nfor n,s in json.load(sys.stdin).items():\n assert n in '+repr(set(files))+';f=p/n\n if f.exists():assert f.read_text()==s,"Immutable package changed"\n else:f.write_text(s)\nprint(json.dumps({"installed":True}))'
 return transport.python('granite-amd',code,payload=files,timeout=30)

def call(action,**args):
 code='import sys,json;sys.path.insert(0,'+repr(PACKAGE)+');import agent\ntry:r=agent.command(json.load(sys.stdin))\nexcept (ValueError,AssertionError,OSError) as e:r={"state":"blocked","activity":str(e)[:400]}\nprint(json.dumps(r))'
 return json.loads(transport.execute('granite-amd',['/home/operator/legionspl-amd-worker/venv/bin/python','-c',code],input_data=canonical({'action':action,**args}).encode(),timeout=90 if action=='prepare' else 35))

def prepare(c,task,op):
 s=campaigns.get(c,op['arguments']['campaign_id']);v=s['candidate'];assert v['valid'] and v['kind']=='prompt_contract' and campaigns.reserved_operation(c,task['run_id'])
 return prepare_candidate(c,task,op,s)

def prepare_candidate(c,task,op,s):
 v=s['candidate']
 if s['worker']=='jupiter':
  from .ornith_candidate import prepare as ornith_prepare
  return ornith_prepare(c,task,op,s)
 install();r=call('prepare',run_id=task['run_id'],actor=op['actor'],campaign_id=s['id'],**{k:v[k] for k in ['system_instruction','source_comparison','source_configuration_sha256','source_run','source_checkpoint_manifest_sha256','candidate_sha256']})
 if r['state']!='prepared':return {'outcome':'blocked','code':'CANDIDATE_NATIVE_VALIDATION_FAILED','diagnostic':r.get('activity'),'training_started':False}
 c.ledger.put('granite_comparison_plan',task['run_id'],{'id':task['run_id'],'configuration_sha256':r['configuration_sha256'],'config':r['config'],'initial':r});return {'outcome':'completed','comparison':r,'training_started':False,'model_loaded':False}
