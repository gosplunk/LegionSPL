"""One explicit, immutable measurement repair; historical grants stay intact."""
import copy,hashlib,json,time
from pathlib import Path
from spl_qlora_model_lab.store import digest,Conflict

ASSET=Path(__file__).resolve().parents[2]/'private_workers/school_v1/assessment-repair-granite.json'
ASSET_SHA='b53f95329dfd393b4f3e321bae735b4bcb97cb67036e31b4363e130352ae6d5a'
RECOVERY_POLICY={'version':'school-recovery-v1','maximum_review_retries':2,'backoff_seconds':60,'reconcile_first':True,'authentication_retry':False,'unchanged_assessment_retry':False,'scope':'Within the approved counters; reuse completed perspectives. Authentication and changed measurement require explicit resolution.'}
DELTA={'loads':2,'responses':16,'reviews':3}

def contract():
    if hashlib.sha256(ASSET.read_bytes()).hexdigest()!=ASSET_SHA:raise Conflict('Assessment repair candidate changed')
    v=json.loads(ASSET.read_text());profiles=v['token_evidence']['questions']
    if len(profiles)!=12 or not all(q['valid'] and q['prompt_tokens']+q['max_new_tokens']<=512 for q in profiles):raise Conflict('Repair CPU validation failed')
    return v

def amendments(c,s):
    rows=[a for a in c.ledger.list('training_program_amendment') if a['program_id']==s['id']]
    if len(rows)>1:raise Conflict('Only one measurement repair is supported')
    for a in rows:
        if a['original_authorization']!=s['authorization'] or a['contract_sha256']!=ASSET_SHA or a['delta']!=DELTA:raise Conflict('Assessment amendment differs')
    return rows

def effective(c,s,plan):
    result=copy.deepcopy(plan);rows=amendments(c,s)
    if s.get('authorization'):
        grant=c.ledger.get('training_program_authorization',s['id'])
        if grant.get('recovery_policy')==RECOVERY_POLICY:result['limits']['automatic_execution_retries']=RECOVERY_POLICY['maximum_review_retries']
    else:
        result['limits']['automatic_execution_retries']=RECOVERY_POLICY['maximum_review_retries']
        result['proposed_recovery_policy']=RECOVERY_POLICY
        result['proposed_recovery_policy_sha256']=digest(RECOVERY_POLICY)
    if not rows:return result
    result['limits']['automatic_execution_retries']=rows[0]['prior_review_retry_count']+RECOVERY_POLICY['maximum_review_retries']
    v=contract();result['original_envelope']=dict(plan['envelope'])
    for k,n in DELTA.items():result['envelope'][k]+=n
    result['assessment_profile']={q['id']:q for q in v['token_evidence']['questions']}
    result['benchmark_version']=v['version']+'-'+ASSET_SHA[:16]
    result['assessment_contract_sha256']=ASSET_SHA
    result['assessment_settings']['answer_format']='Complete SPL only, or essential clarification; no prose/preamble. Same rule for both versions.'
    return result

def proposal(c,s):
    from . import school
    from .school_teaching_recovery import diagnose
    if s['intent']!='run' or s['phase'] not in {'Blocked','Teaching'}:return None
    diagnosis=diagnose(c,s)
    if not diagnosis or s['worker']!='granite-amd' or amendments(c,s):return None
    v=contract();plan=school.syllabus(c,s)
    if set(q['id'] for q in v['questions'])!=set(plan['baseline_question_ids']):raise Conflict('Repair changes assessment membership')
    if any(school.operation(c,oid)['state'] not in school.TERMINAL for oid in s['active']):return None
    value={'program_id':s['id'],'original_authorization':s['authorization'],'contract_sha256':ASSET_SHA,
           'diagnosis_id':diagnosis['id'],'source_training_id':s['training_id'],'source_checkpoint':s['candidate_lineage'],'original_model':plan['initial_model'],'source_baseline_id':s['baseline_id'],'source_assessment_id':s['assessment_id'],'syllabus_sha256':s['syllabus_sha256'],'module_index':s['module_index'],'remaining_before':{k:n-school.usage(c,s['id'])[k] for k,n in plan['envelope'].items()},'envelope_after':{k:n+DELTA.get(k,0) for k,n in plan['envelope'].items()},'delta':DELTA,'version':v['version'],
           'work':'One original-baseline load/12 answers, one existing module-checkpoint load/4 answers, three Codex perspectives. No additional training in the repair.',
           'conditions':'Full questions/schema, same 512-token context and per-question bounded generation on both versions; answer-only instruction CPU-validated for all12questions. Grading and curricula unchanged.',
           'return_point':'Reassess module1, then admitted remediation or module2 training through the existing coordinator.',
           'recovery_policy':RECOVERY_POLICY,'prior_review_retry_count':sum(bool(o['payload'].get('retry_of')) for o in c.ledger.list('school_operation') if o['program_id']==s['id']),'success':'Complete comparable answers and valid teaching decision; no guarantee of better SPL.',
           'maximum_provider_calls':5,'maximum_GPU_loads':2,'maximum_generated_answers':16}
    value['id']='amendment_'+digest(value)[:32]
    return value

def authorize(c,s,body,actor):
    from . import school
    existing=amendments(c,s)
    if existing:
        if body.get('amendment_id')!=existing[0]['id']:raise Conflict('Different amendment already authorized')
        return s
    p=proposal(c,s)
    if not p or body.get('amendment_id')!=p['id']:raise ValueError('Reopen the exact assessment repair review')
    if s['intent']!='run':raise ValueError('Resume the program before authorizing its measurement repair')
    c.ledger.put('training_program_amendment',p['id'],{**p,'authorized_at':time.time(),'actor':actor})
    return school.save(c,s,phase='Baseline',active=[],boundary=s['boundary']+1,
                       historical_baseline_id=s['baseline_id'],baseline_id=None,
                       measurement_repair={'id':p['id'],'training_id':s['training_id'],'candidate_lineage':s['candidate_lineage'],'boundary':s['boundary']+1},
                       history=s['history']+[s['decision']],decision=None,blocker=None,teaching_recovery_id=None,
                       next_action='Generate the matching repaired baseline, then reassess the saved checkpoint; no repeated training')
