"""Evidence components for the same frozen diagnostic questions; no new grading."""
import collections
from .school_campaign_policy import grade

def scores(c,s,operation_id):
    from . import school
    from .school_assessment import native_identity
    if not operation_id:return None
    op=school.operation(c,operation_id);plan=school.syllabus(c,s)
    pool={q['id']:q for q in school.curriculum()['assessment_pool']}
    rows=[]
    for raw in op.get('answers',[]):
        a=dict(raw)
        try:a['native']=c.ledger.get('school_native_answer',native_identity(plan,a['question_id'],a))
        except KeyError:pass
        rows.append({'question_id':a['question_id'],'subject':pool[a['question_id']]['record']['pack'],**grade(a),
                     'generated_tokens':a.get('generated_tokens'), 'latency_seconds':a.get('elapsed_seconds'),
                     'generation_state':a['state']})
    def summary(items):
        return {'denominator':len(items),'task_correct':sum(x['overall']=='correct'for x in items),
                'semantic':dict(collections.Counter(x['semantic']for x in items)),
                'output_contract':dict(collections.Counter(x['contract']for x in items)),
                'generation_states':dict(collections.Counter(x['generation_state']for x in items)),
                'generated_tokens':sum(x.get('generated_tokens')or 0 for x in items),
                'generation_seconds':sum(x.get('latency_seconds')or 0 for x in items)}
    return {'operation_id':operation_id,'summary':summary(rows),
            'by_subject':{subject:summary([x for x in rows if x['subject']==subject])for subject in dict.fromkeys(x['subject']for x in rows)},
            'questions':rows,'scope':'Strict task completion, output contract and native semantics are separate. UNKNOWN is never PASS. Unlike question sets cannot be aggregated as model improvement.'}

def unattended_evidence(c,s,ops):
    from . import school
    verified=[]
    restored=[]
    for op in ops:
        if op['kind']=='train':
            restored += [{'operation_id':op['id'],**e}for e in op.get('events',[])if e.get('event')=='checkpoint_restored']
    for h in s['history']:
        train=next((x for x in ops if x['id']==h['training_id']),None)
        assess=next((x for x in ops if x['id']==h['assessment_id']),None)
        later=[x for x in ops if x['kind']=='train'and x['id']!=h['training_id']and (x.get('started_at')or 0)>h['at']and (x.get('updates')or 0)>0]
        if train and assess and later and train.get('updates',0)>0 and (train.get('publication')or{}).get('verified')and assess['state']=='completed'and len(assess.get('answers',[]))==h['planned']and (assess.get('publication')or{}).get('verified'):
            d=c.ledger.get('school_decision',h['id'])
            if d['assessment_id']==assess['id'] and 'candidate_accepted'in d:
                verified.append({'training_id':train['id'],'checkpoint':train.get('checkpoint'),'assessment_id':assess['id'],
                                 'decision_id':h['id'],'candidate_accepted':d['candidate_accepted'],'automatic_next_training_id':later[0]['id']})
    return {'ready':bool(verified and restored),'automatic_transitions':verified,'fresh_process_restore_events':restored,
            'persistence':'Existing registered Windows worker and controller service; detached native supervisor. Login must remain active; reboot recovery unverified.'}
