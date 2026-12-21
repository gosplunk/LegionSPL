"""Native evidence and deterministic teaching for Joe's existing Jupiter program."""
import collections,copy,time
from spl_qlora_model_lab.store import digest
PROGRAM='lab_95e16491cfffb8e82ff8ab09381a7002'
VERSION='jupiter-native-task-completion-v2'
POLICY={'version':VERSION,'semantic_authority':'existing restricted native typed-result comparator',
        'unsupported_semantics':'UNKNOWN','positive_task_score':'completed raw output and native semantic PASS',
        'known_surface_failure':'token limit, empty output, or explicit prose/Markdown presentation on the frozen query-writing tasks',
        'no_output_cleanup':True,'required_candidate_contracts':'all planned query outputs must pass','model_reviewers':0,'model_teachers':0,
        'best_on_tie':'retain prior supported best','production_promotion':False}
POLICY_SHA256=digest(POLICY)

def grade(a):
    native=a.get('native')or {};state=a.get('state');text=a.get('answer','')
    # This classifier NEVER rewrites or executes an extracted answer.
    prose=text.startswith(('#','```','{','I ','I\'','The ','Please ','Since ','Clarification','Before '))or '\n```'in text
    if state=='output_limit' or (state=='completed' and (not text or prose)):
        return {'overall':'incorrect','semantic':'UNKNOWN','contract':'FAIL','basis':'Recorded first-output completion/presentation failure; no semantic verdict inferred'}
    if state!='completed':
        return {'overall':'needs_review','semantic':'UNKNOWN','contract':'UNKNOWN','basis':'Execution/cancellation/unattempted output is not a model correctness failure'}
    if native.get('status')in {'correct','incorrect'}:
        return {'overall':native['status'],'semantic':'PASS'if native['status']=='correct'else 'FAIL','contract':'PASS','basis':'Unchanged raw answer passed the existing execution admission and independent typed-result comparison'}
    return {'overall':'needs_review','semantic':'UNKNOWN','contract':'UNKNOWN','basis':'Completed output has no supported native judgment; never infer PASS'}

def apply(s,decision,rows):
    if s['id']!=PROGRAM or s.get('campaign_selection_policy_sha256')!=POLICY_SHA256:return decision
    d=copy.deepcopy(decision);counts=dict.fromkeys(('improved','regressed','stayed_correct','stayed_incorrect','incomplete','uncertain'),0);scored=[]
    for row in rows:
        before,after=grade(row['before']),grade(row['after']);x,y=before['overall'],after['overall']
        change=('uncertain'if 'needs_review'in (x,y)else 'improved'if (x,y)==('incorrect','correct')else 'regressed'if (x,y)==('correct','incorrect')else 'stayed_correct'if x==y=='correct'else 'stayed_incorrect')
        counts[change]+=1
        scored.append({'question_id':row['question_id'],'subject':row['subject'],'before':x,'after':y,'change':change,
                       'semantic_before':before['semantic'],'semantic_after':after['semantic'],
                       'contract_before':before['contract'],'contract_after':after['contract'],
                       'before_basis':before['basis'],'after_basis':after['basis'],
                       'native_before':row['before'].get('native'),'native_after':row['after'].get('native')})
    comparable=len(rows)-counts['uncertain'];valid=comparable==len(rows)==d['planned']and len(rows)>0 and not d.get('veto',False)
    contract_ok=all(q['contract_after']=='PASS'for q in scored)
    improved=valid and contract_ok and counts['improved']>0 and counts['regressed']==0
    d.update(counts=counts,questions=scored,comparable=comparable,before_correct=sum(q['before']=='correct'for q in scored),after_correct=sum(q['after']=='correct'for q in scored),
             veto=not valid,candidate_accepted=improved,required_contracts_met=contract_ok,policy_sha256=POLICY_SHA256,native_evidence_only=True,review_ids=[],
             checkpoint_retained=s['candidate_lineage']if improved else s['lineage'],
             conclusion='Strict task completion improved on these diagnostic questions'if improved else 'Partial task-completion gain; required output contracts not met'if valid and counts['improved']and not contract_ok else 'No measurable improvement'if valid else 'Insufficient native diagnostic evidence',
             scope='Repeated diagnostic tasks only. Task completion, output contract and semantic evidence remain separate; semantic UNKNOWN never becomes PASS. No model reviewers, blind generalization or writer promotion.')
    d.update(action='stop'if not valid else 'remediate'if counts['regressed']or not d['after_correct']or not contract_ok else 'advance',
             classification='uncertainty'if not valid else 'skill_gap',
             recovery_action='remediate'if valid and (counts['regressed']or not d['after_correct']or not contract_ok)else None,
             headline='Diagnose unsupported evidence; prior best retained'if not valid else 'Use admitted remediation'if counts['regressed']or not d['after_correct']or not contract_ok else 'Advance with recorded native evidence')
    return d

def native_decision(c,s):
    from .school_assessment import comparison_rows
    from . import school
    rows=comparison_rows(c,s)
    d={'id':s['id']+':'+str(s['boundary']),'at':time.time(),'module_index':s['module_index'],
       'benchmark_version':school.syllabus(c,s)['benchmark_version'],'training_id':s['training_id'],
       'assessment_id':s['assessment_id'],'review_ids':[],'planned':len(rows),'veto':False,
       'recommendation':'Select only validated training records according to native weaknesses and exposure history.'}
    return apply(s,d,rows)

def teaching(c,s,active):
    if s.get('campaign_course_sha256'):
        from .school_campaign_course import teaching as course_teaching
        return course_teaching(c,s,active)
    from . import school,school_policy
    plan=school.syllabus(c,s);d=s['decision'];module=plan['modules'][s['module_index']]
    if d['veto']:
        return school.save(c,s,phase='Blocked',active=[],blocker='Native semantic evidence remains UNKNOWN for one or more required comparisons.',next_action='Diagnose the exact unsupported output/evaluation condition; preserve best and complete latest checkpoint')
    same=[h for h in s['history']if h['module_index']==s['module_index']]
    nonimproving=sum(not h.get('candidate_accepted',bool(h['counts']['improved']))for h in same[-1:])+int(not d.get('candidate_accepted'))
    used=school.usage(c,s['id'])
    if d['action']=='remediate' and nonimproving<2 and used['remediations']<plan['envelope']['remediations']:
        meta=school.curriculum()['training_metadata'];exposure=collections.Counter()
        for raw in c.ledger.list('school_operation'):
            if raw['program_id']==s['id']and raw['kind']=='train':
                op=school.operation(c,raw['id'])
                exposure.update(raw['payload']['module']['record_ids'][:int(op.get('examples')or 0)])
        weak={q['subject']for q in d['questions']if q['after']!='correct'}
        allowed=[i for i,m in meta.items()if m['split']=='train'and m['pack']in module['subjects']]
        weak_ids=sorted((i for i in allowed if meta[i]['pack']in weak),key=lambda i:(exposure[i],i))[:8]
        replay=sorted((i for i in allowed if i not in weak_ids and exposure[i]),key=lambda i:(exposure[i],i))[:4]
        ids=(weak_ids+replay)
        ids+=sorted((i for i in allowed if i not in ids),key=lambda i:(exposure[i],i))[:12-len(ids)]
        proposal={'record_ids':ids,'reason':'Independent native and first-output results identify the weak subjects. Exposure counts select related low-exposure lessons and deliberate replay.',
                  'hypothesis':'A different admitted lesson mix can improve schema grounding and strict query output without diagnostic-answer training.'}
        overlay=school_policy.validate_selection(plan,module,proposal);c.ledger.put('school_teaching_overlay',overlay['version'],overlay)
        return school.save(c,s,phase='Training',active=[],boundary=s['boundary']+1,remediation=overlay,
                           history=s['history']+[{**d,'overlay':overlay,'executed':False}],lineage=d['checkpoint_retained'],
                           next_action='Train the validated native-evidence remediation automatically; no model teacher invoked')
    next_index=s['module_index']+1;complete=next_index>=len(plan['modules'])
    return school.save(c,s,phase='Completed'if complete else 'Training',active=[],history=s['history']+[d],
                       module_index=min(next_index,len(plan['modules'])-1),boundary=s['boundary']+1,remediation=None,
                       lineage=d['checkpoint_retained'],best_lineage=d['checkpoint_retained']if d.get('candidate_accepted')else s['best_lineage'],
                       plateau=0,next_action='Scheduled admitted hypotheses exhausted; retain evidence and best'if complete else 'Change objective and train the next prerequisite-ordered admitted module automatically',blocker=None)
