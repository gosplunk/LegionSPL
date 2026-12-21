"""One evidence-derived program orientation for pages and the activity rail."""
import time
from . import school
from .school_review_recovery import proposal


def operation_stage(op, count=None):
    if not op:return {'state':'not_started','label':'Not started','count':None,'at':None,'job_id':None}
    state=op['state']
    display='completed' if state=='completed' else 'blocked' if state in {'failed','blocked','cancelled','stopped','canceled'} else 'unknown' if state=='unknown' else 'queued' if state in {'queued','prepared','queue_paused'} else 'paused' if state=='paused' else 'active' if op.get('process_alive') is True and time.time()-(op.get('observed_at') or 0)<=35 else 'waiting'
    return {'state':display,'label':{'completed':'Completed','blocked':'Needs attention','unknown':'Status unknown','queued':'Queued','paused':'Paused','active':'Running','waiting':'Awaiting process observation','not_started':'Not started'}[display],
            'count':count,'at':op.get('finished_at') or op.get('started_at'),'job_id':op['id']}


def project(c, s, plan, ops):
    current=s['module_index']; byid={x['id']:x for x in ops}; boundaries={}
    for op in ops:
        if op['kind']=='train':boundaries[op['key'].split('-train')[0]]=op['payload']['module']['id']
    if s.get('measurement_repair'):boundaries['boundary-'+str(s['measurement_repair']['boundary'])]=plan['modules'][current]['id']
    decisions=list(s.get('history',[]))
    if s.get('decision') and not any(x['id']==s['decision']['id'] for x in decisions):decisions.append(s['decision'])
    modules=[]
    for i,m in enumerate(plan['modules']):
        associated=[o for o in ops if any(o['key'].startswith(b+'-') and mid==m['id'] for b,mid in boundaries.items())]
        trains=[o for o in associated if o['kind']=='train']; train=trains[-1] if trains else None
        assessments=[o for o in associated if o['kind']=='assess']
        if i==current and s.get('measurement_repair'):assessments=[o for o in assessments if o['key'].startswith('boundary-'+str(s['boundary'])+'-')]
        assess=assessments[-1] if assessments else None
        boundary='boundary-'+str(s['boundary']) if i==current and s.get('measurement_repair') else assess['key'].removesuffix('-assess') if assess else train['key'].removesuffix('-train') if train else None
        latest=[o for o in associated if boundary and o['key'].startswith(boundary+'-')]
        reviewers=[]
        for role in school.ROLES:
            matches=[o for o in latest if o['kind']=='review' and o['payload']['role']==role]
            # Retry ancestry, not list/storage order, chooses the effective perspective.
            replaced={o['payload']['retry_of'] for o in matches if o['payload'].get('retry_of')}
            r=next((o for o in matches if o['id'] not in replaced),None)
            if r:reviewers.append(r)
        accepted=sum(o['state']=='completed' for o in reviewers)
        d=next((x for x in reversed(decisions) if x['module_index']==i and (i!=current or not s.get('measurement_repair') or assess and x['assessment_id']==assess['id'])),None)
        training=operation_stage(train, f"{train.get('updates','—')}/{m['updates']} updates" if train else None)
        publication=(train or {}).get('publication') or {}
        if not isinstance(publication,dict):publication={}
        saved=bool(train and train['state']=='completed' and publication.get('verified') and train.get('checkpoint'))
        saving={'state':'completed' if saved else 'waiting' if train and train['state']=='completed' else 'not_started',
                'label':'Checkpoint verified' if saved else 'Publication pending' if train and train['state']=='completed' else 'After training',
                'at':publication.get('verified_at') or (train or {}).get('finished_at'),'job_id':(train or {}).get('id')}
        assessment=operation_stage(assess, f"{len(assess.get('answers',[])) if assess['state']=='completed' else assess.get('responses','—')}/{len(m['assessment_ids'])} saved" if assess else None)
        review_state='completed' if accepted==3 else 'blocked' if any(o['state'] in {'failed','blocked'} for o in reviewers) else 'unknown' if any(o['state']=='unknown' for o in reviewers) else 'active' if any(operation_stage(o)['state']=='active' for o in reviewers) else 'queued' if reviewers else 'not_started'
        review={'state':review_state,'label':f'{accepted}/3 finished' if reviewers else 'Awaiting assessment','count':f'{accepted}/3 finished','at':max((o.get('reconciled_at') or o.get('finished_at') or o.get('started_at') or 0 for o in reviewers),default=None),'job_id':reviewers[0]['id'] if reviewers else None}
        if i==current and s['phase']=='Review recovery':review.update(state='waiting',label='Reconciling retained reviews')
        teaching={'state':('blocked' if d.get('veto') or d.get('action')=='stop' else 'completed') if d else 'active' if i==current and s['phase']=='Teaching' and any(o['kind']=='plan' and operation_stage(o)['state']=='active' for o in latest) else 'waiting' if accepted==3 else 'not_started',
                  'label':({'advance':'Advance','remediate':'Remediate','stop':'Stop with reason'}.get(d['action']) if d else 'Adjudication pending' if accepted==3 else 'After peer review'), 'at':d.get('at') if d else None}
        completed=bool(d and accepted==3 and not d.get('veto') and d.get('action')=='advance')
        module_state='Completed' if completed else 'Blocked' if i==current and s['phase'] in {'Blocked','Failed'} else 'Remediation' if i==current and s.get('remediation') else 'Current' if i==current and s['authorization'] else 'Not started'
        modules.append({'index':i,'id':m['id'],'name':m['name'],'state':module_state,'workflow_completed':completed,
                        'training':training,'saving':saving,'assessment':assessment,'review':review,'teaching':teaching,
                        'outcome':d.get('conclusion') if d else None,'decision':d,'sessions':[o['id'] for o in associated],
                        'mastery':'Not established','remedial_batches':sum(bool(o['payload']['module'].get('name','').endswith('remedial practice')) for o in trains)})
    m=modules[current]; active=[byid[x] for x in s['active'] if x in byid]; live=next((o for o in active if o['state'] not in school.TERMINAL),None)
    baseline=byid.get(s.get('baseline_id')) or next((x for x in active if x['kind']=='baseline'),None)
    if not baseline and not (s['phase']=='Baseline' and s.get('measurement_repair')):baseline=next((x for x in reversed(ops) if x['kind']=='baseline'),None)
    baseline_stage=operation_stage(baseline,f"{len(baseline.get('answers',[])) if baseline['state']=='completed' else baseline.get('responses','—')}/{len(plan['baseline_question_ids'])} saved" if baseline else None)
    recovery_plans=[p for o in active if o['kind']=='review' for p in [proposal(c,s,o)] if p]
    accepted=sum(o['state']=='completed' for o in active if o['kind']=='review')
    headline={'Prepared':'Ready to start','Paused':'Paused by you','Stopped':'Program stopped','Completed':'Program finished','Blocked':'Blocked · action needed','Failed':'Program failed','Review recovery':'Reconciling retained reviews','Teaching':'Selecting the teaching step','Native check':'Checking saved answers'}.get(s['phase'])
    if s['intent']=='pause' and s['phase']!='Paused':headline='Pausing at a safe boundary'
    elif s['intent']=='stop' and s['phase'] not in {'Stopped','Prepared'}:headline='Stopping owned work'
    elif any(o['state']=='unknown' for o in active):headline='Status unknown · observations unavailable'
    elif s.get('waiting') and s['phase'] not in {'Prepared','Paused','Stopped','Completed','Blocked','Failed'}:headline='Program accepted · Waiting for GPU readiness' if s.get('authorization') and not ops else 'Waiting for GPU availability'
    elif s['phase']=='Baseline':headline=('Loading baseline model' if live and live['state']=='loading' else 'Baseline · '+baseline_stage.get('count','Awaiting answers')) if baseline else 'Preparing original baseline'
    elif s['phase']=='Training':
        headline='Verifying checkpoint' if m['training']['state']=='completed' else 'Loading model' if live and live['state']=='loading' else f"Training module {current+1} · Update {live.get('updates','—')}/{live.get('total_updates',plan['modules'][current]['updates'])}" if live and live.get('updates') is not None else f'Preparing module {current+1} training'
    elif s['phase']=='Assessing':headline=f"Assessing · Answer {live['current_response']}/{live.get('total_responses',4)}" if live and live.get('current_response') else 'Assessment saved · preparing peer review' if m['assessment']['state']=='completed' else 'Preparing module assessment'
    elif s['phase']=='Reviewing':headline=f'Codex review · {accepted}/3 finished'
    elif s['phase']=='Teaching' and live and live['kind']=='plan':headline='Planning remediation'
    elif s['phase']=='Blocked' and (s.get('review_recovery') or {}).get('failure_class')=='approval_required':headline='Codex approval required'
    elif s['phase']=='Blocked' and recovery_plans:headline='Reviewer retry needs approval'
    events=[]
    with c.ledger._connect() as db:
        rows=db.execute("SELECT body FROM events WHERE run_id=? AND event IN ('PROGRAM_READINESS','PROGRAM_DELIVERY_RECONCILED') ORDER BY seq DESC LIMIT 8",(s['id'],)).fetchall()
    for row in rows:
        import json
        check=json.loads(row[0])
        if check.get('original_job_id'):
            events.append({'at':check['at'],'text':'Delivery repaired · same reserved baseline queued','job_id':check['id'],'kind':'delivery'})
            continue
        events.append({'at':check['at'],'text':('Remote desktop recognized · GPU readiness passed' if check.get('remote_desktop_recognized') else 'GPU readiness passed') if check.get('ready') else 'Readiness wait · '+str(check.get('reason') or 'Current worker observation required'),'job_id':None,'kind':'readiness'})
    if s.get('teaching_recovery_id'):
        diagnosis=c.ledger.get('school_teaching_diagnosis',s['teaching_recovery_id'])
        events.append({'at':diagnosis['at'],'text':'Assessment defect diagnosed · bounded repair requires authorization','job_id':s.get('assessment_id'),'kind':'teaching'})
    labels={'training_completed':'Training completed','checkpoint_saved':'Checkpoint saved','response_saved':'Answer saved','review_started':'Reviewer started','review_failed':'Review rejected','review_validated':'Review finished'}
    for o in ops:
        for e in o.get('events',[]):
            name=e.get('event','')
            if e.get('at') and name in labels:events.append({'at':e['at'],'text':labels[name]+(' · '+o['payload']['role'] if o['kind']=='review' else ''),'job_id':o['id'],'kind':o['kind']})
        if o.get('finished_at') and o['kind'] in {'train','baseline','assess'}:events.append({'at':o['finished_at'],'text':{'train':'Module training','baseline':'Original baseline','assess':'Module assessment'}[o['kind']]+' · '+o['state'],'job_id':o['id'],'kind':o['kind']})
        pub=o.get('publication') or {}
        if not isinstance(pub,dict):pub={}
        if pub.get('verified') and pub.get('verified_at'):events.append({'at':pub['verified_at'],'text':'Archive verified on NAS','job_id':o['id'],'kind':'publication'})
        if o.get('reconciled_at'):events.append({'at':o['reconciled_at'],'text':'Retained reviewer '+o['payload']['role']+' reconciled locally','job_id':o['id'],'kind':'review'})
    for d in decisions:events.append({'at':d['at'],'text':'Teaching decision · '+d['action'],'job_id':d.get('assessment_id'),'kind':'teaching'})
    events.sort(key=lambda x:x['at'],reverse=True)
    meaningful=max([e['at'] for e in events if e['kind'] not in {'readiness','delivery'}]+[o.get('last_progress_at') or 0 for o in ops],default=0) or None
    failed=next((o for o in active if o['state'] in {'failed','blocked'}),None)
    dependency=None
    if failed:
        diagnostic=failed.get('review_diagnostic') or {}
        dependency={'since':failed.get('finished_at'),'component':'Legion reviewer controller' if failed['kind']=='review' else 'Owned worker operation',
                    'reason':diagnostic.get('reason') or failed.get('error'),'last_attempt_at':failed.get('finished_at'),
                    'retry_at':(s.get('review_recovery') or {}).get('retry_at'),
                    'recovery_state':(s.get('review_recovery') or {}).get('state','Reconciling retained evidence')}
    elif m['saving']['state']=='waiting':
        dependency={'since':m['saving']['at'],'component':'Checkpoint publisher → NAS verification',
                    'reason':'The saved checkpoint must be verified before assessment.','last_attempt_at':None,
                    'retry_at':None,'recovery_state':'Existing bounded publisher checks continue'}
    return {'headline':headline or s['phase'],'module_number':current+1,'module_name':m['name'],'modules':modules,
            'module_count':len(modules),'modules_completed':sum(x['workflow_completed'] for x in modules),
            'updates_completed':sum(o.get('updates') or 0 for o in ops if o['kind']=='train'),'updates_planned':plan['planned']['updates'],
            'exposures_completed':sum(o.get('examples') or 0 for o in ops if o['kind']=='train'),
            'baseline':baseline_stage,'current_track':[{**m[k],'key':k,'title':label} for k,label in [('training','Train'),('saving','Save & verify'),('assessment','Assess'),('review','Peer review'),('teaching','Teach & advance')]],
            'accepted_reviews':m['review']['count'],'last_progress_at':meaningful,'timeline':events[:30],
            'dependency':dependency,
            'recovery_plans':recovery_plans,'next_action':s['next_action'],
            'your_action':'Start this prepared program' if s['phase']=='Prepared' else 'Resume when ready' if s['phase']=='Paused' else 'Authorize one reviewer retry' if recovery_plans and s['phase']=='Blocked' else 'Inspect the saved approval request' if (s.get('review_recovery') or {}).get('failure_class')=='approval_required' else 'Review the recorded blocker' if s['phase'] in {'Blocked','Failed'} else 'None'}
