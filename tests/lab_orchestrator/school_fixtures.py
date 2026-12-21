"""Deterministic isolated executors. These never import a native loader or provider."""
import hashlib
import json
from pathlib import Path
import time
from services.lab_orchestrator import school
from spl_qlora_model_lab.store import digest
from private_workers.school_v1.review_protocol import sha, validate

ROOT = Path('/app') if Path('/school-fixture/ISOLATED_TEST_ONLY').exists() else Path(__file__).resolve().parents[2]


def prepare(c):
    return [school.prepare(c, w, json.loads((ROOT / ('private_workers/school_v1/token-' + ('granite' if w == 'granite-amd' else 'jupiter') + '.json')).read_text()), 'fixture-operator') for w in ('granite-amd','jupiter')]


class Executors:
    def __init__(self, c, seconds=0, scenario='remediate'):
        self.c=c; self.seconds=seconds; self.scenario=scenario; self.waiting=set(); self.disconnected=set(); self.calls=[]

    def ready(self,c,s):
        return {'ready':s['worker'] not in self.waiting,'reason':'ISOLATED fixture GPU is occupied' if s['worker'] in self.waiting else None,'observed_at':time.time()}

    def execute(self,c,task,spec):
        oid=spec['arguments']['operation_id'];op=c.ledger.get('school_operation',oid)
        if spec['operation']=='school_control':
            c.ledger.put('school_fixture_control', task['run_id'], {'id':task['run_id'],'operation_id':oid,'action':spec['arguments']['action']})
            return {'outcome':'completed','fixture':True}
        if spec['operation']=='school_resume':
            old=school.operation(c,oid);at=time.time()
            school.record(c,oid,{**old,'state':'training','observed_at':at,'sequence':time.time_ns(),'process_alive':True,'resumed_at':at})
            return {'outcome':'completed','fixture':True}
        school.assert_dispatch(c,oid,task['run_id']);c.reserve(task)
        try:
            c.ledger.get('school_fixture_acceptance',oid)
            raise AssertionError('Duplicate executor acceptance')
        except KeyError:
            c.ledger.put('school_fixture_acceptance',oid,{'id':oid,'kind':op['kind'],'accepted_at':time.time()})
        self.calls.append(oid);at=time.time()
        school.record(c,oid,{'state':{'train':'training','assess':'generating','baseline':'generating','review':'reviewing','plan':'planning','native':'checking'}[op['kind']], 'started_at':at,'observed_at':at,'process_observed_at':at,'process_alive':True,'sequence':time.time_ns(),'activity':'ISOLATED FIXTURE · '+op['kind'],'attempt':1})
        return {'outcome':'completed','fixture':True,'dispatch_only':True}

    def observe(self):
        c=self.c
        for raw in c.ledger.list('school_operation'):
            op=school.operation(c,raw['id'])
            if op['state'] in school.TERMINAL|{'paused','queued','queue_paused'} or op['id'] in self.disconnected:
                continue
            try:accepted=c.ledger.get('school_fixture_acceptance',op['id'])
            except KeyError:continue
            now=time.time();elapsed=now-op.get('resumed_at',accepted['accepted_at']);s=school.get(c,op['program_id']);plan=school.syllabus(c,s)
            requested=[r for r in c.ledger.list('school_fixture_control') if r['operation_id']==op['id']]
            control=requested[-1]['action'] if requested and not op.get('resumed_at') else None
            if control=='stop':
                school.record(c,op['id'],{**op,'state':'stopped','finished_at':now,'process_alive':False,'sequence':time.time_ns()});continue
            fraction=min(1,elapsed/max(.001,self.seconds));kind=op['kind'];count=int(fraction*(3 if kind=='train' else 12 if kind=='baseline' else 4))
            metrics=[{'step':i,'training_loss':2.1-i*.2,'at':accepted['accepted_at']+i*max(.001,self.seconds)/3,'elapsed_seconds':i*max(.001,self.seconds)/3,'attempt':op.get('attempt',1)} for i in range(1,min(3,count)+1)] if kind=='train' else []
            resources=[{'at':accepted['accepted_at']+i*max(.001,self.seconds)/3,'attempt':1,'gpu':{'scope':'worker-wide','memory_used_bytes':(4+i*.1)*2**30,'utilization_pct':20+i*10}} for i in range(1,min(3,count)+1)]
            checkpoint={'kind':'adapter','operation_id':op['id'],'checkpoint':'checkpoint-%06d'%max(1,min(3,count)),'manifest_sha256':digest({'fixture':op['id'],'count':count})}
            value={**op,'observed_at':now,'process_observed_at':now,'sequence':time.time_ns(),'elapsed_seconds':elapsed,'metrics':metrics,'resources':resources,'logs':[{'source':'ISOLATED test executor','text':'Fixture '+kind+'\nNo model, GPU or Codex provider was invoked.\n'+('Session completed.' if fraction==1 else 'Deterministic operation advancing.'),'event_at':now,'received_at':now,'historical':fraction==1}], 'events':[{'at':now,'event':'fixture_progress','sequence':count}], 'last_progress_at':now,'process_alive':True}
            if kind=='train':value.update(updates=min(3,count),examples=min(12,count*4),total_updates=3,total_examples=12,checkpoint=checkpoint,publication={'verified':True,'path':'fixture://not-nas/'+op['id']})
            elif kind in {'baseline','assess'}:value.update(responses=count,total_responses=len(op['payload']['question_ids']),current_response=min(count+1,len(op['payload']['question_ids'])))
            if control=='pause' and kind=='train':
                value.update(state='paused',process_alive=False,finished_at=now);school.record(c,op['id'],value);continue
            if fraction<1:
                school.record(c,op['id'],value);continue
            if kind in {'baseline','assess'}:
                value['answers']=[]
                for i,qid in enumerate(op['payload']['question_ids']):
                    correct=kind=='assess' and not(self.scenario=='remediate' and s['boundary']==0 and i>=2) and self.scenario!='plateau'
                    text='FIXTURE '+('correct' if correct else 'incorrect')+' response for '+qid
                    value['answers'].append({'question_id':qid,'answer':text,'raw_output':text,'answer_sha256':hashlib.sha256(text.encode()).hexdigest(),'state':'completed','at':now})
            if (self.scenario=='assessment_repair' and s['boundary']==0 or self.scenario=='assessment_repair_exhausted') and kind in {'baseline','assess'}:
                for a in value['answers']:a.update(state='output_limit',generated_tokens=200,max_new_tokens=200,timed_out=False)
            if kind=='review':
                payload=op['payload']['input'];role=payload['role'];items=payload['items']
                value['result']={'role':role,'input_sha256':sha(payload),'validity':'valid_with_limits','material_objection':False,'confidence':'medium','uncertainty':'Fixture only; not native quality evidence','finding':'Isolated deterministic review of saved fixture responses.','recommendation':'Practise admitted lessons' if self.scenario=='remediate' and s['boundary']==0 else 'Advance to the next scheduled module', 'next_action':'remediate' if self.scenario=='remediate' and s['boundary']==0 else 'advance','assessments':[{'response_id':x['response_id'],'verdict':'correct' if 'FIXTURE correct' in x['response'] else 'incorrect','explanation':'Fixture correctness label','evidence':[x['response']],'uncertainty':'Fixture only','findings':{k:'Fixture finding' for k in ['syntax','schema','filtering','aggregation','ordering','output_contract']}} for x in items] if role=='A' else [],'limitations':['ISOLATED SOFTWARE TEST'],'evidence':[payload['scope']]}
                if payload['version']=='legion-school-review-v2':
                    for a in value['result']['assessments']:
                        entry=next(x for x in payload['evidence_manifest'] if x['scope'].get('response_id')==a['response_id'] and x['scope']['field']=='response')
                        task=next(x for x in payload['evidence_manifest'] if x['scope'].get('response_id')==a['response_id'] and x['scope']['field']=='question')
                        a['evidence']=[{'evidence_id':entry['id'],'quote':entry['content']},{'evidence_id':task['id'],'quote':task['content']}]
                    entry=next(x for x in payload['evidence_manifest'] if x['scope']=={'field':'settings'})
                    value['result'].update(evidence=[{'evidence_id':entry['id'],'quote':entry['content']}],missing_evidence=[])
                if (self.scenario=='assessment_repair' and s['boundary']==0 or self.scenario=='assessment_repair_exhausted'):
                    value['result'].update(validity='uncertain',material_objection=True,next_action='stop')
                    for a in value['result']['assessments']:a['verdict']='incomplete'
                validate(payload,value['result'])
                if self.scenario=='review_recovery' and not op['payload'].get('retry_of') and s['boundary']==0:
                    from private_workers.school_v1 import review_outcome
                    from services.lab_orchestrator import school_review_recovery
                    events=[{'type':'turn.failed','error':{'message':'Selected model is at capacity'}}] if role=='A' else [{'type':'turn.completed'}]
                    diagnostic=review_outcome.inspect(payload,None if role=='A' else value['result'],events,{'exit_code':1 if role=='A' else 0,'finished_at':now,'invocations':1},input_sha256=sha(payload))
                    failed={**value,'state':'failed','finished_at':now,'process_alive':False,'result':None,'error':'ISOLATED retained failure: '+('provider capacity' if role=='A' else 'legacy citation parser')}
                    school.record(c,op['id'],failed)
                    observed={'retained_review':diagnostic}
                    if role!='A':observed['reconciliation']={**diagnostic,'run_id':op['id'],'reconciled_at':now,'scope':'ISOLATED local recovery fixture'}
                    school_review_recovery.retain(c,op,observed)
                    continue
            if kind=='plan':value['result']={'record_ids':plan['modules'][s['module_index']]['record_ids'],'reason':'Fixture assessment identifies a bounded need for repeated admitted practice.','hypothesis':'Repeating the admitted module improves its diagnostic answers in this deterministic software test.'}
            value.update(state='completed',finished_at=now,process_alive=False)
            school.record(c,op['id'],value)
