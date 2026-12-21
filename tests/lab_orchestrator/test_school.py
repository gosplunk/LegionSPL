"""Program-level authority, real ledger progression and isolated executor contracts."""
import copy
import json
from pathlib import Path
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school, school_policy, school_native, worker
from services.lab_orchestrator.controller import Controller
from spl_qlora_model_lab.store import Conflict, digest
from school_fixtures import Executors,prepare,ROOT

@pytest.fixture
def system(tmp_path):
    c=Controller(tmp_path/'isolated-school.db',ROOT/'config/lab-registry.v1.json');s=prepare(c);e=Executors(c)
    with patch.object(school_native,'readiness',e.ready):yield c,s,e

def start(c,s):return school.control(c,{'program_id':s['id'],'action':'start','syllabus_sha256':s['syllabus_sha256'],'recovery_policy_sha256':school.syllabus(c,s)['proposed_recovery_policy_sha256']},'fixture-operator')
def cycle(c,e):
    school.tick(c)
    for _ in range(6):
        if worker.run_once(c,execute=e.execute) is None:break
    e.observe()

def until(c,e,predicate,maximum=120):
    for _ in range(maximum):
        cycle(c,e)
        if predicate():return
    raise AssertionError('No required transition: '+str([school.get(c,x['id'])['phase'] for x in c.ledger.list('training_program')]))

def test_prepared_is_not_authorized_and_frozen_syllabus(system):
    c,states,e=system
    assert not c.ledger.list('training_program_authorization') and not c.ledger.list('lab_operation')
    for s in states:
        p=school.syllabus(c,s);assert len(p['modules'])==6 and p['planned']['updates']==18 and p['envelope']['updates']==24
        train=[r for m in p['modules'] for r in m['record_ids']]
        assert len(set(train))==72 and not set(train)&set(p['baseline_question_ids'])
        assert all(x['valid'] and x['max_new_tokens']>=192 for x in p['assessment_profile'].values())
        assert school.usage(c,s['id'])==dict.fromkeys(school.COUNTERS,0)
    school.tick(c);assert not c.ledger.list('lab_operation')

def test_web_grant_duplicate_and_restart_preserve_budget(system):
    c,states,e=system;s=states[0];a=start(c,s);b=start(c,s);assert a['authorization']==b['authorization']
    cycle(c,e);used=school.usage(c,s['id']);other=Controller(c.ledger.path,c.registry_path)
    assert school.get(other,s['id'])['authorization']==a['authorization'] and school.usage(other,s['id'])==used
    assert len(c.ledger.list('training_program_authorization'))==1
    with pytest.raises(ValueError):school.control(c,{'program_id':s['id'],'action':'start','syllabus_sha256':'wrong'},'fixture-operator')

def test_autonomous_remediation_then_next_real_training_stage(system):
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['module_index']>=1)
    state=school.get(c,s['id']);ops=c.ledger.list('school_operation');trains=[x for x in ops if x['kind']=='train'];reviews=[x for x in ops if x['kind']=='review']
    assert len(trains)>=2 and len(reviews)==6 and len(c.ledger.list('school_teaching_overlay'))==1
    assert trains[1]['payload']['lineage']['kind']=='adapter' and state['lineage']['kind']=='adapter'
    assert len(e.calls)==len(set(e.calls)) and school.usage(c,s['id'])['remediations']==1
    with c.ledger._connect() as db:assert db.execute("SELECT count(*) FROM events WHERE event='PROGRAM_CONTROL'").fetchone()[0]==1

def test_one_worker_waits_other_progresses(system):
    c,states,e=system;e.waiting.add('jupiter')
    for s in states:start(c,s)
    until(c,e,lambda:school.get(c,states[0]['id'])['module_index']>=1)
    assert school.get(c,states[1]['id'])['waiting'] and not any(x['worker']=='jupiter' for x in c.ledger.list('school_operation'))

def test_pause_queued_resume_same_job_and_no_duplicate(system):
    c,states,e=system;s=states[0];start(c,s);school.tick(c);oid=school.get(c,s['id'])['active'][0]
    school.control(c,{'program_id':s['id'],'action':'pause'},'fixture-operator');school.tick(c)
    assert school.get(c,s['id'])['phase']=='Paused' and worker.run_once(c,execute=e.execute) is None
    school.control(c,{'program_id':s['id'],'action':'resume'},'fixture-operator');cycle(c,e)
    assert len(e.calls)==1 and e.calls[0]==oid

def test_pause_after_accepted_review_keeps_completed_siblings(system):
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing')
    school.tick(c);worker.run_once(c,execute=e.execute)
    school.control(c,{'program_id':s['id'],'action':'pause'},'fixture-operator');school.tick(c);e.observe();school.tick(c)
    assert school.get(c,s['id'])['phase']=='Paused'
    before=list(e.calls);school.control(c,{'program_id':s['id'],'action':'resume'},'fixture-operator')
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Teaching')
    assert len(set(e.calls))==len(e.calls) and all(e.calls.count(x)==1 for x in before)

def test_stop_cancels_all_queued_roles(system):
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing');school.tick(c)
    school.control(c,{'program_id':s['id'],'action':'stop'},'fixture-operator');school.tick(c)
    assert school.get(c,s['id'])['phase']=='Stopped'
    for _ in range(3):cycle(c,e)
    assert not any(c.inspect(x['job_id'])['state']=='queued' for x in c.ledger.list('school_operation'))

def test_terminal_and_out_of_order_observations(system):
    c,states,e=system;s=states[0];start(c,s);school.tick(c);oid=school.get(c,s['id'])['active'][0]
    school.record(c,oid,{'state':'generating','sequence':20,'observed_at':9999999999,'responses':4})
    school.record(c,oid,{'state':'generating','sequence':19,'observed_at':9999999999,'responses':1})
    assert school.operation(c,oid)['responses']==4
    school.record(c,oid,{'state':'completed','responses':12});school.record(c,oid,{'state':'generating','sequence':21,'responses':6})
    assert school.operation(c,oid)['state']=='completed'

def test_invalid_teaching_ids_never_admitted(system):
    c,states,e=system;p=school.syllabus(c,states[0]);proposal={'record_ids':p['baseline_question_ids'],'reason':'A proposed invalid teaching set','hypothesis':'This must not admit development questions'}
    with pytest.raises(ValueError):school_policy.validate_selection(p,p['modules'][0],proposal)

def test_exhaustion_reserved_before_dispatch(system):
    c,states,e=system;s=start(c,states[0]);before=len(c.ledger.list('lab_operation'))
    with pytest.raises(Conflict):school.reserve(c,s,'overspend','train',{}, {'updates':25})
    assert len(c.ledger.list('lab_operation'))==before and school.usage(c,s['id'])['updates']==0

def test_plateau_stops_without_unbounded_loop(system):
    c,states,e=system;e.scenario='plateau';s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Completed')
    assert 'plateau' in school.get(c,s['id'])['next_action'].lower() and school.usage(c,s['id'])['updates']==6

def test_two_students_share_finite_reviewer_capacity(system):
    c,states,e=system
    for s in states:start(c,s)
    for _ in range(95):
        school.tick(c)
        occupied=[x for x in c.ledger.list('school_operation') if x['kind'] in {'review','plan'} and school.operation(c,x['id'])['state'] not in school.TERMINAL]
        assert len(occupied)<=3
        for _ in range(6):worker.run_once(c,execute=e.execute)
        e.observe()
    assert all(school.get(c,s['id'])['phase']=='Completed' for s in states)

def test_partial_reviewer_reservation_reuses_frozen_panel(system):
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing')
    original=school.reserve;calls=[]
    def interrupted(*a,**kw):
        calls.append(a[2])
        if len(calls)==2:raise OSError('ISOLATED controller interruption')
        return original(*a,**kw)
    with patch.object(school,'reserve',interrupted),pytest.raises(OSError):school.tick(c)
    panels=c.ledger.list('school_panel');assert len(panels)==1
    school.tick(c)
    assert len(c.ledger.list('school_panel'))==1
    assert len(school.get(c,s['id'])['active'])==3 and school.usage(c,s['id'])['reviews']==3
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Teaching')

def test_terminal_publication_is_separate_per_attempt(system):
    c,states,e=system;s=states[0];start(c,s);school.tick(c);oid=school.get(c,s['id'])['active'][0]
    school.record(c,oid,{'state':'paused','attempt':1,'sequence':1,'publication':{'verified':True,'attempt':1}})
    school.record(c,oid,{'state':'completed','attempt':2,'publication':None})
    assert school.operation(c,oid)['publication'] is None
    school.record(c,oid,{'state':'completed','attempt':2,'publication':{'verified':True,'attempt':2}})
    assert school.operation(c,oid)['publication']['attempt']==2

def test_ambiguous_acceptance_is_unknown_and_never_requeued(system):
    c,states,e=system;s=states[0];start(c,s);school.tick(c);worker.run_once(c,execute=e.execute)
    oid=school.get(c,s['id'])['active'][0];e.disconnected.add(oid)
    school.record(c,oid,{'state':'generating','sequence':10**20,'observed_at':0})
    for _ in range(4):cycle(c,e)
    assert school.operation(c,oid)['state']=='unknown' and e.calls==[oid]
    assert 'Reconcile' in school.get(c,s['id'])['next_action']


def test_activity_keeps_reviewer_source_and_terminal_waiting_clear(system):
    from services.lab_orchestrator import school_view
    import time
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing')
    school.tick(c);oid=school.get(c,s['id'])['active'][0]
    now=time.time()
    school.record(c,oid,{'state':'reviewing','sequence':999,'observed_at':now,'process_alive':True,'logs':[{'source':'Codex output','text':'retained review','event_at':now}]})
    view=school_view.attach({'activity':{'jobs':[],'logs':[]}},school.project(c))
    j=next(j for j in view['activity']['jobs'] if j['id']==oid)
    assert j['kind']=='codex_review' and j['confirmed_alive'] and j['process_observed_at']==now
    assert any(l['job_id']==oid and l['channel']=='review' for l in view['activity']['logs'])
    waiting=states[1];e.waiting.add('jupiter');start(c,waiting);school.tick(c)
    school.control(c,{'program_id':waiting['id'],'action':'stop'},'fixture-operator');school.tick(c)
    stopped=school.project_one(c,school.get(c,waiting['id']))
    assert stopped['display_state']=='Stopped' and not stopped.get('waiting')


def test_partial_review_archive_cannot_crash_workspace(system):
    from services.lab_orchestrator import school_view,school_review_executor
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing');school.tick(c)
    oid=school.get(c,s['id'])['active'][0];op=school.operation(c,oid)
    value={'state':'failed','activity':'Structured review failed','checkpoints':[{'id':'run','nas':None}], 'finished':{},'events':[]}
    school_review_executor.retain(c,op,value)
    view=school_view.attach({'activity':{'jobs':[],'logs':[]}},school.project(c))
    assert any(j['kind']=='publication' and j['state']=='queued' for j in view['activity']['jobs'])
    value['checkpoints'][0]['nas']={'verified_at':123,'manifest_sha256':'a'*64,'path':'fixture://archive'}
    school_review_executor.retain(c,op,value)
    assert school.operation(c,oid)['publication']['verified']
    projected=school.project(c);projected[0]['operations'][0]['publication']=[None]
    assert school_view.attach({'activity':{'jobs':[],'logs':[]}},projected)['programs']


def test_measurement_repair_is_prospective_and_returns_without_retraining(system):
    from services.lab_orchestrator import school_amendments as am
    c,states,e=system;s=states[0];e.scenario='assessment_repair';start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Blocked')
    old=school.get(c,s['id']);proposal=am.proposal(c,old);assert proposal and proposal['delta']=={'loads':2,'responses':16,'reviews':3}
    used=school.usage(c,s['id']);old_ops=c.ledger.list('school_operation');old_grant=c.ledger.get('training_program_authorization',s['id'])
    for _ in range(3):cycle(c,e)
    assert school.usage(c,s['id'])==used
    with pytest.raises(ValueError):school.control(c,{'program_id':s['id'],'action':'authorize-assessment-repair','amendment_id':'wrong'},'fixture-operator')
    body={'program_id':s['id'],'action':'authorize-assessment-repair','amendment_id':proposal['id']}
    school.control(c,body,'fixture-operator');school.control(c,body,'fixture-operator')
    assert len(c.ledger.list('training_program_amendment'))==1
    view=school.project_one(c,school.get(c,s['id']));assert view['progress']['baseline']['state']=='not_started' and view['progress']['accepted_reviews']=='0/3 finished'
    assert c.ledger.get('training_program_authorization',s['id'])==old_grant
    until(c,e,lambda:school.get(c,s['id'])['module_index']>=1)
    ops=c.ledger.list('school_operation');assert all(x in ops for x in old_ops)
    trains=[x for x in ops if x['kind']=='train'];assert len(trains)==1
    assert len([x for x in ops if x['kind']=='baseline'])==2
    assert len([x for x in ops if x['kind']=='review'])==6
    assert school.syllabus(c,school.get(c,s['id']))['envelope']['responses']==60
    assert len(e.calls)==len(set(e.calls))

def test_panel_budget_exhaustion_never_queues_partial_reviewers(system):
 c,states,e=system;s=states[0];start(c,s)
 until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing')
 with c.ledger.transaction() as db:
  c.ledger._event(db,s['id'],'PROGRAM_RESERVED',{'id':'retained-fixture-review-cost','cost':{'reviews':22}})
 before=len(c.ledger.list('lab_operation'));school.tick(c)
 assert school.get(c,s['id'])['phase']=='Blocked'
 assert len(c.ledger.list('lab_operation'))==before
 assert not [x for x in c.ledger.list('school_operation') if x['kind']=='review']


def test_failed_measurement_repair_cannot_regenerate_indefinitely(system):
 from services.lab_orchestrator import school_amendments as am
 c,states,e=system;s=states[0];e.scenario='assessment_repair_exhausted';start(c,s)
 until(c,e,lambda:school.get(c,s['id'])['phase']=='Blocked')
 proposal=am.proposal(c,school.get(c,s['id']))
 school.control(c,{'program_id':s['id'],'action':'authorize-assessment-repair','amendment_id':proposal['id']},'fixture-operator')
 until(c,e,lambda:school.get(c,s['id'])['phase']=='Blocked')
 cycle(c,e);state=school.get(c,s['id']);used=school.usage(c,s['id'])
 assert 'no unchanged regeneration' in state['blocker']
 assert am.proposal(c,state) is None and used['responses']==32
 for _ in range(4):cycle(c,e)
 assert school.usage(c,s['id'])==used
