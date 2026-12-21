"""Nonexecuting departure checks and reattachment after ambiguous acceptance."""
import time
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school,school_native,worker
from services.lab_orchestrator.controller import Controller
from school_fixtures import ROOT,prepare,Executors


@pytest.fixture
def system(tmp_path):
    c=Controller(tmp_path/'isolated.db',ROOT/'config/lab-registry.v1.json');students=prepare(c);e=Executors(c)
    with patch.object(school_native,'readiness',e.ready):yield c,students,e


def start(c,s):
    return school.control(c,{'program_id':s['id'],'action':'start','syllabus_sha256':s['syllabus_sha256'],
                            'recovery_policy_sha256':school.syllabus(c,s)['proposed_recovery_policy_sha256']},'fixture-operator')


def test_departure_report_is_dated_scoped_and_never_authorizes(system):
    from services.lab_orchestrator.school_readiness import project
    c,students,e=system;s=students[1]
    assert project(c,s) is None
    c.ledger.put('training_program_readiness',s['id'],{'program_id':s['id'],'syllabus_sha256':s['syllabus_sha256'],
                 'observed_at':time.time()-90000,'state':'needs_action','checks':[]})
    assert project(c,s)['stale']
    school.tick(c)
    assert not c.ledger.list('lab_operation') and not c.ledger.list('training_program_authorization')
    wrong={**s,'syllabus_sha256':'foreign'}
    assert project(c,wrong)['state']=='unknown'


def test_waiting_names_the_dependency_and_preserves_automatic_owner(system):
    c,students,e=system;s=students[1];e.waiting.add('jupiter');start(c,s);school.tick(c)
    state=school.get(c,s['id'])
    assert 'occupied' in state['next_action'] and 'automatically' in state['next_action']
    assert not c.ledger.list('lab_operation') and school.usage(c,s['id'])['loads']==0


def test_late_worker_acceptance_reattaches_without_another_dispatch(system):
    c,students,e=system;s=students[1];start(c,s);school.tick(c);s=school.get(c,s['id']);oid=s['active'][0]
    def late(c,task,spec):
        school.assert_dispatch(c,oid,task['run_id']);c.reserve(task)
        c.ledger.put('school_fixture_acceptance',oid,{'id':oid,'kind':'baseline','accepted_at':time.time()})
        e.calls.append(oid)
        # The isolated native executor accepted the same owned job, while its
        # independent observation channel has not delivered anything yet.
        return {'outcome':'blocked','code':'JUPITER_ACK_NOT_OBSERVED'}
    worker.run_once(c,execute=late)
    school.tick(c)
    assert school.get(c,s['id'])['phase']=='Blocked'
    used=school.usage(c,s['id']);jobs=c.ledger.list('lab_operation')
    school.record(c,oid,{'state':'generating','process_alive':True,'observed_at':time.time(),'sequence':time.time_ns()})
    school.tick(c)
    assert school.get(c,s['id'])['phase']=='Baseline'
    assert school.get(c,s['id'])['active']==[oid] and school.usage(c,s['id'])==used
    assert c.ledger.list('lab_operation')==jobs and e.calls==[oid]
    e.observe();school.tick(c)
    assert school.get(c,s['id'])['phase']=='Training'


def test_result_completed_while_disconnected_can_advance_without_reexecution(system):
    c,students,e=system;s=students[1];start(c,s);school.tick(c);worker.run_once(c,execute=e.execute)
    s=school.get(c,s['id']);oid=s['active'][0]
    school.save(c,s,phase='Blocked',blocked_from_phase='Baseline',blocked_operation_id=oid)
    used=school.usage(c,s['id']);e.observe()
    school.tick(c);assert school.get(c,s['id'])['phase']=='Blocked'
    c.ledger.put('school_publication',oid+':1',{'verified':True,'attempt':1,'path':'fixture://archive'})
    school.tick(c)
    assert school.get(c,s['id'])['phase']=='Training'
    assert school.usage(c,s['id'])==used and e.calls==[oid]


def test_stale_or_failed_observation_never_unblocks_as_live(system):
    c,students,e=system;s=students[1];start(c,s);school.tick(c);worker.run_once(c,execute=e.execute)
    s=school.get(c,s['id']);oid=s['active'][0]
    school.save(c,s,phase='Blocked',blocked_from_phase='Baseline',blocked_operation_id=oid)
    school.record(c,oid,{'state':'generating','observed_at':time.time()-90,'process_alive':True,'sequence':time.time_ns()})
    school.tick(c);assert school.get(c,s['id'])['phase']=='Blocked'
    school.record(c,oid,{'state':'failed','observed_at':time.time(),'process_alive':False,'sequence':time.time_ns()})
    school.tick(c);assert school.get(c,s['id'])['phase']=='Blocked'


@pytest.mark.parametrize('intent',['pause','stop'])
def test_late_observation_does_not_clear_user_intent(system,intent):
    c,students,e=system;s=students[1];start(c,s);school.tick(c);worker.run_once(c,execute=e.execute)
    s=school.get(c,s['id']);oid=s['active'][0]
    school.save(c,s,phase='Blocked',blocked_from_phase='Baseline',blocked_operation_id=oid)
    school.control(c,{'program_id':s['id'],'action':intent},'fixture-operator');school.tick(c)
    assert school.get(c,s['id'])['intent']==intent
    assert not any(x['kind']=='train' for x in c.ledger.list('school_operation'))
