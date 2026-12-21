"""Real isolated ledger acceptance/first queue/reconciliation; never native GPU."""
import copy
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school,school_native
from services.lab_orchestrator.controller import Controller
from spl_qlora_model_lab.store import Conflict,digest
from school_fixtures import ROOT,prepare,Executors


@pytest.fixture
def system(tmp_path):
    c=Controller(tmp_path/'launch.db',ROOT/'config/lab-registry.v1.json');students=prepare(c);e=Executors(c)
    with patch.object(school_native,'readiness',e.ready):yield c,students,e


def request(c,s):
    return {'program_id':s['id'],'action':'start','syllabus_sha256':s['syllabus_sha256'],
            'recovery_policy_sha256':school.syllabus(c,s)['proposed_recovery_policy_sha256']}


def test_navigation_or_read_status_never_authorizes(system):
    c,students,e=system;s=students[1]
    for _ in range(3):
        r=school.launch_status(c,s['id']);assert not r['accepted'] and r['program']['phase']=='Prepared'
        school.tick(c)
    assert not c.ledger.list('training_program_authorization') and not c.ledger.list('lab_operation')


def test_acceptance_returns_first_queued_job_and_duplicate_reuses_it(system):
    c,students,e=system;s=students[1];body=request(c,s)
    result=school.control(c,body,'fixture-admin')
    assert result['authorization'] and result['phase']=='Baseline' and len(result['active_operations'])==1
    op=result['active_operations'][0];assert op['kind']=='baseline' and op['state']=='queued'
    assert not e.calls  # HTTP handler reserves/queues only; worker owns execution.
    used=copy.deepcopy(result['used']);job=op['job_id']
    for _ in range(3):
        duplicate=school.control(c,body,'fixture-admin');status=school.launch_status(c,s['id'])
        assert duplicate['active_operations'][0]['job_id']==job and status['accepted']
        assert school.usage(c,s['id'])==used
    assert len(c.ledger.list('training_program_authorization'))==1 and len(c.ledger.list('lab_operation'))==1


def test_waiting_start_is_accepted_with_specific_dependency(system):
    c,students,e=system;s=students[1];e.waiting.add('jupiter')
    r=school.control(c,request(c,s),'fixture-admin')
    assert r['authorization'] and not r['active_operations'] and 'occupied' in r['waiting']['reason']
    assert 'automatically' in r['next_action'] and school.launch_status(c,s['id'])['accepted']
    assert not c.ledger.list('lab_operation')


def test_remote_access_advice_is_not_a_start_prerequisite(system):
    c,students,e=system;s=students[1]
    c.ledger.put('training_program_readiness',s['id'],{'program_id':s['id'],'syllabus_sha256':s['syllabus_sha256'],
                 'observed_at':1,'state':'needs_action','headline':'Offsite access unverified','checks':[]})
    assert school.control(c,request(c,s),'fixture-admin')['active_operations']


def test_rejection_keeps_prepared_plan_and_zero_allowance_use(system):
    c,students,e=system;s=students[1];bad=request(c,s);bad['recovery_policy_sha256']='wrong'
    with pytest.raises(ValueError,match='finite recovery policy'):school.control(c,bad,'fixture-admin')
    r=school.launch_status(c,s['id'])
    assert not r['accepted'] and r['program']['phase']=='Prepared'
    assert all(n==0 for n in r['program']['used'].values()) and not c.ledger.list('lab_operation')


def test_first_dependency_error_is_accepted_but_visibly_blocked(system):
    c,students,e=system;s=students[1]
    with patch.object(school,'advance',side_effect=ValueError('Specific fixture preparation error')):
        r=school.control(c,request(c,s),'fixture-admin')
    assert r['authorization'] and r['phase']=='Blocked' and 'Specific fixture' in r['blocker']
    assert school.launch_status(c,s['id'])['accepted']


def test_restart_recovers_accepted_grant_without_second_authorization(system):
    c,students,e=system;s=students[1];plan=school.syllabus(c,s)
    grant={'id':s['id'],'syllabus_sha256':s['syllabus_sha256'],'actor':'fixture-admin','authorized_at':1,
           'envelope':plan['envelope'],'scope':'One complete finite training program; no automatic extension or promotion',
           'recovery_policy':plan['proposed_recovery_policy']}
    c.ledger.put('training_program_authorization',s['id'],grant)
    assert school.launch_status(c,s['id'])['reconciling']
    restarted=Controller(c.ledger.path,c.registry_path);school.tick(restarted)
    state=school.get(restarted,s['id']);assert state['authorization']==digest(grant) and state['phase']=='Baseline'
    assert len(state['active'])==1 and len(c.ledger.list('training_program_authorization'))==1
    before=school.usage(c,s['id']);school.tick(restarted);assert school.usage(c,s['id'])==before


@pytest.mark.parametrize('intent',['pause','stop'])
def test_reconcile_does_not_override_explicit_user_intent(system,intent):
    c,students,e=system;s=students[1];school.control(c,request(c,s),'fixture-admin')
    school.control(c,{'program_id':s['id'],'action':intent},'fixture-admin');school.tick(c)
    r=school.launch_status(c,s['id']);assert r['accepted'] and r['program']['intent']==intent
    assert not e.calls


def test_wrong_program_identity_is_rejected(system):
    c,students,e=system
    with pytest.raises(ValueError):school.launch_status(c,'../../foreign')
