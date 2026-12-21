"""Controller-only tests: isolated ledger/polls, no trainer/model/CPU suite."""
import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator import contracts, outbound_worker, jupiter_managed as m
from private_workers.jupiter.managed_v1 import contract
from private_workers.jupiter.managed_v1.common import Refused,digest


@pytest.fixture
def env(tmp_path,monkeypatch):
    c=Controller(tmp_path/'ledger.sqlite3')
    enrollment=outbound_worker.enroll(c,{'installation_id':'a'*32,'hostname':'JUPITER'},'test-admin')
    cred=outbound_worker.authenticate(c,'Bearer '+enrollment['credential'])
    cfg={'installation_id':'a'*32,'python':r'D:\LegionSPL\ornith15_9b_3090_sme_v1\.venv\Scripts\python.exe',
         'model':r'D:\LegionSPL\ornith15_9b_3090_sme_v1\model','curriculum':r'E:\Legion\data',
         'workspace':r'E:\Legion\ornith-managed','curriculum_snapshot':True}
    (c.state/m.SETTINGS_NAME).write_text(json.dumps(cfg))
    for op,args in {'jupiter_training_prepare':{},'training_launch':{'run_id':str,'configuration_sha256':str},
                    'training_stop':{'run_id':str},'training_pause':{'run_id':str},'training_checkpoint':{'run_id':str},
                    'training_resume_exact':{'run_id':str,'configuration_sha256':str,'checkpoint':str}}.items():
        monkeypatch.setitem(contracts.OPERATIONS,op,args)
    return c,cfg,cred


def prepare(env):
    c,cfg,cred=env
    j=c.queue('jupiter_training_prepare',{},'test-admin','fixture-prepare-001')
    task=c.ledger.claim('test-controller',operations=True)
    op=c.ledger.get('lab_operation',j['id']);result=m.prepare(c,task,op)
    assert result['outcome']=='completed'
    # Controller integration fixture uses production ledger, no training process.
    return task,op,result


def launch(env,run):
    c,_,_=env
    j=c.queue('training_launch',{'run_id':run['run_id'],'configuration_sha256':run['configuration_sha256']},'test-admin','fixture-launch-001')
    task=c.ledger.claim('test-controller-launch',operations=True)
    return task,c.ledger.get('lab_operation',j['id'])


def live(version='1.2.0',state='online'):
    return {'connectivity':state,'stale':state!='online','agent_version':version,
            'runtime':{'managed':{'version':'1.0.1','runs':[]}}}


@pytest.fixture
def patched_owner():
    return Path(__file__).resolve().parents[2]


def load_candidate(path,name):
    spec=importlib.util.spec_from_file_location('services.lab_orchestrator.'+name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def test_prepare_replays_immutable_plan_without_dispatch(env):
    c,_,_=env;task,op,result=prepare(env)
    assert m.prepare(c,task,op)==result
    assert c.ledger.list('lab_worker_dispatch')==[]
    assert m.plan_for(c,result['run_id'])['spec']['recipe']['max_updates']==2
    assert m.plan_for(c,result['run_id'])['installation_id']=='a'*32


def test_accepted_source_gate_blocks_launch_before_reservation(env):
    c,_,_=env;_,_,p=prepare(env);task,op=launch(env,p)
    assert m.dispatch(c,task,op)['code']=='NATIVE_GPU_QUALIFICATION_REQUIRED'
    assert not c.ledger.list('lab_worker_dispatch')
    with c.ledger._connect() as db:assert db.execute("SELECT count(*) FROM events WHERE event='LAB_BUDGET_RESERVED'").fetchone()[0]==0


@pytest.mark.parametrize('field,value,code',[
    ('workspace',r'C:\bulk','JUPITER_ACTIVE_STORAGE_MUST_BE_E'),
    ('curriculum',r'\\server\share','JUPITER_ACTIVE_STORAGE_MUST_BE_E'),
    ('installation_id','b'*32,'JUPITER_ENROLLMENT_MISMATCH'),
    ('python',r'C:\other\python.exe','VERIFIED_NATIVE_INTERPRETER_REQUIRED'),
    ('model',r'E:\Ollama','VERIFIED_ORIGINAL_MODEL_REQUIRED')])
def test_settings_reject_wrong_identity_or_storage(env,field,value,code):
    c,cfg,_=env;cfg[field]=value;(c.state/m.SETTINGS_NAME).write_text(json.dumps(cfg))
    with pytest.raises(Refused,match=code):m.settings(c)


def test_missing_owner_settings_has_actionable_blocker(env):
    c,_,_=env;(c.state/m.SETTINGS_NAME).unlink()
    j=c.queue('jupiter_training_prepare',{},'test-admin','fixture-prepare-no-settings')
    t=c.ledger.claim('test-controller',operations=True)
    assert m.prepare(c,t,c.ledger.get('lab_operation',j['id']))['code']=='JUPITER_OWNER_SETTINGS_NOT_INSTALLED'


def test_changed_reviewed_settings_rejects(env):
    c,cfg,_=env;_,_,p=prepare(env);t,op=launch(env,p)
    cfg['workspace']=r'E:\Legion\different';(c.state/m.SETTINGS_NAME).write_text(json.dumps(cfg))
    assert m.dispatch(c,t,op)['code']=='JUPITER_REVIEWED_SETTINGS_CHANGED'


@pytest.mark.parametrize('observation,code',[(live(state='offline'),'JUPITER_AGENT_OFFLINE'),
                                           (live(version='1.1.1'),'JUPITER_MANAGED_AGENT_NOT_INSTALLED'),
                                           ({**live(),'runtime':{'managed':{'version':'1.0.1','runs':[{'state':'UNKNOWN'}]}}},'AMBIGUOUS_OWNED_PROCESS_REQUIRES_RECONCILIATION')])
def test_transport_gates_after_test_only_contract_override(env,observation,code):
    c,_,_=env;_,_,p=prepare(env);t,op=launch(env,p)
    # No production gate change or trainer execution: isolate transport validation.
    with patch.object(contract,'validate',return_value=p['configuration_sha256']),patch.object(outbound_worker,'observation',return_value=observation):
        assert m.dispatch(c,t,op)['code']==code
    assert c.ledger.list('lab_worker_dispatch')==[]


def test_prepared_patch_poll_receipt_and_restart_contract(env,patched_owner):
    c,_,cred=env;_,_,p=prepare(env);t,op=launch(env,p)
    # Execute exact proposed outbound source from owner patch in an isolated ledger.
    w=load_candidate(patched_owner/'services/lab_orchestrator/outbound_worker.py','outbound_candidate')
    body={'installation_id':'a'*32,'sequence':1,'observation':{'hostname':'JUPITER','platform':'Windows','agent_version':'1.2.0','gpus':[],'runtime':{'managed':{'version':'1.0.1','runs':[]}},'owned_processes':[],'logs':[]},'results':[]}
    w.poll(c,cred,body)
    def receive(*args):
        response=w.poll(c,cred,{**body,'sequence':2});assert len(response['jobs'])==1
        d=response['jobs'][0];assert d['arguments']['spec']['job_id']==p['run_id'] and d['job_id']==t['run_id']
        answer={'job_id':t['run_id'],'operation':'training_launch','outcome':'blocked','code':'NATIVE_GPU_QUALIFICATION_REQUIRED'}
        w.poll(c,cred,{**body,'sequence':3,'results':[answer]})
        return {'outcome':'blocked','code':answer['code']}
    with patch.object(contract,'validate',return_value=p['configuration_sha256']),patch.object(outbound_worker,'observation',return_value=live()),patch.object(m,'wait_for_result',side_effect=receive):
        assert m.dispatch(c,t,op)['code']=='NATIVE_GPU_QUALIFICATION_REQUIRED'
    with patch.object(contract,'validate',return_value=p['configuration_sha256']),patch.object(outbound_worker,'observation',return_value=live()):
        assert m.dispatch(c,t,op)['code']=='NATIVE_GPU_QUALIFICATION_REQUIRED'
    restarted=Controller(c.ledger.path)
    assert m.wait_for_result(restarted,t['run_id'],'training_launch')['code']=='NATIVE_GPU_QUALIFICATION_REQUIRED'
    assert w.poll(restarted,cred,{**body,'sequence':4})['jobs']==[]
    assert not w.observation(c)['runtime']['eligible_for_training']
    with c.ledger._connect() as db:assert db.execute("SELECT count(*) FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(t['run_id'],)).fetchone()[0]==1


def test_ack_timeout_is_ambiguous_no_automatic_retry(env):
    c,_,_=env
    with patch.object(m.time,'monotonic',side_effect=[0,36]):
        assert m.wait_for_result(c,'lab_'+'b'*32,'training_launch')['outcome']=='needs_reconciliation'


def test_nonjupiter_plan_routes_away_without_mutation(env):
    c,_,_=env
    assert m.plan_for(c,'lab_'+'c'*32) is None
    assert not c.ledger.list(m.PLAN_KIND)


def test_owner_patch_routes_jupiter_and_preserves_granite(env,patched_owner,monkeypatch):
    import sys,types
    c,_,_=env;_,_,plan=prepare(env);task,op=launch(env,plan)
    a=load_candidate(patched_owner/'services/lab_orchestrator/adapters.py','adapters_candidate')
    with patch.object(m,'dispatch',return_value={'marker':'jupiter'}) as call:
        assert a.run(c,task,op)=={'marker':'jupiter'};call.assert_called_once()
    fake=types.ModuleType('services.lab_orchestrator.granite_managed')
    fake.dispatch=lambda *args:{'marker':'existing-granite'}
    monkeypatch.setitem(sys.modules,fake.__name__,fake)
    unknown={**op,'arguments':{**op['arguments'],'run_id':'lab_'+'d'*32}}
    assert a.run(c,task,unknown)=={'marker':'existing-granite'}
    co=load_candidate(patched_owner/'services/lab_orchestrator/contracts.py','contracts_candidate')
    assert co.validate_operation('jupiter_training_prepare',{})=={}


def test_cancelled_dispatch_not_polled(env,patched_owner):
    c,_,cred=env;_,_,plan=prepare(env);task,op=launch(env,plan)
    w=load_candidate(patched_owner/'services/lab_orchestrator/outbound_worker.py','outbound_cancel_candidate')
    body={'installation_id':'a'*32,'sequence':1,'observation':{'hostname':'JUPITER','platform':'Windows','agent_version':'1.2.0','runtime':{},'gpus':[],'logs':[]},'results':[]}
    def cancel(*args):
        c.control(task['run_id'],'cancel','test-admin')
        assert w.poll(c,cred,body)['jobs']==[]
        return m.blocked('CANCELED_BEFORE_DELIVERY',uncertain=True)
    with patch.object(contract,'validate',return_value=plan['configuration_sha256']),patch.object(outbound_worker,'observation',return_value=live()),patch.object(m,'wait_for_result',side_effect=cancel):
        assert m.dispatch(c,task,op)['outcome']=='needs_reconciliation'


def test_wrong_review_digest_cannot_dispatch(env):
    c,_,_=env;_,_,plan=prepare(env)
    j=c.queue('training_launch',{'run_id':plan['run_id'],'configuration_sha256':'0'*64},'test-admin','fixture-wrong-review')
    t=c.ledger.claim('test-controller',operations=True)
    assert m.dispatch(c,t,c.ledger.get('lab_operation',j['id']))['code']=='REVIEWED_CONFIGURATION_MISMATCH'
    assert not c.ledger.list('lab_worker_dispatch')


def test_integrated_prepare_route_uses_existing_task_and_receipt(env):
    from services.lab_orchestrator.worker import run_once
    c,_,_=env
    j=c.queue('jupiter_training_prepare',{},'test-admin','integrated-prepare-route')
    result=run_once(c)
    assert result['id']==j['id'] and result['state']=='completed'
    assert result['receipts'][0]['result']['code']=='JUPITER_PLAN_RECORDED_GPU_GATE_CLOSED'
    assert not c.ledger.list('lab_worker_dispatch')
