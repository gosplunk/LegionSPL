"""Closed controller protocol/fence proofs; no live worker, model or query calls."""
import copy
import json
from types import SimpleNamespace
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school_campaign_preflight as m
from services.lab_orchestrator.contracts import validate_operation
from spl_qlora_model_lab.store import Conflict, digest

NOW = 1793843500.0
JID = 'lab_' + '1'*32


def arguments():
    return {'program_id':m.PROGRAM,'decision_session':m.SESSION,'binding_sha256':'a'*64,'nonce':'b'*32,'issued_at':NOW,'expires_at':NOW+120}


class Store:
    def __init__(self): self.rows={}
    def get(self,kind,key): return self.rows[kind,key]
    def put(self,kind,key,value):
        if (kind,key) in self.rows and self.rows[kind,key] != value: raise Conflict('Immutable identity')
        self.rows[kind,key]=copy.deepcopy(value)


@pytest.fixture
def system(tmp_path):
    c=SimpleNamespace(ledger=Store(),state=tmp_path,reservations=[])
    c.reserve=lambda task:c.reservations.append(copy.deepcopy(task))
    installed={'program_id':m.PROGRAM,'decision_session':m.SESSION,'installation_id':m.INSTALLATION,'binding_sha256':'a'*64,'provider_source_sha256':'d'*64}
    (tmp_path/m.BINDING).write_text(json.dumps(installed))
    grant={'program_id':m.PROGRAM,'actor':'existing-admin'}
    c.ledger.put('training_program_authorization',m.PROGRAM,grant)
    state={'worker':'jupiter','authorization':digest(grant),'intent':'run','control_revision':6,'phase':'Blocked','decision':{'veto':True}}
    live={'connectivity':'online','stale':False,'hostname':'Jupiter'}
    operation={'operation':m.OPERATION,'arguments':arguments(),'actor':'existing-admin'}
    c.ledger.put('lab_operation',JID,operation)
    with patch.object(m.time,'time',return_value=NOW), patch('services.lab_orchestrator.jupiter_managed.settings',return_value={'installation_id':m.INSTALLATION}), patch('services.lab_orchestrator.school.get',return_value=state), patch('services.lab_orchestrator.outbound_worker.observation',return_value=live), patch.object(m,'wait_for_result',return_value={'outcome':'completed','preflight_pass_claimed':False,'model_loads':0}) as wait:
        yield c,{'run_id':JID},operation,state,live,wait


def test_exact_model_free_shape_and_original_scope():
    assert validate_operation(m.OPERATION,arguments()) == arguments()


@pytest.mark.parametrize('key,value', [('command','cmd.exe'),('path','C:/anything'),('code','anything'),('runtime','anything'),('model','anything'),('worker','jupiter')])
def test_no_extra_executable_source_or_model_field(key,value):
    args=arguments();args[key]=value
    with pytest.raises(ValueError):validate_operation(m.OPERATION,args)


@pytest.mark.parametrize('field,value', [('program_id','lab_'+'f'*32),('decision_session','other'),('binding_sha256','A'*64),('nonce','b'*31),('issued_at',True),('expires_at',float('nan')),('expires_at',NOW+121),('expires_at',1794025501.0)])
def test_invalid_scope_hash_nonce_and_clock_rejected(field,value):
    args=arguments();args[field]=value
    with pytest.raises(ValueError):validate_operation(m.OPERATION,args)


def test_static_contract_retains_receipt_validity_after_request_expiry():
    with patch.object(m.time,'time',return_value=NOW+10000):
        assert validate_operation(m.OPERATION,arguments()) == arguments()


def test_exact_envelope_zero_model_reservation_and_veto_preserved(system):
    c,task,op,state,live,wait=system
    retained=copy.deepcopy(state)
    result=m.dispatch(c,task,op)
    assert result['preflight_pass_claimed'] is False and result['model_loads']==0
    assert c.ledger.get('lab_worker_dispatch',JID)=={'job_id':JID,'installation_id':m.INSTALLATION,'operation':m.OPERATION,'arguments':arguments()}
    assert c.reservations==[task] and state==retained
    wait.assert_called_once_with(c,JID)


def test_exact_duplicate_retains_original_dispatch_and_no_second_reservation(system):
    c,task,op,state,live,wait=system
    m.dispatch(c,task,op);before=copy.deepcopy(c.ledger.rows)
    m.dispatch(c,task,op)
    assert c.reservations==[task] and c.ledger.rows==before


def test_conflicting_dispatch_refuses_without_wait(system):
    c,task,op,state,live,wait=system
    c.ledger.put('lab_worker_dispatch',JID,{'operation':'training_launch'})
    with pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations
    wait.assert_not_called()


def test_nonce_cannot_cross_job_identity(system):
    c,task,op,state,live,wait=system
    m.dispatch(c,task,op)
    other={'run_id':'lab_'+'2'*32};c.ledger.put('lab_operation',other['run_id'],op)
    with pytest.raises(Conflict):m.dispatch(c,other,op)
    assert c.reservations==[task]


@pytest.mark.parametrize('field,value',[('intent','pause'),('intent','stop'),('control_revision',7),('phase','Training'),('authorization',None),('worker','granite-amd')])
def test_current_program_gate_refuses_before_reservation(system,field,value):
    c,task,op,state,live,wait=system;state[field]=value
    with pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations and ('lab_worker_dispatch',JID) not in c.ledger.rows


def test_veto_cannot_be_removed_to_use_preflight(system):
    c,task,op,state,live,wait=system;state['decision']['veto']=False
    with pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations


def test_stale_worker_refuses_before_reservation(system):
    c,task,op,state,live,wait=system;live['stale']=True
    with pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations


def test_uninstalled_caller_supplied_hash_is_not_authority(system):
    c,task,op,state,live,wait=system;op['arguments']['binding_sha256']='c'*64
    c.ledger.rows['lab_operation',JID]=copy.deepcopy(op)
    with pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations


def test_expired_request_refuses_before_reservation(system):
    c,task,op,state,live,wait=system
    with patch.object(m.time,'time',return_value=NOW+121),pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations


def test_future_request_refuses_before_reservation(system):
    c,task,op,state,live,wait=system
    with patch.object(m.time,'time',return_value=NOW-4),pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations


def test_scope_changes_during_reservation_stop_before_outbound_intent(system):
    c,task,op,state,live,wait=system
    def reserve(task): c.reservations.append(task);state['intent']='pause'
    c.reserve=reserve
    with pytest.raises(Conflict):m.dispatch(c,task,op)
    assert ('lab_worker_dispatch',JID) not in c.ledger.rows


def test_worker_ack_is_not_preflight_pass_or_training_result():
    c=SimpleNamespace(ledger=Store())
    c.ledger.put('lab_worker_result',JID,{'job_id':JID,'operation':m.OPERATION,'outcome':'completed','code':'CAMPAIGN_PREFLIGHT_COMPLETED'})
    r=m.wait_for_result(c,JID)
    assert r['outcome']=='completed' and r['model_loads']==0 and r['training_started'] is False and r['preflight_pass_claimed'] is False


@pytest.mark.parametrize('change',[{'outcome':'needs_reconciliation'},{'details':{}},{'job_id':'lab_'+'2'*32},{'operation':'school_execute'},{'code':'bad code'}])
def test_worker_ack_exact_fields_and_ownership(change):
    c=SimpleNamespace(ledger=Store());v={'job_id':JID,'operation':m.OPERATION,'outcome':'completed','code':'CAMPAIGN_PREFLIGHT_COMPLETED'};v.update(change);c.ledger.put('lab_worker_result',JID,v)
    with pytest.raises(Conflict):m.wait_for_result(c,JID)


def test_unknown_ack_does_not_redispatch():
    c=SimpleNamespace(ledger=Store())
    with patch.object(m.time,'monotonic',side_effect=[0,361]):r=m.wait_for_result(c,JID)
    assert r['outcome']=='needs_reconciliation' and r['code']=='CAMPAIGN_PREFLIGHT_ACK_UNKNOWN_NO_REPLAY' and not c.ledger.rows


def test_new_operation_uses_existing_authentication_and_lease_delivery(tmp_path):
    from services.lab_orchestrator.controller import Controller
    from services.lab_orchestrator import outbound_worker as w
    c=Controller(tmp_path/'ledger.sqlite3')
    enrollment=w.enroll(c,{'installation_id':m.INSTALLATION,'hostname':'Jupiter'},'fixture-admin')
    credential=w.authenticate(c,'Bearer '+enrollment['credential'])
    with pytest.raises(PermissionError):w.authenticate(c,'Bearer invalid')
    job=c.queue(m.OPERATION,arguments(),'fixture-admin','preflight-protocol-test-001')
    c.ledger.claim('fixture-worker',operations=True)
    envelope={'job_id':job['id'],'installation_id':m.INSTALLATION,'operation':m.OPERATION,'arguments':arguments()}
    c.ledger.put('lab_worker_dispatch',job['id'],envelope)
    def body(seq):return {'installation_id':m.INSTALLATION,'sequence':seq,'observation':{'hostname':'Jupiter','platform':'Windows','gpus':[],'runtime':{},'logs':[],'owned_processes':[]},'results':[]}
    assert w.poll(c,credential,body(1))['jobs']==[envelope]
    c.control(job['id'],'cancel','fixture-admin')
    assert w.poll(c,credential,body(2))['jobs']==[]


def test_retained_authorization_hash_must_match(system):
    c,task,op,state,live,wait=system;state['authorization']='a'*64
    with pytest.raises(Conflict):m.dispatch(c,task,op)
    assert not c.reservations


def test_adapter_routes_only_registered_fixed_operation(system):
    from services.lab_orchestrator import adapters
    c,task,op,state,live,wait=system
    with patch.object(m,'dispatch',return_value={'outcome':'completed'}) as call:
        assert adapters.run(c,task,op)=={'outcome':'completed'}
    call.assert_called_once_with(c,task,op)


def test_exact_retained_dispatch_reconciles_after_ttl_and_binding_change(system):
    c,task,op,state,live,wait=system
    m.dispatch(c,task,op);retained=copy.deepcopy(c.ledger.rows)
    (c.state/m.BINDING).write_text('{}')
    state['intent']='pause';live['stale']=True
    with patch.object(m.time,'time',return_value=NOW+121):
        assert m.dispatch(c,task,op)['outcome']=='completed'
    assert c.reservations==[task] and c.ledger.rows==retained


def test_real_sqlite_atomic_nonce_claim_rejects_concurrent_other_job(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    from spl_qlora_model_lab.store import Ledger
    ledger=Ledger(tmp_path/'nonce.sqlite3');barrier=threading.Barrier(2)
    def claim(job_id):
        value={'job_id':job_id,'program_id':m.PROGRAM}
        try:
            try:ledger.get('jupiter_campaign_preflight_nonce','b'*32)
            except KeyError:pass
            barrier.wait(timeout=5)
            ledger.put('jupiter_campaign_preflight_nonce','b'*32,value)
            return 'claimed',value
        except Conflict:return 'refused',value
    with ThreadPoolExecutor(max_workers=2) as pool:
        rows=list(pool.map(claim,[JID,'lab_'+'2'*32]))
    assert sorted(x[0]for x in rows)==['claimed','refused']
    assert ledger.get('jupiter_campaign_preflight_nonce','b'*32)==next(v for status,v in rows if status=='claimed')


@pytest.fixture
def witness_system(tmp_path):
    from services.lab_orchestrator.controller import Controller
    from services.lab_orchestrator import outbound_worker as w
    c=Controller(tmp_path/'witness.sqlite3')
    enrolled=w.enroll(c,{'installation_id':m.INSTALLATION,'hostname':'Jupiter'},'fixture-admin')
    cred=w.authenticate(c,'Bearer '+enrolled['credential'])
    (c.state/m.BINDING).write_text(json.dumps({'program_id':m.PROGRAM,'decision_session':m.SESSION,'installation_id':m.INSTALLATION,'binding_sha256':'a'*64,'provider_source_sha256':'d'*64}))
    base='D:/LegionSPL/ornith15_9b_3090_sme_v1'
    (c.state/'jupiter-managed-settings.json').write_text(json.dumps({'installation_id':m.INSTALLATION,'python':base+'/.venv/Scripts/python.exe','model':base+'/model','curriculum':'E:/Legion/qualified/data','workspace':'E:/Legion/ornith-managed','curriculum_snapshot':True}))
    root='E:/Legion/ornith-managed/programs/'+m.PROGRAM
    worker='C:/Users/operator/AppData/Local/LegionTrainingWorker'
    image='C:/Users/operator/AppData/Local/Programs/Python/Python312/python.exe'
    ps='C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe'
    flags={sub+'/'+name:False for sub,names in [('operator-20261104-successor',('PAUSE','STOP','STOP_DEPENDENCY_WATCH','STOP_DECISION_WATCH','CAMPAIGN_CLOSED','BOUNDARY_HANDOFF_PENDING.json')),('operator-20261103',('PAUSE','STOP','STOP_DECISION_WATCH','BOUNDARY_HANDOFF_PENDING.json'))] for name in names}
    sample={'kind':'ACTUAL_PUBLIC_OPERATOR_INTENT_READ_NOT_GPU_GUARD','program_id':m.PROGRAM,'hostname':'Jupiter','program_root':root,'action':'run','source':None,'reason':None,'binding_sha256':'a'*64,'provider_source_sha256':'d'*64,
            'operator_intent_module_sha256':'20ff49f3be88c0352fa991f9786fb993e8586a6e9d61776b72ecc241d3dd37bb','nonce_raw_sha256':'180b8dfd7d467a4953dc489d7fe9b29db26a30463cfeb9d70d98a4894d78a5f9','successor_authority_raw_sha256':'8b62e549c6d3dae59443590ea7920ceb6771d98f5e3c93cbff33db29d9fce491','historical_stop_dependency_sha256':'1eef2b1163e7ceafd8b038c05e3b098127a0a55145d5eb5cde875b4c9e9f1501',
            'nonce_document':{'kind':'ROOT_PUBLIC_LIVE_PROGRAM_PATH_CHALLENGE_NOT_AUTHORIZATION','program_id':m.PROGRAM,'expected_host':'Jupiter','expected_live_program_root':root,'challenge_nonce':'e9279e7f06ec424a9f9234fb15710714','GPU_jobs_authorized':0,'native_queries_authorized_max':0,'permission_changes_authorized':False},
            'worker_role':{'sid':'S-1-5-21-3000351081-1186374988-12894216-1001','pid':2000,'parent_pid':1000,'birth':200000,'parent_birth':100000,'entry_sha256':'e'*64,'image':image,'command':'"'+image+'" "'+worker+'/agent.py"','parent_image':ps,'parent_command':'"'+ps+'" -NoProfile -NonInteractive -File "'+worker+'/run.ps1"'},'observed_at_utc_epoch':NOW,'valid_until_utc_epoch':NOW+15,'fixed_flag_observations':flags}
    def publish(value):
        body={'installation_id':m.INSTALLATION,'sequence':1,'observation':{'hostname':'Jupiter','platform':'Windows','gpus':[],'runtime':{'school':{'campaign_preflight':{'public_local_intent':value}}},'logs':[],'owned_processes':[]},'results':[]}
        with patch.object(m.time,'time',return_value=NOW):w.poll(c,cred,body)
    yield c,sample,publish


def test_authenticated_intent_reader_preserves_actual_timestamps_and_does_not_mutate(witness_system):
    c,sample,publish=witness_system;publish(sample)
    with c.ledger._connect() as db:before=dict(db.execute("SELECT * FROM lab_worker_observations WHERE worker='jupiter'").fetchone())
    with patch.object(m.time,'time',return_value=NOW+1):result=m.public_local_intent(c)
    with c.ledger._connect() as db:after=dict(db.execute("SELECT * FROM lab_worker_observations WHERE worker='jupiter'").fetchone())
    assert before==after
    assert result['observed_at_utc_epoch']==NOW and result['valid_until_utc_epoch']==NOW+15 and result['action']=='run'
    assert result['authenticated_poll']['installation_id']==m.INSTALLATION and result['authenticated_poll']['sequence']==1
    assert 'preflight' in result['scope'] and 'authority' in result['scope']


@pytest.mark.parametrize('key,value',[('program_root','/srv/ai-storage/stale/NAS'),('hostname','piai1'),('provider_source_sha256','f'*64),('binding_sha256','f'*64),('nonce_raw_sha256','f'*64),('operator_intent_module_sha256','f'*64),('successor_authority_raw_sha256','f'*64),('historical_stop_dependency_sha256','f'*64),('observed_at_utc_epoch',NOW-16),('observed_at_utc_epoch',NOW+4),('valid_until_utc_epoch',NOW+16),('action','assumed_run')])
def test_intent_reader_rejects_wrong_source_root_clock_and_action(witness_system,key,value):
    c,sample,publish=witness_system;sample[key]=value;publish(sample)
    with patch.object(m.time,'time',return_value=NOW),pytest.raises(Conflict):m.public_local_intent(c)


@pytest.mark.parametrize('key,value',[('sid','S-1-5-21-3000351081-1186374988-12894216-1005'),('pid',True),('parent_birth',300000),('command','python.exe arbitrary.py'),('parent_command','powershell.exe -ExecutionPolicy Bypass -File run.ps1'),('image','C:/Other/python.exe')])
def test_intent_reader_requires_actual_bound_enrolled_worker_role(witness_system,key,value):
    c,sample,publish=witness_system;sample['worker_role'][key]=value;publish(sample)
    with patch.object(m.time,'time',return_value=NOW),pytest.raises(Conflict):m.public_local_intent(c)


def test_intent_reader_requires_complete_fixed_flag_map(witness_system):
    c,sample,publish=witness_system;sample['fixed_flag_observations'].pop('operator-20261104-successor/STOP');publish(sample)
    with patch.object(m.time,'time',return_value=NOW),pytest.raises(Conflict):m.public_local_intent(c)


def test_intent_reader_never_turns_actual_pause_into_run(witness_system):
    c,sample,publish=witness_system;sample['fixed_flag_observations']['operator-20261104-successor/PAUSE']=True;sample.update(action='pause',source=sample['program_root']+'/operator-20261104-successor/PAUSE');publish(sample)
    with patch.object(m.time,'time',return_value=NOW):result=m.public_local_intent(c)
    assert result['action']=='pause' and result['source']==sample['source']


def test_intent_reader_rejects_run_with_actual_stop_flag(witness_system):
    c,sample,publish=witness_system;sample['fixed_flag_observations']['operator-20261104-successor/STOP']=True;publish(sample)
    with patch.object(m.time,'time',return_value=NOW),pytest.raises(Conflict):m.public_local_intent(c)


def test_intent_reader_requires_exact_authenticated_outer_installation(witness_system):
    c,sample,publish=witness_system;publish(sample)
    with c.ledger.transaction() as db:db.execute("UPDATE lab_worker_observations SET installation='wrong' WHERE worker='jupiter'")
    with patch.object(m.time,'time',return_value=NOW),pytest.raises(Conflict):m.public_local_intent(c)
