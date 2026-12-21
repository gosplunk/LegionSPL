"""Actual isolated model reservation + leased typed task + source-ready wire fixtures."""
import copy
import hashlib
import json
from unittest.mock import patch
import pytest

from services.lab_orchestrator import adapters, outbound_worker, school
from services.lab_orchestrator import school_campaign_execute as m
from services.lab_orchestrator import school_campaign_fixed_reservation as fixed
from spl_qlora_model_lab.store import Conflict, canonical, digest
from test_school_campaign_fixed_reservation import build, save, NOW

REAL_WAIT = m.wait_for_result


def observation(model):
    image = r'C:\Users\operator\AppData\Local\Programs\Python\Python312\python.exe'
    role = dict(pid=1234,birth=134383197171579656,parent_pid=5678,parent_birth=134383197167868967,
                sid=m.SID,image=image,command='"'+image+'" "'+str(m.WORKER/'agent.py')+'"',
                parent_image=str(m.POWERSHELL),parent_command='"'+str(m.POWERSHELL)+'" -NoProfile -NonInteractive -File "'+str(m.WORKER/'run.ps1')+'"',
                entry_sha256=model['worker_entry_sha256'])
    sample = dict(schema='SOURCE_ROLE_BOUND_FIXED_EXECUTE_HANDLER_NOT_MODEL_OR_PREFLIGHT_PASS_V1',
                  program_id=m.PROGRAM,decision_session=m.SESSION,installation_id=m.INSTALLATION,
                  operation=m.OPERATION,binding_sha256=model['worker_binding_sha256'],
                  mapping_sha256=model['mapping_sha256'],handler_source_sha256=model['handler_source_sha256'],
                  readiness_source_sha256=model['readiness_source_sha256'],
                  observation_source_sha256=model['observation_source_sha256'],
                  observed_at_utc_epoch=NOW,valid_until_utc_epoch=NOW+15,worker_role=role)
    return dict(hostname='Jupiter',platform='Windows',
                runtime={'school':{'runs':[],'campaign_execute':{'readiness':sample,'runs':[]}}})


def publish(c,body,received=NOW,sequence=1,installation=m.INSTALLATION):
    outbound_worker.setup(c)
    with c.ledger.transaction() as db:
        db.execute('INSERT OR REPLACE INTO lab_worker_observations VALUES(?,?,?,?,?,?)',
                   ('jupiter',installation,sequence,received,'fixture-authenticated-poll',canonical(body)))


@pytest.fixture
def system(tmp_path):
    c,s,inputs,_ = build(tmp_path)
    with patch('services.lab_orchestrator.jupiter_managed.settings',
               return_value={'installation_id':m.INSTALLATION}), \
         patch.object(m.time,'time',return_value=NOW):
        reservations={kind:fixed.reserve_fixed(c,kind) for kind in ('train','assess')}
        mapping={k:copy.deepcopy(inputs[k]) for k in ('program_id','decision_session','installation_id',
                  'execution_enabled','data_admission','plan_ref','runtime_package_ref',
                  'root_prospective_authority_ref','runtime_acceptance_ref','runtime_publication_ref','operations')}
        mapping['schema']='ROOT_FIXED_ENROLLED_FOCUSED_MAPPING_V1'
        mapping['controller_reservation_refs']={}
        for kind,value in reservations.items():
            op=value['operation'];owner=value['association']
            mapping['controller_reservation_refs'][kind]=dict(operation_id=op['id'],operation_sha256=digest(op),
                association_sha256=digest(owner),job_id=owner['job_id'],request_id=owner['request_id'],actor=owner['actor'])
        mh=save(c,m.MODEL_MAPPING,mapping)
        model=dict(schema='JUPITER_FIXED_MODEL_BINDING_V1',program_id=m.PROGRAM,decision_session=m.SESSION,
                   installation_id=m.INSTALLATION,execution_enabled=True,worker_binding_sha256='a'*64,
                   mapping_sha256=mh,root_authority_sha256=inputs['root_prospective_authority_ref']['sha256'],
                   handler_source_sha256='b'*64,readiness_source_sha256='c'*64,
                   observation_source_sha256='d'*64,worker_entry_sha256='e'*64)
        save(c,m.MODEL_BINDING,model)
        owner=reservations['train']['association']
        args=dict(program_id=m.PROGRAM,decision_session=m.SESSION,binding_sha256=model['worker_binding_sha256'],
                  mapping_sha256=mh,kind='train',nonce='f'*32,issued_at=NOW,expires_at=NOW+120)
        job=c.queue(m.OPERATION,args,owner['actor'],owner['request_id'])
        task=c.ledger.claim('fixture-controller',lease_seconds=45,operations=True)
        assert task['run_id']==job['id']==owner['job_id']
        record=c.ledger.get('lab_operation',job['id'])
        body=observation(model);publish(c,body)
        def ack(ctrl,jid,operation,reservation=None):
            return dict(outcome='completed',code='FIXTURE_ACK_ONLY_NOT_PROGRESS',
                        model_reservation=reservation,dispatch_acknowledgement_only=True,
                        optimizer_progress_claimed=False)
        with patch.object(m,'wait_for_result',side_effect=ack) as wait:
            yield c,s,model,mapping,reservations,task,record,body,wait


def dispatch(system):
    c,_,_,_,_,task,record,_,_=system
    return adapters.run(c,task,record)


def test_real_reserved_model_cost_and_leased_exact_enrolled_envelope(system):
    c,_,_,_,reserved,task,record,_,wait=system
    before=school.usage(c,m.PROGRAM)
    result=dispatch(system)
    envelope=c.ledger.get('lab_worker_dispatch',task['run_id'])
    assert envelope==dict(job_id=task['run_id'],installation_id=m.INSTALLATION,
                         operation=m.OPERATION,arguments=record['arguments'])
    committed=c.ledger.get(m.DELIVERY,task['run_id'])
    assert committed['association_sha256']==digest(reserved['train']['association'])
    assert committed['reservation_sha256']==digest(reserved['train']['operation'])
    assert result['model_reservation']['cost']=={'loads':1,'updates':32,'exposures':128}
    assert school.usage(c,m.PROGRAM)==before  # Adapter never reserve_fixed/charges again.
    assert result['optimizer_progress_claimed'] is False and 'model_loads' not in result
    with c.ledger._connect() as db:
        fences=db.execute("SELECT body FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(task['run_id'],)).fetchall()
    assert len(fences)==1 and json.loads(fences[0]['body'])['counts']=={}  # Lease fence, not cost proxy.
    wait.assert_called_once()


def test_cached_ack_readback_before_expiry_source_or_readiness_gates_no_reemit(system):
    c,_,_,_,_,task,record,_,_=system
    dispatch(system)
    with c.ledger._connect() as db:before=[tuple(row)for row in db.execute('SELECT * FROM events ORDER BY seq')]
    (c.state/m.MODEL_BINDING).unlink();(c.state/m.MODEL_MAPPING).unlink()
    with patch.object(m.time,'time',return_value=NOW+10000),patch.object(m,'_ready',side_effect=AssertionError('No new source gate')):
        result=m.dispatch(c,task,record)
    assert result['dispatch_acknowledgement_only']
    with c.ledger._connect() as db:assert before==[tuple(row)for row in db.execute('SELECT * FROM events ORDER BY seq')]


@pytest.mark.parametrize('field,value',[('intent','pause'),('intent','stop'),('phase','Training'),
                                       ('control_revision',7),('decision',{'veto':False})])
def test_pause_stop_veto_and_revision_hold_before_dispatch(system,field,value):
    c,s,_,_,_,task,_,_,_=system;school.save(c,s,**{field:value})
    with pytest.raises(Conflict):dispatch(system)
    assert not c.ledger.list('lab_worker_dispatch')
    with c.ledger._connect() as db:assert not db.execute("SELECT 1 FROM events WHERE event='LAB_BUDGET_RESERVED'").fetchone()


@pytest.mark.parametrize('field,value',[('binding_sha256','f'*64),('mapping_sha256','e'*64),
    ('handler_source_sha256','f'*64),('readiness_source_sha256','f'*64),('operation','school_execute'),
    ('observed_at_utc_epoch',NOW-16),('valid_until_utc_epoch',NOW+16)])
def test_authenticated_but_wrong_or_stale_readiness_is_not_execution_authority(system,field,value):
    c,_,_,_,_,_,_,body,_=system
    body=copy.deepcopy(body);body['runtime']['school']['campaign_execute']['readiness'][field]=value;publish(c,body)
    with pytest.raises(Conflict):dispatch(system)
    assert not c.ledger.list('lab_worker_dispatch')


@pytest.mark.parametrize('field,value',[('sid','S-1-5-21-OTHER'),('birth',1.3438319717157966e17),
    ('entry_sha256','f'*64),('parent_command','powershell.exe -ExecutionPolicy Bypass'),
    ('image',r'C:\Other\python.exe')])
def test_actual_registered_role_not_alternate_account_policy_override_or_rounded_birth(system,field,value):
    c,_,_,_,_,_,_,body,_=system
    body=copy.deepcopy(body);body['runtime']['school']['campaign_execute']['readiness']['worker_role'][field]=value;publish(c,body)
    with pytest.raises(Conflict):dispatch(system)
    assert not c.ledger.list('lab_worker_dispatch')


def test_foreign_active_queue_and_wrong_enrolled_installation_hold(system):
    c,_,_,_,_,_,_,body,_=system
    publish(c,body,installation='wrong')
    with pytest.raises(Conflict):dispatch(system)
    publish(c,body)
    c.queue('school_execute',{'operation_id':'lab_'+'9'*32},'fixture-administrator','foreign-held-queue')
    with pytest.raises(Conflict,match='Unrelated'):dispatch(system)


def test_reservation_digest_tamper_and_absent_modelmetadata_refuse(system):
    c,_,model,mapping,_,_,_,_,_=system
    mapping=copy.deepcopy(mapping);mapping['controller_reservation_refs']['train']['reservation_sha256']='wrong'
    model=copy.deepcopy(model);model['mapping_sha256']=save(c,m.MODEL_MAPPING,mapping);save(c,m.MODEL_BINDING,model)
    with pytest.raises(Conflict):dispatch(system)  # Typed immutable args still pin original mapping.
    (c.state/m.MODEL_BINDING).unlink()
    with pytest.raises(Conflict):dispatch(system)


def test_partial_delivery_or_prior_side_effect_fence_never_reemits(system):
    c,_,_,_,_,task,record,_,_=system
    c.ledger.put('lab_worker_dispatch',task['run_id'],dict(job_id=task['run_id'],
        installation_id=m.INSTALLATION,operation=m.OPERATION,arguments=record['arguments']))
    with pytest.raises(Conflict,match='Partial'):dispatch(system)
    assert not c.ledger.list(m.DELIVERY)


def test_nonce_conflict_is_fenced_before_outgoing(system):
    c,_,_,_,_,task,record,_,_=system
    c.ledger.put('jupiter_campaign_execute_nonce',record['arguments']['nonce'],{'foreign':'request'})
    with pytest.raises(Conflict):dispatch(system)
    assert not c.ledger.list('lab_worker_dispatch')


def test_atomic_delivery_rollback_keeps_actual_task_fence_for_reconciliation(system):
    c,_,_,_,_,task,_,_,_=system;original=fixed._put
    def fail(db,ledger,kind,key,value):
        if kind=='lab_worker_dispatch':raise OSError('fixture delivery commit failure')
        return original(db,ledger,kind,key,value)
    with patch.object(fixed,'_put',side_effect=fail):
        with pytest.raises(OSError):dispatch(system)
    assert not c.ledger.list(m.DELIVERY) and not c.ledger.list('lab_worker_dispatch')
    with c.ledger._connect() as db:assert db.execute("SELECT 1 FROM events WHERE event='LAB_BUDGET_RESERVED'").fetchone()
    with pytest.raises(Conflict):dispatch(system)  # Original fence cannot reserve again.


def test_exact4_ack_only_and_unknown_timeout_never_claim_optimizer_progress(system):
    c,_,_,_,_,task,_,_,_=system
    wire=dict(job_id=task['run_id'],operation=m.OPERATION,outcome='completed',code='OWNER_COMMITTED')
    c.ledger.put('lab_worker_result',task['run_id'],wire)
    assert m._wire_result(c,task['run_id'],m.OPERATION)==wire
    with patch.object(m.time,'monotonic',side_effect=[0,361]):
        result=REAL_WAIT(c,task['run_id'],m.OPERATION)
    assert result['outcome']=='needs_reconciliation' and result['optimizer_progress_claimed'] is False
    with pytest.raises(Conflict):m._wire_result(c,task['run_id'],'school_control')


def test_model_control_routes_exact_owner_after_start_ttl_and_metadata_expiry(system):
    c,s,_,_,reserved,_,_,_,_=system
    dispatch(system);owner=reserved['train']['association']
    stopped=school.save(c,s,intent='stop',control_revision=7)
    (c.state/m.MODEL_BINDING).unlink();(c.state/m.MODEL_MAPPING).unlink()
    m.queue_owned_controls(c,stopped)
    task=c.ledger.claim('fixture-stop-controller',lease_seconds=45,operations=True)
    record=c.ledger.get('lab_operation',task['run_id'])
    assert record['operation']=='school_control'
    with patch.object(m.time,'time',return_value=NOW+10000),patch.object(m,'_ready',side_effect=AssertionError('No fresh start required')):
        result=adapters.run(c,task,record)
    envelope=c.ledger.get('lab_worker_dispatch',task['run_id'])
    assert envelope['arguments']=={'run_id':owner['id'],'control':'stop'}
    assert result['dispatch_acknowledgement_only'] and not result['optimizer_progress_claimed']
    assert school.usage(c,m.PROGRAM)['loads']==2


def test_selector_requires_source_bound_focused_rows_and_never_default_cfg_substitution(system):
    c,_,model,_,reserved,_,_,body,_=system
    dispatch(system);owner=reserved['train']['association']
    body=copy.deepcopy(body);runtime=body['runtime']['school']
    runtime['runs']=[{'id':owner['id'],'state':'training','updates':999}]
    assert m.select_observed_runs(c,body)==[]
    source=dict(program_id=m.PROGRAM,installation_id=m.INSTALLATION,
                binding_sha256=model['worker_binding_sha256'],mapping_sha256=model['mapping_sha256'],
                handler_source_sha256=model['handler_source_sha256'],
                observation_source_sha256=model['observation_source_sha256'],
                enrolled_job_id=owner['job_id'],run_id=owner['id'])
    runtime['campaign_execute']['runs']=[dict(source=source,observation=dict(id=owner['id'],state='training',updates=1))]
    selected=m.select_observed_runs(c,body)
    assert len(selected)==1 and selected[0]['updates']==1
    runtime['campaign_execute']['runs'][0]['source']['mapping_sha256']='f'*64
    with pytest.raises(Conflict):m.select_observed_runs(c,body)


def test_stop_phase_not_declared_complete_from_ack_or_unobserved_owner(system):
    c,s,_,_,_,_,_,_,_=system;dispatch(system)
    with patch.object(outbound_worker,'observation',return_value={'connectivity':'offline','stale':True}):
        assert m.unresolved_owned_controls(c,dict(s,intent='stop')) is True


def test_actual_expired_task_lease_cannot_create_dispatch(system):
    c,_,_,_,_,task,_,_,_=system
    with c.ledger.transaction() as db:
        db.execute('UPDATE tasks SET lease_until=0 WHERE run_id=?',(task['run_id'],))
    with pytest.raises(Conflict):dispatch(system)
    assert not c.ledger.list('lab_worker_dispatch') and not c.ledger.list(m.DELIVERY)


def test_actual_worker_run_once_commits_ack_only_receipt(system):
    c,_,_,_,_,task,_,_,_=system
    from services.lab_orchestrator import worker
    c.ledger.action(task['run_id'],'pause')
    c.ledger.action(task['run_id'],'resume')
    result=worker.run_once(c)
    assert result['id']==task['run_id'] and result['state']=='completed'
    assert len(result['receipts'])==1
    receipt=result['receipts'][0]
    assert receipt['operation']==m.OPERATION and receipt['dispatch_acknowledgement_only'] is True
    assert 'training_started' not in receipt and receipt['result']['optimizer_progress_claimed'] is False
    assert c.ledger.get('lab_worker_dispatch',task['run_id'])['operation']==m.OPERATION


def test_paused_owner_settles_pause_but_never_stop(system):
    c,s,model,_,reserved,_,_,body,_=system
    dispatch(system);owner=reserved['train']['association']
    body=copy.deepcopy(body);body.update(connectivity='online',stale=False)
    source=dict(program_id=m.PROGRAM,installation_id=m.INSTALLATION,
                binding_sha256=model['worker_binding_sha256'],mapping_sha256=model['mapping_sha256'],
                handler_source_sha256=model['handler_source_sha256'],
                observation_source_sha256=model['observation_source_sha256'],
                enrolled_job_id=owner['job_id'],run_id=owner['id'])
    body['runtime']['school']['campaign_execute']['runs']=[dict(source=source,
         observation=dict(id=owner['id'],state='paused',process_alive=False,publication={'verified':True}))]
    with patch.object(outbound_worker,'observation',return_value=body):
        assert m.unresolved_owned_controls(c,dict(s,intent='pause')) is False
        assert m.unresolved_owned_controls(c,dict(s,intent='stop')) is True
