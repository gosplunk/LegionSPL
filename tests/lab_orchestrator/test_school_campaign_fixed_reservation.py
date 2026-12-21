"""Real temporary SQLite counters/immutability; fictional Root inputs, no jobs/models."""
import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
import pytest

from services.lab_orchestrator import school
from services.lab_orchestrator import school_campaign_fixed_reservation as m
from services.lab_orchestrator.controller import Controller
from spl_qlora_model_lab.store import Conflict, digest

NOW = 1793849900.0
ROOT = Path(__file__).resolve().parents[2]


def encoded(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def save(c, name, value):
    path = c.state / name
    raw = encoded(value); path.write_bytes(raw); path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()


def build(tmp_path):
    c = Controller(tmp_path / 'isolated-reservation.db', ROOT / 'config/lab-registry.v1.json')
    caps = dict.fromkeys(school.COUNTERS, 0)
    caps.update(loads=2, updates=32, exposures=128, responses=12)
    plan = {'id': 'lab_' + '9'*32, 'envelope': caps, 'limits': {'automatic_execution_retries': 0}}
    sh = digest({k:v for k,v in plan.items() if k != 'id'})
    grant = dict(id=m.PROGRAM, syllabus_sha256=sh, actor='fixture-administrator',
                 authorized_at=NOW-1000, envelope=caps)
    s = dict(id=m.PROGRAM, worker='jupiter', actor=grant['actor'], intent='run',
             control_revision=6, phase='Blocked', decision={'veto': True},
             authorization=digest(grant), syllabus_sha256=sh, syllabus_id=plan['id'],
             active=[], history=[{'existing': 'UNCHANGED_FIXTURE_HISTORY'}])
    c.ledger.put('training_syllabus', plan['id'], plan)
    c.ledger.put('training_program_authorization', m.PROGRAM, grant)
    c.ledger.put('training_program', m.PROGRAM, s)
    root = r'E:\Legion\ornith-managed\programs' + '\\' + m.PROGRAM
    ref = lambda name,sha: {'path': root+'\\fixture-only-not-real-admission\\'+name, 'sha256':sha}
    plan_ref = ref('plan.json','a'*64); runtime_ref = ref('package.json','b'*64)
    ids = {'train':'lab_'+'2'*32, 'assess':'lab_'+'3'*32}
    authority = dict(kind='ROOT_PROSPECTIVE_FOCUSED32_AUTHORITY_NOT_UI_APPROVAL',
                     decision='AUTHORIZE_FIXED_WORKER_DERIVATION_AND_ONE_CYCLE',
                     program_id=m.PROGRAM, allowed_derivation='focused-worker-derived-v1',
                     budget={'loads':2,'updates':32,'exposures':128,'responses':12,'native_searches':0},
                     allow_matched_saved_baseline_credit=True, operation_ids=ids,
                     plan_sha256=plan_ref['sha256'], runtime_package_ref=runtime_ref)
    ah = save(c,m.COPIES['root_prospective_authority_ref'],authority)
    acceptance = dict(decision='ACCEPT_ONE_FOCUSED_BREADTH32_CYCLE',runtime_package_ref=runtime_ref)
    acceptance_sha = save(c,m.COPIES['runtime_acceptance_ref'],acceptance)
    publication = dict(verified=True,runtime_package_sha256=runtime_ref['sha256'])
    publication_sha = save(c,m.COPIES['runtime_publication_ref'],publication)
    inputs = dict(schema='ROOT_FIXED_FOCUSED_RESERVATION_INPUTS_V1',
                  program_id=m.PROGRAM,decision_session=m.SESSION,installation_id=m.INSTALLATION,
                  execution_enabled=True,data_admission=True,
                  original_authorization_sha256=digest(grant),original_syllabus_sha256=sh,
                  plan_ref=plan_ref,runtime_package_ref=runtime_ref,
                  root_prospective_authority_ref=ref('authority.json',ah),
                  runtime_acceptance_ref=ref('acceptance.json',acceptance_sha),
                  runtime_publication_ref=ref('publication.json',publication_sha),
                  operations={k:dict(kind=k,run_id=oid,configuration_projection_sha256=str(i)*64,
                                    prospective_authority_sha256=ah,
                                    configuration_derivation='focused-worker-derived-v1')
                              for i,(k,oid) in enumerate(ids.items(),4)})
    save(c,m.INPUTS,inputs)
    return c,s,inputs,authority


@pytest.fixture
def system(tmp_path):
    c,s,inputs,authority = build(tmp_path)
    with patch('services.lab_orchestrator.jupiter_managed.settings',
               return_value={'installation_id':m.INSTALLATION}), \
         patch.object(m.time,'time',return_value=NOW), \
         patch.object(c,'queue',side_effect=AssertionError('No queue from reservation helper')):
        yield c,s,inputs,authority


def test_actual_counter_reservations_and_unchanged_legacy_dispatch_contract(system):
    c,s,inputs,_ = system
    train = m.reserve_fixed(c,'train'); assess = m.reserve_fixed(c,'assess')
    assert train['created'] is True and assess['created'] is True
    used = school.usage(c,m.PROGRAM)
    assert used == dict(dict.fromkeys(school.COUNTERS,0),loads=2,updates=32,exposures=128,responses=12)
    assert school.get(c,m.PROGRAM) == s  # No active/history/veto/revision mutation.
    assert not c.ledger.list('lab_operation') and not c.ledger.list('lab_worker_dispatch')
    assert not c.ledger.runs()
    for result in (train,assess):
        op = result['operation']; association = result['association']
        assert op['cost'] == m.COST[op['kind']]
        assert school.assert_dispatch(c,op['id'],op['job_id']) == op
        expected = 'lab_'+hashlib.sha256((s['actor']+'\0'+'school-'+op['id'][4:]).encode()).hexdigest()[:32]
        assert op['job_id'] == expected
        assert association == m.association(c,op['id'])
        assert 'mapping_sha256' not in op['payload']
        assert op['authorization_sha256'] == s['authorization']
        assert op['syllabus_sha256'] == s['syllabus_sha256']


def test_exact_duplicate_preserves_charge_entities_and_all_events(system):
    c,_,_,_ = system
    first = m.reserve_fixed(c,'train')
    with c.ledger._connect() as db: before = [tuple(r) for r in db.execute('SELECT * FROM events ORDER BY seq')]
    duplicate = m.reserve_fixed(c,'train')
    assert duplicate == dict(first,created=False)
    with c.ledger._connect() as db: assert before == [tuple(r) for r in db.execute('SELECT * FROM events ORDER BY seq')]


@pytest.mark.parametrize('kind,counter,prior',[('train','loads',2),('train','updates',1),
                                            ('train','exposures',1),('assess','responses',1)])
def test_original_caps_block_new_charge_without_modifying_prior_cost(system,kind,counter,prior):
    c,_,_,_ = system
    with c.ledger.transaction() as db:
        c.ledger._event(db,m.PROGRAM,'PROGRAM_RESERVED',{'id':'prior-original','cost':{counter:prior}})
    before = school.usage(c,m.PROGRAM)
    with pytest.raises(Conflict,match='allowance exhausted'): m.reserve_fixed(c,kind)
    assert school.usage(c,m.PROGRAM) == before
    assert not c.ledger.list('school_operation') and not c.ledger.list(m.ASSOCIATION)


@pytest.mark.parametrize('field,value',[('intent','pause'),('intent','stop'),('control_revision',7),
                                       ('phase','Training'),('worker','granite-amd'),('actor','other'),
                                       ('authorization','f'*64),('decision',{'veto':False})])
def test_original_grant_control_and_held_veto_fail_closed(system,field,value):
    c,s,_,_ = system
    school.save(c,s,**{field:value})
    with pytest.raises(Conflict): m.reserve_fixed(c,'train')
    assert school.usage(c,m.PROGRAM) == dict.fromkeys(school.COUNTERS,0)
    assert not c.ledger.list(m.ASSOCIATION)


@pytest.mark.parametrize('field,value',[('execution_enabled',False),('data_admission',False),
                                       ('original_authorization_sha256','e'*64),
                                       ('original_syllabus_sha256','f'*64),
                                       ('decision_session','foreign')])
def test_final_root_admission_and_original_association_pins_required(system,field,value):
    c,_,inputs,_ = system
    changed = copy.deepcopy(inputs); changed[field]=value;save(c,m.INPUTS,changed)
    with pytest.raises(Conflict): m.reserve_fixed(c,'train')
    assert not c.ledger.list('school_operation')


def test_root_source_copy_tamper_and_nonprivate_file_rejected(system):
    c,_,_,_ = system
    authority = c.state/m.COPIES['root_prospective_authority_ref']
    original = authority.read_bytes(); authority.write_bytes(original+b' ')
    with pytest.raises(Conflict): m.reserve_fixed(c,'train')
    authority.write_bytes(original); (c.state/m.INPUTS).chmod(0o644)
    with pytest.raises(Conflict): m.reserve_fixed(c,'train')
    assert not c.ledger.list('school_operation')


def test_no_dynamic_cost_or_kind_or_extra_inputs(system):
    c,_,inputs,_ = system
    for kind in ('baseline','resume',None,True,[],{}):
        with pytest.raises(Conflict): m.reserve_fixed(c,kind)
    changed = copy.deepcopy(inputs); changed['cost']={'loads':0};save(c,m.INPUTS,changed)
    with pytest.raises(Conflict): m.reserve_fixed(c,'train')


def test_ambiguous_partial_entity_never_repaired_or_charged(system):
    c,_,inputs,_ = system; oid=inputs['operations']['train']['run_id']
    partial={'id':oid,'program_id':m.PROGRAM,'scope':'UNKNOWN_KEEP'}
    c.ledger.put('school_operation',oid,partial)
    with pytest.raises(Conflict,match='Partial'): m.reserve_fixed(c,'train')
    assert c.ledger.get('school_operation',oid)==partial
    assert school.usage(c,m.PROGRAM)==dict.fromkeys(school.COUNTERS,0)
    assert not c.ledger.list(m.ASSOCIATION)


def test_ambiguous_partial_event_retained_without_extra_reservation(system):
    c,_,inputs,_=system;oid=inputs['operations']['train']['run_id']
    with c.ledger.transaction() as db:
        c.ledger._event(db,m.PROGRAM,'PROGRAM_RESERVED',{'id':oid,'cost':{'loads':1}})
    with pytest.raises(Conflict,match='Partial'):m.reserve_fixed(c,'train')
    assert school.usage(c,m.PROGRAM)['loads']==1
    assert not c.ledger.list('school_operation')


def test_all_accounting_and_owner_entities_rollback_together(system):
    c,_,_,_=system;original=c.ledger._event
    def fail(db,pid,event,body=None):
        if event==m.OWNER_EVENT:raise OSError('fixture commit-stage failure')
        return original(db,pid,event,body)
    with patch.object(c.ledger,'_event',side_effect=fail):
        with pytest.raises(OSError):m.reserve_fixed(c,'train')
    assert school.usage(c,m.PROGRAM)==dict.fromkeys(school.COUNTERS,0)
    assert not c.ledger.list('school_operation') and not c.ledger.list(m.ASSOCIATION)


def test_foreign_scoped_owner_and_unsettled_original_owner_refuse(system):
    c,s,_,_=system
    foreign={'id':'lab_'+'f'*32,'program_id':'foreign'}
    c.ledger.put(m.ASSOCIATION,foreign['id'],foreign)
    with pytest.raises(Conflict):m.reserve_fixed(c,'train')
    assert not c.ledger.list('school_operation')
    # A separate fixture covers the original active-owner branch without touching history.


def test_existing_original_owner_requires_settled_publication(system):
    c,s,_,_=system
    old='lab_'+'e'*32;school.save(c,s,active=[old])
    for observed in [dict(program_id=m.PROGRAM,state='training'),
                     dict(program_id='foreign',state='completed',publication={'verified':True}),
                     dict(program_id=m.PROGRAM,state='completed',publication={'verified':False})]:
        with patch.object(school,'operation',return_value=observed):
            with pytest.raises(Conflict):m.reserve_fixed(c,'train')
    assert not c.ledger.list('school_operation')


def test_static_input_drift_cannot_rebind_same_fixed_run_or_charge_again(system):
    c,_,inputs,_=system
    m.reserve_fixed(c,'train');before=school.usage(c,m.PROGRAM)
    changed=copy.deepcopy(inputs)
    changed['operations']['train']['configuration_projection_sha256']='f'*64
    save(c,m.INPUTS,changed)
    with pytest.raises(Conflict):m.reserve_fixed(c,'train')
    assert school.usage(c,m.PROGRAM)==before


def test_input_drift_during_transaction_rolls_back(system):
    c,_,_,_=system;real=m._load_inputs
    first=real(c);changed=(copy.deepcopy(first[0]),'f'*64)
    with patch.object(m,'_load_inputs',side_effect=[first,changed]):
        with pytest.raises(Conflict):m.reserve_fixed(c,'train')
    assert school.usage(c,m.PROGRAM)==dict.fromkeys(school.COUNTERS,0)


def test_two_controllers_concurrently_charge_one_fixed_operation_once(system):
    c,_,_,_=system
    other=Controller(c.ledger.path,c.registry_path)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda ctrl:m.reserve_fixed(ctrl,'train'),[c,other]))
    assert sorted(result['created'] for result in results)==[False,True]
    assert school.usage(c,m.PROGRAM)['loads']==1
    assert len(c.ledger.list(m.ASSOCIATION))==1


def test_readonly_duplicate_is_not_new_start_authority_after_boundary(system):
    c,_,_,_=system
    first=m.reserve_fixed(c,'train')
    with patch.object(m.time,'time',return_value=m.END):
        assert m.reserve_fixed(c,'train')==dict(first,created=False)
        with pytest.raises(Conflict):m.reserve_fixed(c,'assess')
    assert school.usage(c,m.PROGRAM)['loads']==1


def test_pending_fixed_reservation_does_not_break_or_queue_generic_observer(system):
    c,_,_,_=system
    result=m.reserve_fixed(c,'train');op=result['operation']
    assert m.pending_delivery(c,op) is True
    assert m.pending_delivery(c,{'id':'lab_'+'f'*32}) is False
    from services.lab_orchestrator import school_native
    with patch.object(school_native,'call',side_effect=AssertionError('No old runtime query')):
        school_native.observe(c)
    assert not c.ledger.list('lab_operation')


def test_only_exact_future_typed_delivery_leaves_pending_selector(system):
    c,_,_,_=system
    result=m.reserve_fixed(c,'train');op=result['operation'];owner=result['association']
    args=dict(program_id=m.PROGRAM,decision_session=m.SESSION,binding_sha256='a'*64,
              mapping_sha256='b'*64,kind='train',nonce='c'*32,issued_at=NOW,expires_at=NOW+120)
    record=dict(operation='school_campaign_execute',actor=owner['actor'],
                request_id=owner['request_id'],arguments=args)
    c.ledger.put('lab_operation',owner['job_id'],record)
    c.ledger.create_run(owner['job_id'],'fixture-campaign','fixture-checkpoint',[owner['job_id']])
    assert m.pending_delivery(c,op) is False
    with patch.object(c,'inspect',return_value=dict(operation='school_execute')):
        with pytest.raises(Conflict):m.pending_delivery(c,op)


@pytest.mark.parametrize('orphan', ['spec_only', 'run_without_spec', 'run_without_task'])
def test_partial_typed_queue_is_reconcile_only_never_silently_hidden(system,orphan):
    c,_,_,_=system
    result=m.reserve_fixed(c,'train');op=result['operation'];owner=result['association']
    if orphan=='spec_only':
        c.ledger.put('lab_operation',owner['job_id'],{'operation':'school_campaign_execute'})
    elif orphan=='run_without_spec':
        c.ledger.create_run(owner['job_id'],'fixture-campaign','fixture-checkpoint',[owner['job_id']])
    else:
        c.ledger.put('lab_operation',owner['job_id'],{'operation':'school_campaign_execute'})
        with c.ledger.transaction() as db:
            db.execute('INSERT INTO runs(id,campaign_id,checkpoint_id,state,created,updated) VALUES(?,?,?,?,?,?)',
                       (owner['job_id'],'fixture-campaign','fixture-checkpoint','QUEUED',NOW,NOW))
    with c.ledger._connect() as db:
        before=[tuple(row)for row in db.execute('SELECT * FROM events ORDER BY seq')]
    with pytest.raises(Conflict,match='Partial fixed typed queue'):m.pending_delivery(c,op)
    with c.ledger._connect() as db:
        assert before==[tuple(row)for row in db.execute('SELECT * FROM events ORDER BY seq')]
    assert school.usage(c,m.PROGRAM)['loads']==1
