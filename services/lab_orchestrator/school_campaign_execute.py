"""Fixed enrolled model delivery using existing real program reservations."""
import copy
import hashlib
import json
import shlex
import time
from pathlib import PureWindowsPath
from . import school
from . import school_campaign_fixed_reservation as fixed
from .contracts import JOB_ID
from spl_qlora_model_lab.store import digest
import math
import re

from spl_qlora_model_lab.store import Conflict

OPERATION = 'school_campaign_execute'
PROGRAM = 'lab_95e16491cfffb8e82ff8ab09381a7002'
SESSION = '01a1a4d4-9832-7873-b6d8-e52daa579b82'
END = 1794025500.0  # Original pause-lead boundary; not a new episode clock.
FIELDS = frozenset(('program_id', 'decision_session', 'binding_sha256',
                    'mapping_sha256', 'kind', 'nonce', 'issued_at', 'expires_at'))


def validate_arguments(args):
    """Static shape only, so retained identities do not change after TTL expiry."""
    if type(args) is not dict or set(args) != FIELDS:
        raise ValueError('Campaign execution argument fields differ')
    if args['program_id'] != PROGRAM or args['decision_session'] != SESSION:
        raise ValueError('Campaign execution scope differs')
    for name in ('binding_sha256', 'mapping_sha256'):
        if type(args[name]) is not str or not re.fullmatch(r'[a-f0-9]{64}', args[name]):
            raise ValueError('Invalid campaign execution binding: ' + name)
    if type(args['kind']) is not str or args['kind'] not in ('train', 'assess'):
        raise ValueError('Unsupported fixed campaign execution kind')
    if type(args['nonce']) is not str or not re.fullmatch(r'[a-f0-9]{32}', args['nonce']):
        raise ValueError('Invalid campaign execution nonce')
    for name in ('issued_at', 'expires_at'):
        value = args[name]
        if type(value) not in (int, float):
            raise ValueError('Invalid campaign execution time')
        try:
            finite = math.isfinite(value)
        except OverflowError:
            finite = False
        if not finite:
            raise ValueError('Invalid campaign execution time')
    if not (0 < args['issued_at'] < args['expires_at'] <= END
            and args['expires_at'] - args['issued_at'] <= 120):
        raise ValueError('Campaign execution validity bound differs')
    return args


# Separate administrator-installed model metadata; original preflight binding is untouched.
MODEL_BINDING = 'jupiter-focused-model-binding.json'
MODEL_MAPPING = 'jupiter-focused-model-mapping.json'
DELIVERY = 'jupiter_focused_execute_delivery'
CONTROL_DELIVERY = 'jupiter_focused_control_delivery'
SID = 'S-1-5-21-3000351081-1186374988-12894216-1001'
WORKER = PureWindowsPath(r'C:\Users\operator\AppData\Local\LegionTrainingWorker')
POWERSHELL = PureWindowsPath(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
MODEL_FIELDS = {'schema','program_id','decision_session','installation_id','execution_enabled',
                'worker_binding_sha256','mapping_sha256','root_authority_sha256',
                'handler_source_sha256','readiness_source_sha256','observation_source_sha256',
                'worker_entry_sha256'}
INSTALLATION = '139ebb8ad9ea45c3af60dfc8a22c9736'


def need(value, why):
    if not value:
        raise Conflict(why)


def _get(c, kind, key):
    try:
        return c.ledger.get(kind, key)
    except KeyError:
        return None


def _metadata(c, args):
    try:
        model, _ = fixed._protected(c, MODEL_BINDING)
        mapping, mapping_sha = fixed._protected(c, MODEL_MAPPING)
    except (OSError, ValueError) as exc:
        raise Conflict('Protected fixed model metadata unavailable') from exc
    need(set(model) == MODEL_FIELDS and model['schema'] == 'JUPITER_FIXED_MODEL_BINDING_V1'
         and model['program_id'] == PROGRAM and model['decision_session'] == SESSION
         and model['installation_id'] == INSTALLATION and model['execution_enabled'] is True,
         'Exact enabled installed model binding required')
    for key in ('worker_binding_sha256','mapping_sha256','root_authority_sha256',
                'handler_source_sha256','readiness_source_sha256','observation_source_sha256','worker_entry_sha256'):
        need(fixed.hash_value(model[key]), 'Invalid installed fixed model source pin')
    need(args['binding_sha256'] == model['worker_binding_sha256']
         and args['mapping_sha256'] == model['mapping_sha256'] == mapping_sha,
         'Exact installed worker binding/mapping required')
    need(mapping.get('schema') == 'ROOT_FIXED_ENROLLED_FOCUSED_MAPPING_V1'
         and mapping.get('program_id') == PROGRAM and mapping.get('decision_session') == SESSION
         and mapping.get('installation_id') == INSTALLATION
         and mapping.get('execution_enabled') is True and mapping.get('data_admission') is True
         and 'binding_sha256' not in mapping, 'Final acyclic admitted mapping required')
    need(mapping.get('root_prospective_authority_ref',{}).get('sha256') == model['root_authority_sha256'],
         'Installed Root authority differs')
    need(type(mapping.get('operations')) is dict and set(mapping['operations']) == {'train','assess'}
         and type(mapping.get('controller_reservation_refs')) is dict
         and set(mapping['controller_reservation_refs']) == {'train','assess'},
         'Fixed mapping must pin both original model reservations')
    return model, mapping


def _reservation(c, mapping, kind):
    slot = mapping['operations'][kind]
    need(type(slot) is dict and slot.get('kind') == kind
         and type(slot.get('run_id')) is str and JOB_ID.fullmatch(slot['run_id']),
         'Fixed mapping run differs')
    owner = fixed.association(c, slot['run_id'])
    op = c.ledger.get('school_operation', slot['run_id'])
    expected = dict(operation_id=op['id'],operation_sha256=digest(op),association_sha256=digest(owner),
                    job_id=owner['job_id'],request_id=owner['request_id'],actor=owner['actor'])
    need(mapping['controller_reservation_refs'][kind] == expected
         and op['program_id'] == PROGRAM and op['worker'] == 'jupiter' and op['kind'] == kind
         and op['cost'] == fixed.COST[kind]
         and owner['operation_sha256'] == digest(op), 'Exact original model reservation association differs')
    for key in ('plan_ref','runtime_package_ref','root_prospective_authority_ref',
                'runtime_acceptance_ref','runtime_publication_ref'):
        need(op['payload'][key] == mapping[key], 'Reservation static Root input differs')
    need(slot.get('configuration_projection_sha256') == op['payload']['configuration_projection_sha256']
         and slot.get('prospective_authority_sha256') == mapping['root_prospective_authority_ref']['sha256']
         and slot.get('configuration_derivation') == op['payload']['configuration_derivation'],
         'Fixed projected operation/authority differs')
    return op, owner


def _role(role, model):
    keys = {'pid','birth','parent_pid','parent_birth','sid','image','command',
            'parent_image','parent_command','entry_sha256'}
    need(type(role) is dict and set(role) == keys and role['sid'] == SID
         and role['entry_sha256'] == model['worker_entry_sha256'], 'Registered worker source/role differs')
    for key, bound in (('pid',2**32),('parent_pid',2**32),('birth',2**64),('parent_birth',2**64)):
        need(type(role[key]) is int and 0 < role[key] < bound, 'Actual worker PID/birth unavailable')
    need(role['pid'] != role['parent_pid'] and type(role['image']) is str
         and PureWindowsPath(role['image']) == PureWindowsPath(r'C:\Users\operator\AppData\Local\Programs\Python\Python312\python.exe')
         and PureWindowsPath(role['parent_image']) == POWERSHELL, 'Original worker launcher differs')
    def argv(value):
        need(type(value) is str and len(value) < 32768, 'Worker command unavailable')
        return [v.strip('"') for v in shlex.split(value,posix=False)]
    command = argv(role['command']); parent = argv(role['parent_command'])
    need(len(command) == 2 and PureWindowsPath(command[0]) == PureWindowsPath(role['image'])
         and PureWindowsPath(command[1]) == WORKER/'agent.py'
         and parent == [str(POWERSHELL),'-NoProfile','-NonInteractive','-File',str(WORKER/'run.ps1')],
         'Original registered launcher without policy override required')


def _ready(c, model):
    now = time.time()
    try:
        with c.ledger._connect() as db:
            row = db.execute("SELECT * FROM lab_worker_observations WHERE worker='jupiter'").fetchone()
    except Exception as exc:
        raise Conflict('Authenticated worker source-readiness observation unavailable') from exc
    need(row is not None and row['installation'] == INSTALLATION and type(row['sequence']) is int
         and row['sequence'] > 0 and type(row['received']) in (int,float)
         and math.isfinite(row['received']) and row['received'] <= now+3
         and 0 <= now-row['received'] <= 45, 'Authenticated enrolled poll stale/future')
    value = json.loads(row['body'])
    need(value.get('platform') == 'Windows' and value.get('hostname','').casefold() == 'jupiter',
         'Authenticated observed host differs')
    sample = ((value.get('runtime') or {}).get('school') or {}).get('campaign_execute',{}).get('readiness')
    fields = {'schema','program_id','decision_session','installation_id','operation',
              'binding_sha256','mapping_sha256','handler_source_sha256','readiness_source_sha256',
              'observation_source_sha256','observed_at_utc_epoch','valid_until_utc_epoch','worker_role'}
    need(type(sample) is dict and set(sample) == fields
         and sample['schema'] == 'SOURCE_ROLE_BOUND_FIXED_EXECUTE_HANDLER_NOT_MODEL_OR_PREFLIGHT_PASS_V1'
         and sample['program_id'] == PROGRAM and sample['decision_session'] == SESSION
         and sample['installation_id'] == INSTALLATION and sample['operation'] == OPERATION,
         'Supported fixed execute handler is not advertised')
    for observed, bound in (('binding_sha256','worker_binding_sha256'),('mapping_sha256','mapping_sha256'),
                            ('handler_source_sha256','handler_source_sha256'),
                            ('readiness_source_sha256','readiness_source_sha256'),
                            ('observation_source_sha256','observation_source_sha256')):
        need(sample[observed] == model[bound], 'Actual worker advertised source/mapping differs')
    at = sample['observed_at_utc_epoch']; until = sample['valid_until_utc_epoch']
    need(all(type(v) in (int,float) and math.isfinite(v) for v in (at,until))
         and at <= now+3 and at >= row['received']-45
         and -3 <= now-at < 15 and now < until <= END and 0 < until-at <= 15,
         'Worker source-readiness sample stale/future/unbounded')
    _role(sample['worker_role'],model)
    return {'installation_id':INSTALLATION,'sequence':row['sequence'],'received':row['received'],
            'sample_observed_at':at,'sample_valid_until':until}


def _queue_clear(c, task_id):
    with c.ledger._connect() as db:
        rows = db.execute("SELECT e.body FROM entities e JOIN runs r ON r.id=e.id "
                          "WHERE e.kind='lab_operation' AND r.state IN ('QUEUED','RUNNING','PAUSED','RECOVERY_REQUIRED')").fetchall()
    for row in rows:
        value = json.loads(row['body'])
        need(value['id'] == task_id or value['operation'] in {'inventory','training_observe'},
             'Unrelated queued/active controller operation holds model dispatch')


def _gates(c, task, record, args):
    need(args['issued_at'] <= time.time()+3 and time.time() < args['expires_at']
         and time.time() < END, 'Fixed execute request expired/future/window closed')
    model, mapping = _metadata(c,args)
    op, owner = _reservation(c,mapping,args['kind'])
    need(task['run_id'] == op['job_id'] and record['actor'] == owner['actor']
         and record['request_id'] == owner['request_id'], 'Exact reserved typed task/caller required')
    s = school.get(c,PROGRAM)
    need(s['worker'] == 'jupiter' and s['intent'] == 'run' and s.get('control_revision') == 6
         and s['phase'] == 'Blocked' and (s.get('decision') or {}).get('veto') is True,
         'Original RUN/rev6/held general veto differs')
    need(school.retained_start(c,s) is not None, 'Original retained program grant unavailable')
    need(school.assert_dispatch(c,op['id'],task['run_id']) == op, 'Original model grant/reservation dispatch differs')
    from .jupiter_managed import settings
    need(settings(c)['installation_id'] == INSTALLATION, 'Original enrollment differs')
    _queue_clear(c,task['run_id'])
    ready = _ready(c,model)
    return model, op, owner, ready


def _wire_result(c, jid, operation):
    result = _get(c,'lab_worker_result',jid)
    if result is None:
        return None
    need(type(result) is dict and set(result) == {'job_id','operation','outcome','code'}
         and result['job_id'] == jid and result['operation'] == operation
         and result['outcome'] in {'completed','blocked','failed'}
         and type(result['code']) is str and re.fullmatch('[A-Z0-9_]{1,80}',result['code']),
         'Exact enrolled terminal acknowledgement required')
    return result


def wait_for_result(c, jid, operation, reservation=None):
    deadline = time.monotonic()+360
    while time.monotonic() < deadline:
        result = _wire_result(c,jid,operation)
        if result is not None:
            return {'outcome':result['outcome'],'code':result['code'],'worker':'jupiter',
                    'dispatch_acknowledgement_only':True,'optimizer_progress_claimed':False,
                    'model_reservation':reservation}
        time.sleep(.5)
    return {'outcome':'needs_reconciliation','code':'FIXED_EXECUTE_ACK_UNKNOWN_NO_REPLAY',
            'worker':'jupiter','dispatch_acknowledgement_only':True,'optimizer_progress_claimed':False,
            'model_reservation':reservation}


def _prior(c, envelope, entity):
    dispatched = _get(c,'lab_worker_dispatch',envelope['job_id'])
    delivery = _get(c,entity,envelope['job_id'])
    if dispatched is None and delivery is None:
        return None
    need(dispatched == envelope and delivery is not None
         and delivery['envelope_sha256'] == digest(envelope), 'Partial/different delivery is reconcile-only')
    owner = fixed.association(c,delivery['operation_id'])
    need(delivery['association_sha256'] == digest(owner)
         and delivery['reservation_sha256'] == owner['operation_sha256'],
         'Original delivery reservation association differs')
    return delivery


def dispatch(c, task, record):
    need(type(task) is dict and type(task.get('run_id')) is str and JOB_ID.fullmatch(task['run_id']),
         'Exact campaign execute task ID required')
    need(type(record) is dict and record.get('operation') == OPERATION
         and c.ledger.get('lab_operation',task['run_id']) == record, 'Exact retained typed execute task required')
    args = validate_arguments(record['arguments'])
    envelope = dict(job_id=task['run_id'],installation_id=INSTALLATION,operation=OPERATION,arguments=args)
    old = _prior(c,envelope,DELIVERY)
    if old is not None:  # Reconcile original ACK only; no freshness/metadata replay.
        return wait_for_result(c,task['run_id'],OPERATION,old['model_reservation'])
    with school.locked(c):
        model, op, owner, ready = _gates(c,task,record,args)
        nonce = dict(program_id=PROGRAM,decision_session=SESSION,job_id=task['run_id'],
                     operation_id=op['id'],request_sha256=digest(args),reservation_sha256=digest(op))
        c.ledger.put('jupiter_campaign_execute_nonce',args['nonce'],nonce)  # Original immutable CAS.
        c.reserve(task)  # Original task/lease side-effect fence, NOT the model charge.
        again = _gates(c,task,record,args)
        need(again[:3] == (model,op,owner), 'Source/reservation changed after task fence; reconcile')
        budget = {'operation_id':op['id'],'reservation_sha256':digest(op),'cost':op['cost']}
        delivery = dict(program_id=PROGRAM,operation_id=op['id'],job_id=task['run_id'],
                        envelope_sha256=digest(envelope),reservation_sha256=digest(op),
                        association_sha256=digest(owner),model_binding=copy.deepcopy(model),
                        model_reservation=budget,authenticated_readiness=again[3])
        with c.ledger.transaction() as db:
            c.ledger._fence(db,task)
            need(fixed._entity(db,'lab_worker_dispatch',task['run_id']) is None
                 and fixed._entity(db,DELIVERY,task['run_id']) is None, 'Concurrent delivery needs reconciliation')
            fixed._put(db,c.ledger,DELIVERY,task['run_id'],delivery)
            fixed._put(db,c.ledger,'lab_worker_dispatch',task['run_id'],envelope)
    return wait_for_result(c,task['run_id'],OPERATION,budget)


def owns_control(c, operation_id):
    value = _get(c,fixed.ASSOCIATION,operation_id)
    if value is None:
        return False
    fixed.association(c,operation_id)
    return True


def control(c, task, record):
    need(type(task) is dict and type(task.get('run_id')) is str and JOB_ID.fullmatch(task['run_id']),
         'Exact campaign control task ID required')
    need(type(record) is dict and record.get('operation') == 'school_control'
         and c.ledger.get('lab_operation',task['run_id']) == record, 'Exact retained control task required')
    args = record['arguments']; owner = fixed.association(c,args['operation_id'])
    need(args['action'] in {'pause','stop'} and owner['program_id'] == PROGRAM, 'Exact scoped safe control required')
    s = school.get(c,PROGRAM)
    if s['intent'] != args['action']:
        return {'outcome':'completed','code':'CONTROL_SUPERSEDED_NO_ACTION'}
    started = _get(c,DELIVERY,owner['job_id'])
    if started is None:
        return {'outcome':'completed','code':'FIXED_OWNER_NOT_DISPATCHED_NO_ACTION'}
    need(started['association_sha256'] == digest(owner), 'Control owner does not match original delivery')
    envelope = dict(job_id=task['run_id'],installation_id=INSTALLATION,operation='school_control',
                    arguments={'run_id':owner['id'],'control':args['action']})
    old = _prior(c,envelope,CONTROL_DELIVERY)
    if old is not None:
        return wait_for_result(c,task['run_id'],'school_control',started['model_reservation'])
    # No start TTL/admission/ready-source gate: an existing owner remains stoppable.
    c.reserve(task)
    delivery = dict(program_id=PROGRAM,operation_id=owner['id'],job_id=task['run_id'],
                    envelope_sha256=digest(envelope),association_sha256=digest(owner),
                    reservation_sha256=owner['operation_sha256'],start_delivery_sha256=digest(started))
    with c.ledger.transaction() as db:
        c.ledger._fence(db,task)
        need(fixed._entity(db,'lab_worker_dispatch',task['run_id']) is None
             and fixed._entity(db,CONTROL_DELIVERY,task['run_id']) is None,'Concurrent control delivery requires reconciliation')
        fixed._put(db,c.ledger,CONTROL_DELIVERY,task['run_id'],delivery)
        fixed._put(db,c.ledger,'lab_worker_dispatch',task['run_id'],envelope)
    return wait_for_result(c,task['run_id'],'school_control',started['model_reservation'])


def queue_owned_controls(c, state):
    if state['id'] != PROGRAM or state['intent'] not in {'pause','stop'}:
        return
    for owner in c.ledger.list(fixed.ASSOCIATION):
        need(owner['program_id'] == PROGRAM,'Foreign fixed control owner requires reconciliation')
        if _get(c,DELIVERY,owner['job_id']) is None:
            continue
        fixed.association(c,owner['id'])
        request = 'focused-'+state['intent']+'-'+owner['id'][4:]+'-'+str(state.get('control_revision',0))
        c.queue('school_control',{'operation_id':owner['id'],'action':state['intent']},state['actor'],request)


def select_observed_runs(c, live):
    """Select fixed source-tagged observations; never substitute old default cfg."""
    school_runtime = (live.get('runtime') or {}).get('school') or {}
    result = []
    for row in school_runtime.get('runs',[]):
        if type(row) is dict and not owns_control(c,row.get('id')):
            result.append(row)
    focused = school_runtime.get('campaign_execute') or {}
    for value in focused.get('runs',[]):
        need(type(value) is dict and set(value) == {'source','observation'},'Fixed observation envelope differs')
        source = value['source']; row = value['observation']
        need(type(source) is dict and set(source) == {'program_id','installation_id','binding_sha256',
             'mapping_sha256','handler_source_sha256','observation_source_sha256','enrolled_job_id','run_id'},
             'Fixed observation source fields differ')
        need(source['program_id'] == PROGRAM and source['installation_id'] == INSTALLATION
             and type(row) is dict and row.get('id') == source['run_id'], 'Fixed observed run differs')
        owner = fixed.association(c,source['run_id'])
        started = c.ledger.get(DELIVERY,owner['job_id']); model = started['model_binding']
        need(source['enrolled_job_id'] == owner['job_id']
             and started['association_sha256'] == digest(owner), 'Observed owner/delivery differs')
        for observed,bound in (('binding_sha256','worker_binding_sha256'),('mapping_sha256','mapping_sha256'),
                              ('handler_source_sha256','handler_source_sha256'),
                              ('observation_source_sha256','observation_source_sha256')):
            need(source[observed] == model[bound], 'Focused observation source pin differs')
        result.append({**copy.deepcopy(row),'fixed_execution_source':copy.deepcopy(source)})
    need(len({row['id'] for row in result}) == len(result), 'Duplicate scoped run observation')
    return result


def _quiescent_stop_applied(c, owner, row):
    """Accept only authenticated-source proof bound to its original control ACK.

    This is a derived control outcome for an already exited/published paused
    run. It never changes the original native state or consults expired start
    metadata, and an ACK or caller boolean alone cannot settle the owner.
    """
    proof = row.get('stop_applied')
    fields = {'schema','mode','control_job_id','control_commit_ref','run_id',
              'start_job_id','action','owner_commit_ref',
              'publication_manifest_sha256','control_writer_source_sha256'}
    publication = row.get('publication') or {}
    if (type(proof) is not dict or set(proof) != fields
            or proof['schema'] != 'ROOT_BOUND_FOCUSED_STOP_APPLIED_V1'
            or proof['mode'] != 'STOP_APPLIED_ALREADY_QUIESCENT'
            or proof['action'] != 'stop' or proof['run_id'] != owner['id']
            or proof['start_job_id'] != owner['job_id']
            or row.get('state') != 'paused' or row.get('process_alive') is not False
            or row.get('process_exited') is not True
            or type(row.get('attempt')) is not int or row['attempt'] != 1
            or type(publication) is not dict or publication.get('verified') is not True
            or type(publication.get('attempt')) is not int or publication['attempt'] != 1
            or not fixed.hash_value(publication.get('manifest_sha256'))
            or proof['publication_manifest_sha256'] != publication['manifest_sha256']
            or not fixed.hash_value(proof['control_writer_source_sha256'])):
        return False
    jid = proof['control_job_id']
    if type(jid) is not str or not JOB_ID.fullmatch(jid):
        return False
    jobs = WORKER/'jobs'
    for field, expected in (('control_commit_ref',jobs/(jid+'-focused-control-commit.json')),
                            ('owner_commit_ref',jobs/(owner['job_id']+'-focused-owner-commit.json'))):
        ref = proof[field]
        if (type(ref) is not dict or set(ref) != {'path','sha256'}
                or ref['path'] != str(expected) or not fixed.hash_value(ref['sha256'])):
            return False
    started = _get(c,DELIVERY,owner['job_id'])
    if (type(started) is not dict or started.get('program_id') != PROGRAM
            or started.get('operation_id') != owner['id'] or started.get('job_id') != owner['job_id']
            or started.get('association_sha256') != digest(owner)
            or started.get('reservation_sha256') != owner['operation_sha256']):
        return False
    model = started.get('model_binding') or {}
    source = row.get('fixed_execution_source')
    if (type(source) is not dict or source.get('program_id') != PROGRAM
            or source.get('installation_id') != INSTALLATION or source.get('run_id') != owner['id']
            or source.get('enrolled_job_id') != owner['job_id']):
        return False
    for observed,bound in (('binding_sha256','worker_binding_sha256'),('mapping_sha256','mapping_sha256'),
                           ('handler_source_sha256','handler_source_sha256'),
                           ('observation_source_sha256','observation_source_sha256')):
        if source.get(observed) != model.get(bound) or not fixed.hash_value(source.get(observed)):
            return False
    start_envelope = _get(c,'lab_worker_dispatch',owner['job_id'])
    if (type(start_envelope) is not dict or start_envelope.get('job_id') != owner['job_id']
            or start_envelope.get('operation') != OPERATION
            or start_envelope.get('installation_id') != INSTALLATION
            or started.get('envelope_sha256') != digest(start_envelope)):
        return False
    args = validate_arguments(start_envelope.get('arguments'))  # Static original shape, no TTL refresh.
    if (args['kind'] != owner['kind'] or args['binding_sha256'] != model['worker_binding_sha256']
            or args['mapping_sha256'] != model['mapping_sha256']):
        return False
    record = _get(c,'lab_operation',jid)
    if (type(record) is not dict or record.get('id') != jid or record.get('operation') != 'school_control'
            or record.get('arguments') != {'operation_id':owner['id'],'action':'stop'}
            or type(record.get('actor')) is not str or not 1 <= len(record['actor']) <= 128
            or any(ord(value) < 32 for value in record['actor'])
            or type(record.get('request_id')) is not str
            or not re.fullmatch('[A-Za-z0-9_.-]{8,128}',record['request_id'])
            or jid != 'lab_'+hashlib.sha256((record['actor']+'\0'+record['request_id']).encode()).hexdigest()[:32]):
        return False
    envelope = dict(job_id=jid,installation_id=INSTALLATION,operation='school_control',
                    arguments={'run_id':owner['id'],'control':'stop'})
    delivery = _get(c,CONTROL_DELIVERY,jid)
    if (type(delivery) is not dict
            or set(delivery) != {'program_id','operation_id','job_id','envelope_sha256',
                                 'association_sha256','reservation_sha256','start_delivery_sha256'}
            or delivery['program_id'] != PROGRAM or delivery['operation_id'] != owner['id']
            or delivery['job_id'] != jid or delivery['envelope_sha256'] != digest(envelope)
            or delivery['association_sha256'] != digest(owner)
            or delivery['reservation_sha256'] != owner['operation_sha256']
            or delivery['start_delivery_sha256'] != digest(started)
            or _get(c,'lab_worker_dispatch',jid) != envelope):
        return False
    result = _wire_result(c,jid,'school_control')
    return (result is not None and result['outcome'] == 'completed'
            and result['code'] == 'SCHOOL_FIXED_CONTROL_APPLIED')


def unresolved_owned_controls(c, state):
    """Never label a scoped pause/stop complete from a dispatch ACK alone."""
    if state['id'] != PROGRAM or state['intent'] not in {'pause','stop'}:
        return False
    owners = [v for v in c.ledger.list(fixed.ASSOCIATION)
              if _get(c,DELIVERY,v['job_id']) is not None]
    if not owners:
        return False
    from .outbound_worker import observation
    live = observation(c)
    if live.get('connectivity') != 'online' or live.get('stale'):
        return True
    rows = {row['id']:row for row in select_observed_runs(c,live)}
    for owner in owners:
        fixed.association(c,owner['id'])
        row = rows.get(owner['id']) or {}
        settled = {'completed','failed','stopped'} | ({'paused'} if state['intent']=='pause' else set())
        if ((row.get('state') not in settled and not
             (state['intent'] == 'stop' and _quiescent_stop_applied(c,owner,row)))
                or row.get('process_alive') is not False
                or (row.get('publication') or {}).get('verified') is not True):
            return True
    return False
