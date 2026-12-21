"""One fixed model-free Jupiter preflight through the enrolled authenticated worker.

General school scheduling remains held by its existing veto. No path, command,
code, runtime module, model, allowance or mutable program state is supplied here.
"""
import json
import math
from pathlib import PureWindowsPath
import re
import shlex
import time
from spl_qlora_model_lab.store import Conflict, digest
from .contracts import validate_operation

OPERATION = 'school_campaign_preflight'
PROGRAM = 'lab_95e16491cfffb8e82ff8ab09381a7002'
SESSION = '01a1a4d4-9832-7873-b6d8-e52daa579b82'
INSTALLATION = '139ebb8ad9ea45c3af60dfc8a22c9736'
END = 1794025500.0
BINDING = 'jupiter-campaign-preflight-binding.json'


def need(ok, message):
    if not ok:
        raise Conflict(message)


def installed_binding(c):
    # Installed by reviewed administrator maintenance, never by a queued caller.
    p = c.state / BINDING
    need(not p.is_symlink() and p.stat().st_size <= 4096, 'Campaign preflight binding unavailable')
    value = json.loads(p.read_text())
    need(type(value) is dict and set(value) == {'program_id','decision_session','installation_id','binding_sha256','provider_source_sha256'}, 'Installed campaign binding fields differ')
    need(value['program_id'] == PROGRAM and value['decision_session'] == SESSION and value['installation_id'] == INSTALLATION, 'Installed campaign preflight scope differs')
    need(all(type(value[k]) is str and re.fullmatch(r'[a-f0-9]{64}',value[k]) for k in ('binding_sha256','provider_source_sha256')), 'Installed campaign source hashes differ')
    return value


def binding(c, args):
    value = installed_binding(c)
    need(value['binding_sha256'] == args['binding_sha256'], 'Installed campaign preflight binding differs')
    return value


def public_local_intent(c):
    """Read only the latest authenticated enrolled poll's fixed live-E witness.

    No request/path/command input, network call, queue mutation, clock refresh,
    GPU observation or execution permission is provided by this accessor.
    """
    from .jupiter_managed import settings
    expected = installed_binding(c)
    need(settings(c)['installation_id'] == INSTALLATION, 'Intent witness enrollment differs')
    with c.ledger._connect() as db:
        row = db.execute("SELECT installation,sequence,received,digest,body FROM lab_worker_observations WHERE worker='jupiter'").fetchone()
    need(row is not None and row['installation'] == INSTALLATION and type(row['sequence']) is int and row['sequence'] > 0, 'Authenticated Jupiter poll unavailable')
    now = time.time(); received = row['received']
    need(type(received) in (int,float) and math.isfinite(received) and received <= now+3 and now-received <= 45, 'Authenticated Jupiter poll stale/future')
    observation = json.loads(row['body'])
    need(observation.get('hostname','').casefold() == 'jupiter' and observation.get('platform') == 'Windows', 'Authenticated observation host differs')
    sample = observation.get('runtime',{}).get('school',{}).get('campaign_preflight',{}).get('public_local_intent')
    need(type(sample) is dict and sample.get('kind') == 'ACTUAL_PUBLIC_OPERATOR_INTENT_READ_NOT_GPU_GUARD' and sample.get('program_id') == PROGRAM, 'Fixed public intent witness unavailable')
    root = PureWindowsPath('E:/Legion/ornith-managed/programs') / PROGRAM
    need(sample.get('hostname','').casefold() == 'jupiter' and PureWindowsPath(sample.get('program_root','')) == root, 'Witness is not actual Jupiter live E root')
    need(sample.get('binding_sha256') == expected['binding_sha256'] and sample.get('provider_source_sha256') == expected['provider_source_sha256'], 'Installed intent provider source differs')
    need(sample.get('operator_intent_module_sha256') == '20ff49f3be88c0352fa991f9786fb993e8586a6e9d61776b72ecc241d3dd37bb' and sample.get('nonce_raw_sha256') == '180b8dfd7d467a4953dc489d7fe9b29db26a30463cfeb9d70d98a4894d78a5f9', 'Original intent source/live nonce unavailable')
    need(sample.get('successor_authority_raw_sha256') == '8b62e549c6d3dae59443590ea7920ceb6771d98f5e3c93cbff33db29d9fce491' and sample.get('historical_stop_dependency_sha256') == '1eef2b1163e7ceafd8b038c05e3b098127a0a55145d5eb5cde875b4c9e9f1501', 'Historical authority witness differs')
    nonce = sample.get('nonce_document')
    need(type(nonce) is dict and nonce.get('program_id') == PROGRAM and nonce.get('kind') == 'ROOT_PUBLIC_LIVE_PROGRAM_PATH_CHALLENGE_NOT_AUTHORIZATION' and nonce.get('challenge_nonce') == 'e9279e7f06ec424a9f9234fb15710714' and nonce.get('expected_host') == 'Jupiter' and PureWindowsPath(nonce.get('expected_live_program_root','')) == root, 'Actual live public challenge differs')
    need(nonce.get('GPU_jobs_authorized') == 0 and nonce.get('native_queries_authorized_max') == 0 and nonce.get('permission_changes_authorized') is False, 'Public challenge must not confer authority')
    role = sample.get('worker_role')
    need(type(role) is dict and role.get('sid') == 'S-1-5-21-3000351081-1186374988-12894216-1001', 'Intent witness worker SID differs')
    need(all(type(role.get(k)) is int and role[k] > 0 for k in ('pid','birth','parent_pid','parent_birth')) and role['birth'] >= role['parent_birth'], 'Intent witness worker birth/parent unavailable')
    need(type(role.get('entry_sha256')) is str and re.fullmatch(r'[a-f0-9]{64}',role['entry_sha256']), 'Intent worker source identity unavailable')
    worker_image = PureWindowsPath('C:/Users/operator/AppData/Local/Programs/Python/Python312/python.exe')
    powershell = PureWindowsPath('C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe')
    enrolled = PureWindowsPath('C:/Users/operator/AppData/Local/LegionTrainingWorker')
    need(PureWindowsPath(role.get('image','')) == worker_image and PureWindowsPath(role.get('parent_image','')) == powershell, 'Intent worker launcher role differs')
    def words(text):
        need(type(text) is str and not any(ord(v)<32 for v in text), 'Invalid observed command identity')
        return [part[1:-1] if part.startswith('"') and part.endswith('"') else part for part in shlex.split(text,posix=False)]
    args = words(role.get('command')); pargs = words(role.get('parent_command'))
    need(len(args) == 2 and PureWindowsPath(args[0]) == worker_image and PureWindowsPath(args[1]) == enrolled/'agent.py', 'Witness requires registered worker source role')
    need(len(pargs) == 5 and PureWindowsPath(pargs[0]) == powershell and pargs[1:4] == ['-NoProfile','-NonInteractive','-File'] and PureWindowsPath(pargs[4]) == enrolled/'run.ps1', 'Witness requires ordinary scheduled worker launcher without policy override')
    at = sample.get('observed_at_utc_epoch'); until = sample.get('valid_until_utc_epoch')
    need(all(type(v) in (int,float) and math.isfinite(v) for v in (at,until)) and at <= now+3 and at <= received+3 and -3 <= now-at <= 15 and now < until and 0 < until-at <= 15 and until <= END, 'Public local intent sample stale/future/unbounded')
    names = {sub+'/'+name for sub,items in [('operator-20261104-successor',('PAUSE','STOP','STOP_DEPENDENCY_WATCH','STOP_DECISION_WATCH','CAMPAIGN_CLOSED','BOUNDARY_HANDOFF_PENDING.json')),('operator-20261103',('PAUSE','STOP','STOP_DECISION_WATCH','BOUNDARY_HANDOFF_PENDING.json'))] for name in items}
    flags = sample.get('fixed_flag_observations')
    need(type(flags) is dict and set(flags) == names and all(type(v) is bool for v in flags.values()), 'Fixed public flag observations incomplete')
    need(sample.get('action') in {'run','pause','stop','HOLD'}, 'Original local intent action unavailable')
    if sample['action'] == 'run':
        need(not any(flags.values()) and not sample.get('error_class') and sample.get('source') is None and sample.get('reason') is None, 'RUN witness conflicts with actual local controls/errors')
    return {**sample,'authenticated_poll':{'installation_id':row['installation'],'sequence':row['sequence'],'received_at':received,'poll_request_digest':row['digest']},'scope':'Original public local operator intent only; no model/GPU/preflight/admission authority. Original observation timestamps are retained.'}


def gates(c, args):
    from . import school
    from .jupiter_managed import settings
    from .outbound_worker import observation
    now = time.time()
    need(args['issued_at'] <= now + 3 and now < args['expires_at'] and now < END, 'Campaign preflight request expired/future/window closed')
    installed = binding(c,args)
    cfg = settings(c)
    need(cfg['installation_id'] == INSTALLATION == installed['installation_id'], 'Campaign enrollment differs')
    s = school.get(c,PROGRAM)
    need(s['worker'] == 'jupiter' and s.get('authorization') and s['intent'] == 'run' and s.get('control_revision') == 6, 'Campaign not authorized RUN at reviewed revision')
    grant = c.ledger.get('training_program_authorization',PROGRAM)
    need(digest(grant) == s['authorization'], 'Retained campaign authorization identity differs')
    need(s['phase'] == 'Blocked' and (s.get('decision') or {}).get('veto') is True, 'Existing general school dispatch veto must remain held')
    live = observation(c)
    need(live.get('connectivity') == 'online' and live.get('stale') is False and live.get('hostname','').casefold() == 'jupiter', 'Enrolled Jupiter worker is unavailable')
    return cfg


def wait_for_result(c, job_id):
    # Existing run_once lease pulse remains authoritative during this bounded wait.
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        try:
            result = c.ledger.get('lab_worker_result',job_id)
        except KeyError:
            time.sleep(.5)
            continue
        need(type(result) is dict and set(result) == {'job_id','operation','outcome','code'}, 'Campaign worker acknowledgement fields differ')
        need(result['job_id'] == job_id and result['operation'] == OPERATION and result['outcome'] in {'completed','blocked','failed'}, 'Campaign worker acknowledgement ownership differs')
        need(type(result['code']) is str and re.fullmatch(r'[A-Z0-9_]{1,80}',result['code']), 'Campaign worker acknowledgement code differs')
        return {'outcome':result['outcome'],'code':result['code'],'worker':'jupiter','training_started':False,'model_loads':0,'snapshot_only':True,'preflight_pass_claimed':False,
                'scope':'Acknowledgement only. Existing decision owner must verify the original full worker-side preflight receipt; a snapshot never replaces fresh launch gates or a held GPU lease.'}
    return {'outcome':'needs_reconciliation','code':'CAMPAIGN_PREFLIGHT_ACK_UNKNOWN_NO_REPLAY','worker':'jupiter','training_started':False,'model_loads':0,'snapshot_only':True,'preflight_pass_claimed':False}


def dispatch(c, task, operation):
    need(operation['operation'] == OPERATION and c.ledger.get('lab_operation',task['run_id']) == operation, 'Exact campaign preflight task required')
    args = validate_operation(OPERATION,operation['arguments'])
    envelope = {'job_id':task['run_id'],'installation_id':INSTALLATION,'operation':OPERATION,'arguments':args}
    try:
        old = c.ledger.get('lab_worker_dispatch',task['run_id'])
    except KeyError:
        old = None
    if old is not None:
        need(old == envelope, 'Campaign preflight dispatch identity differs')
        # Reconciliation returns retained acknowledgement only, even after TTL
        # expiry or a later binding/control change. It never re-emits dispatch.
        return wait_for_result(c,task['run_id'])
    gates(c,args)
    nonce_record = {'job_id':task['run_id'],'request_sha256':digest(args),'program_id':PROGRAM,'decision_session':SESSION}
    try:
        prior_nonce = c.ledger.get('jupiter_campaign_preflight_nonce',args['nonce'])
    except KeyError:
        prior_nonce = None
    need(prior_nonce in (None,nonce_record), 'Campaign preflight nonce reused for another request')
    # Ledger.put performs compare-and-create under BEGIN IMMEDIATE, backed by
    # immutable entity triggers and PRIMARY KEY(kind,id). A racing different
    # request conflicts here before reservation/dispatch; it cannot overwrite.
    c.ledger.put('jupiter_campaign_preflight_nonce',args['nonce'],nonce_record)
    # Existing durable side-effect fence: abandoned/uncertain tasks cannot replay.
    # No model/search/update/load accounting is reserved by this model-free check.
    c.reserve(task)
    gates(c,args)
    c.ledger.put('lab_worker_dispatch',task['run_id'],envelope)
    return wait_for_result(c,task['run_id'])
