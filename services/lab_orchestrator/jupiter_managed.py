"""Private prepared Jupiter routing. Not installed in the shared Studio runtime.

Uses the existing operation ledger, outbound dispatch and enrolled worker. This
module does not enable GPU execution or alter the CPU-qualified trainer source.
"""
import json
import re
import time
from pathlib import PureWindowsPath

from private_workers.jupiter.managed_v1 import VERSION
from private_workers.jupiter.managed_v1 import contract
from private_workers.jupiter.managed_v1.common import Refused, digest, require
from private_workers.jupiter.managed_v1.controller import prepare_dispatch
from . import outbound_worker

PLAN_KIND = 'jupiter_training_plan'
SETTINGS_NAME = 'jupiter-managed-settings.json'


def blocked(code, *, uncertain=False):
    return {'outcome':'needs_reconciliation' if uncertain else 'blocked',
            'code':code, 'worker':'jupiter', 'training_started':False,
            'eligible_for_training':False}


def settings(controller):
    """Owner-installed nonsecret path configuration; never browser-supplied code."""
    cfg = json.loads((controller.state / SETTINGS_NAME).read_text())
    require(set(cfg) == {'python','model','curriculum','workspace','curriculum_snapshot','installation_id'},
            'JUPITER_SETTINGS_FIELDS_INVALID')
    require(cfg['curriculum_snapshot'] is True, 'PINNED_LOCAL_SNAPSHOT_REQUIRED')
    for name in ('workspace','curriculum'):
        p = PureWindowsPath(cfg[name])
        require(p.is_absolute() and p.drive.upper() == 'E:' and '..' not in p.parts,
                'JUPITER_ACTIVE_STORAGE_MUST_BE_E')
    expected = r'D:\LegionSPL\ornith15_9b_3090_sme_v1'
    require(str(PureWindowsPath(cfg['python'])) == expected + r'\.venv\Scripts\python.exe',
            'VERIFIED_NATIVE_INTERPRETER_REQUIRED')
    require(str(PureWindowsPath(cfg['model'])) == expected + r'\model',
            'VERIFIED_ORIGINAL_MODEL_REQUIRED')
    # Compare only the installation identity. Never return or log credential fields.
    enrolled = json.loads((controller.state / 'jupiter-credential.json').read_text())
    require(cfg['installation_id'] == enrolled['installation_id'], 'JUPITER_ENROLLMENT_MISMATCH')
    return cfg


def plan_for(controller, run_id):
    try:
        plan = controller.ledger.get(PLAN_KIND, run_id)
    except KeyError:
        return None
    require(plan['worker'] == 'jupiter' and plan['id'] == run_id,
            'JUPITER_PLAN_OWNERSHIP_MISMATCH')
    return plan


def prepare(controller, task, operation):
    """Save a non-executing plan under an existing jupiter_training_prepare ID."""
    try:
        require(operation['operation'] == 'jupiter_training_prepare' and operation['arguments'] == {},
                'JUPITER_PREPARE_OPERATION_REQUIRED')
        require(controller.ledger.get('lab_operation',task['run_id']) == operation,
                'JUPITER_TASK_IDENTITY_MISMATCH')
        cfg = settings(controller)
        spec = contract.build_spec(task['run_id'], 'ornith_nf4', cfg)
        identity = contract.validate(spec, cfg, dispatch=False)
        plan = {'id':task['run_id'], 'worker':'jupiter', 'actor':operation['actor'],
                'installation_id':cfg['installation_id'], 'settings':cfg,
                'configuration_sha256':identity, 'spec':spec}
        controller.ledger.put(PLAN_KIND,task['run_id'],plan)
        return {'outcome':'completed', 'code':'JUPITER_PLAN_RECORDED_GPU_GATE_CLOSED',
                'worker':'jupiter', 'run_id':task['run_id'], 'configuration_sha256':identity,
                'training_started':False, 'eligible_for_training':False,
                'scope':'Preparation only; no allocation, model load or dispatch',
                'blockers':['GPU_EXECUTION_NOT_AUTHORIZED','NATIVE_GPU_UNQUALIFIED',
                            'ENROLLED_MANAGED_AGENT_REQUIRED']}
    except FileNotFoundError:
        return blocked('JUPITER_OWNER_SETTINGS_NOT_INSTALLED')
    except Refused as error:
        return blocked(str(error))


def dispatch(controller, task, operation):
    """Dispatch acknowledgement is not trainer completion; no automatic replay."""
    try:
        require(controller.ledger.get('lab_operation',task['run_id']) == operation,
                'JUPITER_TASK_IDENTITY_MISMATCH')
        op,args = operation['operation'],operation['arguments']
        require(op in contract.OPERATIONS,'UNSUPPORTED_MANAGED_OPERATION')
        expected = {'run_id','configuration_sha256','checkpoint'} if op == 'training_resume_exact' else (
            {'run_id','configuration_sha256'} if op == 'training_launch' else {'run_id'})
        require(set(args) == expected,'INVALID_CONTROL_ARGUMENTS')
        plan = plan_for(controller,args['run_id'])
        require(plan is not None,'JUPITER_PLAN_NOT_FOUND')
        cfg = settings(controller)
        require(cfg == plan['settings'],'JUPITER_REVIEWED_SETTINGS_CHANGED')
        spec = plan['spec']
        require(plan['configuration_sha256'] == digest(spec),'JUPITER_PLAN_DIGEST_MISMATCH')
        require(args.get('configuration_sha256',digest(spec)) == digest(spec),
                'REVIEWED_CONFIGURATION_MISMATCH')
        # Accepted 1.0.1 rejects here before any outbound intent or GPU action.
        # Future single-job qualification build must retain all contract bounds.
        contract.validate(spec,cfg,dispatch=True)
        if op == 'training_resume_exact':
            require(re.fullmatch(r'checkpoint-[0-9]{6}',args['checkpoint']) is not None,
                    'INVALID_CHECKPOINT_NAME')
        live = outbound_worker.observation(controller)
        require(live.get('connectivity') == 'online' and live.get('stale') is False,
                'JUPITER_AGENT_OFFLINE')
        require(live.get('agent_version') == '1.2.0' and
                live.get('runtime',{}).get('managed',{}).get('version') == VERSION,
                'JUPITER_MANAGED_AGENT_NOT_INSTALLED')
        if op in {'training_launch','training_resume_exact'}:
            runs = live['runtime']['managed'].get('runs',[])
            require(not any(r.get('state') == 'UNKNOWN' for r in runs),
                    'AMBIGUOUS_OWNED_PROCESS_REQUIRES_RECONCILIATION')
            require(not any(r.get('owned_process_alive') for r in runs),
                    'OWNED_ALLOCATION_BUSY')
        remote_args = {'spec':spec,'configuration_sha256':digest(spec)} if op == 'training_launch' else args
        # A durable reservation fences controller retries using existing semantics.
        # If intent may have been delivered, never issue another dispatch automatically.
        try:
            existing = controller.ledger.get('lab_worker_dispatch',task['run_id'])
        except KeyError:
            existing = None
        if existing is not None:
            expected_dispatch = {'job_id':task['run_id'],'operation':op,
                                 'arguments':remote_args,'installation_id':cfg['installation_id']}
            require(existing == expected_dispatch,'DISPATCH_IDENTITY_CONFLICT')
        else:
            controller.reserve(task)
            prepare_dispatch(controller,task,op,remote_args,cfg['installation_id'])
        return wait_for_result(controller,task['run_id'],op)
    except FileNotFoundError:
        return blocked('JUPITER_OWNER_SETTINGS_NOT_INSTALLED')
    except Refused as error:
        return blocked(str(error))


def wait_for_result(controller,command_id,operation,timeout_seconds=35):
    require(timeout_seconds in (35,60),'INVALID_ACK_TIMEOUT')
    deadline = time.monotonic()+timeout_seconds
    while time.monotonic() < deadline:
        try:
            result = controller.ledger.get('lab_worker_result',command_id)
        except KeyError:
            time.sleep(.5)
            continue
        require(result['job_id'] == command_id and result['operation'] == operation,
                'RESULT_OWNERSHIP_MISMATCH')
        require(result['outcome'] in {'completed','blocked','failed'},'INVALID_RESULT_OUTCOME')
        return {'outcome':result['outcome'], 'code':result['code'], 'worker':'jupiter',
                'training_started':False, 'eligible_for_training':False,
                'scope':'Dispatch/control acknowledgement only; observe owned trainer for execution status'}
    return blocked('JUPITER_ACK_UNKNOWN_RECONCILE_RETAINED_COMMAND',uncertain=True)


ACCEPTED_REPORT_HASHES = {'managed_cpu_acceptance.json': 'd98d0244c87dcbe1f2ce4e0ecc232d646da0ce35b27a521979fa886f40b12e29',
                          'curriculum_cpu_acceptance.json': 'f6713b602e607554b0b9f377f739b64ddf032525fc5bfa02e15367e0a766863a'}


def retained_capabilities():
    """Pinned retained qualification, independent of heartbeat and GPU availability."""
    import hashlib
    root = __import__('pathlib').Path(__file__).resolve().parents[2] / 'private_workers/jupiter'
    for name, expected in ACCEPTED_REPORT_HASHES.items():
        require(hashlib.sha256((root/name).read_bytes()).hexdigest() == expected,
                'JUPITER_RETAINED_EVIDENCE_HASH_MISMATCH')
    acceptance = json.loads((root/'managed_cpu_acceptance.json').read_text())
    require(acceptance['version'] == VERSION and acceptance['source_identity'] == contract.source_identity(),
            'JUPITER_ACCEPTED_SOURCE_MISMATCH')
    return {'model_files_verified':True, 'curriculum_cpu_verified':True,
            'managed_cpu_passed':True, 'managed_version':VERSION,
            'managed_native_report_sha256':acceptance['native_report_sha256'],
            'dispatch_integration_deployed':contract.OPERATIONS.issubset(outbound_worker.OPS),
            'worker_agent_requirement':'1.3.1 qualification hook; agent1.1.1 provides observation only',
            'native_gpu_qualified':False, 'training_enabled':False,
            'scope':'Retained software/data evidence; current connectivity and GPU availability are separate'}
