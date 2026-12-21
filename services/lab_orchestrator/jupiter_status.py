"""One read-only Jupiter status for cards, setup, advanced details and activity.

Installation evidence is retained; connectivity and owned process liveness expire.
Nothing in this projection grants execution or changes the prepared job.
"""
import hashlib
import json
from pathlib import Path

HOOK_RECEIPT_SHA256 = 'f92628a743d6a1c0e75cdb00174a260963258baf0ebb9b34f5365d9119b35e98'


def hook_status(worker):
    path = Path(__file__).resolve().parents[2] / 'private_workers/jupiter/hook_install_acceptance.json'
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != HOOK_RECEIPT_SHA256:
        raise ValueError('JUPITER_HOOK_ACCEPTANCE_IDENTITY_CHANGED')
    accepted = json.loads(raw)
    runtime = worker.get('runtime', {}).get('managed_qualification', {})
    runtime = runtime if isinstance(runtime, dict) else {}
    from private_workers.jupiter.qualification_v1.contract import source_identity
    expected_source=source_identity()
    matches = (worker.get('agent_version') == accepted['agent_version'] and
               runtime.get('source_sha256') == expected_source)
    fresh = worker.get('connectivity') == 'online' and not worker.get('stale', True)
    return {'installed': True, 'native_cpu_boundary_verified': True,
            'agent_version': accepted['agent_version'], 'extension_version': accepted['extension_version'],
            'source_sha256': expected_source, 'accepted_core_source_sha256':accepted['source_sha256'], 'availability_policy':'WINDOWS_DESKTOP_V1_0_0', 'receipt_sha256': accepted['receipt_sha256'],
            'live_identity_matches': matches, 'connected': fresh,
            'currently_usable': matches and fresh,
            'status': 'Installed · connected' if matches and fresh else
                      'Installed · observed identity differs' if fresh else 'Installed · connection not current'}


REMEDIES = {
    'DESKTOP_OBSERVATION_REQUIRED': 'Wait for the installed availability patch to report six fresh GPU/process samples.',
    'DESKTOP_WINDOW_PENDING': 'Wait for six fresh GPU/process samples; no model is running.',
    'DESKTOP_OBSERVATION_STALE': 'Wait for fresh Windows GPU/process observations; no idle state is assumed.',
    'GPU_PROCESS_VISIBILITY_UNAVAILABLE': 'Inspect the Windows process/engine observation failure; do not assume the GPU is idle.',
    'JUPITER_AGENT_OFFLINE': 'Restore the existing worker connection; do not reinstall the accepted hook.',
    'MANAGED_QUALIFICATION_HOOK_NOT_INSTALLED': 'Reconcile the observed agent identity with the accepted installed hook.',
    'GPU_BUSY_RECHECK_PERSONAL_AVAILABILITY': 'Wait for GPU utilization to fall to 5% or less; leave other workloads intact.',
    'INSUFFICIENT_GPU_HEADROOM': 'Make at least 19 GiB of GPU memory available without terminating unrelated workloads.',
    'CONFLICTING_INFERENCE_ALLOCATION': 'Wait for the existing inference allocation to finish.',
    'AUTHORIZATION_EXPIRED_OR_INVALID': 'Reconfirm current personal GPU availability before issuing a new bounded execution grant.',
    'GPU_EXECUTION_NOT_AUTHORIZED': 'Record the explicit two-load/two-update authorization and current personal availability.',
    'OWNED_ALLOCATION_BUSY': 'Wait for the existing owned GPU process to exit.',
    'AMBIGUOUS_OWNED_PROCESS_RECONCILE': 'Reconcile the owned process before any further execution; do not relaunch.',
    'ASSIGNED_GPU_IDENTITY_MISMATCH': 'Inspect the assigned GPU identity; the reviewed job remains unchanged.',
}


def presentation(view, worker):
    """Execution status never follows a connected worker or a queued request alone."""
    hook = hook_status(worker)
    raw = view.get('run') or {}
    result = raw.get('result') or {}
    publication = raw.get('publication') or {}
    error = raw.get('qualification_error') or {}
    fresh = hook['connected']
    alive = raw.get('owned_process_alive') is True and fresh
    confirmed_dead = raw.get('owned_process_alive') is False
    stage = raw.get('state')
    requests = view.get('authorization_request')
    authorization_received = bool(view.get('authorization_recorded') or requests)
    status, label = 'waiting', 'Waiting'
    next_action = 'Review the saved qualification scope.'
    detail = 'No qualification process has started.'
    if alive:
        status, label = 'running', 'Running'
        detail = ('Loading the model or restoring its checkpoint.' if stage in {'STARTING','LAUNCHING'} else
                  'Finishing checkpoint and evidence publication.' if stage in {'PAUSED','COMPLETED','FAILED'} else
                  'The owned qualification process is executing the reviewed work.')
        next_action = 'Monitor this attempt; wait for its confirmed exit before any continuation.'
    elif confirmed_dead and (stage == 'FAILED' or error):
        status, label = 'failed', 'Failed'
        detail = 'The owned attempt exited without passing qualification. No automatic retry.'
        next_action = 'Inspect the retained failure and last checkpoint; do not relaunch.'
    elif (confirmed_dead and stage == 'COMPLETED' and
          result.get('verdict') == 'PASS_TWO_BOUNDARY_NATIVE_GPU_QUALIFICATION' and publication.get('status') == 'VERIFIED'):
        status, label = 'complete', 'Complete'
        detail = 'Two model loads, two updates and fresh-process checkpoint recovery passed; artifacts were published.'
        next_action = 'Review the bounded execution evidence; improved answer quality has not been measured.'
    elif raw and (not fresh or stage == 'UNKNOWN'):
        detail = 'The current process state is unconfirmed. A lost connection is not a confirmed failure or exit.'
        next_action = 'Restore observation and reconcile the owned attempt; do not relaunch.'
    elif confirmed_dead and stage == 'PAUSED' and result.get('loads') == 1:
        detail = 'Update 1 and its complete checkpoint passed; the process has exited. Recovery has not started.'
        next_action = 'Continue from checkpoint 1 for the second update after fresh availability checks.'
    elif confirmed_dead and stage == 'COMPLETED':
        detail = 'The process exited; complete qualification and publication evidence are still pending.'
        next_action = 'Collect and verify the retained result without restarting execution.'
    elif view.get('launch_request'):
        detail = 'A launch check is recorded; a running qualification process has not been confirmed.'
        next_action = 'Inspect the launch check and retained command before taking another action.'
    blockers = view.get('blockers', [])
    actionable = [b for b in blockers if b not in {'OWNED_PROCESS_ACTIVE','RUN_EXISTS_INSPECT_RETAINED_EVIDENCE'}]
    if status == 'waiting' and not (raw and (not fresh or stage == 'UNKNOWN')) and actionable:
        reason = actionable[0]
        next_action = ((view.get('availability') or {}).get('reason') if reason==(view.get('availability') or {}).get('code') else None) or REMEDIES.get(reason, 'Inspect the current preflight blocker: '+reason.replace('_',' ').lower()+'.')
        if reason == 'GPU_EXECUTION_NOT_AUTHORIZED' and authorization_received:
            next_action = 'Complete the fresh availability check and record the bounded execution grant; authorization has been received.'
    if not raw and authorization_received:
        if not blockers:
            detail = 'Authorization and availability checks passed. Ready for the reviewed qualification; no model has been loaded.'
            next_action = 'Start the reviewed two-load/two-update qualification.'
        else:
            detail = 'Authorization received. Waiting for the required availability checks; no model has been loaded.'

    # Only a verified attempt result establishes all execution milestones. Live
    # optimizer samples can establish the preceding load/update, but not restore.
    attempts = result.get('attempts', [])
    first = any(a.get('attempt') == 1 for a in attempts)
    second = any(a.get('attempt') == 2 for a in attempts)
    metrics = raw.get('metrics_history', [])
    first_update = first or any(m.get('step') == 1 for m in metrics)
    second_update = second or any(m.get('step') == 2 for m in metrics)
    items = [('first_load','First model load',first_update or (raw.get('training_started') is True and stage == 'RUNNING')),
             ('first_update','First optimizer update',first_update),
             ('checkpoint_exit','Complete checkpoint and process exit',first),
             ('restore','Fresh-process load and restoration',second),
             ('second_update','Second optimizer update',second_update),
             ('publication','Verified final artifact publication',second and publication.get('status') == 'VERIFIED')]
    milestones = [{'id':key,'label':title,'status':'passed' if passed else 'not_verified' if raw else 'not_started'} for key,title,passed in items]
    return {'status':status,'label':label,'detail':detail,'next_action':next_action,
            'hook':hook,'authorization_received':authorization_received,
            'execution_grant_recorded':bool(view.get('authorization_recorded')),
            'milestones':milestones,'quality_status':'Not evaluated',
            'error':error.get('code') or raw.get('code'),
            'scope':'Bounded execution qualification only; no general training readiness or answer-quality claim.'}
