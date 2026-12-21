"""Evidence-only execution projection. Dispatch acknowledgement is never completion."""
import hashlib
import math
import re
import time

TERMINAL = {'completed', 'failed', 'blocked', 'stopped', 'paused'}


def redact(text):
    value = str(text or '')[-24000:]
    value = re.sub(r'(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)\S+', r'\1[REDACTED]', value)
    value = re.sub(r'(?i)((?:password|passwd|token|secret|api[_-]?key)\s*["\x27]?\s*[:=]\s*["\x27]?)[^\s,"\x27}]+', r'\1[REDACTED]', value)
    value = re.sub(r'''(?i)((?:password|passwd|token|secret|api[_-]?key)\s*["']?\s*[:=]\s*)[^\r\n]+''', r'\1[REDACTED]', value)
    value = re.sub(r'(https?://)[^\s/@:]+:[^\s/@]+@', r'\1[REDACTED]@', value)
    return value


def finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def project(run, worker):
    job = run.get('launch_request') or {}
    receipts = job.get('receipts', [])
    dispatch = receipts[0].get('result', {}).get('managed_run', {}) if receipts else {}
    observed = run.get('observed_at')
    state = run.get('state', 'unknown')
    fresh = not worker.get('stale', True) and worker.get('connectivity') == 'online'
    # An older worker observation cannot override a later definitive rejection.
    rejected = job.get('state') in {'blocked', 'failed'} and dispatch.get('state') in {'blocked','failed'} and not ((type(run.get('step')) is int and run['step'] > 0) or state in {'running', 'completed', 'saving'})
    phase = {'starting':'launching','needs_reconciliation':'unknown'}.get(state, state)
    if rejected:
        phase = job['state']
    elif job.get('state') == 'queued' and state == 'prepared':
        phase = 'checking'
    elif job.get('state') in {'blocked','failed','needs_reconciliation'} and state in {'prepared','starting'}:
        phase = 'unknown'
    elif job and state == 'prepared':
        phase = 'launching' if dispatch.get('state') == 'starting' else 'unknown'
    if phase not in TERMINAL | {'prepared', 'checking', 'launching', 'loading', 'running', 'saving', 'stopping'}:
        phase = 'unknown'
    if not fresh and phase not in TERMINAL and (job or state != 'prepared'):
        phase = 'unknown'
    process=run.get('process_observation') or {}
    process_fresh=finite(process.get('observed_at')) and 0<=time.time()-process['observed_at']<=35 and process.get('owned_process_alive') is True
    if phase in {'running','loading','saving','stopping'} and not process_fresh:phase='unknown'
    # No loading/saving stage is synthesized from successful dispatch or elapsed time.
    step = run.get('step') if type(run.get('step')) is int else None
    maximum = run.get('recipe', {}).get('steps_max')
    reason = (dispatch.get('reason') if rejected else run.get('error') or run.get('reason')) or ''
    activity = {'prepared':'Review the saved plan', 'checking':'Checking worker availability',
                'launching':'Launch accepted; waiting for trainer progress', 'loading':'Loading the model',
                'saving':'Saving checkpoint', 'completed':'Training completed', 'stopping':'Stopping after the current update',
                'stopped':'Training stopped', 'paused':'Paused at a checkpoint', 'unknown':'Execution status unknown'}.get(phase)
    if phase == 'running':activity = f'Training · {step} of {maximum} updates completed' if step is not None else 'Training in progress'
    if phase in {'blocked','failed'}:activity = ('Launch blocked: ' if phase == 'blocked' else 'Execution failed: ') + (redact(reason) or 'The recorded check needs attention; see the evidence below.')
    if not fresh and phase == 'unknown':activity = 'Connection lost; execution status unknown'
    attempts = run.get('attempts', [])
    started = next((x.get('started_at') for x in attempts if x.get('attempt') == run.get('attempt')), None)
    if not started and receipts and dispatch.get('state') in {'starting','running','completed'}:started = receipts[0].get('finished_at')
    end = run.get('updated_at') if state in TERMINAL else None
    telemetry = []
    seen = set()
    for sample in run.get('telemetry', []):
        at = sample.get('observed_at')
        if not started or not finite(at) or at in seen or (started and at < started) or (end and at > end):continue
        seen.add(at)
        gpu = (sample.get('gpus') or [{}])[0]
        telemetry.append({'at':at, **{k:gpu.get(k) for k in ['used_bytes','utilization_percent','temperature_c']}})
    console = []
    def record(source, at, text, severity='info', stamp='recorded'):
        text = redact(text)
        key = hashlib.sha256((source+'\0'+str(at)+'\0'+text).encode()).hexdigest()[:20]
        if any(x['id']==key for x in console):return
        console.append({'id':key,'source':source,'at':at,'timestamp_kind':stamp,'text':text,'severity':severity})
    if job:record('Controller', job.get('created_at'), 'Launch requested for the saved configuration. Request '+job['id'])
    for receipt in receipts:
        result = receipt.get('result', {})
        acknowledged = receipt['outcome']=='completed' and result.get('managed_run',{}).get('state') in {'starting','running','completed'}
        record('Controller / preflight', receipt.get('finished_at'),
               'Dispatch acknowledged. Worker reported '+str(result['managed_run']['state'])+'. Execution is tracked separately.' if acknowledged else
               'Request '+receipt['outcome']+'\n'+str(result.get('managed_run',{}).get('reason') or result.get('diagnostic') or result.get('code') or 'No detailed output recorded.'),
               'info' if acknowledged else 'error')
    for event in run.get('events', [])[-40:]:
        record('Worker status', event.get('at'), event.get('state','unknown')+' · completed updates '+str(event.get('step','not reported')))
    for attempt in attempts[-12:]:
        receipt = attempt.get('receipt')
        if receipt:record('Supervisor', None,
                          'Attempt '+str(attempt['attempt'])+' · exit '+str(receipt.get('exit_code'))+' · wall '+str(round(receipt.get('wall_seconds',0),3))+' seconds · resource breach '+str(receipt.get('resource_breach') or 'none'),
                          'error' if receipt.get('exit_code') or receipt.get('resource_breach') else 'info', 'completion timestamp not recorded')
    if run.get('log_tail'):
        # Replace this bounded source block on reconnect; it has no line sequence or emission timestamps.
        record('Trainer output · retained tail', observed, run['log_tail'], 'error' if phase=='failed' else 'info', 'observed; line timestamps unavailable')
    if phase in {'failed','blocked'} and reason:record('Worker error', run.get('updated_at') or (receipts[0].get('finished_at') if receipts else None), reason, 'error')
    return {'phase':phase,'process_observation':process,'activity':activity,'reason':redact(reason),'fresh':fresh,'observed_at':observed,
            'step':step,'steps_max':maximum,'elapsed_seconds':run.get('elapsed_seconds'),
            'microbatches_completed':run.get('cursor') if run.get('recipe',{}).get('microbatch')==1 else None,
            'microbatch_scope':'At recorded optimizer boundaries; within-update progress not reported',
            'telemetry':sorted(telemetry,key=lambda x:x['at'])[-64:], 'console':console[-64:],
            'next_action':('Review the recorded error and retained checkpoints before any further action. No automatic restart.' if phase in {'failed','blocked','unknown'} else
                           'Review saved artifacts and plan a comparable quality evaluation.' if phase=='completed' else 'Follow recorded progress here.'),
            'dispatch_acknowledged':bool(receipts and receipts[0]['outcome']=='completed')}
