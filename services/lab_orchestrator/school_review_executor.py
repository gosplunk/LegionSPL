"""School role jobs through the dedicated root-authenticated, tool-free Legion launcher."""
import hashlib
import json
from pathlib import Path
import time
from spl_qlora_model_lab.store import canonical, digest
from . import school, transport, codex_review, granite_managed
from private_workers.school_v1.review_protocol import validate, VERSION

PACKAGE = '/home/operator/.local/state/legion-orchestrator/codex-review/packages/school-v1.0.1'


def historical_call(action, **args):
    from .root_codex import HISTORICAL_ACTIONS
    if action not in HISTORICAL_ACTIONS:raise ValueError('Historical executor is read/publication-only')
    code = 'import sys,json;sys.path.insert(0,' + repr(PACKAGE) + ');import school_agent;print(json.dumps(school_agent.action(json.load(sys.stdin))))'
    return transport.python('legion', code, payload={'action': action, **args}, timeout=32)



def call(action, **args):
    from .root_codex import call as root_call
    return root_call('school', historical_call, action, **args)


def install():
    from .root_codex import installed
    return installed()


def dispatch(c, task, op):
    payload = op['payload']['input']
    ready = call('health')
    if not ready['ready']:
        school.record(c, op['id'], {'state': 'blocked', 'error': ready['setup_action'], 'before_launch': True, 'invocations': 0})
        return {'outcome': 'blocked', 'code': 'CODEX_SIGN_IN_REQUIRED', 'detail': ready['setup_action']}
    r = call('prepare', run_id=op['id'], input=payload)
    if r['input_sha256'] != codex_review.sha(payload):
        raise ValueError('Reviewer input identity differs')
    r = call('start', run_id=op['id'], input_sha256=r['input_sha256'], start_job_id=task['run_id'])
    retain(c, op, r)
    return {'outcome': 'completed', 'code': 'SCHOOL_REVIEW_DISPATCH_ACCEPTED', 'operation_id': op['id'], 'dispatch_only': True}


def retain(c, op, r):
    from .school_review_recovery import retain as retain_recovery
    retain_recovery(c, op, r)
    proc = r.get('process_observation') or {}; result = r.get('result')
    if result:
        if result['input_sha256'] != codex_review.sha(op['payload']['input']) or result['rubric_version'] != op['payload']['input']['version']:
            raise ValueError('Reviewer output lineage differs')
        validate(op['payload']['input'], result['assessment'])
    archives = [x for x in (r.get('checkpoints') or []) if isinstance(x,dict)]
    published = [x['nas'] for x in archives if isinstance(x.get('nas'),dict)]
    publication = ({'verified':len(published)==len(archives), 'archives':published, 'verified_at':max((x.get('verified_at',0) for x in published),default=None)} if archives else None)
    value = {'id': op['id'], 'state': r['state'], 'activity': r['activity'], 'observed_at': proc.get('observed_at'),
             'sequence': time.time_ns(), 'process_alive': proc.get('owned_process_alive'),
             'process_observed_at': proc.get('observed_at'), 'last_progress_at': (r.get('events') or [{}])[-1].get('at'),
             'events': r.get('events', []), 'result': result['assessment'] if result else None,
             'executor': r.get('executor'), 'sessions': r.get('sessions', []), 'approval_required': r.get('approval_required'), 'provenance': result, 'started_at': (result or {}).get('started_at') or next((e.get('at') for e in r.get('events',[]) if e.get('event')=='review_started'),None), 'finished_at': (r.get('finished') or {}).get('finished_at'),
             'publication': publication,
             'logs': [{'source': 'Codex ' + op['payload']['input']['role'], 'text': '\n'.join(canonical(e) for e in r.get('events', [])),
                       'historical': r['state'] in school.TERMINAL, 'event_at': (r.get('events') or [{}])[-1].get('at'), 'received_at': proc.get('observed_at')}],
             'error': r['activity'] if r['state'] == 'failed' else None}
    school.record(c, op['id'], value)


def observe(c):
    ops = {x['id']: x for x in c.ledger.list('school_operation') if x['kind'] in {'review', 'plan'}}
    if not ops:
        return
    try:
        value = call('observe')
        for r in value['runs']:
            if r.get('run_id') not in ops:continue
            try:
                # Local-only reconciliation never launches a CLI invocation, even
                # while a program is paused. Original terminal attempts stay immutable.
                if r.get('retained_review',{}).get('accepted') and r['state']=='failed' and not r.get('reconciliation'):
                    r=call('reconcile',run_id=r['run_id'])
                granite_managed.publish(c, {'runs':[r]}, call_adapter=call)
                retain(c, ops[r['run_id']], r)
            except (transport.AccessBlocked,ValueError,OSError,KeyError,TypeError) as exc:
                # One malformed/blocked source cannot suppress its siblings.
                with c.ledger.transaction() as db:
                    c.ledger._event(db,r['run_id'],'REVIEW_OBSERVATION_ERROR',{'at':time.time(),'error':str(exc)[:240]})
    except (transport.AccessBlocked, ValueError, OSError, KeyError):
        return
