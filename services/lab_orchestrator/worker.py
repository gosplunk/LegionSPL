"""Small worker for typed lab operations, using existing fenced Model Lab tasks."""
import json
import os
from pathlib import Path
import signal
import threading
import time
import uuid
from spl_qlora_model_lab.store import Conflict, canonical
from .controller import Controller
from .contracts import VERSION
from . import adapters, transport


def run_once(controller, *, stop=None, execute=adapters.run):
    stop=stop or threading.Event()
    owner='legion-lab-'+uuid.uuid4().hex
    task=controller.ledger.claim(owner,lease_seconds=45,operations=True)
    if task is None:return None
    spec=controller.ledger.get('lab_operation',task['run_id'])
    begun=time.time();pulse_stop=threading.Event();revoked=threading.Event()
    def pulse():
        while not pulse_stop.wait(5):
            try:
                controller.ledger.heartbeat(task,lease_seconds=45)
                heartbeat(controller,task['run_id'])
            except Conflict:
                revoked.set()
                if spec['operation'] in {'synthetic_canary','native_development','studio_answer_benchmark'}:
                    from .synthetic import cancel_remote
                    cancel_remote(controller,task)
                return
    thread=threading.Thread(target=pulse,daemon=True);thread.start()
    try:
        # A second attempt after side-effect reservation cannot blindly dispatch.
        with controller.ledger._connect() as db:
            ambiguous=db.execute("SELECT 1 FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(task['run_id'],)).fetchone()
        if ambiguous:
            result={'outcome':'needs_reconciliation','code':'PRIOR_RESERVED_OPERATION_NOT_REPLAYED'}
        else:
            result=execute(controller,task,spec)
    except transport.AccessBlocked as exc:
        with controller.ledger._connect() as db:
            reserved=db.execute("SELECT 1 FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(task['run_id'],)).fetchone()
        result={'outcome':'needs_reconciliation' if reserved else 'blocked','availability':exc.state,'code':exc.code}
    except Conflict as exc:
        exhausted=str(exc)=='AUTHORIZED_VALIDATION_BUDGET_EXHAUSTED'
        result={'outcome':'blocked' if exhausted else 'needs_reconciliation',
                'code':'AUTHORIZED_VALIDATION_BUDGET_EXHAUSTED' if exhausted else 'OPERATION_FENCE_OR_BUDGET_REJECTED'}
    except Exception:
        # Provider stderr/exception text may carry credentials or raw data.
        with controller.ledger._connect() as db:
            reserved=db.execute("SELECT 1 FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(task['run_id'],)).fetchone()
        result={'outcome':'needs_reconciliation' if reserved else 'failed','code':'OPERATION_CONTRACT_FAILED','diagnostic':'Inspect component authority and retained receipts; raw exceptions are not exposed'}
    finally:
        pulse_stop.set();thread.join(timeout=6)
    receipt={'schema_version':VERSION,'job_id':task['run_id'],'case_id':task['case_id'],
             'operation':spec['operation'],'arguments':spec['arguments'],'actor':spec['actor'],
             'outcome':result.pop('outcome','completed'),'result':result,
             'started_at':begun,'finished_at':time.time(),'evidence_class':'diagnostic_development',
             'training_started':False,'source_revision':os.environ.get('AGTSMITH_SOURCE_REVISION','UNDEPLOYED_SOURCE'),
             'registry_sha256':spec['registry_sha256']}
    if spec['operation']=='school_campaign_execute':
        receipt.pop('training_started',None)
        receipt['dispatch_acknowledgement_only']=True
    try:
        controller.ledger.finish_operation(task,receipt)
    except Conflict:
        # Cancellation revokes completion; completed remote read artifacts are not
        # silently attached to another run. No external mutation is retried.
        return {'id':task['run_id'],'state':'lease_revoked','remote_result_committed':False}
    return controller.inspect(task['run_id'])


def heartbeat(controller,job_id=None):
    temporary=controller.state/('heartbeat-'+str(os.getpid())+'.tmp')
    temporary.write_text(canonical({'at':time.time(),'pid':os.getpid(),'job_id':job_id,
                                   'source_revision':os.environ.get('AGTSMITH_SOURCE_REVISION','UNDEPLOYED_SOURCE')}))
    temporary.replace(controller.state/'heartbeat.json')


def collect_observations(controller,stop):
    """Existing collection cadence, independent of a bounded dispatch acknowledgement wait."""
    next_observation=0; observation_failures=0
    while not stop.is_set():
        if time.time()>=next_observation:
            from .training import observe
            try:
                result=observe(controller)
                observation_failures = observation_failures+1 if result['observations']['granite-amd']['connectivity']!='online' else 0
            except Exception: observation_failures+=1
            # Review collection must not alter Granite's accepted observation backoff.
            from .codex_review import observe as observe_reviews
            try:observe_reviews(controller)
            except Exception:pass
            from .campaign_review import observe as observe_campaign_reviews
            try:observe_campaign_reviews(controller)
            except Exception:pass
            from .studio_native_answers import publish as publish_native_answers
            try:
                for result in controller.ledger.list('studio_native_answer_result'):publish_native_answers(controller,result)
                for result in controller.ledger.list('school_native_comparison_evidence'):publish_native_answers(controller,result)
            except Exception:pass
            from .school_native import observe as observe_school
            try:observe_school(controller)
            except Exception:pass
            # Keep the normal ten-second cadence. Transient outages back off to
            # at most one check/minute, never permanently suspend collection.
            delay=10 if not observation_failures else min(60,10*2**min(observation_failures,3))
            next_observation=time.time()+delay
        stop.wait(1)


def main():
    controller=Controller();stop=threading.Event()
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
    observer=threading.Thread(target=collect_observations,args=(controller,stop),daemon=True)
    observer.start();next_campaign=0
    while not stop.is_set():
        if time.time()>=next_campaign:
            from .campaigns import tick
            try:tick(controller)
            except (OSError,ValueError):pass
            from .school import tick as school_tick
            try:school_tick(controller)
            except (OSError,ValueError):pass
            next_campaign=time.time()+15
        heartbeat(controller)
        try:run_once(controller,stop=stop)
        except (OSError,ValueError):pass
        stop.wait(1)
    observer.join(timeout=5)


if __name__=='__main__':main()
