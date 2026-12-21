"""Bounded dispatch to the original qualified lab; its ledger owns execution."""
import json
from pathlib import Path
from .adapters import blocked
from . import transport

ROOT=Path(__file__).resolve().parents[2]


def remote(controller,task,action,**values):
    pins=json.loads((ROOT/'config/lab-original-synthetic-source.v1.json').read_text())['files']
    payload={'action':action,'job_id':task['run_id'],'pins':pins,**values}
    code=(Path(__file__).parent/'original_synthetic_remote.py').read_text()
    return transport.python('rpi3',code,payload=payload,timeout=150 if action in {'run','native_run'} else 25)


def dispatch(controller,task,spec):
    environment=spec['arguments']['environment_id']
    if not environment.startswith('factory2_'):
        return blocked('ORIGINAL_QUALIFIED_FACTORY_DEFINITION_REQUIRED',events=0,search_jobs=0)
    plan=remote(controller,task,'plan',environment_id=environment)
    if plan.get('status')=='BLOCKED':return blocked(plan['code'],events=0,search_jobs=0)
    remaining=controller.registry()['limits']['search_jobs']-controller.consumed()['search_jobs']
    if remaining<1:return blocked('AUTHORIZED_NATIVE_SEARCH_BUDGET_EXHAUSTED')
    controller.ledger.put('lab_original_dispatch',task['run_id'],plan)
    search_limit=min(remaining,2+3*plan['task_count']+6)
    controller.reserve(task,canaries=1,events=plan['event_count'],search_jobs=search_limit)
    result=remote(controller,task,'run',environment_id=environment,anchor=plan['anchor'],
                  definition_hash=plan['definition_hash'],fixture_hash=plan['fixture_hash'],search_limit=search_limit)
    outcome='completed' if result.get('status')=='ADMITTED' else 'needs_reconciliation' if result.get('status')=='NEEDS_RECONCILIATION' else 'failed'
    return {'outcome':outcome,'component_authority':'192.0.2.135:/root/synthetic_splunk_lab_v1/state',
            'component_result':result,'scope':'original qualified development path; bounded actual indexed qualification; reservations are upper bounds, component receipts report actual counts'}


def cancel_remote(controller,task):
    try:return remote(controller,task,'cancel')
    except (transport.AccessBlocked,ValueError):return {'status':'CANCEL_REQUIRES_RECONCILIATION'}
