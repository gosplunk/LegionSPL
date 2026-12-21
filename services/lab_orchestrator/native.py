"""Bounded original native execution; never accept request/model command text."""
from .adapters import blocked
from .synthetic import remote


def evaluate(controller,task,spec):
    rows=controller.status().get('native_scenarios',[])
    scenario=next((r for r in rows if r['id']==spec['arguments']['scenario_id']),None)
    if scenario is None:return blocked('QUALIFIED_DEVELOPMENT_SCENARIO_NOT_REGISTERED')
    if scenario.get('split')!='development' or scenario.get('evidence_tier')!='original_native_admitted':
        return blocked('ORIGINAL_DEVELOPMENT_ADMISSION_REQUIRED')
    args={'environment_id':scenario['environment_id'],'scenario_id':scenario['id']}
    plan=remote(controller,task,'native_plan',**args)
    if plan.get('status')=='BLOCKED':return blocked(plan['code'],search_jobs=0)
    from .studio_benchmarks import verify_native_plan
    try:verify_native_plan(controller,task,plan)
    except (ValueError,AssertionError):return blocked('PINNED_BENCHMARK_CHANGED',search_jobs=0)
    controller.ledger.put('lab_original_dispatch',task['run_id'],plan)
    controller.reserve(task,search_jobs=2)
    result=remote(controller,task,'native_run',**args,fixture_hash=plan['fixture_hash'])
    state=result.get('status')
    return {'outcome':'completed' if state=='PASS' else 'blocked' if state=='BLOCKED' else 'needs_reconciliation' if state=='NEEDS_RECONCILIATION' else 'failed',
            'component_authority':'original .135 lab ledger; actual .122 bounded native searches',
            'component_result':result}
