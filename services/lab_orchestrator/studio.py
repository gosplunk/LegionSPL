"""Read projections over existing plans, receipts, registry and bounded snapshots.
Snapshots are evidence only: never consulted by dispatch or qualification gates.
"""
import json
import math
import time
from pathlib import Path
from . import training
from .granite_managed import recipe
from spl_qlora_model_lab.store import canonical, digest


def retain_runs(controller, managed, observed_at, gpus=None):
    for run in managed.get('runs', []):
        record = {**run, 'observed_at': observed_at, 'observed_gpus':gpus or []}
        record['metrics'] = run.get('metrics', [])[-40:]
        record['log_tail'] = run.get('log_tail', '')[-12000:]
        # Existing controller state directory: bounded observation cache, not dispatch truth.
        folder = controller.state / 'training-runs'
        folder.mkdir(exist_ok=True, mode=0o700)
        from .contracts import JOB_ID
        if not JOB_ID.fullmatch(run['run_id']):raise ValueError('Invalid run identity')
        path = folder / (run['run_id'] + '.json')
        merge_observations(path, [record])


def merge_observations(path, records):
    """Bounded existing snapshot store; shared lock also supports verified evidence recovery."""
    import fcntl
    with path.with_suffix('.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = json.loads(path.read_text()) if path.exists() else []
        by_time = {v['observed_at']:v for v in previous + records}
        retained = []
        def meaningful(v):
            result={k:x for k,x in v.items() if k not in {'observed_at','observed_gpus'}}
            if isinstance(result.get('process_observation'),dict):result['process_observation']={k:x for k,x in result['process_observation'].items() if k not in {'observed_at','received_at','supervisor_heartbeat_at'}}
            return result
        for record in sorted(by_time.values(), key=lambda v:v.get('observed_at') or 0):
            if retained and record.get('state') in {'completed','failed','stopped','paused'} and meaningful(retained[-1])==meaningful(record):continue
            retained.append(record)
        result = retained[-64:]
        if result == previous:return
        tmp = path.with_suffix('.tmp')
        tmp.write_text(canonical(result));tmp.replace(path)



def workspace(c,comparison_id=None):
    state = training.status(c)
    state['selected_comparison'] = comparison_id
    from .studio_evidence import latest
    state['evidence'] = latest(c)
    from .studio_recovery_evidence import latest as recovery_evidence
    state['recovery_qualification'] = recovery_evidence(c)
    plans = c.ledger.list('granite_training_plan')
    snapshots = []
    for path in sorted((c.state / 'training-runs').glob('lab_*.json')):
        snapshots.extend(json.loads(path.read_text()))
    current = next(w for w in state['workers'] if w['id']=='granite-amd')
    runs = {}
    for plan in plans:
        runs[plan['id']] = {**plan, 'run_id':plan['id'], 'state':'prepared', 'step':3 if plan.get('recovery') else 0, 'metrics':[], 'source':'Prepared configuration; execution observation unavailable'}
    # Preparation receipts preserve the last known state when a worker is offline.
    with c.ledger._connect() as db:
        receipts = [json.loads(x[0]) for x in db.execute("SELECT body FROM receipts WHERE json_extract(body,'$.operation') LIKE 'training_%' ORDER BY created")]
    for receipt in receipts:
        run = receipt.get('result', {}).get('managed_run', {})
        if run.get('run_id') in runs:
            runs[run['run_id']].update(run, source='Retained operation receipt')
    for run in snapshots:
        if run['run_id'] in runs:
            target=runs[run['run_id']]
            events=target.setdefault('events',[])
            if run.get('updated_at') and (not events or events[-1].get('at')!=run['updated_at']):
                events.append({'at':run['updated_at'],'state':run.get('state'),'step':run.get('step')})
            telemetry=target.setdefault('telemetry',[])
            if run.get('observed_gpus'):telemetry.append({'observed_at':run.get('observed_at'),'gpus':run['observed_gpus']})
            target.update(run, source='Recorded worker observation')
            if run.get('process_observation',{}).get('owned_process_alive') is True:target['last_confirmed_alive_at']=run['process_observation'].get('observed_at')
    for run in current.get('managed', {}).get('runs', []):
        if run['run_id'] in runs:
            runs[run['run_id']].update(run, observed_at=current.get('observed_at'), source='Latest worker observation')
            if run.get('process_observation',{}).get('owned_process_alive') is True:runs[run['run_id']]['last_confirmed_alive_at']=run['process_observation'].get('observed_at')
    launches=[op for op in c.ledger.list('lab_operation') if op['operation']=='training_launch']
    for run in runs.values():
        requests=[c.inspect(op['id']) for op in launches if op['arguments']['run_id']==run['run_id']]
        if requests:run['launch_request']=max(requests,key=lambda j:j['created_at'])
        run['connected'] = current['runtime_ready']
        run['recipe'] = run.get('recipe') or recipe()
        from .studio_execution import project
        run['execution'] = project(run, current)
        run['presentation'] = presentation(run)
    qpath = Path(__file__).resolve().parents[2] / 'private_workers/granite/qualification.json'
    assert __import__('hashlib').sha256(qpath.read_bytes()).hexdigest() == recipe()['qualification_sha256'], 'Retained qualification identity changed'
    qualification = json.loads(qpath.read_text())
    from datetime import datetime
    historical = {'run_id':'qualification-' + recipe()['qualification_sha256'][:16],
        'title':'Granite qualification smoke', 'historical':True, 'state':'completed', 'step':1,
        'observed_at':datetime.fromisoformat(qualification['issued_at']).timestamp(),
        'metrics':[], 'checkpoints':[], 'connected':False, 'source':'Retained pinned qualification report',
        'recipe':{'model':qualification['model'], 'revision':qualification['revision'], 'parent_sha256':qualification['parent1121_sha256'], 'profile':qualification['data_compatibility']['profile'], 'examples_this_run':qualification['data_compatibility']['smoke_selected_rows_only'], 'steps_max':qualification['one_update_smoke']['optimizer_steps']},
        'selected_ids':[x['id'] for x in qualification['one_update_smoke']['records']],
        'qualification':qualification, 'log_tail':'Disposable qualification update; adapter was not saved. Per-microbatch losses are retained in the qualification report, without per-step timestamps.'}
    historical['presentation'] = presentation(historical)
    historical['presentation']['title'] = historical['title']
    historical['presentation']['objective'] = 'Verify frozen model identity and a finite disposable optimizer update; not a quality evaluation'
    state['runs'] = [historical, *runs.values()]
    from .studio_run_summary import summary
    for run in state['runs']:
        run['summary'] = summary(run)
        run['presentation']['summary'] = run['summary']
    for run in runs.values():
        with c.ledger._connect() as db:
            row=db.execute("SELECT body FROM receipts WHERE json_extract(body,'$.operation')='training_catalog' AND json_extract(body,'$.outcome')='completed' AND json_extract(body,'$.result.manifest_sha256')=? ORDER BY created DESC LIMIT 1",(run['recipe'].get('export_sha256'),)).fetchone()
        if row:
            preview=json.loads(row[0])['result']
            run['selected_ids']=[x['id'] for x in (preview.get('examples',[])[12:16] if run.get('recovery') else preview.get('examples',[])[:run['recipe']['examples_this_run']])]
    state['registry'] = c.registry()
    for host in state['registry']['hosts']:
        if host['id']=='granite-amd':
            host.update(owner='Joe / pinned Granite v2 qualification and managed adapter', contract='Managed adapter v1.0.3; retained qualification supersedes historical NF4 STOP only for pinned v2')
        if host['id']=='jupiter':
            host.update(owner='Joe / native outbound agent; retained qualification shown separately', roles=['native-Windows-agent','RTX3090','discovered-model-assets'], contract='Outbound HTTPS; no SSH or WSL requirement')
        if host['id']=='legion':
            host['paths']['source']='/home/operator/LegionSPL-training-studio'
            host['owner']='Private Training Studio worktree, training-studio-20261028; existing controller and ledgers'
    state['source_revision'] = __import__('os').environ.get('AGTSMITH_IMAGE_SOURCE_REVISION','development')
    state['evaluations'] = [{k:r.get(k) for k in ('id','campaign_id','checkpoint_id','state','created','updated')} for r in c.ledger.runs()]
    state['recipe'] = recipe()
    current['retained_qualification'] = {'accepted':True, 'sha256':recipe()['qualification_sha256'], 'scope':'Pinned v2 identity across two loads and one finite disposable update. Checkpoint saves are recorded per run; GPU recovery acceptance is separately recorded per recipe and checkpoint.'}
    current['remedy'] = ('Granite is connected. Review the saved recipe before starting.' if current['runtime_ready'] else 'Check Granite’s connection and readiness to continue. Your prepared run is saved.')
    jupiter=next(w for w in state['workers'] if w['id']=='jupiter')
    jupiter['integrity_evidence']=state['evidence'].get('jupiter',{})
    from .jupiter_qualification import project as qualification_project
    state['jupiter_qualification'] = qualification_project(c)
    if state['jupiter_qualification']:
        view=state['jupiter_qualification']['presentation']
        jupiter.update(qualification_status=view,managed_hook=view['hook'],state=view['status'],remedy=view['next_action'])
    # Retained qualifications and current connectivity are projected independently by training.status.
    from .ornith_trial import project as trial_project
    state['ornith_trial'] = trial_project(c)
    if state['ornith_trial']['acceptance']['verified']:
        jupiter.setdefault('retained_qualification',{}).update(native_gpu_qualified=True)
        jupiter.update(remedy='Training and recovery verified. Prepare training trial; no training starts during preparation.')
    from .studio_entry import models
    state['models'] = models(state)
    from .studio_operator import project as operator_project
    state['operator'] = operator_project(c,state)
    from .granite_comparison import current as comparison_project
    state['comparisons']=[comparison_project(c,state['workers'],p['id']) for p in c.ledger.list('granite_comparison_plan')]
    from .ornith_comparison import current as ornith_comparison_project
    state['comparisons'] += [ornith_comparison_project(c,state['workers'],p['id']) for p in c.ledger.list('ornith_comparison_plan')]
    from .codex_review import current as review_project
    for comparison in state['comparisons']:
        comparison['codex_review']=review_project(c,comparison)
    if state['operator'].get('comparison',{}).get('plan_id'):
        selected=state['operator']['comparison']['plan_id']
        state['operator']['comparison']['codex_review']=next(v['codex_review'] for v in state['comparisons'] if v['plan_id']==selected)
    state['codex_reviews']=[v['codex_review'] for v in state['comparisons'] if v['codex_review'].get('id')]
    from .campaigns import project as campaign_project
    state['campaigns']=campaign_project(c)
    from .studio_benchmarks import project as benchmark_project
    state['benchmarks']=benchmark_project(c)
    from .campaign_review import comparison_panel
    for comparison in state['comparisons']:
        comparison['campaign_review']=comparison_panel(c,comparison['plan_id'],state['campaigns'])
    if state['operator'].get('comparison',{}).get('plan_id'):
        state['operator']['comparison']=next(v for v in state['comparisons'] if v['plan_id']==state['operator']['comparison']['plan_id'])
    from .studio_activity import project as activity_project
    state['activity']=activity_project(c,state,state['comparisons'])
    from .school import project as school_project
    from .school_view import attach
    from .codex_connection import status as codex_connection_status
    state['codex_connection']=codex_connection_status(c)
    return attach(state, school_project(c))


def presentation(run):
    """Allowlisted report projection; free-text logs/configuration never leave operations."""
    state = run.get('state')
    safe_state = state if state in {'prepared','starting','running','paused','stopped','completed','failed','needs_reconciliation'} else 'unknown'
    metrics=[]
    for m in run.get('metrics', []):
        if all(type(m.get(k)) in (int,float) and math.isfinite(m[k]) for k in ('at','step')) and (m.get('training_loss') is None or type(m.get('training_loss')) in (int,float) and math.isfinite(m['training_loss'])):
            row={k:m.get(k) for k in ('at','step','training_loss')}
            if type(m.get('attempt')) is int:row['attempt']=m['attempt']
            for flag in ('gap_before','disconnected'):
                if m.get(flag) is True:row[flag]=True
            metrics.append(row)
    q = run.get('qualification',{}).get('one_update_smoke',{})
    duration=q.get('supervised_total_wall_seconds')
    duration=duration if type(duration) in (int,float) and math.isfinite(duration) else None
    return {'duration_seconds':duration,'title':'Granite bounded training run','state':safe_state,'step':run.get('step') if type(run.get('step')) is int else None,
            'historical':bool(run.get('historical')), 'microbatch_losses':[x['loss'] for x in q.get('records',[]) if type(x.get('loss')) in (int,float) and math.isfinite(x['loss'])], 'microbatches':q.get('forward_microbatches'), 'peak_allocated_bytes':q.get('peak_allocated_bytes'), 'peak_rss_bytes':q.get('peak_rss_bytes'), 'metrics':metrics,'objective':'Mixed-skills training on a frozen training-only subset',
            'evaluation':'No linked quality comparison recorded. Training loss does not establish answer quality.',
            'checkpoints':len(run.get('checkpoints',[]))}
