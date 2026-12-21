"""Execution-only timestamps and performed work; no receipt/observation date substitution."""
from datetime import datetime,timezone
import math

def number(x):return type(x) in (int,float) and math.isfinite(x)
def summary(run):
    historical=bool(run.get('historical'));recovery=run.get('recovery') or {}
    kind='Qualification test' if historical else 'Checkpoint recovery' if recovery else 'Training trial'
    evidence=[a for a in run.get('attempts',[]) if number(a.get('started_at'))]
    started=min((a['started_at'] for a in evidence),default=None)
    # Qualification report issuance is not execution time.
    q=run.get('qualification',{}).get('one_update_smoke',{})
    if historical and number(q.get('started_at')):started=q['started_at']
    elapsed=run.get('elapsed_seconds') if not historical else q.get('supervised_total_wall_seconds')
    elapsed=elapsed if number(elapsed) else None
    step=run.get('step') if type(run.get('step')) is int else None
    updates=max(0,step-recovery.get('restored_step',0)) if step is not None else None
    if run.get('state')=='prepared':updates=0;started=None
    utc=datetime.fromtimestamp(started,timezone.utc).isoformat().replace('+00:00','Z') if started is not None else None
    return {'run_type':kind,'started_at':started,'started_at_utc':utc,'start_source':'Worker attempt started_at' if evidence else 'Qualification execution record' if started is not None else None,'trainer_elapsed_seconds':elapsed,'duration_label':'Trainer elapsed' if not historical else 'Supervised qualification elapsed','updates_performed':updates,'restored_step':recovery.get('restored_step'),'cumulative_step':step,'date_label':'Prepared' if run.get('state')=='prepared' else 'Start time not recorded' if started is None else None}
