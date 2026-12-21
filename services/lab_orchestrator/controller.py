"""Thin admin/CLI facade over the existing Model Lab and Synthetic ledgers."""
import hashlib
import json
import os
from pathlib import Path
import re
import time
from spl_qlora_model_lab.store import Ledger, Conflict, canonical, digest
from .contracts import CHECKPOINT, JOB_ID, VERSION, validate_operation

ROOT = Path(__file__).resolve().parents[2]
DB = ROOT / 'artifacts/model_lab/ledger.sqlite3'
REGISTRY = ROOT / 'config/lab-registry.v1.json'


class Controller:
    def __init__(self, db=None, registry=None):
        self.ledger = Ledger(db or os.environ.get('MODEL_LAB_DB', DB))
        self.registry_path = Path(registry or REGISTRY)
        self.state = self.ledger.path.parent / 'orchestrator'
        self.state.mkdir(mode=0o700, exist_ok=True)

    def registry(self):
        value = json.loads(self.registry_path.read_text())
        if value.get('schema_version') != 'LEGION_HOSTS_V1':
            raise ValueError('Registry revision mismatch')
        return value

    def status(self):
        registry = self.registry()
        snapshot = self.state / 'inventory.json'
        live = json.loads(snapshot.read_text()) if snapshot.exists() else {}
        observations = {h['id']: h for h in live.get('hosts', [])}
        hosts = [{**h, 'observation': observations.get(h['id'], {'state':'unknown', 'code':'PREFLIGHT_NOT_RUN'})} for h in registry['hosts']]
        heartbeat = self.state / 'heartbeat.json'
        worker = json.loads(heartbeat.read_text()) if heartbeat.exists() else {}
        worker['state'] = 'available' if time.time() - worker.get('at', 0) < 20 else 'offline'
        return {'schema_version':VERSION, 'registry_revision':registry['registry_revision'],
                'mapping':{k:registry[k] for k in ('campaign_id','milestone_id','initial_track_score','acceptance_baseline','no_progress_streak')},
                'hosts':hosts, 'services':registry.get('services',[]),
                'service_observations':live.get('services',{}),
                'original_environments':live.get('original_environments',[]),
                'native_scenarios':live.get('native_scenarios',[]),
                'observed_at':live.get('observed_at'), 'worker':worker,
                'limits':registry['limits'], 'consumed':self.consumed(), 'jobs':self.jobs(),
                'registered_checkpoints':self.ledger.list('checkpoint'),
                'inference_allocations':self.ledger.list('lab_inference_allocation'),
                'components':{'synthetic_data':'/synthetic-data','model_lab':'/model-lab','companion':'/configure#companion'},
                'evidence_scope':'diagnostic development; no training or final evaluation'}

    def queue(self, operation, arguments, actor, request_id):
        validate_operation(operation, arguments)
        if operation=='comparison_start':
            from .campaign_next import guard_launch
            guard_launch(self,arguments['run_id'],'lab_'+hashlib.sha256((str(actor)+'\0'+str(request_id)).encode()).hexdigest()[:32])
        if not isinstance(actor, str) or not 1 <= len(actor) <= 128 or any(ord(c)<32 for c in actor):
            raise ValueError('Attributable administrator required')
        if not isinstance(request_id, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{8,128}', request_id):
            raise ValueError('A stable idempotency request_id is required')
        job_id = 'lab_' + hashlib.sha256((actor+'\0'+request_id).encode()).hexdigest()[:32]
        record = {'schema_version':VERSION, 'id':job_id, 'operation':operation,
                  'arguments':arguments, 'actor':actor, 'request_id':request_id,
                  'registry_sha256':hashlib.sha256(self.registry_path.read_bytes()).hexdigest()}
        self.ledger.put('lab_operation', job_id, record)
        self.ledger.create_run(job_id, self.registry()['campaign_id'], CHECKPOINT, [job_id])
        return self.inspect(job_id)

    def inspect(self, job_id):
        if not isinstance(job_id,str) or not JOB_ID.fullmatch(job_id):
            raise ValueError('Invalid orchestrator job ID')
        spec = self.ledger.get('lab_operation', job_id)
        run = self.ledger.run(job_id)
        receipts = self.ledger.receipts(job_id)
        state = {'QUEUED':'queued','RUNNING':'running','PAUSED':'paused','CANCELLED':'canceled',
                 'RECOVERY_REQUIRED':'needs_reconciliation','BLOCKED':'blocked'}.get(run['state'],'completed')
        if receipts:
            state = receipts[0]['outcome']
        if run['state']=='CANCELLED' and spec['operation']=='synthetic_canary' and not receipts:
            with self.ledger._connect() as db:
                reserved=db.execute("SELECT 1 FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(job_id,)).fetchone()
            if reserved:state='needs_reconciliation'
        external=None
        if spec['operation'] in {'synthetic_canary','native_development'}:
            try:external=self.ledger.get('lab_original_dispatch',job_id)
            except KeyError:pass
        # Lease owner is operational metadata, never a browser credential.
        tasks = [{k:v for k,v in t.items() if k!='owner'} for t in run['tasks']]
        return {'id':job_id, 'operation':spec['operation'], 'arguments':spec['arguments'],
                'actor':spec['actor'],'state':state,'ledger_state':run['state'],
                'created_at':run['created'],'updated_at':run['updated'],'tasks':tasks,
                'receipts':receipts, 'completion_digest':run.get('completion_digest'),
                'authority':str(self.ledger.path),'external_dispatch_plan':external}

    def jobs(self):
        return [self.inspect(r['id']) for r in self.ledger.runs(operations=True)][:40]

    def control(self, job_id, action, actor):
        prior=self.inspect(job_id)
        if action == 'resume' and prior['receipts']:
            with self.ledger._connect() as db:
                reserved=db.execute("SELECT 1 FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(job_id,)).fetchone()
            if prior['state'] not in {'blocked','failed'} or reserved:
                raise Conflict('Reconcile retained external execution before retrying; terminal evidence is immutable')
            resumed=self.queue(prior['operation'],prior['arguments'],actor,'resume-'+job_id)
            with self.ledger.transaction() as db:
                self.ledger._event(db,resumed['id'],'RESUMED_FROM_RETAINED_BLOCKER',{'prior_job_id':job_id,'actor':actor})
            return resumed
        self.ledger.action(job_id, action)
        with self.ledger.transaction() as db:
            self.ledger._event(db, job_id, 'ADMIN_CONTROL', {'actor':actor,'action':action})
        return self.inspect(job_id)

    def consumed(self):
        with self.ledger._connect() as db:
            rows = db.execute("SELECT body FROM events WHERE event='LAB_BUDGET_RESERVED'").fetchall()
        total = {'canaries':0,'events':0,'model_calls':0,'search_jobs':0,'companion_cases':0}
        for row in rows:
            for k,v in json.loads(row[0])['counts'].items():total[k]+=v
        return total

    def reserve(self, task, **counts):
        limits=self.registry()['limits']
        if set(counts)-{'canaries','events','model_calls','search_jobs','companion_cases'} or any(type(v) is not int or v<0 for v in counts.values()):
            raise ValueError('Invalid reservation')
        with self.ledger.transaction() as db:
            self.ledger._fence(db,task)
            prior=db.execute("SELECT body FROM events WHERE run_id=? AND event='LAB_BUDGET_RESERVED'",(task['run_id'],)).fetchone()
            if prior:
                raise Conflict('AMBIGUOUS_OPERATION_REQUIRES_RECONCILIATION')
            used={'canaries':0,'events':0,'model_calls':0,'search_jobs':0,'companion_cases':0}
            for row in db.execute("SELECT body FROM events WHERE event='LAB_BUDGET_RESERVED'"):
                for k,v in json.loads(row[0])['counts'].items():used[k]+=v
            if any(used[k]+v>limits[k] for k,v in counts.items()):
                raise Conflict('AUTHORIZED_VALIDATION_BUDGET_EXHAUSTED')
            self.ledger._event(db,task['run_id'],'LAB_BUDGET_RESERVED',{'counts':counts,'at':time.time()})
        return counts

    def publish_snapshot(self, value):
        p=self.state/'inventory.json'
        temporary=self.state/('inventory-'+str(os.getpid())+'.tmp')
        temporary.write_text(canonical(value));temporary.replace(p)
