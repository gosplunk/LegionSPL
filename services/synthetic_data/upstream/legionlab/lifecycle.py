"""Ownership-proven cleanup planning, durable stop, and independent physical proof."""
import json
import time
from pathlib import Path
from .models import GateError
from .canonical import digest
from .safety import HARD_RETENTION, namespace


def retirement_report(expected_peers: list[str],observations: dict,owned_index: str) -> dict:
    namespace(owned_index)
    errors=[];physical_bytes=0
    for peer in expected_peers:
        o=observations.get(peer,{})
        if not o.get('reachable'):errors.append(peer+': unavailable');continue
        if time.time()-o.get('observed_at',0)>60:errors.append(peer+': stale observation')
        if o.get('index')!=owned_index:errors.append(peer+': wrong index scope')
        if o.get('index_definition_present',True):errors.append(peer+': definition remains')
        paths=o.get('owned_paths')
        if not paths or any(not p.get('verified_absent') for p in paths):errors.append(peer+': owned storage paths unverified')
        if o.get('replicated_bucket_count')!=0:errors.append(peer+': replicas remain or unverified')
        if not o.get('remote_storage_verified'):errors.append(peer+': remote storage unverified')
        size=o.get('physical_bytes')
        if type(size) is not int or size!=0:errors.append(peer+': nonzero or unknown physical bytes')
        if type(size) is int:physical_bytes+=size
    if set(observations)!=set(expected_peers):errors.append('peer inventory mismatch')
    return {'physical_cleanup_verified':not errors,'index':owned_index,'physical_bytes':physical_bytes,'errors':errors}


def audit_retention(config: dict, observations: dict) -> dict:
    """Audit policy, storage and observed bucket ages; expiry is not an ingest gate."""
    issues=[];warnings=[];physical=0;now=time.time()
    for peer in config['topology']['peers']:
        p=observations.get(peer,{})
        if not p.get('reachable'):issues.append(peer+': peer unavailable');continue
        if now-p.get('observed_at',0)>60:issues.append(peer+': stale observation')
        if p.get('retention_seconds')!=config['retention']['seconds']:issues.append(peer+': retention mismatch')
        if p.get('archive_enabled',True):issues.append(peer+': archival enabled or unverified')
        size=p.get('physical_bytes')
        if size is None:issues.append(peer+': footprint unverified')
        else:physical+=size
        for index in config.get('indexes',[]):
            obj=p.get('indexes',{}).get(index,{})
            settings=obj.get('settings',{})
            try:retention=int(settings.get('frozenTimePeriodInSecs',0))
            except (TypeError,ValueError):retention=0
            if retention!=config['retention']['seconds'] or not 60<=retention<=HARD_RETENTION:issues.append(peer+': '+index+' invalid retention')
            if settings.get('coldToFrozenDir') or settings.get('coldToFrozenScript') or settings.get('remotePath'):issues.append(peer+': '+index+' unexpected archival/remote storage')
            for bucket in obj.get('buckets',[]):
                oldest=bucket.get('oldest_event')
                if oldest and now-oldest>=max(config['retention']['seconds'],HARD_RETENTION-config['retention']['alert_margin_seconds']):issues.append(peer+': '+index+' retained data reaches seven-day audit limit')
                elif oldest and now-oldest>=HARD_RETENTION-config['retention']['alert_margin_seconds']:warnings.append(peer+': '+index+' retained data approaches seven days')
                elif oldest and now-oldest>config['retention']['seconds']:warnings.append(peer+': '+index+' bucket past target age; investigate lifecycle')
    if physical>config['limits']['lab_storage_bytes']:issues.append('physical lab footprint exceeded')
    return {'status':'POLICY_VERIFIED' if not issues else 'BLOCKED','ingestion_suspended':bool(issues),'physical_bytes_observed':physical,'issues':issues,'warnings':warnings,'observed_at':now,'physical_expiration_verification':'PENDING_OBSERVATION','physical_cleanup_verified':False,'retirement_policy':'Splunk native bucket lifecycle; no exact event deletion deadline asserted'}


class Cleanup:
    def __init__(self,ledger,peers: list[str],cancel_search=None):self.ledger=ledger;self.peers=peers;self.cancel_search=cancel_search

    def plan(self,run: str) -> dict:
        r=self.ledger.run(run);objects=self.ledger.objects(run)
        return {'run':run,'expired':r['expires']<=time.time(),'objects':objects,
            'actions':['stop_ingestion','cancel_owned_searches','expire_exact_owned_staging_files','expire_temporary_run_state','report_native_retention_separately'],
            'physical_cleanup_verified':False,'destructive_operations_supported':False}

    def execute(self,run: str,dry_run: bool=True) -> dict:
        plan=self.plan(run)
        if dry_run:return dict(plan,status='DRY_RUN')
        self.ledger.stop(run)
        incomplete=[]
        for obj in plan['objects']:
            if obj['retired']:continue
            proof=json.loads(obj['proof'])
            if proof.get('owner')!='synthetic_splunk_lab_v1' or proof.get('run')!=run:raise GateError('Ownership ledger corrupted')
            if obj['kind']=='staging':
                p=Path(obj['name']);root=self.ledger.root/'staging'/run
                if p.is_symlink() or not p.resolve().is_relative_to(root):raise GateError('Owned path moved outside staging')
                if p.exists():
                    if not p.is_file() or digest(p.read_bytes().hex())!=proof.get('content_hash'):raise GateError('Staging ownership hash changed')
                    p.unlink()  # Exact, ledger-owned temporary file. No directory or wildcard removal.
                self.ledger.db.execute('UPDATE objects SET retired=1 WHERE id=?',(obj['id'],))
            elif obj['kind']=='search' and self.cancel_search:
                try:
                    self.cancel_search(run,obj['name'])
                    self.ledger.db.execute('UPDATE objects SET retired=1 WHERE id=?',(obj['id'],))
                except Exception:
                    incomplete.append({'kind':'search','name':obj['name'],'reason':'Native cancellation incomplete; retry'})
            elif obj['kind']=='index':
                # Legacy index ownership records are references only. Persistent
                # index definitions and buckets are never removed by run cleanup.
                continue
            else:incomplete.append({'kind':obj['kind'],'name':obj['name'],'reason':'owned search cancellation requires verified native backend'})
        # No remote object creation is implemented in this release; no vacuous physical proof.
        result=dict(plan,status='OPERATOR_REQUIRED' if incomplete else 'LOCAL_CLEANED',incomplete=incomplete,physical_cleanup_verified=False)
        attempts=self.ledger.db.execute("SELECT count(*) FROM receipts WHERE run=? AND kind='cleanup'",(run,)).fetchone()[0]+1
        result.update(attempt=attempts,next_retry_epoch=time.time()+min(3600,30*2**min(attempts,7)),alert=bool(incomplete))
        self.ledger.receipt(run,'cleanup',result)
        if not incomplete:self.ledger.db.execute("UPDATE runs SET state='CLEANED' WHERE id=?",(run,))
        return result

    def verify(self,run: str,observe) -> dict:
        objects=self.ledger.objects(run)
        remaining=[o for o in objects if not o['retired'] and o['kind']!='index']
        result={'run':run,'status':'LOCAL_CLEANUP_VERIFIED' if not remaining else 'INCOMPLETE','local_cleanup_verified':not remaining,'remaining_objects':remaining,'physical_cleanup_verified':False,'indexed_data':'Retained until native Splunk expiration; separate retention-audit'}
        self.ledger.receipt(run,'independent_cleanup_verification',result)
        return result

    def sweep(self,dry_run: bool=True,now: float|None=None) -> dict:
        """Process expired runs; retries survive process interruption through receipts."""
        now=time.time() if now is None else now
        runs=[dict(r) for r in self.ledger.db.execute("SELECT * FROM runs WHERE expires<=? AND state!='CLEANED'",(now,))]
        results=[]
        for run in runs:
            prior=self.ledger.db.execute("SELECT body FROM receipts WHERE run=? AND kind='cleanup' ORDER BY id DESC LIMIT 1",(run['id'],)).fetchone()
            if prior:
                receipt=json.loads(prior[0])
                if receipt.get('attempt',0)>=3:
                    results.append({'run':run['id'],'status':'ESCALATED_OPERATOR_REQUIRED','physical_cleanup_verified':False});continue
                if receipt.get('next_retry_epoch',0)>now:continue
            results.append(self.execute(run['id'],dry_run))
        return {'status':'DRY_RUN' if dry_run else 'SWEPT','runs':results,'physical_cleanup_verified':False}
