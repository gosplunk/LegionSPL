"""Read-only, immutable native bucket observations; never remove storage."""
import time,json,re
from pathlib import Path
from ..canonical import write_json,digest

def bucket_map(peers):
    result={}
    for peer,p in peers.items():
        for index,obj in p.get('indexes',{}).items():
            for b in obj.get('buckets',[]):
                parts=b['name'].split('_')
                if b['name'].startswith(('db_','rb_')) and len(parts)>=5:
                    key=index+'/'+parts[-2]+'/'+parts[-1]
                    result.setdefault(key,[]).append({'peer':peer,**b})
    return result

def record(state,result,cluster_healthy,freeze_records=(),expected_peers=None,retention_seconds=172800):
    root=Path(state)/'retention-history';prior=sorted(root.glob('*.json'));previous=json.loads(prior[-1].read_text()) if prior else None
    now=result['observed_at'];current=bucket_map(result['peers']);eligible=[];removed=[]
    for key,copies in current.items():
        latest=max(c.get('latest_event',now) for c in copies)
        if now-latest>=retention_seconds:eligible.append({'bucket':key,'latest_event':latest,'eligible_since':latest+retention_seconds,'copies':copies})
    if previous:
        old=bucket_map(previous['peers'])
        for key,copies in old.items():
            if key in current:continue
            latest=max(c.get('latest_event',now)for c in copies)
            if now-latest<retention_seconds:continue
            index,bucket_id,guid=key.split('/')
            evidence=[r for r in freeze_records if index in r.get('_raw','') and (bucket_id,guid) in re.findall(r'\b(?:db|rb)_\d+_\d+_(\d+)_([0-9A-Za-z-]+)',r.get('_raw',''))]
            peer_scope=not expected_peers or set(result['peers'])==set(expected_peers)
            proven=bool(evidence) and cluster_healthy and peer_scope and all(p.get('reachable') and p.get('remote_storage_verified') and p.get('archive_enabled') is False for p in result['peers'].values())
            removed.append({'bucket':key,'before_copies':copies,'eligible_since':latest+retention_seconds,'observed_absent_at':now,'retirement_latency_upper_bound_seconds':now-latest-retention_seconds,'native_freeze_records':evidence,'status':'NATIVE_RETIREMENT_OBSERVED' if proven else 'REMOVAL_REQUIRES_NATIVE_CAUSE_CORROBORATION'})
    monitor={'schema_version':'legionlab.retirement-observation/1','observed_at':now,'status':'NATIVE_RETIREMENT_OBSERVED' if any(r['status']=='NATIVE_RETIREMENT_OBSERVED' for r in removed) else 'PENDING_OBSERVATION','eligible_buckets':eligible,'removed_buckets':removed,'physical_bytes_before':previous.get('physical_bytes_observed') if previous else None,'physical_bytes_after':result['physical_bytes_observed'],'storage_change_is_retirement_proof':False,'cluster_healthy':cluster_healthy,'method':'Compare exact bucket identity on every configured peer and corroborate native freeze records; no manual retirement operations.'}
    snapshot=dict(result,retirement_monitor=monitor);root.mkdir(parents=True,exist_ok=True);path=root/(str(time.time_ns())+'.json');write_json(path,snapshot)
    return monitor

FREEZE_SCRIPT=r'''
import pathlib,json,re,socket,time
rows=[]
for name in ['splunkd.log','splunkd.log.1']:
 p=pathlib.Path('/opt/splunk/var/log/splunk')/name
 if not p.is_file():continue
 with p.open('rb')as f:
  f.seek(max(0,p.stat().st_size-2097152));content=f.read(2097152).decode(errors='replace')
 for line in content.splitlines():
  if 'BucketMover' not in line or not re.search(r'\blegionbench_(?:train|dev|promotion|confirmation)\b',line):continue
  if not re.search(r'freez(?:e|ing)|frozen',line,re.I):continue
  if re.search(r'password|authorization|secret|token',line,re.I):continue
  rows.append({'_raw':line,'host':socket.gethostname(),'observed_at':time.time()})
print(json.dumps(rows[-100:]))
'''
def freeze_logs(peers):
    """Filter on each storage host before transport; no broader lab credentials."""
    import concurrent.futures,subprocess,shlex
    from ..sources.admin import h
    def one(peer):
        try:p=subprocess.run(h.ssh_prefix(peer)+['sudo -n python3 -c '+shlex.quote(FREEZE_SCRIPT)],capture_output=True,text=True,timeout=15)
        except subprocess.TimeoutExpired:raise RuntimeError('Lab-only native freeze-log observation timed out on '+peer)from None
        if p.returncode:raise RuntimeError('Lab-only native freeze-log observation unavailable on '+peer)
        return json.loads(p.stdout)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3)as pool:
        return [row for rows in pool.map(one,peers)for row in rows]
