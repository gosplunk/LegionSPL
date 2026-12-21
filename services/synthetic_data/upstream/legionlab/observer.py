"""Read-only cluster, effective-policy and physical-footprint observations."""
import concurrent.futures
import importlib.util
import json
import shlex
import subprocess
import time
from pathlib import Path

HELPER='/root/.codex/skills/splunk-homelab/scripts/splunk.py'
_spec=importlib.util.spec_from_file_location('homelab_ops',HELPER)
try:
    _h=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_h)
except (OSError,PermissionError):
    _h=None  # Optional legacy homelab adapter; native integration uses its own connection transport.

_CACHE={}

def api(host: str,path: str) -> dict:
    p=subprocess.run(['python3',HELPER,'rest','--host',host,'--timeout','15',path],capture_output=True,text=True,timeout=30)
    if p.returncode:return {'ok':False,'error':'REST probe failed','host':host}
    return {'ok':True,'data':json.loads(p.stdout)}

_REMOTE=r'''
import subprocess,json,os,time,pathlib
indexes=INDEXES
version=dict(l.split('=',1) for l in pathlib.Path('/opt/splunk/etc/splunk.version').read_text().splitlines() if '=' in l)
out={'reachable':True,'observed_at':time.time(),'indexes':{},'backend_version':version}
for name in indexes:
 p=subprocess.run(['/opt/splunk/bin/splunk','btool','indexes','list',name,'--debug'],capture_output=True,text=True,check=True)
 values={};sources={}
 for line in p.stdout.splitlines():
  parts=line.split(None,1)
  if len(parts)==2 and ' = ' in parts[1]:
   k,v=parts[1].split(' = ',1);values[k]=v;sources[k]=parts[0]
 paths=[str(pathlib.Path(v.replace('$SPLUNK_DB','/opt/splunk/var/lib/splunk'))) for k,v in values.items() if k in ('homePath','coldPath','thawedPath')]
 assert all(x.startswith('/opt/splunk/var/lib/splunk/'+name+'/') for x in paths)
 size=0;buckets=[]
 for path in paths:
  if pathlib.Path(path).exists():
   size+=int(subprocess.check_output(['du','-s','-B1',path],text=True).split()[0])
   for d in pathlib.Path(path).iterdir():
    if d.is_dir():
     parts=d.name.split('_');b={'name':d.name,'directory_mtime':d.stat().st_mtime}
     if d.name.startswith(('db_','rb_')) and len(parts)>=4:
      try:b.update(latest_event=int(parts[1]),oldest_event=int(parts[2]))
      except ValueError:pass
     buckets.append(b)
 index_root=pathlib.Path('/opt/splunk/var/lib/splunk')/name
 # Account the whole dedicated index root, including summary/metadata blocks.
 size=int(subprocess.check_output(['du','-s','-B1',str(index_root)],text=True).split()[0]) if index_root.exists() else 0
 out['indexes'][name]={'settings':values,'sources':sources,'physical_bytes':size,'buckets':buckets}
s=os.statvfs('/opt/splunk/var/lib/splunk');out.update(free_bytes=s.f_bavail*s.f_frsize,disk_used_fraction=1-s.f_bfree/s.f_blocks,physical_bytes=sum(x['physical_bytes'] for x in out['indexes'].values()))
mem={k:int(v.split()[0])*1024 for k,v in (l.split(':',1) for l in pathlib.Path('/proc/meminfo').read_text().splitlines())}
out.update(memory_available_bytes=mem['MemAvailable'],memory_total_bytes=mem['MemTotal'],load_average=list(os.getloadavg()),cpu_count=os.cpu_count(),cpu_ticks=pathlib.Path('/proc/stat').read_text().splitlines()[0],splunk_service=subprocess.check_output(['systemctl','show','Splunkd','-p','MainPID','-p','NRestarts','--value'],text=True).splitlines())
print(json.dumps(out))
'''

def peer_observation(peer: str,indexes: list[str]) -> tuple[str,dict]:
    from .safety import namespace
    for i in indexes:namespace(i)
    script=_REMOTE.replace('INDEXES',repr(indexes))
    if _h is None:return peer,{'reachable':False,'observed_at':time.time(),'error':'Legacy homelab adapter unavailable'}
    p=subprocess.run(_h.ssh_prefix(peer)+['sudo -n python3 -'],input=script,capture_output=True,text=True,timeout=30)
    if p.returncode:return peer,{'reachable':False,'observed_at':time.time(),'error':'Peer policy/resource probe failed'}
    result=json.loads(p.stdout)
    policies=[v['settings'] for v in result['indexes'].values()]
    result.update(retention_seconds=int(policies[0]['frozenTimePeriodInSecs']) if policies and 'frozenTimePeriodInSecs' in policies[0] else None,archive_enabled=any(x.get('coldToFrozenDir') or x.get('coldToFrozenScript') for x in policies),remote_storage_verified=all(not x.get('remotePath') for x in policies))
    return peer,result

def observe(config: dict,index: str|None=None,fresh: bool=False) -> dict:
    indexes=[index] if index else config.get('indexes',[])
    key=json.dumps([config['topology'],indexes],sort_keys=True)
    if not fresh and key in _CACHE and time.time()-_CACHE[key]['observed_at']<25:return _CACHE[key]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        peers=dict(pool.map(lambda h:peer_observation(h,indexes),config['topology']['peers']))
    health=api(config['topology']['manager'],'/services/cluster/manager/health')
    facts=health.get('data',{}).get('entry',[{}])[0].get('content',{})
    healthy=all(str(facts.get(k))=='1' for k in ('all_peers_are_up','replication_factor_met','search_factor_met','all_data_is_searchable','no_fixup_tasks_in_progress'))
    token=api('searchhead','/servicesNS/nobody/splunk_httpinput/data/inputs/http/http%3A%2F%2Flegionlab_v1')
    tc=token.get('data',{}).get('entry',[{}])[0].get('content',{})
    scoped=set(tc.get('indexes',[]))==set(config.get('indexes',[])) and not tc.get('disabled',True) and str(tc.get('useACK'))=='1'
    tls_ok=False
    try:
        from .tls import verified_opener
        with verified_opener(config['ingestion']['ca_file']).open(config['ingestion']['url']+'/services/collector/health',timeout=5) as r:tls_ok=r.status==200
    except (OSError,ValueError,TypeError):pass
    result={'observed_at':time.time(),'peers':peers,'all_peers_up':healthy,'cluster_health':facts,
        'authorized_lab_scope':config.get('storage_mode')=='persistent_native_retention' and set(indexes)<=set(config.get('indexes',[])),
        'physical_bytes':sum(p.get('physical_bytes',0) for p in peers.values()),
        'hec_tls_verified':tls_ok,'narrow_credential':scoped,'hec_allowed_indexes':tc.get('indexes',[]),
        'physical_expiration_verification':'PENDING_OBSERVATION','physical_cleanup_verified':False}
    audit_file=config.get('audit_file')
    if audit_file and Path(audit_file).exists():
        audit=json.loads(Path(audit_file).read_text());result['audit_suspended']=bool(audit.get('ingestion_suspended'))
    _CACHE[key]=result
    return result
