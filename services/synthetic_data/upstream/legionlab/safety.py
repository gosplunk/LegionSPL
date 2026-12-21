"""Fail-closed limits and evidence gates; configuration is not physical proof."""
import json
import re
import time
from pathlib import Path
from .models import GateError, LabError

HARD_RETENTION=604800


def namespace(index: str) -> str:
    if not isinstance(index,str) or not re.fullmatch(r'legionbench_[a-z][a-z0-9_]{0,47}',index):
        raise GateError('Index must be an explicit legionbench_ namespace')
    return index


def load_config(path: Path) -> dict:
    c=json.loads(path.read_text());validate_config(c);return c


def validate_config(c: dict) -> None:
    r=c['retention'];limits=c['limits']
    for i in c.get('indexes',[]):namespace(i)
    if len(set(c.get('indexes',[])))!=len(c.get('indexes',[])) or len(c.get('indexes',[]))>limits['lab_indexes']:raise GateError('Invalid laboratory index allocation')
    mapping=c.get('pool_indexes',{})
    if mapping and (set(mapping.values())!=set(c.get('indexes',[])) or len({mapping.get(p) for p in ('TRAINING_GENERATION','DEVELOPMENT','PROMOTION','CONFIRMATION')})!=4):raise GateError('Benchmark pool index isolation is invalid')
    if type(r['seconds']) is not int or not 60<=r['seconds']<=HARD_RETENTION:
        raise GateError('Retention must be 60..604800 seconds')
    if r.get('ceiling_seconds')!=HARD_RETENTION:raise GateError('Seven-day hard ceiling cannot be changed')
    if not 60<=r['run_ttl_seconds']<=r['seconds']:raise GateError('Run TTL outside retention bounds')
    if r.get('future_skew_seconds')!=0:raise GateError('Future event timestamps are forbidden')
    for k,v in limits.items():
        if isinstance(v,bool) or not isinstance(v,(int,float)) or v<=0:raise GateError(f'Invalid positive limit {k}')
    if limits['concurrent_searches'] not in (1,2):raise GateError('V1 supports at most two native search workers')
    if limits['lab_indexes']>8:raise GateError('V1 allows at most eight indexes')
    if not 0<limits['disk_used_fraction']<=0.90:raise GateError('Unsafe disk threshold')
    if c.get('mode') not in ('offline','live'):raise GateError('Unknown mode')


def fixture_limits(s: dict, config: dict, now: float|None=None) -> None:
    from .canonical import canonical
    now=time.time() if now is None else now
    events=s['events'];limits=config['limits'];r=config['retention']
    if len(events)>limits['events_per_run']:raise GateError('Event quota exceeded')
    if sum(len(canonical(e['event'])) for e in events)>limits['raw_bytes_per_run']:raise GateError('Raw-byte quota exceeded')
    if min(e['time'] for e in events)+r['seconds'] <= now+r['run_ttl_seconds']:
        raise GateError('Fixture would become retention-eligible before the run deadline; historical scenario requires inline testing')
    for e in events:
        if type(e.get('time')) not in (int,float) or not now-r['seconds']<=e['time']<=now:
            raise GateError('Timestamp outside allowed real retention window; no silent time transformation')


def live_gate(config: dict, snapshot: dict) -> None:
    """Caller must obtain snapshot from a live observer, never from a manifest."""
    validate_config(config)
    if config['mode']!='live':raise GateError('Offline mode: no live ingestion or provisioning')
    if abs(time.time()-snapshot.get('observed_at',0))>60:raise GateError('Live evidence stale')
    if not snapshot.get('authorized_lab_scope'):raise GateError('Storage scope not verified as allocated to this laboratory')
    if snapshot.get('audit_suspended'):raise GateError('Daily retention audit has suspended ingestion; rerun audit after correction')
    if not snapshot.get('all_peers_up'):raise GateError('Cluster is degraded')
    if config.get('storage_mode')!='persistent_native_retention':raise GateError('Persistent laboratory storage policy required')
    peers=snapshot.get('peers',{})
    if set(peers)!=set(config['topology']['peers']):raise GateError('Incomplete peer inventory')
    for name,p in peers.items():
        if not p.get('reachable') or p.get('disk_used_fraction',1)>=config['limits']['disk_used_fraction'] or p.get('free_bytes',0)<config['limits']['free_disk_bytes']:
            raise GateError(f'Peer {name} inaccessible or disk pressure')
        if p.get('retention_seconds')!=config['retention']['seconds'] or p.get('archive_enabled',True):raise GateError(f'Peer {name} retention mismatch')
        if p.get('memory_available_bytes',float('inf'))<config['limits'].get('memory_available_bytes',0):raise GateError(f'Peer {name} memory pressure')
        if p.get('load_average',[0])[0]>p.get('cpu_count',4)*config['limits'].get('load_per_cpu',1.5):raise GateError(f'Peer {name} CPU pressure')
        for index in config.get('indexes',[]):
            settings=p.get('indexes',{}).get(index,{}).get('settings',{})
            expected={'frozenTimePeriodInSecs':str(config['retention']['seconds']),'repFactor':'auto','maxHotBuckets':'3','maxHotSpanSecs':'21600','maxHotIdleSecs':'3600','maxTotalDataSizeMB':str(config['limits']['index_mib_per_peer'])}
            if any(str(settings.get(k))!=v for k,v in expected.items()) or settings.get('coldToFrozenDir') or settings.get('coldToFrozenScript'):
                raise GateError(f'Peer {name} effective policy mismatch for {index}')
    if snapshot.get('physical_bytes',float('inf'))>config['limits']['lab_storage_bytes']:raise GateError('Laboratory physical footprint exceeded')
    if not snapshot.get('hec_tls_verified') or not snapshot.get('narrow_credential'):raise GateError('Secure scoped HEC unavailable')
