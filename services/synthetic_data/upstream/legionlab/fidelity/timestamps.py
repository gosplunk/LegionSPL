"""Typed collection-time contracts, independent of embedded object dates."""
from dataclasses import dataclass,asdict
from decimal import Decimal
from ..models import GateError

@dataclass(frozen=True)
class SnapshotContract:
    schema_version: str='legionlab.snapshot-time/1.1'
    mode: str='SNAPSHOT_COLLECTION'
    embedded_time_field: str='createdDateTime'
    collection_time_field: str='_indextime'
    splunk_time_field: str='_time'
    embedded_time_semantics: str='Object attribute time, not snapshot observation time'
    splunk_time_semantics: str='Native parser assigned collection time'
    clock_skew_seconds: int=2
    delivery_grace_seconds: int=5
    maximum_delivery_seconds: int=60
    valid_operations: tuple=('snapshot_observation_count',)
    clock_basis: str='independently measured backend clock domains'
    def to_dict(self):return asdict(self)
    def validate(self):
        if self.schema_version!='legionlab.snapshot-time/1.1' or self.mode!='SNAPSHOT_COLLECTION' or not 0<=self.clock_skew_seconds<=2 or not 0<=self.delivery_grace_seconds<=5 or not 1<=self.maximum_delivery_seconds<=60:raise GateError('Unsafe collection timestamp contract')
        if self.embedded_time_field not in ['createdDateTime','LaunchTime'] or self.collection_time_field!='_indextime' or self.splunk_time_field!='_time':raise GateError('Unqualified snapshot field mapping')
        if tuple(self.valid_operations)!=('snapshot_observation_count',):raise GateError('Unqualified snapshot temporal operation')

def calibrate_clocks():
    """OS clock readouts independent of Splunk output, with RTT uncertainty."""
    import time,concurrent.futures
    from ..sources import admin
    def measure(host):
        began=time.time();remote=admin.remote(host,'import time,json;print(json.dumps(time.time()))',{});finished=time.time()
        low=remote-finished;high=remote-began
        if high-low>2 or abs((high+low)/2)>60:raise GateError('Clock calibration outside bounded policy')
        return host,{'offset_lower':low,'offset_upper':high,'controller_before':began,'controller_after':finished,'remote_epoch':remote}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3)as pool:return dict(pool.map(measure,['searchhead','pidx1','pidx2','pidx3']))

def verify_collection(rows,began,finished,contract,clocks=None):
    c=SnapshotContract(**contract);c.validate()
    if not rows or finished-began>c.maximum_delivery_seconds:return False
    clocks=clocks or {}
    def bounds(host):
        offset=clocks.get(host,{'offset_lower':0,'offset_upper':0})
        return Decimal(str(began+offset['offset_lower']-c.clock_skew_seconds)),Decimal(str(finished+offset['offset_upper']+c.delivery_grace_seconds))
    low,high=bounds('searchhead')
    for row in rows:
        try:
            parsed=Decimal(str(row['legionlab_epoch']));indexed=Decimal(str(row['legionlab_indextime']))
            peer_low,peer_high=bounds(row.get('splunk_server','searchhead'))
            if not low<=parsed<=high or not peer_low<=indexed<=peer_high or abs(parsed-indexed)>c.maximum_delivery_seconds:return False
        except (KeyError,ValueError):return False
    return True

def snapshot_fixture(profile,seed,anchor,generation_version="snapshot-fixture/1.2"):
    """Reproduce the source-factory fixture plus explicit snapshot contract.

    Object creation attributes remain stable for each simulated directory or
    compute object; they do not determine the native observation timestamp.
    """
    import json
    from .adapters import stamp
    from ..sources.renderers import compile_real
    from ..canonical import digest
    if generation_version not in ['snapshot-fixture/1.1','snapshot-fixture/1.2']:raise GateError('Unsupported snapshot fixture version')
    name=profile['canonical_sourcetype']
    if name not in ['aws:metadata','aws:description','azure:aad:user','azure:aad:group']:raise GateError('No reviewed snapshot source contract')
    m=compile_real(profile,seed,anchor);embedded='LaunchTime' if name.startswith('aws:') else 'createdDateTime';m['timestamp_contract']=SnapshotContract(embedded_time_field=embedded).to_dict()
    for event in m['events']:
        payload=json.loads(event['raw']);created=stamp(anchor-86400-int(digest(event['entity'])[:4],16)%7200);payload[embedded]=created
        if 'launch_time'in payload:payload['launch_time']=created
        if generation_version=='snapshot-fixture/1.2' and name.startswith('azure:'):
            import uuid
            payload['id']=str(uuid.uuid5(uuid.NAMESPACE_URL,'snapshot/'+profile['profile_id']+'/'+str(seed)+'/'+event['entity']));event['fields']['id']=payload['id']
        event['raw']=json.dumps(payload,separators=(',',':'));event['fields'][embedded]=created
    if generation_version=='snapshot-fixture/1.2':
        m['snapshot_generation_version']=generation_version
        if name.startswith('azure:'):m['fields']['id']='string'
    m['fields'][embedded]='string';m['fixture_hash']=digest(m['events']);m['source_profile_id']=profile['profile_id'];m['scenario_id']='snapshot1_'+digest(m)[:24]
    return m
