"""Raw HEC transport: no time override and no injected indexed fields."""
import time,uuid,urllib.parse,urllib.error
from ..transport import HEC
from ..canonical import digest,canonical
from ..safety import live_gate,namespace
from ..models import GateError

def validate_window(manifest,config,now=None):
 now=time.time() if now is None else now
 events=manifest['events'];limits=config['limits'];ret=config['retention']
 if not 1<=len(events)<=limits['events_per_run']:raise GateError('Raw fixture event quota')
 if sum(len(e['raw'].encode()) for e in events)>limits['raw_bytes_per_run']:raise GateError('Raw fixture byte quota')
 if any(not now-ret['seconds']<=e['time']<=now for e in events):raise GateError('Raw fixture timestamp outside retention')
 if min(e['time'] for e in events)+ret['seconds']<=now+ret['run_ttl_seconds']:raise GateError('Raw fixture expires before run deadline')
 if digest(events)!=manifest['fixture_hash']:raise GateError('Raw fixture hash changed')

def raw_batches(events,limits):
 """Frame raw events without adding a terminal byte to the last event.

 HEC request EOF closes the last frame. A trailing separator may be retained
 by timestamp-aware multiline LINE_BREAKER configurations as event content.
 """
 batches=[];current=[];size=0
 for event in events:
  body=event['raw'].encode()
  if len(body)>limits['batch_bytes']:raise GateError('Raw event exceeds batch quota')
  extra=len(body)+(1 if current else 0)
  if current and (len(current)>=limits['batch_events'] or size+extra>limits['batch_bytes']):
   batches.append((b'\n'.join(current),len(current)));current=[];size=0
  size+=len(body)+(1 if current else 0);current.append(body)
 if current:batches.append((b'\n'.join(current),len(current)))
 return batches

def ingest(config,ledger,observe,manifest,run,dry_run=False):
 validate_window(manifest,config);namespace(manifest['index'])
 if manifest['index']!='legionbench_dev':raise GateError('Source qualification uses development storage only')
 source=f'legionlab/{run}/{manifest["scenario_id"]}';batches=raw_batches(manifest['events'],config['limits'])
 if dry_run:return {'status':'DRY_RUN','events':len(manifest['events']),'batches':len(batches),'bytes':sum(len(b) for b,n in batches),'source':source,'timestamp_mode':'native_raw_parsing','writes':0}
 live_gate(config,observe());channel=str(uuid.uuid5(uuid.NAMESPACE_URL,'raw-legionlab/'+run));hec=HEC(config,ledger,observe)
 query=urllib.parse.urlencode({'index':manifest['index'],'sourcetype':manifest['sourcetype'],'source':source,'host':manifest.get('host','legionlab-synthetic')})
 started=time.monotonic();sent=0
 for ordinal,(body,count) in enumerate(batches):
  live_gate(config,observe());key=digest({'run':run,'fixture':manifest['fixture_hash'],'batch':ordinal,'raw_sha256':__import__('hashlib').sha256(body).hexdigest()})
  state=ledger.reserve(key,run,count,len(body),config['limits'])
  if state=='ACKED':continue
  if state!='NEW':raise GateError('Ambiguous prior raw delivery requires reconciliation')
  ledger.throttle(count,config['limits']['events_per_second']);ledger.batch_state(key,'SENDING')
  try:
   answer=None
   for attempt in range(3):
    try:answer=hec._request('/services/collector/raw?'+query,body,channel);break
    except urllib.error.HTTPError as e:
     if e.code!=429 or attempt==2:raise
     time.sleep(.25*2**attempt)
   if answer.get('code')!=0 or 'ackId' not in answer:raise GateError('Raw HEC has no acknowledgement')
   ack=answer['ackId'];ledger.batch_state(key,'ACK_PENDING',str(ack))
   for attempt in range(8):
    status=hec._request('/services/collector/ack',canonical({'acks':[ack]}),channel)
    if status.get('acks',{}).get(str(ack)) is True:break
    time.sleep(min(2,.25*2**attempt))
   else:raise GateError('Raw acknowledgement deadline')
   ledger.batch_state(key,'ACKED',str(ack));sent+=count
  except BaseException:ledger.batch_state(key,'AMBIGUOUS');raise
 result={'status':'ACKED_NOT_VERIFIED','events':sent,'bytes':sum(len(b) for b,n in batches),'fixture_hash':manifest['fixture_hash'],'source':source,'seconds':time.monotonic()-started,'timestamp_mode':'native_raw_parsing'}
 ledger.receipt(run,'raw_source_ingestion',result);return result
