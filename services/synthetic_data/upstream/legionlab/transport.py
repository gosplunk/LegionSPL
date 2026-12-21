"""Bounded HEC transport. Ambiguous deliveries are never blindly resent."""
import json
import ssl
import time
import urllib.request
import urllib.error
import uuid
from pathlib import Path
from .canonical import canonical, digest
from .models import GateError
from .safety import live_gate, fixture_limits, namespace


def protected_json(path: Path) -> dict:
    if path.is_symlink() or path.stat().st_mode & 0o077:raise GateError('Credential file must be private and not a symlink')
    return json.loads(path.read_text())


class HEC:
    def __init__(self, config: dict, ledger, observe, opener=None):
        self.config=config;self.ledger=ledger;self.observe=observe
        self.opener=opener

    def _request(self,path: str,body: bytes,channel: str):
        cfg=self.config['ingestion']
        url=cfg['url']
        if not url or not url.startswith('https://') or not cfg['ca_file']:raise GateError('Explicit HTTPS endpoint and CA required')
        creds=protected_json(Path(cfg['credential_file']))
        context=ssl.create_default_context(cafile=cfg['ca_file'])
        req=urllib.request.Request(url.rstrip('/')+path,data=body,headers={'Authorization':'Splunk '+creds['token'],'Content-Type':'application/json','X-Splunk-Request-Channel':channel},method='POST')
        from .tls import verified_opener
        with verified_opener(cfg['ca_file']).open(req,timeout=10) as response:return json.load(response)

    def ingest(self,s: dict,run: str,dry_run: bool=False) -> dict:
        cfg=self.config;fixture_limits(s,cfg);index=namespace(s['environment']['index'])
        batch=[];batches=[];size=0
        for e in s['events']:
            envelope={'time':e['time'],'event':e['event'],'index':index,'sourcetype':s['environment']['sourcetype'],'host':'legionlab-synthetic','source':f'legionlab/{run}/{s["scenario_id"]}'}
            raw=canonical(envelope)+b'\n'
            if len(raw)>cfg['limits']['batch_bytes']:raise GateError('Single event exceeds batch byte bound')
            if batch and (len(batch)>=cfg['limits']['batch_events'] or size+len(raw)>cfg['limits']['batch_bytes']):
                batches.append((batch,b''.join(batch)));batch=[];size=0
            batch.append(raw);size+=len(raw)
        if batch:batches.append((batch,b''.join(batch)))
        if dry_run:return {'status':'DRY_RUN','events':len(s['events']),'batches':len(batches),'wire_bytes':sum(len(b) for _,b in batches),'writes':0}
        live_gate(cfg,self.observe())
        if not cfg['ingestion']['require_ack']:raise GateError('V1 requires HEC acknowledgements')
        channel=str(uuid.uuid5(uuid.NAMESPACE_URL,'legionlab/'+run))
        request=self.opener or self._request
        ingestion_started=time.monotonic();sent_events=0;sent_bytes=0
        for items,body in batches:
            live_gate(cfg,self.observe())
            key=digest({'run':run,'fixture':s['fixture_hash'],'body':body.decode()})
            state=self.ledger.reserve(key,run,len(items),len(body),cfg['limits'])
            if state=='ACKED':continue
            if state!='NEW':raise GateError('Prior batch requires ACK reconciliation; never replay ambiguous delivery')
            self.ledger.throttle(len(items),cfg['limits']['events_per_second'])
            self.ledger.batch_state(key,'SENDING')
            started=time.monotonic()
            response=None
            try:
                for attempt in range(3):
                    try:response=request('/services/collector/event',body,channel);break
                    except urllib.error.HTTPError as e:
                        if e.code!=429:raise
                        if attempt==2:raise
                        time.sleep(0.25*2**attempt)
                if response.get('code')!=0 or 'ackId' not in response:raise GateError('HEC did not supply an acknowledgement ID')
                ack=response['ackId'];self.ledger.batch_state(key,'ACK_PENDING',str(ack))
                acknowledged=False
                for attempt in range(6):
                    answer=request('/services/collector/ack',canonical({'acks':[ack]}),channel)
                    if answer.get('acks',{}).get(str(ack)) is True:acknowledged=True;break
                    time.sleep(min(0.25*2**attempt,2))
                if not acknowledged:raise GateError('HEC acknowledgement timeout')
                self.ledger.batch_state(key,'ACKED',str(ack));sent_events+=len(items);sent_bytes+=len(body)
            except BaseException:
                # Includes worker interruption: delivery may have succeeded.
                self.ledger.batch_state(key,'AMBIGUOUS');raise
            time.sleep(max(0,len(items)/cfg['limits']['events_per_second']-(time.monotonic()-started)))
        result={'status':'ACKNOWLEDGED_NOT_ADMITTED','fixture_hash':s['fixture_hash'],'events':len(s['events']),'sent_events':sent_events,'wire_bytes':sent_bytes,'elapsed_seconds':time.monotonic()-ingestion_started,'events_per_second':sent_events/max(.000001,time.monotonic()-ingestion_started)}
        self.ledger.receipt(run,'ingestion',result);return result
