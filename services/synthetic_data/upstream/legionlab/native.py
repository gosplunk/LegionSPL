"""Verified-TLS owned search jobs and a restricted homelab calibration adapter."""
import base64
import json
import ssl
import subprocess
import time
import urllib.request
import urllib.parse
import urllib.error
import hashlib
from pathlib import Path
from .models import GateError, LabError
from .transport import protected_json


class NativeError(LabError):
    pass


class NativeClient:
    """Production interface. Credentials read privately, never passed to shell."""
    def __init__(self,url: str,ca_file: str,credential_file: str,ledger,run: str,timeout: int=30,tls_server_name=None,tls_leaf_sha256=None,slot: int=0):
        if not url.startswith('https://'):raise GateError('Native endpoint requires HTTPS')
        from .tls import verified_opener
        self.url=url.rstrip('/');self.opener=verified_opener(ca_file,tls_server_name,tls_leaf_sha256)
        self.slot=slot;self.queries=0;self.latencies=[]
        self.auth=protected_json(Path(credential_file));self.ledger=ledger;self.run=run;self.timeout=timeout

    def call(self,path: str,method: str='GET',data: dict|None=None) -> dict:
        if not path.startswith(('/services/','/servicesNS/')):raise GateError('Invalid native API path')
        query='&' if '?' in path else '?'
        request=urllib.request.Request(self.url+path+query+'output_mode=json',
            data=None if data is None else urllib.parse.urlencode(data).encode(),method=method)
        if self.auth.get('token'):authorization='Bearer '+self.auth['token']
        else:authorization='Basic '+base64.b64encode((self.auth['username']+':'+self.auth['password']).encode()).decode()
        request.add_header('Authorization',authorization)
        try:
            with self.opener.open(request,timeout=10) as response:return json.load(response)
        except urllib.error.HTTPError as e:
            # API error bodies can contain query text but never authorization headers.
            detail=e.read(2048).decode(errors='replace')
            raise NativeError(f'Native HTTP {e.code}: {detail}') from None

    def execute(self,spl: str) -> list[dict]:
        began=time.monotonic();self.queries+=1
        with self.ledger.worker_lock('search-'+str(time.time_ns()),self.timeout+60,self.slot):
            sid=None
            try:
                endpoint='/services/search/jobs'
                if getattr(self,'app_context',None):
                    import re
                    if not re.fullmatch(r'[\w.-]+',self.app_context):raise GateError('Unsafe search app context')
                    endpoint='/servicesNS/'+self.auth['username']+'/'+self.app_context+'/search/jobs'
                result=self.call(endpoint,'POST',{'search':spl,'earliest_time':'0','latest_time':'now','max_time':self.timeout,'auto_cancel':self.timeout+15,'max_count':10000})
                sid=result['sid']
                if not all(c.isalnum() or c in '._-' for c in sid):raise NativeError('Unexpected SID')
                self.ledger.register(self.run,'search',sid,{'owner':'synthetic_splunk_lab_v1','run':self.run,'endpoint':self.url})
                started=time.monotonic()
                while time.monotonic()-started<self.timeout:
                    status=self.call('/services/search/jobs/'+sid)['entry'][0]['content']
                    if any(m.get('type') in ('ERROR','FATAL') for m in status.get('messages',[])):raise NativeError('Native job reported an execution error: '+__import__('legionlab.sources.redaction',fromlist=['redact']).redact(json.dumps(status.get('messages',[])))[:1600])
                    if status.get('isFailed') or status.get('dispatchState')=='FAILED':raise NativeError('Native job failed')
                    if status.get('isDone'):
                        if status.get('isFinalized') or status.get('isTruncated'):raise NativeError('Native job finalized or truncated')
                        result=self.call('/services/search/jobs/'+sid+'/results?count=0')
                        if any(m.get('type') in ('ERROR','FATAL') for m in result.get('messages',[])):raise NativeError('Native result error')
                        self.latencies.append(time.monotonic()-began)
                        return result.get('results',[])
                    time.sleep(0.15)
                raise NativeError('Native runtime limit reached')
            finally:
                if sid:
                    try:
                        self.call('/services/search/jobs/'+sid+'/control','POST',{'action':'cancel'})
                        self.ledger.db.execute("UPDATE objects SET retired=1 WHERE run=? AND kind='search' AND name=?",(self.run,sid))
                    except Exception:
                        self.ledger.receipt(self.run,'search_cleanup_incomplete',{'sid':sid})


class HomelabCalibration:
    """Read-only inline fixtures, via the preexisting SSH diagnostic helper.

    This adapter does not ingest, provision, admit, or evaluate indexed data.
    Remote loopback TLS uses the existing helper's settings; SSH host keys are
    verified. A calibration receipt cannot serve as native indexed proof.
    """
    def __init__(self, timeout: int=30):
        self.timeout=timeout;self.queries=0
        self.helper='/root/.codex/skills/splunk-homelab/scripts/splunk.py'

    def execute(self,spl: str) -> list[dict]:
        if not spl.startswith('| makeresults | eval fixture='):raise GateError('Calibration requires generated inline fixture source')
        # Pipeline content comes only from the fixed compiler/mutation registry.
        for term in ('| collect ','| outputlookup ','| delete','| sendemail ','| map ','| rest '):
            if term in spl.lower():raise GateError('Side-effecting calibration query forbidden')
        p=subprocess.run(['python3',self.helper,'search','--timeout',str(self.timeout),'--earliest=0',spl],capture_output=True,text=True,timeout=self.timeout+15)
        self.queries+=1
        if p.returncode:raise NativeError('Read-only native calibration request failed: '+p.stderr[:500])
        rows=[]
        for line in p.stdout.splitlines():
            message=json.loads(line)
            if message.get('preview'):continue
            if 'messages' in message and any(m.get('type') in ('ERROR','FATAL') for m in message['messages']):raise NativeError('Native calibration returned an error')
            if 'result' in message:rows.append(message['result'])
        return rows

    def identity(self) -> dict:
        p=subprocess.run(['python3',self.helper,'rest','--timeout','15','/services/server/info'],capture_output=True,text=True,timeout=30)
        if p.returncode:raise NativeError('Cannot verify backend identity')
        info=json.loads(p.stdout)['entry'][0]['content']
        return {k:info.get(k) for k in ('serverName','guid','version','build','os_name','cpu_arch')}
