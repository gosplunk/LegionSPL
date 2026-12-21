"""Authorized homelab administration transport. Secrets only cross SSH stdin."""
import importlib.util,json,subprocess,shlex
from .redaction import redact
from ..models import GateError
spec=importlib.util.spec_from_file_location('legionlab_homelab','/root/.codex/skills/splunk-homelab/scripts/splunk.py')
try:
 h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
except (OSError,PermissionError):
 h=None  # Legacy remote administration is unavailable on the native host.

def api(host,path,method='GET',data=None):
 if h is None:raise GateError('Legacy homelab administration adapter unavailable')
 payload={'host':host,'action':'rest','path':path,'method':method,'timeout':60,'auth':h.credentials('/root/.config/splunk-homelab/credentials.json')}
 if data is not None:payload['data']=data
 p=subprocess.run(h.ssh_prefix(host)+['python3 -c '+shlex.quote(h.REMOTE)],input=json.dumps(payload),capture_output=True,text=True,timeout=90)
 if p.returncode:raise GateError('Administrative API operation failed: '+json.dumps(redact({'error':p.stderr[:1800]})))
 return json.loads(p.stdout)
def remote(host,script,payload):
 if h is None:raise GateError('Legacy homelab administration adapter unavailable')
 p=subprocess.run(h.ssh_prefix(host)+['python3 -c '+shlex.quote(script)],input=json.dumps(payload),capture_output=True,text=True,timeout=90)
 if p.returncode:raise GateError('Scoped remote operation failed: '+redact(p.stderr[:1000]))
 return json.loads(p.stdout)
