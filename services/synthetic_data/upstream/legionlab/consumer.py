"""Public consumer client v1. Uses the stable CLI; no access to internal files.

This is a local authenticated-by-OS interface, not an HTTP/model service.
"""
import json,subprocess
API_VERSION='legionlab.consumer/1'
class ConsumerError(RuntimeError):pass
class Client:
    def __init__(self,executable='legionlab',audience='consumer',timeout=900):
        if audience not in ('consumer','training'):raise ValueError('Unknown audience')
        self.executable=str(executable);self.audience=audience;self.timeout=timeout
    def _call(self,action,**args):
        cmd=[self.executable,'factory','--audience',self.audience,action]
        for k,v in args.items():
            if v is None or v is False:continue
            cmd.append('--'+k.replace('_','-'))
            if v is not True:cmd.append(str(v))
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=self.timeout)
        if p.returncode:raise ConsumerError('Laboratory request failed (exit '+str(p.returncode)+'): '+p.stderr[:2000])
        result=json.loads(p.stdout)
        if result.get('api_version')!=API_VERSION:raise ConsumerError('Unsupported consumer API version')
        return result
    def environments(self,**filters):
        if set(filters)-{'sourcetype','vendor','format','complexity','limit','offset','qualified_only'}:raise ValueError('Unknown filter')
        return self._call('list',**filters)
    def metadata(self,environment_id):return self._call('inspect',environment=environment_id)
    def schemas(self,environment_id):return self._call('schemas',environment=environment_id)
    def scenarios(self,environment_id):return self._call('scenarios',environment=environment_id)
    def receipts(self,environment_id):return self._call('receipts',environment=environment_id)
    def fixture(self,environment_id,verify=False):return self._call('fixture',environment=environment_id,verify=verify)
    def prepare(self,environment_id,dry_run=False):return self._call('prepare',environment=environment_id,dry_run=dry_run)
    def regenerate(self,environment_id,dry_run=False):return self._call('regenerate',environment=environment_id,dry_run=dry_run)
    def export(self,environment_id):return self._call('export',environment=environment_id)
