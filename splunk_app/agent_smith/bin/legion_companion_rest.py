"""Splunk 10.0 persistent REST entrypoint. Secrets never leave this process."""
import configparser
import json
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).parent/'vendor'))
sys.path.insert(0,str(Path(__file__).parent))
from splunk.persistconn.application import PersistentServerConnectionApplication
from legion_companion import contracts as c
from legion_companion.api import route
from legion_companion.service import Companion,Principal
from legion_companion.storage import KVStore,ProtectedFiles
from legion_companion.transport import HTTPSJSON,LegionClient,SearchJobs


APP=Path(__file__).parents[1]


def configuration():
    cfg=configparser.ConfigParser(interpolation=None)
    cfg.read([str(APP/'default'/'legion_companion.conf'),str(APP/'local'/'legion_companion.conf')])
    settings=dict(cfg['companion'])
    for key in ['origin_instances','sharing_policies','integration_principals','principal_mappings']:settings[key]=json.loads(settings[key])
    home=os.environ.get('SPLUNK_HOME','/opt/splunk')
    for key in ['storage_path','ca_bundle','legion_ca_bundle']:settings[key]=settings[key].replace('$SPLUNK_HOME',home)
    c.require(settings.get('enabled')=='true' and settings.get('standalone_acknowledged')=='true',
              'Companion setup is required: enable one standalone writer, retained-evidence policies and trusted TLS.','setup_required',503)
    return settings


class CompanionHandler(PersistentServerConnectionApplication):
    def __init__(self,command_line=None,command_arg=None):super().__init__()
    def handle(self,in_string):
        try:
            # This envelope is produced by splunkd, not parsed from the HTTP body.
            request=json.loads(in_string)
            session=request.get('session',{})
            token=session.get('authtoken');system=request.get('system_authtoken')
            c.require(token and system,'Authenticated Splunk session is required.','unauthenticated',401)
            cfg=configuration()
            kwargs=dict(ca_bundle=cfg['ca_bundle'],local_tls_name=cfg.get('local_tls_name') or None)
            user_http=HTTPSJSON(cfg['management_url'],'Splunk '+token,**kwargs)
            system_http=HTTPSJSON(cfg['management_url'],'Splunk '+system,**kwargs)
            context=user_http.request('GET','/services/authentication/current-context?output_mode=json')['entry'][0]['content']
            actor=Principal(context['username'],context['capabilities'])
            # Fail closed on unsupported KV topology; admin acknowledgment alone is insufficient.
            status=system_http.request('GET','/services/kvstore/status?output_mode=json')['entry'][0]['content']['current']
            c.require(status.get('standalone') is True and status.get('status')=='ready','A healthy standalone KV Store is required.','unsupported_topology',503)
            for collection in ['legion_cases_v1','legion_evidence_v1','legion_activity_v1']:
                meta=system_http.request('GET','/servicesNS/nobody/agent_smith/storage/collections/config/'+collection+'?output_mode=json')['entry'][0]
                acl=meta.get('acl') or meta.get('content',{}).get('eai:acl') or {}
                perms=acl.get('perms',{})
                c.require(set(perms.get('read',[]))<= {'admin'} and set(perms.get('write',[]))<= {'admin'} and 'read' in perms and 'write' in perms,
                          'Protected collection ACLs are broader than administrator-only. Inspect local metadata overrides.','unsafe_collection_acl',503)
            legion=None
            if cfg.get('legion_url'):
                try:
                    secret=system_http.request('GET','/servicesNS/nobody/agent_smith/storage/passwords/legion_companion:integration:?output_mode=json')['entry'][0]['content']['clear_password']
                    legion=LegionClient(HTTPSJSON(cfg['legion_url'],'Bearer '+secret,ca_bundle=cfg.get('legion_ca_bundle') or cfg['ca_bundle']),cfg['legion_url'])
                except c.Error:
                    # Integration misconfiguration must never block native retained-case reads.
                    legion=None
            service=Companion(KVStore(system_http),ProtectedFiles(cfg['storage_path']),cfg,legion,SearchJobs(user_http))
            def resolve_principal(subject):
                from urllib.parse import quote
                user=system_http.request('GET','/services/authentication/users/'+quote(subject,safe='')+'?output_mode=json')['entry'][0]['content']
                c.require(user.get('locked-out') not in [True,1,'1'] and user.get('disabled') not in [True,1,'1'],'Principal is disabled.','not_found',404)
                capabilities=set();role_records=[]
                for role in user.get('roles',[]):
                    values=system_http.request('GET','/services/authorization/roles/'+quote(role,safe='')+'?output_mode=json')['entry'][0]['content']
                    capabilities.update(values.get('capabilities',[]));capabilities.update(values.get('imported_capabilities',[]))
                    role_records.append(values)
                resolved=Principal(subject,capabilities)
                from legion_companion.authorization import unrestricted_search
                resolved.unrestricted_search=unrestricted_search(user.get('roles',[]),role_records)
                return resolved
            service.principal_resolver=resolve_principal
            path=request.get('path_info') or request.get('rest_path') or request.get('path') or ''
            marker='/legion_companion/v1'
            if marker in path:path=path.split(marker,1)[1]
            query={k:v for k,v in request.get('query',[]) if k!='output_mode'}
            method=request.get('method','GET').upper()
            payload=c.parse(request.get('payload') or '{}') if method in ['POST','PUT'] else {}
            result=route(service,actor,method,path,query,payload)
            return self.respond(result,200)
        except c.Error as exc:return self.respond(exc.body(),exc.status)
        except Exception:
            # Raw exceptions, request bodies and tokens must never be returned or logged.
            return self.respond(c.Error('internal_unavailable','Companion service is unavailable; inspect setup and storage health.',503).body(),503)
    @staticmethod
    def respond(payload,status):
        return {'status':status,'payload':json.dumps(payload,ensure_ascii=False,separators=(',',':')),
                'headers':{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}}
