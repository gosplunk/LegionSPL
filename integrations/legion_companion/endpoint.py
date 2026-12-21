"""Mountable adapter contract. Not mounted into the concurrently developed UI."""
import hmac
import hashlib
from legion_companion import contracts as c


class Endpoint:
    def __init__(self,exchange,integration_token):
        c.require(len(integration_token)>=32,'Use a dedicated random integration secret.')
        self.exchange,self.token=exchange,integration_token

    def publication_csrf(self,principal,cookie):
        key=hashlib.sha256(('legion-companion-publication-csrf\0'+self.token).encode()).digest()
        return hmac.new(key,(principal+'\0'+cookie).encode(),hashlib.sha256).hexdigest()

    def verify_publication_csrf(self,principal,cookie,value):
        c.require(isinstance(value,str) and hmac.compare_digest(self.publication_csrf(principal,cookie),value),
                  'Refresh the publication preview before saving this revision.','csrf_failed',403)

    def record(self,capability,result):
        if hasattr(self,'configuration') and result.get('state') in ['completed','partial','committed']:
            self.configuration.qualify(capability,result)
        return result

    def status(self,principal,operation):
        result=self.exchange.status(principal,operation)
        # Image qualification needs the native persisted note returned through
        # explicit Continue, not merely a provider completion awaiting publication.
        if result.get('analysis') and result.get('analysis_kind')!='image':self.record('case_review',result)
        elif result.get('native_operation_id') and result.get('executed'):self.record('surrounding_evidence',result)
        return result

    def handle(self,method,path,headers,payload=None,user=None):
        """Caller supplies user from existing normal Legion authentication, never a header."""
        from urllib.parse import urlsplit,parse_qs
        url=urlsplit(path);path=url.path;query={k:v[-1] for k,v in parse_qs(url.query).items()}
        payload=payload or {}
        if path.startswith('/companion/cases/') and method=='GET':
            c.require(user,'Normal Legion login is required.','unauthenticated',401)
            return self.exchange.open(user,path.rsplit('/',1)[-1])
        provided=headers.get('Authorization','')
        c.require(hmac.compare_digest(provided,'Bearer '+self.token),'Integration authentication required.','unauthenticated',401)
        if path=='/api/companion/v1/capabilities' and method=='GET':
            result=self.exchange.capabilities()
            result['enabled']=getattr(self,'enabled',lambda:True)()
            if not result['enabled']:result['features']={key:False for key in result['features']}
            return result
        if path.startswith('/api/companion/v1/operations/') and method=='GET':
            return self.status(query.get('principal'),path.rsplit('/',1)[-1])
        c.require(payload.get('schema_version')==c.PROTOCOL,'Unsupported exchange schema.','unsupported_schema')
        if path=='/api/companion/v1/collection-plan' and method=='POST':
            c.fields(payload,['schema_version','requesting_principal','snapshot','selected_evidence_refs'],['schema_version','requesting_principal','snapshot'])
            principal=self.exchange.mapped(payload['requesting_principal'])
            return self.exchange.workflow.plan(principal,payload['snapshot'],payload.get('selected_evidence_refs'))
        if path=='/api/companion/v1/import' and method=='POST':
            c.fields(payload,['schema_version','requesting_principal','snapshot','operation_id'],['schema_version','requesting_principal','snapshot','operation_id'])
            result=self.record('notes_import_continuation',self.exchange.import_snapshot(payload['requesting_principal'],payload['snapshot'],payload['operation_id']))
            self._qualify_imported_images(payload['requesting_principal'],payload['snapshot'])
            return result
        if path=='/api/companion/v1/operations' and method=='POST':
            c.fields(payload,['schema_version','requesting_principal','snapshot','request'],['schema_version','requesting_principal','snapshot','request'])
            return self.exchange.execute(payload['requesting_principal'],payload['snapshot'],payload['request'])
        if path.startswith('/api/companion/v1/operations/') and method=='POST':
            c.fields(payload,['schema_version','requesting_principal'],['schema_version','requesting_principal'])
            return self.status(payload['requesting_principal'],path.rsplit('/',1)[-1])
        raise c.Error('not_found','Exchange resource not found.',404)

    def _qualify_imported_images(self, splunk_principal, snapshot):
        if not hasattr(self,'configuration') or not self.exchange.workflow:return
        principal=self.exchange.mapped(splunk_principal)
        for activity in snapshot['activities']:
            if activity.get('type')!='model_analysis':continue
            content=activity['content'];operation=activity.get('operation_id')
            result=self.exchange.workflow.status(principal,operation)
            if not result or result.get('analysis_kind')!='image' or result.get('state')!='completed':continue
            # import_snapshot already verified the native committed activity hashes
            # and current principal access. Bind that activity to the original
            # authorized, durable producer receipt without inferring authorship.
            analysis={k:v for k,v in content.items() if k not in {'reviewed_revision','untrusted_evidence'}}
            if analysis!=result.get('analysis') or not result.get('diagnostics',{}).get('completion_validated'):continue
            self.record('image_analysis',dict(result,native_activity_id=activity['activity_id'],
                native_case_key=c.case_key(snapshot['manifest']),case_revision=content['reviewed_revision'],
                continuation_confirmed=True))
