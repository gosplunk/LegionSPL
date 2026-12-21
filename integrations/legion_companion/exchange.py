"""Protected exchange projection and durable claims; never uses legacy case handlers."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
from legion_companion import contracts as c


class Exchange:
    def __init__(self,path,config,verify_shared,load_local_authorized=None,workflow=None):
        target=Path(path);target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        c.require(target.parent.stat().st_uid==os.geteuid() and target.parent.stat().st_mode & 0o077==0,'Exchange directory must be private and owned by the Legion service.','storage_config',503)
        fd=os.open(str(target),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600);os.close(fd)
        c.require(target.stat().st_mode & 0o077==0 and target.stat().st_uid==os.geteuid(),'Exchange database permissions must be 0600.','storage_config',503)
        self.path=str(target);self.config=config;self.verify_shared=verify_shared
        self.load_local_authorized=load_local_authorized
        # Workflow exposes capabilities(), collect(), review() and analyze_images().
        # review/analyze receive no search-dispatch object. Absent hooks are unavailable.
        self.workflow=workflow
        with self.db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS projections (locator TEXT PRIMARY KEY, identity TEXT UNIQUE, case_key TEXT, snapshot TEXT);
            CREATE TABLE IF NOT EXISTS activities (identity TEXT, activity_id TEXT, sha256 TEXT, activity TEXT, PRIMARY KEY(identity,activity_id));
            CREATE TABLE IF NOT EXISTS claims (principal TEXT, kind TEXT, operation_id TEXT, sha256 TEXT, state TEXT, result TEXT, snapshot TEXT, PRIMARY KEY(principal,kind,operation_id));
            CREATE TABLE IF NOT EXISTS outbox (principal TEXT, operation_id TEXT, bundle TEXT, state TEXT, result TEXT, PRIMARY KEY(principal,operation_id));
            ''')

    def db(self):
        db=sqlite3.connect(self.path,timeout=15);db.execute('PRAGMA foreign_keys=ON');return db

    def mapped(self,splunk_principal):
        principal=self.config.get('principal_mappings',{}).get(splunk_principal)
        c.require(principal,'Splunk principal is not mapped to Legion.','forbidden',403)
        return principal

    def _validate(self,principal,snapshot,execute=False):
        m=snapshot['manifest'];key=c.case_key(m)
        c.require(m['workspace_id']==self.config['workspace_id'] and m['origin_instance_id']==self.config['origin_instance_id'],
                  'Snapshot authority does not match this Legion instance.','authority_mismatch',409)
        c.require(snapshot.get('case_key')==key and snapshot.get('manifest_sha256')==c.digest(m),'Invalid snapshot digest.')
        # Mandatory current broker check, including offline denial. No shared-case cache fallback.
        verified=self.verify_shared(principal,key,execute,snapshot)
        c.require(verified and verified.get('allowed') is True,'Shared case is not currently accessible.','not_found',404)
        c.require(verified.get('manifest_sha256')==snapshot['manifest_sha256'],'Shared revision changed.','revision_conflict',409)
        c.require(verified.get('published_at')==snapshot.get('published_at'),'Publication timestamp differs from the committed snapshot.','integrity_unavailable',409)
        return key

    def _claim(self,principal,kind,operation,payload):
        c.operation_id(operation)
        semantic=payload
        if kind in ['collect_evidence','review_case','analyze_attachments']:
            snapshot=payload['snapshot'];selected=set(payload['request']['selected_evidence_refs'])
            semantic=dict(request=payload['request'],snapshot={key:snapshot[key] for key in ['manifest','evidence','history']})
            semantic['snapshot']['activities']=[activity for activity in snapshot['activities'] if activity['type']=='evidence_intake' and activity['content']['evidence_id'] in selected]
        sha=c.digest(semantic)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT sha256,state,result FROM claims WHERE principal=? AND kind=? AND operation_id=?',(principal,kind,operation)).fetchone()
            if row:
                c.require(row[0]==sha,'Operation ID has another payload.','idempotency_conflict',409)
                return (json.loads(row[2]) if row[2] else {'operation_id':operation,'state':'uncertain','executed':None}),True
            db.execute('INSERT INTO claims VALUES (?,?,?,?,?,NULL,?)',(principal,kind,operation,sha,'claimed',c.canonical(payload['snapshot']).decode() if 'snapshot' in payload else None))
        return None,False

    def _complete(self,principal,kind,operation,result):
        with self.db() as db:
            db.execute('UPDATE claims SET state=?,result=? WHERE principal=? AND kind=? AND operation_id=?',
                       (result['state'],c.canonical(result).decode(),principal,kind,operation))
        return result

    def import_snapshot(self,splunk_principal,snapshot,operation):
        principal=self.mapped(splunk_principal);key=self._validate(principal,snapshot)
        payload=dict(snapshot=snapshot,operation_id=operation)
        saved,replay=self._claim(principal,'import',operation,payload)
        if replay:
            # A crash during import has no execution side effects; reconciliation below is safe.
            if saved.get('state')!='uncertain':return saved
        m=snapshot['manifest'];identity=c.canonical({k:m[k] for k in ['workspace_id','origin_instance_id','case_id']}).decode()
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT locator,snapshot FROM projections WHERE identity=?',(identity,)).fetchone()
            locator=row[0] if row else secrets.token_hex(24)
            if row:
                old=json.loads(row[1])
                c.require(old['manifest']['revision']<=m['revision'],'Import cannot downgrade the saved shared projection.','revision_conflict',409)
            for activity in snapshot['activities']:
                aid=activity['activity_id'];sha=c.digest(activity)
                previous=db.execute('SELECT sha256 FROM activities WHERE identity=? AND activity_id=?',(identity,aid)).fetchone()
                c.require(not previous or previous[0]==sha,'Original activity ID changed.','immutable_conflict',409)
                db.execute('INSERT OR IGNORE INTO activities VALUES (?,?,?,?)',(identity,aid,sha,c.canonical(activity).decode()))
            db.execute('INSERT INTO projections VALUES (?,?,?,?) ON CONFLICT(identity) DO UPDATE SET snapshot=excluded.snapshot',
                       (locator,identity,key,c.canonical(snapshot).decode()))
        return self._complete(principal,'import',operation,dict(state='completed',operation_id=operation,locator=locator,
            case_id=m['case_id'],revision=m['revision'],imported_activity_ids=[a['activity_id'] for a in snapshot['activities']],execution='not_dispatched'))

    def open(self,principal,locator):
        with self.db() as db:row=db.execute('SELECT identity,snapshot FROM projections WHERE locator=?',(locator,)).fetchone()
        c.require(row,'Shared case not found.','not_found',404)
        snapshot=json.loads(row[1]);self._validate(principal,snapshot)
        with self.db() as db:
            activities=[json.loads(r[0]) for r in db.execute('SELECT activity FROM activities WHERE identity=? ORDER BY activity_id',(row[0],))]
        # This projection preserves the original local ID and source history. It is never copied
        # into result_json or the login-only legacy /api/case and /api/cases paths.
        return dict(snapshot,activities=activities,authority='published_shared_projection',execution='not_dispatched')

    def capabilities(self):
        features={'import_case':True,'collect_evidence':False,'review_case':False,'analyze_attachments':False,'vision':False}
        if self.workflow:
            reported=self.workflow.capabilities()
            for key in ['collect_evidence','review_case','analyze_attachments','vision']:features[key]=reported.get(key) is True
        return dict(schema_version=c.PROTOCOL,features=features,workspace_id=self.config['workspace_id'],
                    origin_instance_id=self.config['origin_instance_id'],
                    reason='Readiness describes configured hooks. Successful operation receipts separately qualify workflows.')

    def execute(self,splunk_principal,snapshot,payload):
        principal=self.mapped(splunk_principal);self._validate(principal,snapshot,True)
        kind=payload['kind'];operation=payload['operation_id']
        c.require(kind in ['collect_evidence','review_case','analyze_attachments'],'Unsupported workflow.')
        c.require(payload.get('base_revision')==snapshot['manifest']['revision'] and payload.get('base_manifest_sha256')==snapshot['manifest_sha256'],
                  'Execution revision differs.','revision_conflict',409)
        if kind=='analyze_attachments':
            import base64
            images={a['content']['evidence_id']:a['content'] for a in snapshot['activities'] if a['type']=='evidence_intake' and a['content']['kind']=='image'}
            c.require(isinstance(payload.get('input_images'),list) and len(payload['input_images'])<=10,'Bounded image input required.')
            for image in payload['input_images']:
                c.require(image.get('evidence_id') in images,'Unknown image.')
                original=images[image['evidence_id']]
                try:raw=base64.b64decode(image['data_base64'],validate=True)
                except (ValueError,KeyError):raise c.Error('invalid_image','Invalid analysis image.')
                c.require(len(raw)<=c.MAX_IMAGE and hashlib.sha256(raw).hexdigest()==original['sha256'] and image['mime']==original['mime'],'Analysis image differs from original.')
        c.validate_execution(snapshot,payload)
        if kind=='collect_evidence':c.require(self.config.get('execution_policy_approved') is True,'Execution identity/source policy is not approved.','execution_policy_unavailable',409)
        selected=payload.get('selected_evidence_refs',[])
        refs=set()
        for e in snapshot['evidence']:
            refs.add(e['evidence_id']);refs.update(r['record_id'] for r in e.get('records',[]))
        for a in snapshot['activities']:
            if a['type']=='evidence_intake':refs.add(a['content']['evidence_id'])
        c.require(selected and set(selected)<=refs,'Selected evidence is unavailable.')
        if self.workflow and hasattr(self.workflow,'validate_request'):self.workflow.validate_request(principal,snapshot,payload)
        saved,replay=self._claim(principal,kind,operation,dict(request=payload,snapshot=snapshot))
        if replay:return saved
        features=self.capabilities()['features']
        if not features[kind] or kind=='analyze_attachments' and not features['vision']:
            return self._complete(principal,kind,operation,dict(operation_id=operation,state='unavailable',executed=False,message='Required authorized Investigation/vision workflow is unavailable.'))
        # Durable claim exists BEFORE invoking Legion. A crash/timeout cannot cause re-invocation.
        try:
            self._validate(principal,snapshot,True)
            if kind=='collect_evidence':
                c.require(self.config.get('execution_policy_approved') is True,'Execution identity/source policy is not approved.','execution_policy_unavailable',409)
                c.bounds(payload.get('absolute_bounds',{}))
                limits=payload.get('limits',{})
                for key,maximum in [('max_searches',3),('max_runtime_seconds',120),('max_retained_rows',100),('max_retained_bytes',1048576)]:c.integer(limits.get(key),1,maximum,key)
                result=self.workflow.collect(principal,snapshot,payload)
            elif kind=='review_case':
                c.require('max_searches' not in payload.get('limits',{}),'Review cannot request search tools.')
                result=self.workflow.review(principal,snapshot,payload)
            else:
                result=self.workflow.analyze_images(principal,snapshot,payload)
            c.require(result.get('operation_id')==operation,'Workflow receipt identity differs.','invalid_receipt',502)
            self._validate(principal,snapshot,True)
            return self._complete(principal,kind,operation,result)
        except Exception:
            # Return no raw provider error or evidence. Leave claim fenced for reconciliation.
            return dict(operation_id=operation,state='uncertain',executed=None,message='Workflow outcome requires reconciliation; do not repeat execution.')

    def status(self,splunk_principal,operation):
        principal=self.mapped(splunk_principal)
        with self.db() as db:rows=db.execute('SELECT kind,state,result,snapshot FROM claims WHERE principal=? AND operation_id=?',(principal,operation)).fetchall()
        c.require(len(rows)==1,'Operation not found.','not_found',404)
        c.require(rows[0][3],'Operation context unavailable.','not_found',404)
        self._validate(principal,json.loads(rows[0][3]),rows[0][0]!='import')
        if rows[0][2]:
            saved=json.loads(rows[0][2])
            if saved.get('state') not in ['running','pending','queued','uncertain']:return saved
        if self.workflow and hasattr(self.workflow,'status'):
            result=self.workflow.status(principal,operation)
            if result and result.get('operation_id')==operation and result.get('state') in ['completed','partial','failed','cancelled','unavailable']:
                return self._complete(principal,rows[0][0],operation,result)
            if result and result.get('operation_id')==operation and result.get('state') in ['uncertain','pending','running','queued']:
                return result
        return dict(operation_id=operation,state='uncertain',executed=None,
                    message='No final receipt is available. Status never repeats execution.')

    def publication_operation(self,principal,projection):
        # Reopening a previously submitted exact revision retains its ID, including
        # lost acknowledgments. A page refresh is never a new publication intent.
        wanted=c.digest(projection)
        with self.db() as db:
            rows=db.execute('SELECT operation_id,bundle FROM outbox WHERE principal=? ORDER BY rowid DESC LIMIT 500',(principal,)).fetchall()
        for operation,raw in rows:
            bundle=json.loads(raw)
            if c.digest({key:bundle[key] for key in ['manifest','evidence','history','policy']})==wanted:return operation
        import uuid
        return str(uuid.uuid4())

    def prepare_publication(self,principal,case_id,revision,operation,build_bundle):
        c.require(self.load_local_authorized is not None,'Authorized local export hook is unavailable.','unavailable',503)
        source=self.load_local_authorized(principal,case_id,revision)
        c.require(source,'Local case not found.','not_found',404)
        bundle=build_bundle(source,operation);c.bundle(bundle)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT bundle FROM outbox WHERE principal=? AND operation_id=?',(principal,operation)).fetchone()
            c.require(not row or c.digest(json.loads(row[0]))==c.digest(bundle),'Publication ID has another payload.','idempotency_conflict',409)
            db.execute('INSERT OR IGNORE INTO outbox VALUES (?,?,?,?,NULL)',(principal,operation,c.canonical(bundle).decode(),'pending'))
        return bundle

    def publish(self,principal,operation,broker):
        with self.db() as db:row=db.execute('SELECT bundle,state,result FROM outbox WHERE principal=? AND operation_id=?',(principal,operation)).fetchone()
        c.require(row,'Publication not found.','not_found',404)
        if row[1]=='committed':return json.loads(row[2])
        bundle=json.loads(row[0])
        # Recheck local ownership before every explicit submission; ordinary Legion remains independent.
        c.require(self.load_local_authorized and self.load_local_authorized(principal,bundle['manifest']['case_id'],bundle['manifest']['revision']), 'Local case is no longer accessible.','not_found',404)
        try:result=broker.request('POST','/services/legion_companion/v1/publications',bundle)
        except c.Error as exc:
            state='failed' if exc.status in [401,403,404,409,413,422,428] else 'unknown'
            result=dict(operation_id=operation,state=state,code=exc.code,message=exc.message if state=='failed' else 'Save outcome unknown; retry this exact publication ID or check the broker.')
            with self.db() as db:db.execute('UPDATE outbox SET state=?,result=? WHERE principal=? AND operation_id=?',(state,c.canonical(result).decode(),principal,operation))
            return result
        c.require(result.get('state')=='committed','Publication was not committed.','publication_unavailable',503)
        with self.db() as db:db.execute('UPDATE outbox SET state=?,result=? WHERE principal=? AND operation_id=?',('committed',c.canonical(result).decode(),principal,operation))
        return result
