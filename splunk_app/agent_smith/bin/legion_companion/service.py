"""Case authorization and committed-manifest broker, independent of Legion uptime."""
import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode
from . import contracts as c


class Principal:
    def __init__(self, subject, capabilities=()):
        c.text(subject,200,'principal')
        self.subject=subject; self.capabilities=set(capabilities)

    def has(self, capability): return capability in self.capabilities or 'legion_case_admin' in self.capabilities
    def need(self, capability): c.require(self.has(capability),'Required companion capability is missing.','forbidden',403)


class Companion:
    def __init__(self, store, files, config, legion=None, jobs=None, clock=c.now, fault=None):
        self.store,self.files,self.config,self.legion,self.jobs=store,files,config,legion,jobs
        self.clock,self.fault=clock,fault or (lambda _:None)

    def _value(self, collection, key):
        doc=self.store.get(collection,key)
        if doc:
            c.require(c.digest(doc['value'])==doc['sha256'],'Stored content failed integrity verification.','integrity_unavailable',503)
            return doc['value']
        return None

    def _insert(self, collection, key, value):
        self.store.insert(collection,key,value)
        self.fault(key)
        return value

    def _scan(self, collection, case=None, kind=None):
        query={}
        if case: query['case_key']=case
        if kind: query['kind']=kind
        result=[]
        for doc in self.store.scan(collection,query):
            c.require(c.digest(doc['value'])==doc['sha256'],'Stored content failed integrity verification.','integrity_unavailable',503)
            result.append(doc['value'])
        return result

    def _policy(self, key):
        if self._value('cases','tombstone-'+key): raise c.Error('not_found','Case not found.',404)
        policies=self._scan('cases',key,'policy')
        c.require(policies,'Case not found.','not_found',404)
        return max(policies,key=lambda p:p['version'])

    def _current(self,actor):
        if not hasattr(self,'principal_resolver'):return actor
        resolved=self.principal_resolver(actor.subject)
        c.require(resolved.subject==actor.subject,'Current principal identity differs.','forbidden',403)
        if getattr(actor,'integration_actor',None):
            service=self.principal_resolver(actor.integration_actor)
            c.require(service.subject==actor.integration_actor and service.subject in self.config.get('integration_principals',[]),
                      'Integration identity was revoked.','forbidden',403)
            service.need('legion_case_publish')
            resolved.integration_actor=service.subject
        return resolved

    def _allow(self, actor, key, action='read'):
        if action!='read':actor=self._current(actor)
        actor.need('legion_case_'+{'read':'read','annotate':'annotate','execute':'execute','publish':'publish','admin':'admin'}[action])
        policy=self._policy(key)
        audience=policy['policy']; subject=actor.subject
        allowed=subject==audience['owner'] or actor.has('legion_case_admin')
        if action in ['read','annotate','execute']:
            allowed=allowed or subject in audience[{'read':'readers','annotate':'annotators','execute':'executors'}[action]]
        c.require(allowed,'Case not found.','not_found',404)
        c.require(not policy.get('archived') or action=='read' or action=='admin','Case is archived.','case_archived',409)
        return policy

    def _head(self, key):
        manifests=self._scan('cases',key,'manifest')
        manifests.sort(key=lambda x:x['manifest']['revision'])
        parent=None; head=None
        for entry in manifests:
            m=entry['manifest']
            c.require(m['parent_revision']==parent,'Committed revision chain is incomplete.','integrity_unavailable',503)
            parent=m['revision']; head=entry
        return head

    def _snapshot(self, actor, key, revision=None):
        self._allow(actor,key)
        head=self._head(key)
        c.require(head,'Case not found.','not_found',404)
        entry=head if revision is None else self._value('cases','manifest-%s-%06d'%(key,revision))
        c.require(entry,'Revision not found.','not_found',404)
        c.require(c.timestamp(entry['manifest']['expires_at'])>c.timestamp(self.clock()),'Retained case has expired.','not_found',404)
        evidence=[]
        for ref in entry['dependencies']:
            value=self._value('evidence',ref['key'])
            c.require(value and c.digest(value)==ref['sha256'],'Published evidence is unavailable.','integrity_unavailable',503)
            if value['evidence'].get('expires_at'):
                c.require(c.timestamp(value['evidence']['expires_at'])>c.timestamp(self.clock()),'Retained evidence expired.','not_found',404)
            evidence.append(value['evidence'])
        history=self._value('evidence',entry['history']['key'])
        c.require(history and c.digest(history)==entry['history']['sha256'],'Published history is unavailable.','integrity_unavailable',503)
        activities=self._scan('activity',key,'activity')
        activities.sort(key=lambda a:(a['recorded_at'],a['activity_id']))
        operations=[]
        for request in self._scan('activity',key,'request'):
            if request['operation_kind'] not in ['collect_evidence','review_case','analyze_attachments']:continue
            if request['actor']!=actor.subject and not actor.has('legion_case_admin'):continue
            receipt=self._saved(request);dispatched=self._value('activity','dispatch-'+request['operation_key'])
            operations.append(dict(operation_id=request['operation_id'],operation_key=request['operation_key'],kind=request['operation_kind'],actor=request['actor'],recorded_at=request['recorded_at'],
                state=receipt['state'] if receipt else 'uncertain' if dispatched else 'pending',executed=receipt.get('executed') if receipt else None,message=receipt.get('message') if receipt else 'Outcome is not confirmed; check the same operation ID.'))
        operations.sort(key=lambda operation:operation['recorded_at'],reverse=True)
        # Original times and source history are returned without rewriting.
        return {'case_key':key,'manifest':entry['manifest'],'manifest_sha256':c.digest(entry['manifest']),
                'publication':'committed','published_at':entry.get('published_at'),'freshness':'unknown','evidence':evidence,'history':history['history'],
                'activities':activities,'operations':operations,'policy_version':self._policy(key)['version']}

    def capabilities(self, actor):
        actor.need('legion_case_read')
        remote={'available':False,'reason':'Legion integration is not configured.','features':{}}
        if self.legion:
            try: remote=self.legion.capabilities()
            except c.Error as exc: remote={'available':False,'reason':exc.message,'features':{}}
        return {'schema_version':c.PROTOCOL,'version':'1.1.10','workspace_id':self.config['workspace_id'],
                'instance_id':self.config.get('instance_id','unconfigured'),
                'origin_instances':self.config.get('origin_instances',[]),
                'principal_mappings_sha256':c.digest(self.config.get('principal_mappings',{})) if actor.subject in self.config.get('integration_principals',[]) or actor.has('legion_case_admin') else None,
                'principal':actor.subject,'capabilities':sorted(actor.capabilities),'storage':self.store.kind,
                'legion':remote,'features':{'notes':True,'text':True,'images':True,'existing_jobs':self.jobs is not None,
                'agents':False},'limits':{'image_bytes':c.MAX_IMAGE,'image_pixels':c.MAX_PIXELS,'text_bytes':c.MAX_TEXT,
                'case_content_bytes':c.MAX_CASE_BYTES,'case_attachment_bytes':c.MAX_CASE_BLOBS}}

    def list_cases(self, actor, filters=None):
        actor.need('legion_case_read'); filters=filters or {}
        c.fields(filters,['status','owner','updated_since','offset','limit','query'])
        offset=c.integer(filters.get('offset',0),0,100000,'offset'); limit=c.integer(filters.get('limit',50),1,100,'limit')
        if filters.get('updated_since'): c.timestamp(filters['updated_since'])
        cases=[]
        keys=sorted(set(p['case_key'] for p in self._scan('cases',kind='manifest')))
        for key in keys:
            try: snap=self._snapshot(actor,key)
            except c.Error as exc:
                if exc.status==404: continue
                raise
            m=snap['manifest']; policy=self._policy(key)
            status='archived' if policy.get('archived') else m['status']
            updated=max([m['updated_at']]+[a['recorded_at'] for a in snap['activities']],key=c.timestamp)
            if filters.get('status') and status!=filters['status']: continue
            if filters.get('owner') and m['owner']['subject']!=filters['owner']: continue
            if filters.get('updated_since') and c.timestamp(updated)<c.timestamp(filters['updated_since']): continue
            if filters.get('query') and filters['query'].casefold() not in (m['title']+' '+m['case_id']).casefold(): continue
            cases.append(dict(case_key=key,case_id=m['case_id'],title=m['title'],owner=m['owner'],status=status,
                revision=m['revision'],updated_at=updated,publication='committed',freshness='unknown',
                evidence_count=len(snap['evidence']),activity_count=len(snap['activities']),brief=m['brief']))
        cases.sort(key=lambda x:(c.timestamp(x['updated_at']),x['case_key']),reverse=True)
        return {'cases':cases[offset:offset+limit],'total':len(cases),'offset':offset,'limit':limit}

    def detail(self, actor, key, revision=None): return self._snapshot(actor,key,revision)

    def recent_activity(self,actor):
        actor.need('legion_case_read');activities=[]
        for key in sorted(set(p['case_key'] for p in self._scan('cases',kind='manifest'))):
            try:snap=self._snapshot(actor,key)
            except c.Error as exc:
                if exc.status==404:continue
                raise
            activities.extend(dict(a,case_title=snap['manifest']['title']) for a in snap['activities'])
        activities.sort(key=lambda a:(a['recorded_at'],a['activity_id']),reverse=True)
        return {'activities':activities[:100]}

    def access_proof(self,actor,key,payload):
        actor.need('legion_case_publish')
        c.require(actor.subject in self.config.get('integration_principals',[]),'Registered integration identity required.','forbidden',403)
        c.fields(payload,['principal','revision','manifest_sha256','evidence_sha256','history_sha256','activity_refs','execute'],
                 ['principal','revision','manifest_sha256','evidence_sha256','history_sha256','activity_refs','execute'])
        c.require(payload['principal'] in self.config.get('principal_mappings',{}),'Principal mapping unavailable.','not_found',404)
        c.require(hasattr(self,'principal_resolver'),'Live principal verification unavailable.','unavailable',503)
        resolved=self.principal_resolver(payload['principal'])
        snap=self._snapshot(resolved,key,payload['revision'])
        if payload['execute']:self._allow(resolved,key,'execute')
        c.require(snap['manifest_sha256']==payload['manifest_sha256'] and c.digest(snap['evidence'])==payload['evidence_sha256'] and c.digest(snap['history'])==payload['history_sha256'],'Snapshot differs from committed content.','integrity_unavailable',409)
        activities={a['activity_id']:c.digest(a) for a in snap['activities']}
        c.require(isinstance(payload['activity_refs'],dict) and len(payload['activity_refs'])<=1000 and all(activities.get(k)==v for k,v in payload['activity_refs'].items()),'Activity content is not authorized.','integrity_unavailable',409)
        return dict(allowed=True,manifest_sha256=snap['manifest_sha256'],principal=payload['principal'],
                    unrestricted_search=getattr(resolved,'unrestricted_search',False),published_at=snap.get('published_at'))

    def _sharing(self, actor, policy):
        c.policy(policy)
        approved=self.config.get('sharing_policies',{}).get(policy['sharing_policy_id'])
        c.require(approved,'A configured retained-evidence sharing policy is required.','policy_unavailable',409)
        c.require(actor.subject in approved.get('publishers',[]) or actor.has('legion_case_admin'),
                  'Publisher is not authorized for this sharing policy.','forbidden',403)
        audience=set([policy['owner']]+policy['readers'])
        c.require(audience<=set(approved.get('audience',[])),'Audience exceeds the approved retained-evidence policy.','forbidden',403)
        c.require(policy['retention_days']<=approved.get('max_retention_days',30),'Retention exceeds the approved policy.')
        return approved

    def _opkey(self, actor, kind, op):
        c.operation_id(op)
        return c.digest([self.config['workspace_id'],actor.subject,kind,op])

    def _claim(self, actor, kind, op, payload, key):
        opkey=self._opkey(actor,kind,op); request_key='request-'+opkey
        existing=self._value('activity',request_key); sha=c.digest(payload)
        if existing:
            c.require(existing['payload_sha256']==sha,'Operation ID was already used for another payload.','idempotency_conflict',409)
            return existing,True
        request=dict(kind='request',operation_kind=kind,operation_id=op,operation_key=opkey,
                     case_key=key,actor=actor.subject,integration_actor=getattr(actor,'integration_actor',None),payload_sha256=sha,recorded_at=self.clock())
        if kind in ['collect_evidence','review_case','analyze_attachments']:request['payload']=payload
        self._insert('activity',request_key,request)
        return request,False

    def _receipt(self, request, result):
        value=dict(kind='receipt',case_key=request['case_key'],operation_key=request['operation_key'],
                   operation_id=request['operation_id'],actor=request['actor'],recorded_at=self.clock(),result=result)
        self._insert('activity','receipt-'+request['operation_key'],value)
        return result

    def _replay(self, actor, key, kind, payload):
        # Current authorization is still required, even for an old successful receipt.
        self._allow(actor,key)
        self._snapshot(actor,key)
        opkey=self._opkey(actor,kind,payload['operation_id'])
        request=self._value('activity','request-'+opkey)
        if request:
            c.require(request['payload_sha256']==c.digest(payload),'Operation ID was already used for another payload.','idempotency_conflict',409)
            result=self._saved(request)
            if result:return result
            if self._value('activity','dispatch-'+opkey):
                return dict(state='uncertain',operation_id=payload['operation_id'],operation_key=opkey,message='Dispatch already attempted. Poll the same operation; never redispatch.')
        return None

    def _saved(self, request):
        saved=(self._value('activity','resolution-'+request['operation_key'])
               or self._value('activity','native-uncertain-'+request['operation_key'])
               or self._value('activity','uncertain-'+request['operation_key'])
               or self._value('activity','receipt-'+request['operation_key']))
        return saved['result'] if saved else None

    def _analysis_observation(self,actor,request,error):
        """Caller holds the writer lock. Preserve a native publication failure.

        A provider receipt does not prove a native note was published. This
        observation never replaces an acknowledgment or dispatches execution.
        """
        key=request['case_key'];self._allow(actor,key,'execute')
        phase='analysis_validation' if isinstance(error,(TypeError,ValueError)) or 400<=getattr(error,'status',503)<500 else 'analysis_publication'
        result=dict(state='uncertain',executed=None,operation_id=request['operation_id'],
            message='Native '+phase+' did not complete. Note publication is unconfirmed. Status may reconcile the same receipt; execution is never repeated.',
            diagnostics=dict(stage=phase,error_code='native_'+phase+'_failed',provider_receipt_received=True,native_note_publication_confirmed=False))
        doc='native-uncertain-'+request['operation_key']
        if not self._value('activity',doc):
            value=dict(kind='uncertainty',case_key=key,operation_key=request['operation_key'],operation_id=request['operation_id'],
                       actor=actor.subject,recorded_at=self.clock(),result=result)
            self._quota(key,len(c.canonical(value)));self._insert('activity',doc,value)
        return dict(self._saved(request),operation_key=request['operation_key'])

    def _quota(self,key,additional):
        content=sum(len(c.canonical(d)) for col in ['cases','evidence','activity'] for d in self._scan(col,key))
        c.require(content+additional<=c.MAX_CASE_BYTES,'Case content quota exceeded.','quota_exceeded',413)

    def delegated_publish(self,actor,envelope):
        actor.need('legion_case_publish')
        c.require(actor.subject in self.config.get('integration_principals',[]),'Registered integration publisher required.','forbidden',403)
        c.fields(envelope,['schema_version','requesting_principal','publication'],['schema_version','requesting_principal','publication'])
        c.require(envelope['schema_version']==c.PROTOCOL,'Unsupported exchange schema.','unsupported_schema')
        subjects=[subject for subject,principal in self.config.get('principal_mappings',{}).items() if principal==envelope['requesting_principal']]
        c.require(len(subjects)==1 and hasattr(self,'principal_resolver'),'An unambiguous live principal mapping is required.','forbidden',403)
        resolved=self.principal_resolver(subjects[0]);effective=Principal(resolved.subject,resolved.capabilities);effective.integration_actor=actor.subject
        original_owner=envelope['publication']['manifest']['owner']
        c.require(original_owner['subject']==envelope['requesting_principal'],'Source owner does not match the mapped publisher.','forbidden',403)
        return self.publish(effective,envelope['publication'])

    def publish(self, actor, payload):
        actor=self._current(actor)
        actor.need('legion_case_publish'); c.bundle(payload)
        m=payload['manifest'];key=c.case_key(m)
        c.require(m['workspace_id']==self.config['workspace_id'] and m['origin_instance_id'] in self.config.get('origin_instances',[]),
                  'Workspace or authority is not registered.','authority_mismatch',409)
        self._sharing(actor,payload['policy'])
        c.require(c.timestamp(m['expires_at'])>c.timestamp(self.clock()),'Publication is already expired.')
        c.require(c.timestamp(m['expires_at'])<=c.timestamp(self.clock())+timedelta(days=payload['policy']['retention_days']),
                  'Publication expiry exceeds retained-evidence policy.')
        with self.files.lock():
            if self._value('cases','tombstone-'+key): raise c.Error('case_purged','Case was purged; identity cannot be reused.',409)
            prior=self._head(key)
            if prior: self._allow(actor,key,'publish')
            else: c.require(payload['policy']['owner']==actor.subject or actor.has('legion_case_admin'), 'Initial owner must be the verified publisher.','forbidden',403)
            request,replay=self._claim(actor,'publish',payload['operation_id'],payload,key)
            saved=self._saved(request)
            if saved: return saved
            manifest_key='manifest-%s-%06d'%(key,m['revision'])
            committed=self._value('cases',manifest_key)
            if committed:
                c.require(committed['publication_digest']==c.digest(payload),'Revision was committed with a different payload.','revision_conflict',409)
                return self._receipt(request,dict(state='committed',case_key=key,revision=m['revision'],manifest_sha256=c.digest(m)))
            current=prior['manifest']['revision'] if prior else None
            c.require(current==payload['expected_parent'],'Published revision has changed.','revision_conflict',409,current_revision=current)
            if prior:
                c.require(self._policy(key)['policy']==payload['policy'],'Use the explicit policy action to change access.','policy_conflict',409)
            else:
                control=dict(kind='policy',case_key=key,version=1,policy=payload['policy'],archived=False,
                             actor=actor.subject,recorded_at=request['recorded_at'])
                self._insert('cases','policy-'+key+'-000001',control)
            self._quota(key,len(c.canonical(payload)))
            deps=[]
            for e in payload['evidence']:
                # An original ID cannot later be rebound to different content.
                ek='evidence-'+c.digest([key,e['evidence_id']]);v=dict(kind='evidence',case_key=key,evidence=e)
                self._insert('evidence',ek,v);deps.append(dict(key=ek,sha256=c.digest(v)))
            hk='history-'+c.digest([key,m['revision']]);hv=dict(kind='history',case_key=key,history=payload['history'])
            self._insert('evidence',hk,hv)
            for ref in deps+[dict(key=hk,sha256=c.digest(hv))]:
                c.require(c.digest(self._value('evidence',ref['key']))==ref['sha256'],'Dependency verification failed.','integrity_unavailable',503)
            manifest=dict(kind='manifest',case_key=key,manifest=m,dependencies=deps,history=dict(key=hk,sha256=c.digest(hv)),
                          publication_digest=c.digest(payload),operation_key=request['operation_key'],published_at=self.clock())
            actor=self._current(actor);actor.need('legion_case_publish');self._sharing(actor,payload['policy'])
            self._allow(actor,key,'publish')
            self._insert('cases',manifest_key,manifest)  # sole visibility boundary; always last
            self._snapshot(actor,key)
            return self._receipt(request,dict(state='committed',case_key=key,revision=m['revision'],manifest_sha256=c.digest(m)))

    def _base(self, actor, key, payload, action='annotate'):
        self._allow(actor,key,action)
        snap=self._snapshot(actor,key)
        c.require('base_revision' in payload and 'base_manifest_sha256' in payload,'Revision preconditions are required.','precondition_required',428)
        c.require(payload['base_revision']==snap['manifest']['revision'] and payload['base_manifest_sha256']==snap['manifest_sha256'],
                  'Case revision changed.','revision_conflict',409,current_revision=snap['manifest']['revision'])
        return snap

    def _append(self, actor, key, payload, activity_type, content):
        self._allow(actor,key,'annotate')
        request,replay=self._claim(actor,activity_type,payload['operation_id'],payload,key)
        saved=self._saved(request)
        if saved: return saved
        aid=str(uuid.uuid5(uuid.NAMESPACE_URL,request['operation_key']))
        value=dict(kind='activity',case_key=key,schema_version='legion.activity/1.0',activity_id=aid,
                   type=activity_type,actor={'issuer':'splunk:'+self.config['workspace_id'],'subject':actor.subject},
                   origin='splunk:'+self.config['workspace_id'],base_revision=payload['base_revision'],
                   recorded_at=request['recorded_at'],operation_id=payload['operation_id'],content=content,exchange='not_imported')
        self._quota(key,len(c.canonical(value)))
        c.require(len(self._scan('activity',key,'activity'))<1000,'Case activity quota exceeded.','quota_exceeded',413)
        self._insert('activity','activity-'+aid,value)
        return self._receipt(request,dict(state='saved_in_splunk',activity_id=aid,exchange='not_imported'))

    def note(self, actor, key, payload):
        c.require('base_revision' in payload and 'base_manifest_sha256' in payload,'Revision preconditions are required.','precondition_required',428)
        c.fields(payload,['operation_id','base_revision','base_manifest_sha256','text','evidence_refs','supersedes_activity_id'],
                 ['operation_id','base_revision','base_manifest_sha256','text'])
        c.text(payload['text'],8192,'note')
        with self.files.lock():
            replay=self._replay(actor,key,'analyst_note',payload)
            if replay:return replay
            snap=self._base(actor,key,payload)
            refs=payload.get('evidence_refs',[]);allowed=self._references(snap)
            c.require(isinstance(refs,list) and set(refs)<=allowed,'Note references unknown evidence.')
            supersedes=payload.get('supersedes_activity_id')
            if supersedes:
                prior=next((a for a in snap['activities'] if a['activity_id']==supersedes),None)
                c.require(prior and prior['actor']['subject']==actor.subject,'Only the original author may supersede a note.','not_found',404)
            return self._append(actor,key,payload,'analyst_note',dict(text=payload['text'],evidence_refs=refs,supersedes_activity_id=supersedes))

    def _references(self,snap):return c.references(snap)

    def intake(self, actor, key, payload):
        c.require('base_revision' in payload and 'base_manifest_sha256' in payload,'Revision preconditions are required.','precondition_required',428)
        c.fields(payload,['operation_id','base_revision','base_manifest_sha256','kind','text','mime','data_base64','caption','sid','ordinals','job_sha256'],
                 ['operation_id','base_revision','base_manifest_sha256','kind','caption'])
        c.text(payload['caption'],2000,'caption',empty=True)
        with self.files.lock():
            replay=self._replay(actor,key,'evidence_intake',payload)
            if replay:return replay
            snap=self._base(actor,key,payload)
            kind=payload['kind'];content={'evidence_id':str(uuid.uuid5(uuid.NAMESPACE_URL,self._opkey(actor,'evidence_intake',payload['operation_id']))),
                'kind':kind,'caption':payload['caption'],'state':'pending_legion_acceptance','untrusted_content':True}
            if kind=='text':
                c.fields(payload,['operation_id','base_revision','base_manifest_sha256','kind','text','caption'])
                c.text(payload.get('text'),c.MAX_TEXT,'pasted text')
                content.update(text=payload['text'],provenance='analyst_provided',sha256=hashlib.sha256(payload['text'].encode()).hexdigest())
            elif kind=='image':
                c.fields(payload,['operation_id','base_revision','base_manifest_sha256','kind','mime','data_base64','caption'])
                from .images import validate_image
                try: data=base64.b64decode(payload.get('data_base64',''),validate=True)
                except (ValueError,TypeError) as exc: raise c.Error('invalid_image','Invalid base64 image.') from exc
                info,thumbnail=validate_image(data,payload.get('mime'))
                directory=self.files.root/'blobs'/key
                used=sum(p.stat().st_size for p in directory.iterdir()) if directory.exists() else 0
                new_bytes=sum(len(raw) for raw in [data,thumbnail] if not self.files.path(key,hashlib.sha256(raw).hexdigest()).exists())
                c.require(used+new_bytes<=c.MAX_CASE_BLOBS,'Case attachment quota exceeded.','quota_exceeded',413)
                sha=self.files.put(key,data);thumb=self.files.put(key,thumbnail)
                content.update(info,sha256=sha,thumbnail_sha256=thumb,provenance='analyst_provided')
            elif kind=='search_results':
                c.fields(payload,['operation_id','base_revision','base_manifest_sha256','kind','sid','ordinals','job_sha256','caption'])
                c.require(self.jobs is not None,'Existing-job intake is unavailable.','unavailable',503)
                ordinals=payload.get('ordinals')
                c.require(isinstance(ordinals,list) and 0<len(ordinals)<=100 and len(set(ordinals))==len(ordinals),'Select 1–100 distinct row ordinals.')
                for n in ordinals:c.integer(n,0,999,'row ordinal')
                job=self.jobs.snapshot(actor,payload.get('sid'),ordinals)
                c.require(job['job_sha256']==payload.get('job_sha256'),'Job metadata changed; preview again.','job_changed',409)
                content.update(job,provenance='splunk_result_snapshot')
            else: raise c.Error('invalid_intake','Unsupported evidence kind.')
            return self._append(actor,key,payload,'evidence_intake',content)

    def attachment(self, actor, key, activity_id, thumbnail=False):
        snap=self._snapshot(actor,key)
        activity=next((a for a in snap['activities'] if a['activity_id']==activity_id and a['type']=='evidence_intake'),None)
        c.require(activity and activity['content']['kind']=='image','Attachment not found.','not_found',404)
        content=activity['content'];sha=content['thumbnail_sha256'] if thumbnail else content['sha256']
        return {'mime':'image/png' if thumbnail else content['mime'],'data_base64':base64.b64encode(self.files.read(key,sha)).decode(),
                'sha256':sha,'caption':content['caption']}

    def preview_job(self, actor, key, sid, offset=0):
        self._allow(actor,key,'annotate');self._snapshot(actor,key)
        c.require(self.jobs is not None,'Existing-job intake is unavailable.','unavailable',503)
        return self.jobs.preview(actor,sid,offset)

    def delegated_attachment(self,actor,key,payload):
        actor.need('legion_case_read')
        c.require(actor.subject in self.config.get('integration_principals',[]),'Registered integration identity required.','forbidden',403)
        c.fields(payload,['principal','activity_id','thumbnail'],['principal','activity_id','thumbnail'])
        c.require(type(payload['thumbnail']) is bool,'Thumbnail flag must be boolean.')
        subject=payload['principal']
        c.require(subject in self.config.get('principal_mappings',{}) and hasattr(self,'principal_resolver'),
                  'Explicit current principal mapping required.','forbidden',403)
        effective=self.principal_resolver(subject)
        return self.attachment(effective,key,payload['activity_id'],payload['thumbnail'])

    def operation(self, actor, opkey):
        request=self._value('activity','request-'+opkey)
        c.require(request,'Operation not found.','not_found',404)
        self._allow(actor,request['case_key'])
        c.require(request['actor']==actor.subject or actor.has('legion_case_admin'),'Operation not found.','not_found',404)
        if self._head(request['case_key']):self._snapshot(actor,request['case_key'])
        result=self._saved(request)
        dispatch=self._value('activity','dispatch-'+opkey)
        if dispatch and self.legion and (not result or result.get('state') in ['uncertain','pending','running','queued']):
            # Polling consults an existing Legion receipt only. It never invokes submit().
            remote=None
            try:
                remote=self.legion.status(actor,request['operation_id'])
                c.require(remote.get('operation_id')==request['operation_id'],'Legion status identity differs.','invalid_receipt',502)
                if remote.get('state') == 'uncertain':
                    # Preserve the first authenticated uncertainty observation independently
                    # of the immutable acknowledgment. A final resolution still takes priority.
                    with self.files.lock():
                        self._allow(actor,request['case_key'],'execute')
                        value=dict(kind='uncertainty',case_key=request['case_key'],operation_key=opkey,
                                   operation_id=request['operation_id'],actor=actor.subject,
                                   recorded_at=self.clock(),result=remote)
                        if not self._value('activity','uncertain-'+opkey):
                            self._quota(request['case_key'],len(c.canonical(value)))
                            self._insert('activity','uncertain-'+opkey,value)
                        result=self._saved(request)
                elif remote.get('state') in ['pending','running','queued']:
                    # A stale acknowledgment cannot erase a durable uncertainty observation.
                    if not result or result.get('state') != 'uncertain':result=remote
                if remote.get('state') in ['completed','partial','failed','cancelled','unavailable']:
                    with self.files.lock():
                        self._allow(actor,request['case_key'],'execute')
                        payload=request['payload'];snapshot=self._snapshot(actor,request['case_key'],payload['base_revision'])
                        if remote['state'] in ['completed','partial'] and request['operation_kind']!='collect_evidence':
                            self._analysis(actor,request['case_key'],snapshot,payload,request,remote)
                        value=dict(kind='resolution',case_key=request['case_key'],operation_key=opkey,operation_id=request['operation_id'],actor=actor.subject,recorded_at=self.clock(),result=remote)
                        if not self._value('activity','resolution-'+opkey):self._insert('activity','resolution-'+opkey,value)
                        result=remote
            except Exception as error:
                if isinstance(remote,dict) and remote.get('state') in ['completed','partial'] and request['operation_kind']=='analyze_attachments':
                    with self.files.lock():result=self._analysis_observation(actor,request,error)
                elif not isinstance(error,c.Error):raise
                # A failed status transport leaves the prior observation intact.
        if result:return dict(result,operation_key=opkey,operation_id=request['operation_id'])
        if request['operation_kind']=='publish':
            manifests=self._scan('cases',request['case_key'],'manifest')
            match=next((m for m in manifests if m['operation_key']==opkey),None)
            if match:return dict(operation_key=opkey,operation_id=request['operation_id'],state='committed',revision=match['manifest']['revision'])
        return dict(operation_key=opkey,operation_id=request['operation_id'],state='uncertain' if dispatch else 'pending',
                    message='Check the same operation ID; do not submit a new execution.' if dispatch else 'Saved intent; execution is not confirmed.')

    def _validate_execution(self,snap,payload):return c.validate_execution(snap,payload)

    def collection_plan(self,actor,key,payload=None):
        if payload:
            c.fields(payload,['base_revision','base_manifest_sha256','selected_evidence_refs'],['base_revision','base_manifest_sha256','selected_evidence_refs'])
            snap=self._base(actor,key,payload,'execute')
            refs=payload['selected_evidence_refs']
            c.require(isinstance(refs,list) and 0<len(refs)<=200 and set(refs)<=c.references(snap),'Select retained evidence for the plan.')
        else:
            snap=self._snapshot(actor,key);self._allow(actor,key,'execute');refs=None
        c.require(self.legion is not None,'Legion collection workflow is unavailable.','unavailable',503)
        return self.legion.collection_plan(actor,snap,refs)

    def execute(self, actor, key, payload):
        c.require('base_revision' in payload and 'base_manifest_sha256' in payload,'Revision preconditions are required.','precondition_required',428)
        c.fields(payload,['operation_id','base_revision','base_manifest_sha256','kind','selected_evidence_refs','questions','entities','proposed_sources','absolute_bounds','expansion','limits','workflow_check_id','workflow_plan_sha256'],
                 ['operation_id','base_revision','base_manifest_sha256','kind','selected_evidence_refs','limits'])
        c.require(payload['kind'] in ['collect_evidence','review_case','analyze_attachments'],'Unsupported operation kind.')
        with self.files.lock():
            self._allow(actor,key,'execute')
            replay=self._replay(actor,key,payload['kind'],payload)
            if replay:return replay
            snap=self._base(actor,key,payload,'execute');self._validate_execution(snap,payload)
            request,replay=self._claim(actor,payload['kind'],payload['operation_id'],payload,key)
            saved=self._saved(request)
            if saved:return saved
            if self._value('activity','dispatch-'+request['operation_key']):
                return dict(state='uncertain',operation_key=request['operation_key'],message='A dispatch was already attempted. Poll; never redispatch.')
            remote=self.capabilities(actor)['legion'];feature=payload['kind']
            if not remote.get('available') or not remote.get('features',{}).get(feature):
                return self._receipt(request,dict(state='unavailable',executed=False,operation_key=request['operation_key'],message=remote.get('reason') or 'Legion does not advertise this workflow.'))
            if feature=='analyze_attachments' and not remote.get('features',{}).get('vision'):
                return self._receipt(request,dict(state='unavailable',executed=False,operation_key=request['operation_key'],message='No compatible configured local vision model.'))
            outgoing=dict(payload)
            if feature=='analyze_attachments':
                selected_images=[a for a in snap['activities'] if a['type']=='evidence_intake' and a['content']['evidence_id'] in payload['selected_evidence_refs']]
                c.require(len(selected_images)<=10 and sum(a['content']['bytes'] for a in selected_images)<=c.MAX_IMAGE,'Select at most ten images totaling 10 MiB.','too_large',413)
                try:
                    outgoing['input_images']=[dict(evidence_id=a['content']['evidence_id'],mime=a['content']['mime'],sha256=a['content']['sha256'],data_base64=base64.b64encode(self.files.read(key,a['content']['sha256'])).decode()) for a in selected_images]
                except (c.Error,OSError):
                    return self._receipt(request,dict(state='failed',executed=False,operation_id=payload['operation_id'],operation_key=request['operation_key'],
                        message='Original image retrieval failed before submission. No Legion execution was submitted; originals remain unchanged.',
                        diagnostics=dict(stage='attachment_retrieval',error_code='native_attachment_retrieval_failed',dispatch_attempted=False)))
            if feature=='analyze_attachments' and len(c.canonical(dict(snapshot=snap,request=outgoing)))>=c.MAX_BODY-4096:
                return self._receipt(request,dict(state='failed',executed=False,operation_id=payload['operation_id'],operation_key=request['operation_key'],
                    message='Image input exceeds the exchange limit. No Legion execution was submitted.',
                    diagnostics=dict(stage='input_validation',error_code='native_input_validation_failed',dispatch_attempted=False)))
            c.require(len(c.canonical(dict(snapshot=snap,request=outgoing)))<c.MAX_BODY-4096,'Selected analysis input exceeds exchange transport limits. Select fewer attachments.','too_large',413)
            # Fence BEFORE the network send. A crash here is uncertain and must be reconciled.
            self._insert('activity','dispatch-'+request['operation_key'],dict(kind='dispatch',case_key=key,operation_key=request['operation_key'],recorded_at=self.clock()))
            self._allow(actor,key,'execute')
            result=None
            try:
                result=self.legion.submit(actor,snap,outgoing)
                c.require(result.get('operation_id')==payload['operation_id'],'Legion receipt operation differs.','invalid_receipt',502)
                if result.get('state') in ['completed','partial'] and feature!='collect_evidence':
                    self._analysis(actor,key,snap,payload,request,result)
                self._allow(actor,key,'execute')
                return self._receipt(request,dict(result,operation_key=request['operation_key']))
            except Exception as exc:
                if feature=='analyze_attachments' and isinstance(result,dict) and result.get('state') in ['completed','partial']:
                    return self._analysis_observation(actor,request,exc)
                if not isinstance(exc,c.Error):raise
                if exc.code=='upstream_error' and exc.status in [401,403,404,409,413,422,428]:
                    return self._receipt(request,dict(state='failed',executed=False,operation_id=payload['operation_id'],
                        operation_key=request['operation_key'],message='Legion rejected this request before accepting execution (HTTP %d). Inspect the request and existing operation identity.'%exc.status))
                # No automatic POST retry, even on connection errors after submission.
                return dict(state='uncertain',operation_id=payload['operation_id'],operation_key=request['operation_key'],message='Legion outcome is unknown. Check status with this operation ID.')

    def _analysis(self,actor,key,snap,payload,request,result):
        self._allow(actor,key,'execute')
        analysis=result.get('analysis',{})
        required=['review_id','actual_calls','consumed_evidence_refs','coverage','limitations','findings','hypotheses','supporting_references','prompt_template_sha256']
        c.fields(analysis,required,required)
        c.require(len(c.canonical(analysis))<=65536,'Analysis receipt exceeds 64 KiB.')
        c.require(set(analysis['consumed_evidence_refs'])<=set(payload['selected_evidence_refs']),'Model consumed unapproved evidence.')
        c.require(set(analysis['supporting_references'])<=set(analysis['consumed_evidence_refs']),'Findings cite unconsumed evidence.')
        c.require(isinstance(analysis['actual_calls'],list) and analysis['actual_calls'],'Actual producer receipts are required.')
        for call in analysis['actual_calls']:
            for name in ['call_id','role','provider','model','status']:c.text(call.get(name),300,name)
            c.require(call['status']=='completed','Failed model calls cannot produce successful analysis.')
        if payload['kind']=='analyze_attachments':
            images={a['content']['evidence_id']:a['content'] for a in snap['activities']
                    if a['type']=='evidence_intake' and a['content'].get('kind')=='image'}
            supplied=set()
            for call in analysis['actual_calls']:
                c.require(call.get('case_revision')==payload['base_revision'],'Image analysis revision differs.')
                inputs=call.get('image_inputs')
                c.require(isinstance(inputs,list) and 0<len(inputs)<=4,'Exact image-input bindings are required.')
                for image in inputs:
                    c.fields(image,['evidence_id','sha256','mime'],['evidence_id','sha256','mime'])
                    original=images.get(image['evidence_id'])
                    c.require(original and image['evidence_id'] in payload['selected_evidence_refs']
                              and image['sha256']==original['sha256'] and image['mime']==original['mime'],
                              'Image analysis input differs from the retained original.')
                    supplied.add(image['evidence_id'])
            c.require(supplied==set(analysis['consumed_evidence_refs']),'Consumed image bindings differ.')
        coverage=analysis['coverage'];c.fields(coverage,['consumed','selected','retained'],['consumed','selected','retained'])
        c.require(coverage['consumed']==len(analysis['consumed_evidence_refs']) and coverage['selected']==len(payload['selected_evidence_refs']) and 0<coverage['consumed']<=coverage['selected']<=coverage['retained'],'Invalid analysis coverage.')
        content=dict(analysis,untrusted_evidence=True,reviewed_revision=payload['base_revision'])
        aid=str(uuid.uuid5(uuid.NAMESPACE_URL,request['operation_key']+'analysis'))
        self._insert('activity','activity-'+aid,dict(kind='activity',case_key=key,schema_version='legion.activity/1.0',activity_id=aid,
            type='model_analysis',actor={'issuer':'legion','subject':'model'},origin='legion',base_revision=payload['base_revision'],
            recorded_at=request['recorded_at'],operation_id=payload['operation_id'],content=content,exchange='produced_in_legion'))

    def continue_case(self,actor,key,payload):
        c.require('base_revision' in payload and 'base_manifest_sha256' in payload,'Revision preconditions are required.','precondition_required',428)
        c.fields(payload,['operation_id','base_revision','base_manifest_sha256'],['operation_id','base_revision','base_manifest_sha256'])
        with self.files.lock():
            replay=self._replay(actor,key,'continue',payload)
            if replay:return replay
            snap=self._base(actor,key,payload,'read')
            request,replay=self._claim(actor,'continue',payload['operation_id'],payload,key)
            saved=self._saved(request)
            if saved:return saved
            c.require(self.legion is not None,'Legion integration is not configured.','unavailable',503)
            try: result=self.legion.import_case(actor,snap,payload['operation_id'])
            except c.Error as exc: raise c.Error('import_uncertain','Import outcome is unknown; retry this same operation ID.',503,operation_key=request['operation_key']) from exc
            url=self.legion.continuation_url(result['locator'])
            self._allow(actor,key)
            return self._receipt(request,dict(state='completed',url=url,imported_activity_ids=result['imported_activity_ids']))

    def set_policy(self,actor,key,payload):
        actor.need('legion_case_admin')
        c.fields(payload,['operation_id','expected_policy_version','policy','archived'],['operation_id','expected_policy_version','policy','archived'])
        c.require(type(payload['archived']) is bool,'Archive state must be boolean.')
        self._sharing(actor,payload['policy'])
        with self.files.lock():
            previous=self._allow(actor,key,'admin')
            request,replay=self._claim(actor,'policy',payload['operation_id'],payload,key)
            if self._saved(request):return self._saved(request)
            if previous.get('operation_key')==request['operation_key']:
                return self._receipt(request,dict(state='completed',policy_version=previous['version']))
            c.require(previous['version']==payload['expected_policy_version'],'Policy has changed.','revision_conflict',409)
            version=previous['version']+1
            value=dict(kind='policy',case_key=key,version=version,policy=payload['policy'],archived=payload['archived'],actor=actor.subject,operation_key=request['operation_key'],recorded_at=request['recorded_at'])
            self._insert('cases','policy-%s-%06d'%(key,version),value)
            return self._receipt(request,dict(state='completed',policy_version=version))

    def purge(self,actor,key):
        actor.need('legion_case_admin')
        with self.files.lock():
            tombstone=self._value('cases','tombstone-'+key)
            if not tombstone:
                self._policy(key)
                self._insert('cases','tombstone-'+key,dict(kind='tombstone',case_key=key,purged_at=self.clock()))
            # Repeat cleanup after a crash, even when the tombstone already exists.
            self.files.purge(key)
            for col in ['activity','evidence','cases']:
                for doc in list(self.store.scan(col,{'case_key':key})):
                    if doc['kind']!='tombstone':self.store.delete(col,doc['_key'])
        return {'state':'purged'}

    def maintenance(self,actor):
        actor.need('legion_case_admin');purged=[]
        keys=sorted(set(value['case_key'] for value in self._scan('cases') if value['kind'] in ['manifest','tombstone']))
        for key in keys:
            head=self._head(key);tombstone=self._value('cases','tombstone-'+key)
            if tombstone or head and c.timestamp(head['manifest']['expires_at'])<=c.timestamp(self.clock()):
                self.purge(actor,key);purged.append(key)
        # Failed publication staging is retained for explicit same-ID retry. An operator
        # may purge its known case key after reconciliation; there is no automatic retry.
        return dict(state='completed',purged_case_keys=purged,execution='not_dispatched')
