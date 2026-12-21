"""Consumer API v1. Public DTOs are allowlisted; internal ground truth stays private."""
import dataclasses,json,time,sqlite3,collections
from pathlib import Path
from ..canonical import digest,write_json
from ..models import GateError
from ..composition.qualification import persist
from .engine import Definition,realize,VERSION,combination
API_VERSION='legionlab.consumer/1'

def objective_complexity(features):
    """Classify actual topology/dependency dimensions, not requested preset."""
    n=features['source_count'];depth=features['maximum_dependency_depth'];segments=features['network_segments']
    if segments>=4:level='ADVERSARIAL'
    elif segments>=3 or depth>=4 or n>=7:level='COMPLEX'
    elif segments>=2 or depth>=3 or n>=4:level='MODERATE'
    else:level='SIMPLE'
    return {'level':level,'source_count':n,'dependency_depth':depth,'network_segments':segments,'basis_version':'topology-dependencies/1','model_accuracy_used':False}

def source_dto(source):
    item={k:source[k] for k in ('role','sourcetype','provider','format','os','attribution','schema_evolution')}
    known={'linux_secure':('OpenSSH','Linux authentication'),'aws:cloudtrail':('Amazon Web Services','CloudTrail'),'mscs:azure:eventhub:defender:advancedhunting':('Microsoft','Defender Advanced Hunting')}
    item['vendor'],item['product']=known.get(source['sourcetype'],('Customer-defined','LegionLab fictional '+source['role']))
    return item

class Consumer:
    def __init__(self,state:Path,config:dict,audience='consumer'):
        if audience not in ('consumer','training'):raise GateError('Unknown audience')
        self.state=Path(state);self.config=config;self.audience=audience
    def _allowed(self,doc):
        pool=doc['use_class']
        if pool in ('PROMOTION','CONFIRMATION'):raise GateError('PRIVATE_USE_CLASS: consumer export forbidden')
        if self.audience=='training' and pool!='TRAINING_GENERATION':raise GateError('TRAINING_POOL_REQUIRED')
    def register(self,definition,version=None):
        doc=definition.document(version);self._allowed(doc);persist(self.state/'factory/definitions'/(doc['environment_id']+'.json'),doc);return self.metadata(doc['environment_id'])
    def _definition(self,eid):
        if not __import__('re').fullmatch(r'factory2_[0-9a-f]{24}',eid):raise GateError('Invalid definition identity')
        p=self.state/'factory/definitions'/(eid+'.json')
        if not p.exists():raise GateError('UNKNOWN_ENVIRONMENT')
        doc=json.loads(p.read_text());expected=Definition(**doc['parameters']).document(doc['generator_version'])
        if expected!=doc:raise GateError('DEFINITION_INTEGRITY')
        self._allowed(doc);return doc
    def metadata(self,eid):
        doc=self._definition(eid)
        return {'api_version':API_VERSION,'environment_id':eid,'definition_hash':doc['definition_hash'],'generator_version':doc['generator_version'],'use_class':doc['use_class'],'qualification_status':'USE_SEPARATE_QUALIFIED_SCENARIOS_ENDPOINT','generation_parameters':doc['parameters'],'requested_profile':doc['parameters']['complexity'],'complexity':objective_complexity(doc['features'])['level'],'complexity_assessment':objective_complexity(doc['features']),'features':dict(doc['features'],missing_telemetry=True),'sources':[source_dto(s) for s in doc['sources']],'scenarios':[{'scenario_id':'cross2_'+digest([doc['definition_hash'],t])[:24],'operation':t['name'],'requirement':t['description'],'required_output':t['output'],'dependencies':t['roles']} for t in doc['tasks']]}
    def list(self,sourcetype=None,vendor=None,format=None,complexity=None,limit=100,offset=0,qualified_only=False):
        if type(limit)is not int or not 1<=limit<=500 or type(offset)is not int or offset<0:raise GateError('Invalid page bound')
        results=[];qualified=set()
        if qualified_only:
            for receipt_path in (self.state/'environments/receipts').glob('*.json'):
                receipt=json.loads(receipt_path.read_text())
                if receipt['status']!='ADMITTED':continue
                manifest=self.state/'environments/manifests'/(receipt['environment_id']+'.json')
                if manifest.exists():
                    e=json.loads(manifest.read_text())
                    if e['generator_version']=='environment-factory/2.2':qualified.add(e.get('definition_id'))
        for path in sorted((self.state/'factory/definitions').glob('*.json')):
            doc=json.loads(path.read_text())
            if qualified_only and doc['environment_id'] not in qualified:continue
            try:m=self.metadata(doc['environment_id'])
            except GateError as e:
                if str(e) in ('PRIVATE_USE_CLASS: consumer export forbidden','TRAINING_POOL_REQUIRED'):continue
                raise
            if sourcetype and not any(s['sourcetype']==sourcetype for s in m['sources']):continue
            if vendor and not any(vendor.lower() in ((s['provider'] or '')+' '+s['vendor']).lower() for s in m['sources']):continue
            if format and not any(s['format']==format for s in m['sources']):continue
            if complexity and m['complexity']!=complexity:continue
            results.append(m)
        return {'api_version':API_VERSION,'environments':results[offset:offset+limit],'total':len(results),'next_offset':offset+limit if offset+limit<len(results) else None}
    def schemas(self,eid):
        d=self._definition(eid);env=realize(Definition(**d['parameters']),1700000000,version=d['generator_version'])
        return {'api_version':API_VERSION,'environment_id':eid,'sources':[{'role':s['role'],'sourcetype':s['sourcetype'],'fields':s['fixture']['fields'],'canonical_mapping':s['mapping'],'timestamp_contract':s['fixture']['timestamp_contract']} for s in env['sources']]}
    def _receipts(self,eid):
        doc=self._definition(eid);items=[]
        for p in (self.state/'environments/receipts').glob('*.json'):
            r=json.loads(p.read_text());m=self.state/'environments/manifests'/(r['environment_id']+'.json')
            if not m.exists():continue
            env=json.loads(m.read_text())
            if env.get('definition_id')==eid:items.append((r,env,p))
        return sorted(items,key=lambda x:x[0]['finished_at'])
    def receipts(self,eid):
        # Never expose expected answers, reference SPL, mutation pipelines or raw events.
        rows=[]
        for r,env,p in self._receipts(eid):
            rows.append({'receipt_id':p.stem,'receipt_hash':digest(r),'environment_hash':r['environment_hash'],'fixture_hash':r['fixture_hash'],'status':r['status'],'current_factory_eligible':env['generator_version']=='environment-factory/2.2','finished_at':r['finished_at'],'scenarios':[{'scenario_id':s['scenario_id'],'operation':s['operation']['name'],'status':s['status'],'oracle_agreement':s['agreement'],'mutations':[{'id':m['id'],'status':m['status']} for m in s['mutations']]} for s in r['scenarios']]})
        return {'api_version':API_VERSION,'environment_id':eid,'receipts':rows}
    def qualified(self,eid):
        result=self.receipts(eid);scenarios={s['scenario_id']:s for r in result['receipts'] if r['status']=='ADMITTED' and r['current_factory_eligible'] for s in r['scenarios'] if s['status']=='ADMITTED'};result['scenarios']=list(scenarios.values());return result
    def fixture(self,eid,verify=False):
        items=[x for x in self._receipts(eid) if x[0]['status']=='ADMITTED' and x[1]['generator_version']=='environment-factory/2.2']
        if not items:return {'api_version':API_VERSION,'environment_id':eid,'status':'UNPREPARED','regeneration_required':True}
        r,env,_=items[-1];times=[e['time'] for s in env['sources'] for e in s['fixture']['events']];expires=min(times)+self.config['retention']['seconds'];status='ELIGIBLE' if time.time()+self.config['retention']['run_ttl_seconds']<expires else 'EXPIRED'
        result={'api_version':API_VERSION,'environment_id':eid,'realization_id':env['environment_id'],'environment_hash':env['environment_hash'],'fixture_hash':env['fixture_hash'],'status':status,'retention_eligibility_epoch':expires,'exact_physical_expiration':False,'regeneration_required':status!='ELIGIBLE','searchable_verified':False,'search_scope':{'index':'legionbench_dev','source_prefix':'legionlab/'+r['run']+'/'+env['environment_id']+'_','knowledge_context':'legionlab_environment_sources_v1','spl':'search index=legionbench_dev source='+json.dumps('legionlab/'+r['run']+'/'+env['environment_id']+'_*')},'deployment_fingerprint':r.get('deployment_fingerprint',{}).get('sha256')}
        if verify and status=='ELIGIBLE':
            from .calibration import fingerprint
            from ..observer import observe
            from ..safety import live_gate
            if r.get('deployment_fingerprint')!=fingerprint():
                return dict(result,status='CALIBRATION_CHANGED',regeneration_required=True)
            snapshot=observe(self.config,fresh=True);live_gate(self.config,snapshot)
            backend_versions={k:p['backend_version'] for k,p in snapshot['peers'].items()}
            if r.get('backend',{}).get('peers')!=backend_versions:return dict(result,status='BACKEND_CHANGED',regeneration_required=True)
            from ..campaign import client
            from ..ledger import Ledger
            ledger=Ledger(self.state);run='verifyfactory-'+str(time.time_ns());ledger.create_run(run,self.config['retention']['run_ttl_seconds']);native=client(self.config,ledger,run)
            try:
                q='search index=legionbench_dev source='+json.dumps('legionlab/'+r['run']+'/'+env['environment_id']+'_*')+' | stats count by sourcetype'
                rows=native.execute(q);observed={a['sourcetype']:int(a['count']) for a in rows};expected={s['sourcetype']:s['expected_count'] for s in env['sources']};result['searchable_verified']=observed==expected
                if not result['searchable_verified']:result.update(status='MISSING_OR_CHANGED',regeneration_required=True)
                ledger.complete(run)
            except BaseException:ledger.stop(run);raise
            finally:ledger.db.close()
        return result
    def prepare(self,eid,force=False):
        doc=self._definition(eid)
        if doc['use_class']!='DEVELOPMENT':raise GateError('NATIVE_DEVELOPMENT_ONLY')
        if doc['generator_version']!='environment-factory/2.2':raise GateError('REQUIRES_CURRENT_GENERATOR_DEFINITION: historical native receipts remain immutable')
        status=self.fixture(eid,verify=True)
        if not force and status.get('searchable_verified'):return status
        from ..composition.qualification import qualify
        env=realize(Definition(**doc['parameters']),int(time.time())-5000,version=doc['generator_version'])
        # Each regeneration has a new run/source. Ambiguous old deliveries are not replayed.
        r=qualify(env,self.config,self.state)
        return {'api_version':API_VERSION,'environment_id':eid,'realization_id':env['environment_id'],'status':r['status'],'receipt_id':r['run'],'regenerated':True,'regeneration_required':r['status']!='ADMITTED'}
    def recover(self,execute=False):
        from ..ledger import Ledger
        ledger=Ledger(self.state)
        rows=[dict(r) for r in ledger.db.execute("SELECT * FROM runs WHERE stopped=0 AND id LIKE 'environment-%' AND expires<?",(time.time(),))]
        for r in rows:
            if execute:ledger.stop(r['id'])
        ledger.db.close()
        return {'api_version':API_VERSION,'status':'RECOVERY_STOPPED_OWNED_EXPIRED_RUNS' if execute else 'DRY_RUN','runs':[r['id'] for r in rows],'policy':'Stop expired owned runs; clean owned searches/staging with cleanup; never replay ambiguous batches or remove indexed data.'}

def coverage(state):
    old_specs=set();new_defs=set();scenarios=set();combos=set();operations=collections.Counter();kills=0;chains=0;attempts=0;historical_factory_receipts=0
    for p in (Path(state)/'environments/receipts').glob('*.json'):
        r=json.loads(p.read_text());attempts+=1
        if r['status']!='ADMITTED':continue
        m=Path(state)/'environments/manifests'/(r['environment_id']+'.json');env=json.loads(m.read_text())
        if 'definition_id' in env and env['generator_version']!='environment-factory/2.2':
            historical_factory_receipts+=1;continue
        spec_identity=('factory',)+tuple((k,str(env['spec'][k]))for k in sorted(env['spec']) if k!='anchor') if 'definition_id' in env else None
        if 'definition_id' in env:new_defs.add(spec_identity)
        else:old_specs.add(tuple(env['spec'][k] for k in ('seed','mode','layout','use_class','activity_count')))
        for s in r['scenarios']:
            identity=(spec_identity or tuple(env['spec'][k] for k in ('seed','mode','layout','use_class','activity_count')),s['operation']['name'])
            if identity in scenarios:continue
            scenarios.add(identity);operations[s['operation']['name']]+=1;kills+=sum(m['status']=='KILLED' for m in s['mutations'])
            task=s['operation'];roles=task.get('roles',[task.get('left'),task.get('right')]);combos.add(tuple(sorted(x['sourcetype'] for x in env['sources'] if x['role'] in roles)));chains+=len(roles)>=3
    return {'schema_version':'legionlab.factory-coverage/1','historical_factory_native_receipts_outside_current_graph_gate':historical_factory_receipts,'current_factory_version':'environment-factory/2.2','qualified_environments':len(old_specs)+len(new_defs),'factory_definitions_qualified':len(new_defs),'admitted_cross_source_scenarios':len(scenarios),'meaningfully_distinct_source_combinations':len(combos),'three_or_more_source_scenarios':chains,'mutation_kills':kills,'operations':dict(operations),'attempts_including_historical_rejections':attempts,'combination_definition':'Exact distinct sourcetypes actually consumed by an admitted correlation task, not all streams present in an environment.'}
