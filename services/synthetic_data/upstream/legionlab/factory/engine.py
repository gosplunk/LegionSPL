"""Deterministic mixed-source environments; legacy composition stays immutable."""
import copy,itertools,random
from dataclasses import dataclass,asdict
from ..canonical import digest
from ..models import GateError,Pool
from ..composition.models import EnvironmentSpec,TASKS
from ..composition.generator import generate as legacy_generate
from ..composition.sources import source_spec,render,APP

VERSION='environment-factory/2.2'
COMPLEXITIES=('SIMPLE','MODERATE','COMPLEX','ADVERSARIAL')
ROLES=('auth','access','process','network','cloud','dns','proxy','alert','idp','saas')
CHAINS={
 'auth_process_network':(('auth','process','network'),(20,3)),
 'auth_process_access':(('auth','process','access'),(20,20)),
 'auth_dns_cloud':(('auth','dns','cloud'),(20,20)),
 'process_network_cloud':(('process','network','cloud'),(3,20)),
 'dns_network_access':(('dns','network','access'),(10,20)),
 'idp_auth_access':(('idp','auth','access'),(10,60)),
 'auth_access_proxy':(('auth','access','proxy'),(60,10)),
 'process_alert_saas':(('process','alert','saas'),(10,20)),
 'auth_process_network_cloud':(('auth','process','network','cloud'),(20,3,20)),
}
DEFAULT_TIMES={'idp':-2,'auth':0,'process':5,'dns':4,'network':6,'access':12,'cloud':15,'proxy':16,'alert':6,'saas':18}
@dataclass(frozen=True)
class Definition:
    seed:int
    use_class:str='DEVELOPMENT'
    complexity:str='MODERATE'
    source_count:int=6
    variant:int=0
    task_limit:int=0
    def validate(self):
        if type(self.seed)is not int or not 0<=self.seed<2**63:raise GateError('Invalid seed')
        if self.use_class not in [p.value for p in Pool]:raise GateError('Invalid use class')
        if self.complexity not in COMPLEXITIES:raise GateError('Invalid complexity')
        if type(self.source_count)is not int or not 2<=self.source_count<=10:raise GateError('Source quota 2..10')
        if type(self.variant)is not int or not 0<=self.variant<100000:raise GateError('Invalid variation')
        if type(self.task_limit)is not int or not 0<=self.task_limit<=32:raise GateError('Invalid task limit')
    def public_id(self,version=None):self.validate();return 'factory2_'+digest({'version':version or VERSION,**asdict(self)})[:24]
    def document(self,version=None):
        version=version or VERSION
        self.validate();plan=source_plan(self);tasks=task_contracts(plan)
        if version not in ('environment-factory/2.0','environment-factory/2.1','environment-factory/2.2'):raise GateError('Unsupported factory version')
        if self.task_limit:
            if version!='environment-factory/2.0':
                offset=self.variant%len(tasks);tasks=tasks[offset:]+tasks[:offset]
                if not any(t['kind']=='CHAIN' for t in tasks[:self.task_limit]):
                    chain=next((t for t in tasks if t['kind']=='CHAIN'),None)
                    if chain:tasks=[chain]+[t for t in tasks if t!=chain]
            tasks=tasks[:self.task_limit]
        features=features_for(self,plan,tasks)
        if version=='environment-factory/2.2':features['missing_telemetry']=True
        d={'schema_version':'legionlab.environment-definition/2','generator_version':version,'environment_id':self.public_id(version),'parameters':asdict(self),'sources':plan,'tasks':tasks,'features':features,'use_class':self.use_class}
        d['definition_hash']=digest(d);return d

def source_plan(d):
    # Complexity features and source plans are explicit, never model-derived.
    rng=random.Random(int(digest([d.seed,d.use_class,d.variant]),16));base=list(ROLES[:6])
    if d.source_count==2:chosen=['auth','access']
    elif d.source_count==3:chosen=['auth','process','network']
    elif d.source_count<6:
        chosen=['auth','process','network']+[r for r in rng.sample(['access','cloud','dns'],3)][:d.source_count-3]
    else:chosen=base+list(ROLES[6:d.source_count])
    result=[]
    for i,role in enumerate(chosen):
        layout=rng.choice(['nested','pipe','kv']) if role in ROLES[:6] else 'kv'
        mode='hybrid' if role in ('auth','process','cloud') and rng.randrange(3)==0 else 'fictional'
        s=source_spec(role,mode,layout)
        s.update(format='syslog' if s['sourcetype']=='linux_secure' else 'JSON' if mode=='hybrid' or layout=='nested' else 'KV' if layout=='kv' else 'delimited',layout=layout,mode=mode,os='Windows' if role=='process' else 'Linux' if role in ('auth','dns') else 'service',schema_evolution=layout=='nested')
        result.append(s)
    return result

def task_contracts(sources):
    roles={s['role'] for s in sources};tasks=[]
    # Prefer chains so representative sampling cannot silently select only pairs.
    for name,(chain,windows) in CHAINS.items():
        if set(chain)<=roles:
            tasks.append({'name':name,'roles':list(chain),'windows':list(windows),'kind':'CHAIN','output':{'entity':'string','value':'integer'},'description':'Distinct final observations linked through ordered '+ ' -> '.join(chain)+' on principal and endpoint, each half-open window '+str(windows)+' seconds.'})
    for name,t in TASKS.items():
        if {t.left,t.right}<=roles:tasks.append({**t.to_dict(),'roles':[t.left,t.right],'kind':'PAIR'})
    return tasks

def combination(sources,task):return tuple(sorted(s['sourcetype'] for s in sources if s['role'] in task['roles']))
def features_for(d,sources,tasks):
    segments={'SIMPLE':1,'MODERATE':2,'COMPLEX':3,'ADVERSARIAL':4}[d.complexity]
    return {'source_count':len(sources),'formats':sorted({s['format'] for s in sources}),'operating_systems':sorted({s['os'] for s in sources}),'network_segments':segments,'cloud_accounts':segments,'nat':segments>1,'overlapping_private_addresses':segments>2,'schema_evolution':any(s['schema_evolution'] for s in sources),'missing_telemetry':d.complexity!='SIMPLE','maximum_dependency_depth':max(len(t['roles']) for t in tasks),'edge_cases':['null session','duplicate observation','failed auth','wrong endpoint','window boundary','shared NAT','reused username'],'complexity_basis':'Declared topology segments, source count, dependency depth and missing/misleading observations; independent of model outcomes'}

def realize(d,anchor,version=None):
    """Bind a definition to a recent explicit time domain without rewriting history."""
    version=version or VERSION
    d.validate()
    if type(anchor)is not int:raise GateError('Integer anchor required')
    doc=d.document(version);count={'SIMPLE':16,'MODERATE':20,'COMPLEX':24,'ADVERSARIAL':32}[d.complexity]
    old=legacy_generate(EnvironmentSpec(d.seed,anchor,'fictional','kv',activity_count=count))
    observations=copy.deepcopy(old['observations']);originals=list(observations)
    for o in observations:
        i=int(o['activity'].split('-')[1]);case=i%16
        o['time']=anchor+i*90+(10 if version!='environment-factory/2.0' and o['role']=='access' else DEFAULT_TIMES[o['role']])
        # Genuine late stages, exact boundaries and misleading endpoints.
        if case==11 and o['role']!='auth':o['time']+=120
        if case==15 and o['role']=='network':o['time']=anchor+i*90+8  # 3s after process, excluded
        if case==14 and o['role']=='dns':o['time']=anchor+i*90+20
        if case==2 and o['role']=='access':o['time']=anchor+i*90-1
        if case==3 and o['role']=='access':o['time']=anchor+i*90+61
    # Additional sensors are explicit views of the same activities, not random streams.
    derived={'proxy':'access','alert':'process','idp':'auth','saas':'cloud'}
    for role,parent in derived.items():
        for original in list(observations):
            if original['role']!=parent:continue
            o=copy.deepcopy(original);i=int(o['activity'].split('-')[1]);o.update(role=role,event_id=role+'-'+o['event_id'],time=original['time']+DEFAULT_TIMES[role]-DEFAULT_TIMES[parent]);
            if i%16==11 and role in ('saas','proxy'):o['time']+=120
            observations.append(o)
    roles={s['role'] for s in doc['sources']};observations=[o for o in observations if o['role'] in roles]
    segments=doc['features']['network_segments'];entities=old['entities']
    entities['networks']=[{'id':'segment-'+str(n),'cidr':'192.0.2.0/24' if n%2==0 else '198.51.100.0/24','nat_ip':'203.0.113.9','overlaps_with':'segment-0' if n>1 else None} for n in range(segments)]
    entities['cloud_accounts']=[{'id':str(n).zfill(12),'resources':['arn:aws:lambda:us-east-1:'+str(n).zfill(12)+':function:synthetic-inventory']} for n in range(segments)]
    for i,h in enumerate(entities['hosts']):h['network_segment']='segment-'+str(i%segments)
    for o in observations:
        ordinal=int(o['activity'].split('-')[1]);o.update(network_segment='segment-'+str(ordinal%segments),cloud_account=str(ordinal%segments).zfill(12))
        if version!='environment-factory/2.0':o['src']='198.51.100.'+str(9+(ordinal%segments)%2)
    if version=='environment-factory/2.2':
        for network in entities['networks']:network['nat_ip']='198.51.100.9'
        for host in entities['hosts']:
            host['public_ip']='198.51.100.9'
            if segments>2:host['private_ip']='192.0.2.10'
        hosts={h['id']:h for h in entities['hosts']};activities={a['id']:a for a in old['activities']}
        for o in observations:
            origin=activities[o['activity']]['endpoint'];host=hosts[origin]
            o.update(origin_endpoint=origin,network_segment=host['network_segment'],src=host['public_ip'])
        entities['relationship_policy']+='; network_segment is origin-host membership; claimed endpoint may be deliberately misleading. All segments share the declared egress NAT.'
    eid='env2_'+digest([doc['definition_hash'],anchor])[:24];sources=[]
    for s in doc['sources']:
        s=copy.deepcopy(s);events=[]
        for o in observations:
            if o['role']!=s['role']:continue
            raw,fields=render(s,o)
            if version=='environment-factory/2.2' and s['sourcetype'].startswith('labforge:'):
                import json
                if s['layout']=='nested':
                    payload=json.loads(raw);payload['context']={'segment':o['network_segment'],'cloud_account':o['cloud_account']};raw=json.dumps(payload,separators=(',',':'));fields.update({'context.segment':o['network_segment'],'context.cloud_account':o['cloud_account']})
                elif s['layout']=='kv':
                    raw+=' origin_segment='+o['network_segment']+' cloud_account='+o['cloud_account'];fields.update(origin_segment=o['network_segment'],cloud_account=o['cloud_account'])
            if version!='environment-factory/2.0' and s['sourcetype']=='aws:cloudtrail':
                import json
                payload=json.loads(raw);account=o['cloud_account'];payload['recipientAccountId']=account;payload['userIdentity']['accountId']=account;payload['userIdentity']['arn']='arn:aws:iam::'+account+':user/'+o['principal'];raw=json.dumps(payload,separators=(',',':'));fields['recipientAccountId']=account
            events.append({'raw':raw,'time':o['time'],'fields':fields,'observation_id':o['event_id']})
        fields={k:'integer' if type(v)is int else 'string' for k,v in events[0]['fields'].items()}
        s['fixture']={'schema_version':'legionlab.raw-fixture/1','generator_version':version,'scenario_id':eid+'_'+s['role'],'sourcetype':s['sourcetype'],'index':'legionbench_dev','host':'legionlab-'+s['role']+'-sensor','events':events,'fields':fields,'fixture_hash':digest(events),'timestamp_contract':{'mode':'EVENT_TIME','maximum_skew_seconds':0}}
        s.update(expected_count=len(events),timestamp_mode='EVENT_TIME',knowledge_context=APP);sources.append(s)
    from .semantics import reference
    tasks=[]
    for task in doc['tasks']:
        oracle=reference(observations,task);tasks.append({'scenario_id':'cross2_'+digest([doc['definition_hash'],task])[:24],'operation':task,'oracle':oracle,'oracle_hash':digest(oracle),'status':'GENERATED'})
    m={'schema_version':'legionlab.environment/2','generator_version':version,'environment_id':eid,'definition_id':doc['environment_id'],'definition_hash':doc['definition_hash'],'spec':{**asdict(d),'anchor':anchor},'use_class':d.use_class,'entities':entities,'entity_graph_hash':digest(entities),'activities':old['activities'],'observations':observations,'sources':sources,'tasks':tasks,'features':doc['features'],'timestamp_model':{'anchor':anchor,'clock':'UTC','preserve_relative_times':True},'fixture_hash':digest([s['fixture']['events'] for s in sources]),'provenance':{'source':'original simulated activities','model_inference':False,'customer_data':False}}
    m['environment_hash']=digest(m);return m
