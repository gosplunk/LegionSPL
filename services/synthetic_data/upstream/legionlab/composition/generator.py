"""Compile a coherent activity model into source-specific immutable fixtures."""
import collections
from .models import VERSION,ROLES,TASKS,EnvironmentSpec
from .entities import graph,simulate
from .sources import source_spec,render,APP
from .oracle import reference
from ..canonical import digest

def generate(spec:EnvironmentSpec,version=None):
    from ..models import GateError
    version=version or VERSION
    if version not in ['environment-composition/1.2','environment-composition/1.3','environment-composition/1.4','environment-composition/1.5','environment-composition/1.6','environment-composition/1.7']:raise GateError('Unsupported environment version')
    eid='env1_'+digest({'version':version,**spec.to_dict()})[:24]
    spec.validate();entities=graph(spec,spec.activity_count if version in ['environment-composition/1.6','environment-composition/1.7'] else 12);activities,observations=simulate(spec,entities);sources=[]
    if version in ['environment-composition/1.2','environment-composition/1.3']:
        for o in observations:
            ordinal=int(o['activity'].split('-')[1])
            if o['role']=='cloud' and ordinal%16==11:o['time']=spec.anchor+ordinal*90+12
    if version=='environment-composition/1.7':
        for o in observations:
            ordinal=int(o['activity'].split('-')[1])
            if ordinal%16==6 and o['role'] in ['access','network']:o['time']=spec.anchor+ordinal*90+(0 if o['role']=='access' else 8)
    for role in ROLES:
        source=source_spec(role,spec.mode,spec.layout);events=[]
        for o in observations:
            if o['role']!=role:continue
            raw,expected=render(source,o)
            if version in ['environment-composition/1.3','environment-composition/1.4'] and role=='auth' and source['sourcetype']=='linux_secure' and expected.get('action')=='blocked':expected['action']='failure'
            events.append({'raw':raw,'time':o['time'],'fields':expected,'observation_id':o['event_id']})
        fields={k:'integer' if type(v)is int else 'string' for k,v in events[0]['fields'].items()}
        fixture={'schema_version':'legionlab.raw-fixture/1','generator_version':version,'scenario_id':eid+'_'+role,'sourcetype':source['sourcetype'],'index':'legionbench_dev','host':'legionlab-'+role+'-sensor','events':events,'fields':fields,'fixture_hash':digest(events),'timestamp_contract':{'mode':'EVENT_TIME','maximum_skew_seconds':0}}
        source.update(fixture=fixture,expected_count=len(events),timestamp_mode='EVENT_TIME',knowledge_context=APP)
        sources.append(source)
    operations=list(TASKS);offset=(spec.seed%2)*3;selected=operations[offset:offset+3]
    tasks=[]
    for name in selected:
        contract=TASKS[name].to_dict();expected=reference(observations,name)
        tasks.append({'scenario_id':'cross1_'+digest({'environment':eid,'operation':contract})[:24],'operation':contract,'oracle':expected,'oracle_hash':digest(expected),'status':'GENERATED'})
    m={'schema_version':'legionlab.environment/1','generator_version':version,'environment_id':eid,'spec':spec.to_dict(),'use_class':spec.use_class,'entities':entities,'entity_graph_hash':digest(entities),'activities':activities,'observations':observations,'sources':sources,'tasks':tasks,'timestamp_model':{'anchor':spec.anchor,'clock':'UTC','preserve_relative_times':True,'delivery_order':'seeded out of event-time order'},'anomalies':['shared NAT address','reused display names','hostname aliases','failed authentication','no authentication','preceding access','60-second boundary','duplicate same-source observations','missing session identifier','reused transaction IDs','reused PIDs on different hosts','conflicting raw user field'],'fixture_hash':digest([s['fixture']['events'] for s in sources]),'provenance':{'source':'original simulation','customer_data':False,'model_inference':False}}
    m['environment_hash']=digest(m);return m
