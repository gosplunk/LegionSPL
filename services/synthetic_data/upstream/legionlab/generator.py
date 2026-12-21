"""Seeded fixtures with engineered discriminatory structure."""
import datetime as dt
import random
import copy
from . import LEGACY_GENERATOR_VERSION as __version__
from .canonical import digest, canonical
from .families import environment, put, FAMILIES
from .models import Scenario, Pool, LabError
from .operations import operation, OPERATIONS
from .oracle import reference
from .compiler import pipeline, mutations, extract


def generate(family: str, op_name: str, seed: int, anchor: int, pool: Pool=Pool.DEVELOPMENT,
             layout: str='flat', count: int=52, profile: dict|None=None, index: str='legionbench_campaign_a') -> Scenario:
    if type(seed) is not int or not 0<=seed<2**63:raise LabError('Seed must be an integer in [0,2**63)')
    if type(anchor) is not int or type(count) is not int or not 50<=count<=5000:raise LabError('Explicit integer anchor and 50..5000 events required')
    from .safety import namespace
    namespace(index)
    env=environment(family,layout,index=index,profile=profile);op=operation(op_name,anchor)
    # Namespaced seed identities and independent RNG streams across every pool.
    seed_id=f'{pool.value}:{seed}'
    identity={'version':__version__,'seed':seed_id,'anchor':anchor,'environment':env.to_dict(),'operation':op.__dict__,'count':count}
    sid='ll1_'+digest(identity)[:24]
    rng=random.Random(int(digest(identity),16))
    entities=[f'{env.vendor.lower()}-{chr(97+i)}' for i in range(env.population)]
    records=[]
    for i in range(count):
        entity=i%env.population
        # Shared-value ties; numeric-looking text; changing measurements for temporal operations.
        amount=[2,10,100,10][entity%4]
        if op_name in ('first_last','previous','cumulative'):amount+=i//env.population
        status='fail' if entity%4 in (0,3) or (entity%4==2 and i%3==0) else 'ok'
        t=anchor+i%40
        try:
            zone=dt.timezone(dt.timedelta(hours=int(env.timezone[:3]),minutes=int(env.timezone[0]+'1')*int(env.timezone[4:])))
        except (ValueError,IndexError):raise LabError('Timezone must be ±HH:MM')
        display=dt.datetime.fromtimestamp(t,zone)
        if env.time_format=='iso8601':display=display.isoformat()
        elif env.time_format=='epoch_string':display=str(t)
        elif env.time_format=='syslog':display=display.strftime('%b %d %H:%M:%S %z')
        else:raise LabError('Unsupported time_format')
        values={'entity':entities[entity],'amount':str(amount), 'status':status,
                'item':f'object-{i%7}', 'partition':'zone-a' if (i//env.population)%2==0 else 'zone-b',
                'seq':i,'time':t,'tags':['synthetic',f'tier-{entity%2}']+(['synthetic'] if i%9==0 else []),
                'enabled':bool(i%2), 'display_time':display}
        if i%4!=0:values['nullable']=None if i%4==1 else '' if i%4==2 else 'present'
        raw={'product':env.vendor,'schema_version':1,'context':copy.deepcopy(FAMILIES[family][3])}
        for key,value in values.items():put(raw,env.fields[key].path,value)
        records.append({'time':t,'event':raw})
    if env.duplicate_stride:
        for ordinal in range(env.duplicate_stride,len(records),env.duplicate_stride):
            records[ordinal]=copy.deepcopy(records[ordinal-1])
    # Exact duplicates preserve the same declared ordinal; their payloads are identical.
    rng.shuffle(records)
    expected=reference(records,env.to_dict(),op.__dict__)
    return Scenario(sid,__version__,seed_id,OPERATIONS[op_name][0],family,env.to_dict(),
        {k:v.__dict__ for k,v in env.fields.items()},OPERATIONS[op_name][1],op.__dict__,op.output,
        digest(records),digest(expected),mutations(op.__dict__,env.to_dict()),
        {'source':'synthetic-only','anchor_epoch':anchor,'construction':'adversarial-v1','event_count':count,
         'raw_bytes':sum(len(canonical(r['event'])) for r in records),'seed_number':seed},pool.value,records,expected,
        extract(env.to_dict())+' | '+pipeline(op.__dict__,env.to_dict()))


def regenerate(manifest: dict) -> dict:
    """Reproduce immutable fixtures including explicit realization provenance."""
    env=manifest['environment'];pr=manifest['provenance']
    profile={'paths':{k:v['path'] for k,v in env['fields'].items()},'vendor':env['vendor'],'sourcetype':env['sourcetype'],'population':env['population'],'timezone':env['timezone'],'time_format':env['time_format'],'duplicate_stride':env.get('duplicate_stride',0)}
    result=generate(manifest['data_family_id'],manifest['operation']['name'],pr['seed_number'],pr['anchor_epoch'],Pool(manifest['benchmark_use_class']),env['layout'],pr['event_count'],profile,env['index']).to_dict()
    for key in ('derived_from','time_policy'):
        if key in pr:result['provenance'][key]=pr[key]
    if result!=manifest:raise LabError('Regenerated scenario differs from immutable definition')
    return result


def recent_realization(template: dict,seed: int,anchor: int,index: str,event_count: int|None=None) -> dict:
    """Compile a new identity; never mutate an explicit historical requirement."""
    import re
    if template['operation']['parameters'].get('absolute_time_required') or re.search(r'\b(?:19|20)\d{2}[-/]\d{2}[-/]\d{2}\b',template['request']):
        raise LabError('Explicit historical-date scenario is inline-only under recent retention')
    env=template['environment']
    profile={'paths':{k:v['path'] for k,v in env['fields'].items()},'vendor':env['vendor'],'sourcetype':env['sourcetype'],'population':env['population'],'timezone':env['timezone'],'time_format':env['time_format'],'duplicate_stride':env.get('duplicate_stride',0)}
    result=generate(template['data_family_id'],template['operation']['name'],seed,anchor,Pool(template['benchmark_use_class']),env['layout'],event_count or template['provenance']['event_count'],profile,index).to_dict()
    result['provenance'].update(derived_from=template['scenario_id'],time_policy='recent realization; relative timing preserved; no explicit historical-date requirement')
    return result
