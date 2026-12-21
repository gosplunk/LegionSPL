"""Read-only coverage; source fidelity, semantic and CIM categories stay distinct."""
import json,collections
from pathlib import Path
from ..sources.reporting import coverage as sources_coverage

def read_receipts(path):return [json.loads(p.read_text()) for p in path.glob('*.json')]
def coverage(root:Path,state:Path):
    sources=sources_coverage(root,state);attempts=read_receipts(state/'environments/receipts');latest={}
    for r in sorted(attempts,key=lambda r:r.get('finished_at',0)):latest[r['environment_id']]=r
    passed=[r for r in latest.values() if r['status']=='ADMITTED'];by_spec={}
    for r in sorted(passed,key=lambda r:r.get('finished_at',0)):
        env=json.loads((state/'environments/manifests'/(r['environment_id']+'.json')).read_text());spec=env['spec'];key=('factory',)+tuple((k,str(spec[k]))for k in sorted(spec) if k!='anchor') if 'definition_id' in env else tuple(spec[k] for k in ['seed','mode','layout','use_class','activity_count']);by_spec[key]=r
    admitted=list(by_spec.values());scenarios=[s for r in admitted for s in r['scenarios'] if s['status']=='ADMITTED']
    single=read_receipts(state/'semantics/receipts');single_latest={}
    for r in sorted(single,key=lambda r:r.get('verified_at',0)):single_latest[r['scenario_id']]=r
    single_ready=[r for r in single_latest.values() if r['status']=='ADMITTED']
    snapshots=read_receipts(state/'fidelity/timestamp-receipts')
    from ..sources.registry import load
    profiles=load(root/'registry/real.v1.json');distinct_real={p['canonical_sourcetype'] for p in profiles if p['statuses']['native']=='READY'}|{r['sourcetype'] for r in snapshots if r['status']=='READY'}
    return {'schema_version':'legionlab.composition-coverage/1','catalog':{'real_sourcetypes':sources['real_sourcetypes_cataloged'],'families':sources['documented_source_families']},'native_source':{'distinct_real_verified_any_supported_time_contract':len(distinct_real),'real_event_time_verified':sources['real_sourcetypes_natively_verified'],'fictional_verified':sources['fictional_profiles_native_ready'],'collection_time_contracts_verified':len({r['sourcetype'] for r in snapshots if r['status']=='READY'}),'note':'Snapshot contracts do not overwrite historical event-time rejections'},'environment_composition':{'admitted_environments':len(admitted),'historical_admitted_realizations':len(passed),'admitted_scenarios':len(scenarios),'cross_source_operations':dict(collections.Counter(s['operation']['name'] for s in scenarios)),'mutation_statuses':dict(collections.Counter(m['status'] for s in scenarios for m in s['mutations'])),'attempts':len(attempts),'historical_rejected_or_error':sum(r['status']!='ADMITTED' for r in attempts)},'single_source_semantics':{'admitted':len(single_ready),'operation_coverage':dict(collections.Counter(r['operation'] for r in single_ready)),'mutation_statuses':dict(collections.Counter(m['status'] for r in single_ready for m in r['mutations'])),'original_precision_rejection':'PRESERVED'},'extraction':{'environment_source_attributions':dict(collections.Counter(s['attribution'] for r in admitted for s in r['source_checks'])),'note':'Automatic JSON/KV extraction is distinguished from TA-derived fields'},'CIM':{'full_model_certification':False,'broad_acceleration_enabled':False,'scope':'Previously verified declared normalization fields/tags preserved; new environment TA is not represented as CIM certified'},'model_evaluation':False,'deferred':'LEGIONSPL_MODEL_LAB_SIDECAR'}
