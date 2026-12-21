"""Frozen benchmark plans and explicit bounded launch through the existing native adapter."""
import fcntl,hashlib,json,time
from pathlib import Path
from spl_qlora_model_lab.store import digest
ROOT=Path(__file__).resolve().parents[2]
ANSWER_CONSENT='Execute at most eight unchanged, complete saved responses against pinned inline development fixtures. No model loads, answer regeneration, training, ingestion or protected questions. Unexecutable responses are retained without native grades.'
CONSENT='Run up to two admitted read-only native searches on the pinned development fixture. No model loads, generated answers, training or ingestion. This does not expand either learning campaign.'


def ensure(c):
    source=json.loads((Path(__file__).with_name('benchmark_contract.v1.json')).read_text());key='benchmark_'+digest(source)
    c.ledger.put('studio_benchmark_manifest',key,{'id':key,**source})
    existing=c.ledger.list('studio_benchmark_plan')
    if len([x for x in existing if x['benchmark_id']==key and x['schema']=='LEGION_SAVED_ANSWER_BENCHMARK_PLAN_V1'])==len(c.ledger.list('training_campaign')) and len([x for x in c.ledger.list('studio_benchmark_manifest') if x.get('benchmark')==key])==len(c.ledger.list('training_campaign')):return next(x['id'] for x in existing if x['benchmark_id']==key)
    from . import campaigns
    for initial in c.ledger.list('training_campaign'):
        s=campaigns.get(c,initial['id']);cid=s.get('baseline_comparison_id') or next((h['comparison_id'] for h in s['history']),None)
        if not cid:continue
        cmp=campaigns.comparison(c,{**s,'comparison_id':cid});cfg=cmp['advanced']['config']
        manifest={'schema':'LEGION_MODEL_BENCHMARK_V1','benchmark':key,'campaign_id':s['id'],'worker':s['worker'],
                  'baseline_comparison':cid,'baseline_reuse':'Saved original-parent responses only; no regeneration',
                  'questions':[{k:q[k] for k in ('id','subject','split','model_sha256')} for q in cfg['questions']],
                  'source_configuration_sha256':cmp['configuration_sha256'],'parent_sha256':cfg['parent_sha256'],
                  'checkpoint_manifest_sha256':cfg['source_checkpoint_manifest_sha256'],'release':cfg['release'],'release_sha256':cfg['release_sha256'],
                  'generation':{k:cfg.get(k) for k in ['max_new_tokens','max_context_tokens','response_seconds','do_sample','num_beams','system_suffix','source_sha256','package_sha256']},
                  'scoring':'Full planned denominator plus complete response rate and comparable pairs; advisory reviews separate from native results.',
                  'purpose':'Diagnostic development; exposed to correction. Never an untouched protected exam.'}
        assert all(q['split']=='development' for q in manifest['questions'])
        mid='benchmark_'+digest(manifest);c.ledger.put('studio_benchmark_manifest',mid,{'id':mid,**manifest})
    plan={'schema':'LEGION_NATIVE_BENCHMARK_PLAN_V1','benchmark_id':key,'version':source['version'],
          'native':source['native_calibration']['plan'],'purpose':'Verify canonical SPL and a negative control on known scoped lab data before extending answer validation.',
          'limits':source['operating_allowance'],'consent':CONSENT,'deadline_seconds':150,
          'does_not_establish':'Does not score the saved model answers or establish model improvement.',
          'execution':'Existing native_development controller operation and original .135 owned ledger; actual scoped searches on .122.'}
    pid='benchmark_'+digest(plan);c.ledger.put('studio_benchmark_plan',pid,{'id':pid,**plan})
    from .studio_native_answers import prepare,ASSETS
    for source in json.loads((ASSETS/'development-benchmarks.json').read_text()):
        bundle=prepare(source);plan={'schema':'LEGION_SAVED_ANSWER_BENCHMARK_PLAN_V1','benchmark_id':key,'version':source['comparison_id']+'-native-v1','bundle':bundle,'bundle_sha256':digest(bundle),'consent':ANSWER_CONSENT,'deadline_seconds':150,'purpose':'Check saved model answers against known curriculum fixtures using native SPL. No answer repair or regeneration.','does_not_establish':'Inline operator semantics only; not current indexed availability or general model quality.'}
        aid='benchmark_'+digest(plan);c.ledger.put('studio_benchmark_plan',aid,{'id':aid,**plan})
    return pid


def project(c):
    manifests=c.ledger.list('studio_benchmark_manifest');plans=c.ledger.list('studio_benchmark_plan');rows=[]
    for p in plans:
        try:
            grant=c.ledger.get('studio_benchmark_authorization',p['id'])
            try:job=c.inspect(grant['job_id']);status=job['state']
            except KeyError:job=None;status='accepted'
        except KeyError:grant=job=None;status='prepared'
        visible=p if not p.get('bundle',{}).get('protected_exam') else {**p,'bundle':{k:v for k,v in p['bundle'].items() if k!='records'}}
        rows.append({**visible,'plan_sha256':digest(p),'state':status,'job':job,'authorization':grant,'can_start':status=='prepared' and (p.get('bundle',{}).get('searches_max',2)>0),'next_action':'Start the bounded native fixture check' if status=='prepared' else 'Follow the same job; no automatic retry.'})
    from .protected_exam import project as protected
    return {'protected_candidates':protected(c),'manifests':manifests,'plans':rows,'scope':'Versioned diagnostic and protected purposes remain distinct. No native model-answer scores exist yet.'}


def start(c,body,actor):
    if not isinstance(body,dict) or set(body)!={'plan_id','plan_sha256','consent'} or body['consent'] not in {CONSENT,ANSWER_CONSENT,__import__(__package__+'.protected_exam',fromlist=['CONSENT']).CONSENT}:raise ValueError('Confirm the exact bounded native benchmark plan.')
    with (c.state/'benchmark-start.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        p=c.ledger.get('studio_benchmark_plan',body['plan_id'])
        if body['consent']!=p['consent']:raise ValueError('Confirm the data scope of the selected benchmark.')
        if p.get('bundle',{}).get('searches_max',2)==0:raise ValueError('No complete saved answer satisfies the native execution contract; no searches will be launched.')
        if digest(p)!=body['plan_sha256']:raise ValueError('The benchmark plan changed. Review it before launching.')
        try:grant=c.ledger.get('studio_benchmark_authorization',p['id'])
        except KeyError:
            if c.registry()['limits']['search_jobs']-c.consumed().get('search_jobs',0)<p.get('bundle',{}).get('searches_max',2):raise ValueError('The existing native search allowance has fewer than two searches remaining.')
            request='studio-native-'+p['id'];jid='lab_'+hashlib.sha256((actor+'\0'+request).encode()).hexdigest()[:32]
            grant={'id':p['id'],'plan_sha256':body['plan_sha256'],'actor':actor,'request_id':request,'job_id':jid,'consent':p['consent'],'at':time.time(),'native_searches_max':p.get('bundle',{}).get('searches_max',2),'model_loads':0}
            c.ledger.put('studio_benchmark_authorization',p['id'],grant)
        # Reconcile the same durable request after a lost response; never allocate another job.
        job=c.queue('studio_answer_benchmark' if p.get('bundle') else 'native_development',{'benchmark_id':p['id']} if p.get('bundle') else {'scenario_id':p['native']['scenario_id']},grant['actor'],grant['request_id'])
        return {'accepted':True,'plan_id':p['id'],'job_id':job['id'],'state':job['state']}


def verify_native_plan(c,task,actual):
    grants=[x for x in c.ledger.list('studio_benchmark_authorization') if x['job_id']==task['run_id']]
    if not grants:return
    assert len(grants)==1
    p=c.ledger.get('studio_benchmark_plan',grants[0]['id'])
    assert digest(p)==grants[0]['plan_sha256']
    for k in ['environment_id','scenario_id','fixture_hash','environment_hash','oracle_hash','original_receipt_sha256','source_prefix']:
        if actual.get(k)!=p['native'].get(k):raise ValueError('Pinned benchmark fixture or oracle changed; no search dispatched')
