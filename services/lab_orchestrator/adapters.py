"""Bounded adapters; component authorities retain execution and qualification."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import time
import urllib.request
from . import transport
from .contracts import RELEASE
from spl_qlora_model_lab.store import digest

PIN = '60c64edb215ab8f1de5db5b011656800dc2a3826f6557ed6d210c119e8b6d47c'
CURRICULUM_BASE = '/srv/ai-storage/data/legionspl/curriculum'
CURRICULUM_VERIFY = r'''
from pathlib import Path
import hashlib,json,sys
p=json.load(sys.stdin);base=Path('/srv/ai-storage/data/legionspl/curriculum');root=base/'releases'/p['release']
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(root/'release.json')==p['pin'],'release identity differs'
m=json.loads((root/'release.json').read_text());expected=set(m['files'])|{'release.json','SHA256SUMS'}
assert not any(f.is_symlink() for f in root.rglob('*')),'release symlink'
assert {str(f.relative_to(root)) for f in root.rglob('*') if f.is_file()}==expected,'release membership differs'
for name,h in m['files'].items():
 f=root/name;assert f.resolve().is_relative_to(root.resolve()) and sha(f)==h,'release file checksum differs'
sums={line.split('  ',1)[1]:line.split('  ',1)[0] for line in (root/'SHA256SUMS').read_text().splitlines()}
assert set(sums)==set(m['files'])|{'release.json'} and all(sha(root/n)==h for n,h in sums.items()),'checksum inventory differs'
exports=[]
for path in sorted((base/'exports'/p['release']).glob('*/export.json')):
 e=json.loads(path.read_text());r=path.parent
 assert e['release_manifest_sha256']==p['pin'] and e['release_id']==p['release'],'export origin differs'
 assert e['protected_answers_in_training'] is False and set(e['selection']['splits'].values())=={'train'},'split violation'
 for name,h in e['files'].items():
  assert (r/name).resolve().is_relative_to(r.resolve()) and not (r/name).is_symlink() and sha(r/name)==h,'export checksum differs'
 rows=[json.loads(line) for line in (r/'train.jsonl').read_text().splitlines() if line]
 assert [x['id'] for x in rows]==e['selection']['selected_ids'],'export population differs'
 cap=e['sequence_profile']['max_complete_tokens']
 lengths={x['id']:x['total_tokens'] for x in e['token_lengths']}
 for x in rows:
  assert set(x)=={'id','messages','text','input_ids','completion_start'},'unexpected row fields'
  assert len(x['input_ids'])==lengths[x['id']]<=cap and 0<x['completion_start']<len(x['input_ids']),'truncation or completion boundary violation'
 exports.append({'id':r.name,'manifest_sha256':sha(path),'train_sha256':sha(r/'train.jsonl'),'records':len(rows),'max_tokens':max(map(lambda x:len(x['input_ids']),rows)),'sequence_cap':cap,'model_repository':e['model_config']['model_repository'],'model_revision':e['model_config']['revision'],'tokenizer_revision':e['model_config']['tokenizer_revision'],'chat_template_sha256':e['model_config']['chat_template_sha256'],'worker_qualified':False})
coverage=json.loads((root/'evidence/full-coverage-report.json').read_text()) if (root/'evidence/full-coverage-report.json').exists() else {}
validation=json.loads((root/'evidence/validation.json').read_text())
print(json.dumps({'state':'available','release':p['release'],'release_manifest_sha256':p['pin'],'release_members':len(m['files']),'exports':exports,'validation_counts':validation.get('counts'),'worker_compatibility':'UNVERIFIED','canonical_host':'192.0.2.49','training_started':False,'scope':'immutable byte/split/sequence and completion-boundary checks; no worker tokenizer or loader execution'}))
'''


def blocked(code, **details):
    return {'outcome':'blocked','code':code,**details}


def inventory(controller):
    def inspect(host):
        result={'id':host['id'],'observed_at':time.time()}
        if host['id'] in transport.TARGETS:
            try:
                identity=transport.python(host['id'],transport.IDENTITY,timeout=18)
                if identity['hostname'].lower()!=host['hostname'].lower():
                    return {**result,'state':'contract_mismatch','code':'SSH_HOSTNAME_DIFFERS','observed_identity':identity}
                return {**result,'state':'available','identity':identity,'authentication':'SSH public key; strict existing host trust'}
            except transport.AccessBlocked as e:
                return {**result,'state':e.state,'code':e.code}
        if host.get('ip'):
            port=11434 if host['id']=='jupiter' else 8089
            try:
                with socket.create_connection((host['ip'],port),3):pass
                return {**result,'state':'authentication_blocked' if host['account']=='API_ONLY' else 'contract_mismatch',
                        'code':'API_TCP_ONLY_NOT_APPLICATION_READINESS','port':port}
            except OSError:
                return {**result,'state':'offline','code':'API_UNREACHABLE','port':port}
        return {**result,'state':'contract_mismatch','code':'WORKER_IDENTITY_MAPPING_PENDING'}
    with ThreadPoolExecutor(max_workers=8) as pool:
        hosts=list(pool.map(inspect,controller.registry()['hosts']))
    from .judge import health as judge_health
    services={}
    try:services['spljudge']=judge_health()
    except Exception:services['spljudge']={'state':'contract_mismatch','code':'PINNED_SPLJUDGE_SERVICE_UNAVAILABLE'}
    try:
        from services.synthetic_data import admin as synthetic_admin,jobs as synthetic_jobs
        synthetic=synthetic_jobs.worker_status(synthetic_admin.STATE)
        services['synthetic-worker']={'state':'available' if synthetic['alive'] and not synthetic['state'].startswith('BLOCKED') else 'authentication_blocked' if synthetic['alive'] else 'offline',
                                      'code':synthetic['state'],'worker':synthetic}
    except Exception:services['synthetic-worker']={'state':'offline','code':'SYNTHETIC_WORKER_STATE_UNAVAILABLE'}
    services['model-lab-api']={'state':'authentication_blocked' if not os.environ.get('MODEL_LAB_TOKEN') else 'unknown',
                               'code':'MODEL_LAB_EXPERIMENT_API_NOT_CONFIGURED' if not os.environ.get('MODEL_LAB_TOKEN') else 'EXPERIMENT_API_PREFLIGHT_REQUIRED',
                               'operational_ledger':'existing Model Lab ledger is used directly by this worker'}
    try:
        from integrations.legion_companion.configuration import Configuration
        conf=Configuration(Path(__file__).resolve().parents[2]/'config/companion')
        check=conf.check(force=True)
        services['companion']={'state':'available' if check['state'] in {'linked_available','linked_limited'} else 'authentication_blocked',
                               'code':check['state'],'package_version':check.get('package_version'),'directions':check.get('directions',{})}
    except Exception:services['companion']={'state':'authentication_blocked','code':'COMPANION_CONFIGURATION_UNAVAILABLE'}
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open('http://127.0.0.1:8787/login',timeout=3) as response:
            ready=response.status==200
        services['legion-ui']={'state':'available' if ready else 'offline','code':'NORMAL_LOGIN_AVAILABLE' if ready else 'LOGIN_UNAVAILABLE'}
    except Exception:services['legion-ui']={'state':'offline','code':'LOGIN_UNAVAILABLE'}
    try:
        release=curriculum_verify()
        services['curriculum-release']={'state':'available','release':release['release'],
                                        'release_manifest_sha256':release['release_manifest_sha256'],
                                        'verified_exports':len(release['exports']),'worker_compatibility':'UNVERIFIED'}
    except Exception:services['curriculum-release']={'state':'contract_mismatch','code':'FROZEN_CURRICULUM_PIN_UNVERIFIED'}
    original_host=next(h for h in hosts if h['id']=='rpi3')
    services['native-development']={'state':original_host['state'] if original_host['state']!='available' else 'contract_mismatch',
                                     'code':original_host.get('code','QUALIFIED_CONSUMER_PREFLIGHT_REQUIRED')}
    allocations=[a for a in controller.ledger.list('lab_inference_allocation') if a['worker']=='jupiter' and a['expires_at']>time.time()]
    services['jupiter-inference']={'state':'unknown' if allocations else 'authentication_blocked',
                                   'code':'EXACT_MODEL_PREFLIGHT_REQUIRED' if allocations else 'GPU_ALLOCATION_NOT_GRANTED',
                                   'model_calls':0}
    original=[];native_scenarios=[]
    if any(h['id']=='rpi3' and h['state']=='available' for h in hosts):
        try:
            from .synthetic import remote
            catalog=remote(controller,{'run_id':'lab_'+'0'*32},'list')
            if catalog.get('status')=='BLOCKED':
                services['native-development']={'state':'contract_mismatch','code':catalog['code']}
            else:
                original=catalog.get('environments',[]);native_scenarios=catalog.get('native_scenarios',[])
                services['native-development']={'state':'available','code':'ORIGINAL_QUALIFIED_CONSUMER_CONNECTED',
                                               'environments':len(original),'scenarios':len(native_scenarios),
                                               'live_execution':'NOT_ASSERTED_BY_CATALOG'}
        except Exception:services['native-development']={'state':'contract_mismatch','code':'ORIGINAL_CONSUMER_CONTRACT_UNAVAILABLE'}
    amd=next((h for h in hosts if h['id']=='granite-amd'),None)
    if amd and amd['state']=='available':
        try:
            readiness=worker_readiness(controller,'granite-amd')
            services['granite-worker']={'state':'contract_mismatch','code':readiness['code'],
                                        'retained_qualification':readiness['retained_qualification']}
        except Exception:services['granite-worker']={'state':'contract_mismatch','code':'AMD_WORKER_CONTRACT_CHANGED'}
    elif amd:services['granite-worker']={'state':amd['state'],'code':amd.get('code')}
    result={'observed_at':time.time(),'hosts':hosts,'services':services,'original_environments':original,'native_scenarios':native_scenarios}
    controller.publish_snapshot(result)
    return {'outcome':'completed',**result,'scope':'SSH filesystem/resource identity; TCP-only API observations are not authenticated service qualification'}


def curriculum_verify():
    value=transport.python('curriculum',CURRICULUM_VERIFY,payload={'release':RELEASE,'pin':PIN},timeout=150)
    return {'outcome':'completed',**value}


def worker_readiness(controller, worker):
    host=next(h for h in controller.registry()['hosts'] if h['id']==worker)
    if not host.get('ip'):
        return blocked('WORKER_IDENTITY_MAPPING_PENDING',worker=worker,training_started=False)
    # Read metadata only. This endpoint is already configured; no model loading.
    if worker=='jupiter':
        data={}
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for route in ('version','ps'):
            with opener.open(host['api']+'/api/'+route,timeout=5) as response:
                raw=response.read(1024*1024+1)
                if len(raw)>1024*1024:raise ValueError('Worker metadata exceeds bound')
                data[route]=json.loads(raw)
        return blocked('JUPITER_INFERENCE_NOT_ALLOCATED',worker=worker,metadata=data,
                       worker_platform='native Windows; WSL retired and excluded',loader_contract='UNVERIFIED',training_started=False,
                       limitation='Ollama metadata does not identify the training worker, tokenizer, loader or GPU allocation')
    if worker=='granite-amd':
        from .amd_worker import PINS
        code='import json,hashlib;from pathlib import Path;p=Path("/home/operator/legionspl-amd-worker/evidence/WORKER_RESULT.json");assert hashlib.sha256(p.read_bytes()).hexdigest()=='+repr(PINS['evidence/WORKER_RESULT.json'])+';v=json.loads(p.read_text());print(json.dumps({k:v[k] for k in ["result","phase","eligible_for_training","gpu","arch","rocm","torch","bitsandbytes","base_revision"]}))'
        data=transport.python(worker,code,timeout=20)
        return blocked('AMD_WORKER_SOFTWARE_INCOMPATIBLE',worker=worker,retained_qualification=data,training_started=False,
                       scope='Retained qualification readback; no model qualification rerun')
    return blocked('WORKER_CONTRACT_UNVERIFIED',worker=worker)


def run(controller, task, spec):
    if spec['operation']=='codex_connection_check':
        from .codex_connection import execute
        return execute(controller,task,spec)
    if spec['operation'] == 'school_campaign_execute':
        from .school_campaign_execute import dispatch
        return dispatch(controller,task,spec)
    if spec['operation'] == 'school_campaign_preflight':
        from .school_campaign_preflight import dispatch
        return dispatch(controller,task,spec)
    if spec['operation'] == 'school_control':
        from .school_campaign_execute import owns_control, control
        if owns_control(controller,spec['arguments']['operation_id']):
            return control(controller,task,spec)
    if spec['operation'] in {'school_execute','school_control','school_resume'}:
        from . import school_native
        return {'school_execute':school_native.execute,'school_control':school_native.control,'school_resume':school_native.resume}[spec['operation']](controller,task,spec)
    if spec['operation']=='studio_answer_benchmark':
        from .studio_native_answers import execute
        return execute(controller,task,spec)
    if spec['operation']=='campaign_review_cancel':
        from .campaign_review import cancel
        return cancel(controller,task,spec)
    if spec['operation']=='campaign_review_run':
        from .campaign_review import dispatch
        return dispatch(controller,task,spec)
    if spec['operation']=='campaign_next_prepare':
        from .campaign_next import native_prepare
        return native_prepare(controller,task,spec)
    if spec['operation']=='campaign_comparison_prepare':
        from .campaign_candidates import prepare
        return prepare(controller,task,spec)
    if spec['operation'].startswith('ornith_trial_'):
        from . import ornith_trial
        return (ornith_trial.review if spec['operation']=='ornith_trial_review' else ornith_trial.dispatch)(controller,task,spec)
    if spec['operation'] in {'codex_review_prepare','codex_review_run'}:
        from . import codex_review
        return (codex_review.prepare if spec['operation']=='codex_review_prepare' else codex_review.dispatch)(controller,task,spec)
    if spec['operation'].startswith('ornith_comparison'):
        from . import ornith_comparison
        return ornith_comparison.prepare(controller,task,spec) if spec['operation']=='ornith_comparison_prepare' else ornith_comparison.collect(controller,task,spec)
    if spec['operation']=='comparison_start':
        from .campaign_next import guard_launch
        guard_launch(controller,spec['arguments']['run_id'],task['run_id'])
    if spec['operation'] in {'comparison_start','comparison_grade'}:
        from . import ornith_comparison
        if ornith_comparison.plan(controller,spec['arguments']['run_id']):
            return ornith_comparison.dispatch(controller,task,spec) if spec['operation']=='comparison_start' else ornith_comparison.grade(controller,task,spec)
    if spec['operation'] in {'comparison_prepare','comparison_start','comparison_grade','comparison_prepare_corrected','comparison_cancel'}:
        from . import granite_comparison
        fn={'comparison_prepare':granite_comparison.prepare,'comparison_start':granite_comparison.dispatch,'comparison_grade':granite_comparison.grade,'comparison_prepare_corrected':granite_comparison.prepare_corrected,'comparison_cancel':granite_comparison.cancel}[spec['operation']]
        return fn(controller,task,spec)
    if spec['operation']=='training_recovery_verify':
        from .studio_recovery_evidence import collect
        return collect(controller)
    if spec['operation']=='studio_evidence':
        from .studio_evidence import collect
        return collect()
    operation,args=spec['operation'],spec['arguments']
    if operation in {'jupiter_qualification_prepare','jupiter_qualification_authorize','jupiter_qualification_collect'}:
        from . import jupiter_qualification as jq
        try:
            return jq.prepare(controller,task,spec) if operation.endswith('_prepare') else jq.authorize(controller,task,spec) if operation.endswith('_authorize') else jq.dispatch(controller,task,spec)
        except jq.Refused as e:return {'outcome':'blocked','code':str(e),'training_started':False}
    if operation=='jupiter_training_prepare':
        from .jupiter_managed import prepare
        return prepare(controller,task,spec)
    if operation in {'training_prepare','training_prepare_recovery'}:
        from .granite_managed import prepare
        return prepare(controller,task,spec)
    if operation in {'training_launch','training_stop','training_pause','training_checkpoint','training_resume_exact'}:
        from .jupiter_managed import plan_for, dispatch as jupiter_dispatch
        plan=plan_for(controller,args['run_id'])
        if plan is not None:
            if plan.get('trial'):
                from .ornith_trial import dispatch
                return dispatch(controller,task,spec)
            if plan.get('qualification'):
                from .jupiter_qualification import dispatch
                return dispatch(controller,task,spec)
            return jupiter_dispatch(controller,task,spec)
        from .granite_managed import dispatch
        return dispatch(controller,task,spec)
    if operation in {'jupiter_discover','jupiter_telemetry','jupiter_logs'}:
        from .outbound_worker import dispatch
        return dispatch(controller,task,spec)
    if operation=='training_catalog':
        from .training import catalog
        return catalog(controller,args)
    if operation in {'training_observe','training_preflight'}:
        from . import training
        return training.observe(controller) if operation=='training_observe' else training.preflight(controller,args)
    if operation=='inventory':return inventory(controller)
    if operation=='curriculum_verify':return curriculum_verify()
    if operation=='worker_readiness':return worker_readiness(controller,args['worker'])
    if operation=='companion_regression':
        from .companion import regression
        return regression(controller,task,spec)
    if operation=='curriculum_compatibility':
        from .curriculum_worker import prepare
        return prepare(controller,args,job_id=task['run_id'])
    if operation=='curriculum_candidates':
        from .candidates import intake
        return intake(controller,task,args)
    if operation=='synthetic_canary':
        from .synthetic import dispatch
        return dispatch(controller,task,spec)
    if operation=='native_development':
        from .native import evaluate
        return evaluate(controller,task,spec)
    if operation=='model_probe':
        from .models import probe
        return probe(controller,task,spec)
    raise ValueError('Unsupported operation')
