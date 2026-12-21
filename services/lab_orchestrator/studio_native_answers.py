"""Finite native grading of saved development answers; no generation or training."""
import base64,hashlib,json,time
from pathlib import Path
from spl_qlora_model_lab.store import canonical,digest
from . import transport,granite_managed
from private_workers.curriculum_native_v1.harness import source_for,dispatch_query,raw_inline
from private_workers.curriculum_native_v1.safety import safe
from private_workers.curriculum_native_v1.build import digest as curriculum_digest
ROOT=Path(__file__).resolve().parents[2]
ASSETS=ROOT/'private_workers/curriculum_native_v1'


def prepare(source):
    rows={x['id']:x for x in source['rows']};records=[]
    for q in source['questions']:
        assert q['record']['split']=='development' and q['record']['source_use_class']=='DEVELOPMENT'
        assert curriculum_digest(q['model'])==q['record']['model_sha256']
        prefix=source_for(q['record'],q['model'],q['key'],q['fixture'])
        extra=[raw_inline(b['events']) for b in q['key']['execution'].get('branches',[])]
        for side in ['before','after']:
            answer=rows[q['id']][side];text=answer.get('answer','');assert hashlib.sha256(text.encode()).hexdigest()==answer['answer_sha256'],'Saved answer digest changed';item={'question_id':q['id'],'side':side,'answer_sha256':answer['answer_sha256'],'completion':answer['state'],'raw_answer':text,'expected':q['key']['expected'],'contract':q['key']['contract'],'ordered':q['key']['ordered'],'prefix':prefix,'extra_prefixes':extra,'status':'not_executable','reason':''}
            if answer['state']!='completed':item.update(status='incomplete',reason='Saved output is incomplete; no native query will be run.')
            else:
                try:
                    # Do not repair prose, JSON wrappers, field names or selector errors.
                    query=dispatch_query(q['record'],q['model'],q['key'],q['fixture'],target=text)
                    safe(query,prefix,extra);item.update(status='ready',query=query,query_sha256=hashlib.sha256(query.encode()).hexdigest(),reason='Exact saved operator suffix on the pinned inline raw-event fixture.')
                except ValueError as exc:item['reason']=str(exc)+'; unchanged answer retained, no search authorized for this response.'
            records.append(item)
    return {'schema':'LEGION_SAVED_ANSWER_NATIVE_V1','comparison_id':source['comparison_id'],'configuration_sha256':source['configuration_sha256'],'worker':source['worker'],'campaign_id':source['campaign_id'],'records':records,'searches_max':sum(x['status']=='ready' for x in records),'questions':4,'response_slots':8,'source_hashes':{q['id']:q['file_hashes'] for q in source['questions']},'scope':'Native inline operator semantics on pinned known lab events. Exact declared source substitution only; not current indexed availability or broad SPL quality.','native_admission':'Retained curriculum source/fixture/comparator qualification reused; no canonical-target requalification.','protected_exam':False,'model_loads':0,'training_updates':0,'new_responses':0}


REMOTE=r'''
import sys,json,hashlib,time,re
from pathlib import Path
p=json.load(sys.stdin);rid=p['job_id'];assert re.fullmatch(r'lab_[a-f0-9]{32}',rid)
root=Path('/root/synthetic_splunk_lab_v1')
for n,pin in p['pins'].items():assert hashlib.sha256((root/n).read_bytes()).hexdigest()==pin,'Qualified lab source changed'
sys.path.insert(0,str(root))
from legionlab.native import NativeClient
from legionlab.qualification import equal
from legionlab.safety import load_config,live_gate
from legionlab.observer import observe
from legionlab.ledger import Ledger
from legionlab.sources.redaction import redact
owned=root/'state/controller-legion'/rid;owned.mkdir(parents=True,exist_ok=True);out=owned/'native-answers.json'
if out.exists():print(out.read_text());sys.exit(0)
if (owned/'native-answers-started').exists():print(json.dumps({'state':'unknown','reason':'Prior native attempt retained; no replay.'}));sys.exit(0)
records=p['bundle']['records'];limit=p['bundle']['searches_max'];assert 0<=limit<=8 and len(records)==8
for r in records:
 if r['status']=='ready':safe(r['query'],r['prefix'],r['extra_prefixes']);assert hashlib.sha256(r['query'].encode()).hexdigest()==r['query_sha256']
config=load_config(root/'config/lab.v1.json');live_gate(config,observe(config,fresh=True))
ledger=Ledger(root/'state');run='studio-native-'+rid[4:];ledger.create_run(run,config['retention']['run_ttl_seconds'],config['limits']['active_runs'])
class Captured(NativeClient):
 def call(self,path,method='GET',data=None):
  if (owned/'cancel-requested').exists() and not path.endswith('/control'):raise ValueError('Owned benchmark cancellation requested')
  if method=='POST' and path.endswith('/search/jobs'):
   assert self.queries<=limit and data['search'] in [r.get('query') for r in records if r['status']=='ready'],'Search outside frozen benchmark'
  result=super().call(path,method,data)
  if method=='POST' and path.endswith('/search/jobs'):self.sid=result.get('sid')
  return result
client=Captured(config['topology']['search_url'],ledger=ledger,run=run,timeout=10,**config['native']);at=time.time();result={'state':'running','comparison_id':p['bundle']['comparison_id'],'started_at':at,'records':[],'searches_max':limit,'searches':0,'scope':p['bundle']['scope']}
try:
 info=client.call('/services/server/info')['entry'][0]['content'];assert info['version']=='10.0.1','Pinned SPL version changed'
 result['backend']={k:info.get(k) for k in ['serverName','guid','version','build']}
 (owned/'native-answers-started').write_text(json.dumps({'at':at,'bundle_sha256':p['bundle_sha256']}))
 for r in records:
  row={k:r[k] for k in ['question_id','side','answer_sha256','completion','status','reason']}
  if r['status']=='ready':
   try:
    before=client.queries;observed=client.execute(r['query']);assert client.queries<=limit
    row.update(status='correct' if equal(r['expected'],observed,r['contract'],r['ordered']) else 'incorrect',observed_rows=observed,sid=client.sid,query_sha256=r['query_sha256'],at=time.time())
   except Exception as exc:row.update(status='execution_failed',reason=redact(str(exc))[:500]);result['state']='failed'
  result['records'].append(row);result['searches']=client.queries
  if result['state']=='failed':break
 result['state']='completed' if result['state']=='running' else result['state'];result['finished_at']=time.time()
 ledger.receipt(run,'studio_saved_answer_native',result);ledger.complete(run) if result['state']=='completed' else ledger.stop(run)
except Exception as exc:result.update(state='failed',reason=redact(str(exc))[:500],finished_at=time.time());ledger.receipt(run,'studio_saved_answer_native',result);ledger.stop(run)
finally:ledger.db.close()
result['searches']=client.queries
attempted={(r['question_id'],r['side']) for r in result['records']}
for r in records:
 if (r['question_id'],r['side']) not in attempted:result['records'].append({k:r[k] for k in ['question_id','side','answer_sha256','completion']}|{'status':'not_attempted','reason':'Stopped after earlier native execution failure; no independent model failure inferred.'})
out.write_text(json.dumps(result,sort_keys=True));print(json.dumps(result))
'''


def execute(c,task,spec):
    plan=c.ledger.get('studio_benchmark_plan',spec['arguments']['benchmark_id']);grant=c.ledger.get('studio_benchmark_authorization',plan['id'])
    assert grant['job_id']==task['run_id'] and grant['plan_sha256']==digest(plan)
    bundle=plan['bundle'];assert digest(bundle)==plan['bundle_sha256'];limit=bundle['searches_max']
    if limit==0:return {'outcome':'blocked','code':'NO_COMPLETE_EXECUTABLE_ANSWERS','result':'Saved answers cannot be executed unchanged under the admitted fixture contract.'}
    c.reserve(task,search_jobs=limit)
    code=(ASSETS/'safety.py').read_text()+'\n'+REMOTE
    payload={'job_id':task['run_id'],'pins':json.loads((ROOT/'config/lab-original-synthetic-source.v1.json').read_text())['files'],'bundle':bundle,'bundle_sha256':plan['bundle_sha256']}
    result=transport.python('rpi3',code,payload=payload,timeout=150)
    value={'id':task['run_id'],'plan_id':plan['id'],'comparison_id':bundle['comparison_id'],'bundle_sha256':plan['bundle_sha256'],'result':result}
    c.ledger.put('studio_native_answer_result',task['run_id'],value)
    publish(c,value)
    return {'outcome':'completed' if result['state']=='completed' else 'needs_reconciliation' if result['state']=='unknown' else 'failed','native_answers':result,'publication':'Existing verified NAS publisher; retry publication independently, never searches.'}


def publish(c,value):
    rid=value['id'];root=c.state/'native-benchmarks'/rid;root.mkdir(parents=True,exist_ok=True)
    evidence=canonical(value).encode();manifest=canonical({'artifact_kind':'saved_answer_native_benchmark','files':{'evidence.json':hashlib.sha256(evidence).hexdigest()}}).encode();files={'evidence.json':evidence,'manifest.json':manifest}
    try:pub=c.ledger.get('studio_native_publication',rid)
    except KeyError:pub=None
    def adapter(action,**args):
        if action=='file':
            raw=files[args['name']];off=args['offset'];return {'data':base64.b64encode(raw[off:off+24000]).decode(),'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        if action=='ack':
            c.ledger.put('studio_native_publication',rid,{'id':rid,'manifest_sha256':args['manifest_sha256'],'path':granite_managed.NAS+'/'+rid+'/run','verified_at':time.time()});return {'verified':True}
        raise ValueError('Unsupported artifact action')
    return granite_managed.publish(c,{'runs':[{'run_id':rid,'checkpoints':[{'id':'run','nas':pub,'manifest_sha256':hashlib.sha256(manifest).hexdigest()}]}]},call_adapter=adapter)
