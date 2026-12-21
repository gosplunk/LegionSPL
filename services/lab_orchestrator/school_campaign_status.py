"""Small live report inside the existing school worker; no execution scheduling."""
import hashlib,json,os,time
from pathlib import Path
from spl_qlora_model_lab.store import canonical
from .school_campaign_policy import PROGRAM,POLICY_SHA256
NAS = '/srv/ai-storage/data/legionspl/curriculum/reports/legion-orchestrator-20261027/training-control-20261028/studio/school/'+PROGRAM
REMOTE = """import hashlib,json,os
from pathlib import Path
v=json.load(__import__('sys').stdin)
raw=v['raw'].encode()
assert len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==v['sha256']
p=Path('"""+NAS+"""');p.mkdir(parents=True,exist_ok=True)
target=p/'LIVE_STATUS.json';temp=p/('LIVE_STATUS.partial-'+str(os.getpid()))
with temp.open('wb')as f:f.write(raw);f.flush();os.fsync(f.fileno())
assert hashlib.sha256(temp.read_bytes()).hexdigest()==v['sha256']
os.replace(temp,target)
assert hashlib.sha256(target.read_bytes()).hexdigest()==v['sha256']
status=json.loads(raw)
files={'LIVE_STATUS.json':v['sha256']}
for name,data in [('CAMPAIGN_HANDOFF.md',v['handoff'].encode()),('BEST_CANDIDATE.json',json.dumps({'lineage':status['best_lineage'],'publication':status['best_checkpoint_publication'],'scores':status['score_components']['best'],'production_promoted':False},sort_keys=True).encode()),('LATEST_RESUME.json',json.dumps({'run_id':status['latest_checkpoint_run_id'],'checkpoint':status['last_checkpoint'],'publication':status['latest_checkpoint_publication'],'resume_command':status['resume_command']},sort_keys=True).encode())]:
 assert len(data)<=65536
 tmp=p/(name+'.partial-'+str(os.getpid()));tmp.write_bytes(data)
 expected=hashlib.sha256(data).hexdigest();assert hashlib.sha256(tmp.read_bytes()).hexdigest()==expected
 os.replace(tmp,p/name);assert hashlib.sha256((p/name).read_bytes()).hexdigest()==expected;files[name]=expected
print(json.dumps({'verified':True,'sha256':v['sha256'],'path':str(target),'files':files}))
"""
def atomic(path,value):
    temp=path.with_name(path.name+'.partial-'+str(os.getpid()))
    with temp.open('w')as f:f.write(canonical(value));f.flush();os.fsync(f.fileno())
    os.replace(temp,path)
def update(c):
    from . import school,transport
    from .school_assessment import report_card
    try:s=school.get(c,PROGRAM)
    except KeyError:return
    if s.get('campaign_selection_policy_sha256')!=POLICY_SHA256:return
    root=c.state/'school-campaigns'/PROGRAM;root.mkdir(parents=True,exist_ok=True)
    path=root/'LIVE_STATUS.json';now=time.time()
    old=json.loads(path.read_text())if path.exists()else {}
    signature=hashlib.sha256(canonical({k:s.get(k)for k in ('phase','module_index','boundary','active','intent','blocker')}).encode()).hexdigest()
    if signature==old.get('state_signature') and now-old.get('last_heartbeat',0)<60:return
    ops=[school.operation(c,x['id'])for x in c.ledger.list('school_operation')if x['program_id']==PROGRAM]
    active=[x for x in ops if x['id']in s['active']]
    training=[x for x in ops if x['kind']=='train']
    checkpoints=[x for x in training if x.get('checkpoint')]
    latest=max(checkpoints,key=lambda x:x.get('last_progress_at')or x.get('updated_at')or 0,default=None)
    report=report_card(c,s)
    from .school_campaign_metrics import scores,unattended_evidence
    proof=unattended_evidence(c,s,ops)
    accepted=[h for h in s['history']if h.get('candidate_accepted')]
    components={'base':scores(c,s,s.get('baseline_id')),'latest':scores(c,s,s.get('assessment_id')),'best':scores(c,s,accepted[-1]['assessment_id']if accepted else s.get('baseline_id'))}
    value={'program_id':PROGRAM,'campaign':'MAPPING_PENDING','management_track_indicator':'UNKNOWN',
           'state_signature':signature,'last_heartbeat':now,'controller_owner':'agtsmith-lab-worker / existing school.tick',
           'worker':'jupiter','gpu':'NVIDIA RTX 3090 / GPU-1775e2b3-91c3-6d71-1a11-3ace6e9361c5',
           'phase':s['phase'],'objective':school.syllabus(c,s)['modules'][s['module_index']]['name'],
           'active':[{'run_id':x['id'],'kind':x['kind'],'state':x['state'],'pid':x.get('supervisor_pid'),
                      'process_alive':x.get('process_alive'),'last_successful_step':x.get('updates'),
                      'last_progress_at':x.get('last_progress_at'),'activity':x.get('activity')}for x in active],
           'last_checkpoint':latest.get('checkpoint')if latest else None,
           'best_lineage':s.get('best_lineage')or s['lineage'],
           'latest_lineage':s.get('candidate_lineage'),
           'actual_updates':sum(x.get('updates')or 0 for x in training),
           'actual_training_examples':sum(x.get('examples')or 0 for x in training),
           'cycles_assessed':len(s['history']),'scores':report,
           'policy_sha256':POLICY_SHA256,'next_action':s['next_action'],'blocker':s.get('blocker')or s.get('waiting'),
           'score_components':components,'unattended_ready':proof['ready'],'unattended_proof':proof,
           'unattended_evidence':'Requires a recorded native train/checkpoint/assessment/decision/automatic-next-segment sequence; inspect history and native artifacts.',
           'reboot_recovery':'Not established; existing Windows worker requires operator signed in.'}
    # Keep report bounded and leave full history in the authoritative ledger.
    value['scores'].pop('other_conditions_history',None)
    from .school_campaign_delivery import enrich,handoff
    value=enrich(c,s,ops,value)
    raw=canonical(value)
    if len(raw.encode())>60000:
        value['scores']={'benchmark_version':report['benchmark_version'],'baseline_coverage':report['baseline_coverage'],
                         'subject_baselines':report['subject_baselines'],'subjects':report['subjects'],'history':report['history'][-4:],'scope':report['scope']}
        raw=canonical(value)
    atomic(path,value)
    human=handoff(value)
    (root/'CAMPAIGN_HANDOFF.md').write_text(human)
    progress=root/'live-publication.json'
    prior=json.loads(progress.read_text())if progress.exists()else {}
    failures=prior.get('failures',0)if prior.get('phase')==s['phase']else 0
    if failures>=3 or now<prior.get('retry_after',0):return
    try:
        result=transport.python('curriculum',REMOTE,payload={'raw':raw,'sha256':hashlib.sha256(raw.encode()).hexdigest(),'handoff':human},timeout=20)
        if result.get('verified')is not True:raise ValueError('Live report publication not verified')
        atomic(progress,{**result,'at':now,'phase':s['phase'],'failures':0})
    except (OSError,ValueError,transport.AccessBlocked)as exc:
        atomic(progress,{'verified':False,'at':now,'phase':s['phase'],'failures':failures+1,
                         'retry_after':now+min(60,15*2**failures),'backup_pending':True,'error':str(exc)[:200]})
