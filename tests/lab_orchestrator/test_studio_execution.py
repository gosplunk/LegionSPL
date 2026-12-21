import json
from copy import deepcopy
from services.lab_orchestrator.studio_execution import project, redact
from services.lab_orchestrator.studio import retain_runs
from services.lab_orchestrator.controller import Controller


def run(state='starting', outcome='completed'):
    return {'state':state,'step':0,'recipe':{'steps_max':4,'microbatch':1},'observed_at':12,
            'launch_request':{'id':'request','state':outcome,'created_at':10,'receipts':[{'outcome':outcome,'finished_at':11,'result':{'managed_run':{'state':state}}}]}}


def worker(fresh=True):return {'stale':not fresh,'connectivity':'online' if fresh else 'offline'}


def test_dispatch_completion_is_not_rejection_or_training_completion():
    r=run();ex=project(r,worker());assert ex['phase']=='launching'
    assert 'Dispatch acknowledged' in ex['console'][1]['text']
    assert 'did not approve' not in json.dumps(ex)
    r.update(state='completed',step=4,cursor=16,elapsed_seconds=70.67)
    ex=project(r,worker());assert ex['phase']=='completed' and ex['microbatches_completed']==16


def test_definitive_preflight_rejection_beats_old_starting():
    r=run(outcome='blocked');r['launch_request']['receipts'][0]['result']['managed_run']={'state':'blocked','reason':'Competing GPU workload'}
    ex=project(r,worker());assert ex['phase']=='blocked' and ex['activity']=='Launch blocked: Competing GPU workload'


def test_ambiguous_transport_never_means_training_did_not_start():
    r=run(outcome='blocked');r['launch_request']['receipts'][0]['result']={'code':'SSH_UNREACHABLE'}
    assert project(r,worker())['phase']=='unknown'
    assert project(r,worker(False))['activity']=='Connection lost; execution status unknown'


def test_terminal_observation_survives_lost_connection():
    r=run('completed');r['step']=4
    assert project(r,worker(False))['phase']=='completed'
    assert not project(r,worker(False))['fresh']


def test_real_telemetry_scoped_to_execution_and_deduplicated():
    r=run('completed');r['updated_at']=20;r['telemetry']=[{'observed_at':t,'gpus':[{'used_bytes':100}]} for t in [5,11,11,15,25]]
    ex=project(r,worker());assert [x['at'] for x in ex['telemetry']]==[11,15]
    assert ex['telemetry'][0]['utilization_percent'] is None
    assert project(run(),worker())['telemetry']==[]


def test_console_tail_is_bounded_redacted_and_honest_about_timestamps():
    r=run('failed');r['log_tail']='Traceback\n  multiline\nAuthorization: Bearer SECRET\npassword=HIDDEN\nhttps://operator:PASS@host/log'
    ex=project(r,worker());s=json.dumps(ex)
    assert all(secret not in s for secret in ['SECRET','HIDDEN','PASS@'])
    tail=next(x for x in ex['console'] if x['source'].startswith('Trainer'))
    assert '\n  multiline\n' in tail['text'] and tail['timestamp_kind']=='observed; line timestamps unavailable'
    assert len(redact('x'*50000))==24000


def test_terminal_idle_samples_do_not_evict_execution(tmp_path):
    c=Controller(tmp_path/'ledger.sqlite3');rid='lab_'+'a'*32
    retain_runs(c,{'runs':[{'run_id':rid,'state':'running','step':1,'updated_at':1}]},1,[{'used_bytes':100}])
    final={'run_id':rid,'state':'completed','step':4,'updated_at':2}
    for n in range(2,90):retain_runs(c,{'runs':[final]},n,[{'used_bytes':n}])
    values=json.loads((c.state/'training-runs'/f'{rid}.json').read_text());assert len(values)==2 and values[0]['step']==1
    final['checkpoints']=[{'id':'checkpoint-000004','nas':{'verified':True}}]
    retain_runs(c,{'runs':[final]},90);assert len(json.loads((c.state/'training-runs'/f'{rid}.json').read_text()))==3


def test_dispatch_transport_failure_is_retained_for_reconciliation(tmp_path,monkeypatch):
    from services.lab_orchestrator import granite_managed as g
    c=Controller(tmp_path/'ledger.sqlite3');rid='lab_'+'b'*32;c.ledger.put('granite_training_plan',rid,{'configuration_sha256':'a'*64})
    def blocked(*args,**kwargs):raise g.transport.AccessBlocked('offline','SSH_UNREACHABLE')
    monkeypatch.setattr(g,'call',blocked)
    result=g.dispatch(c,{}, {'operation':'training_launch','arguments':{'run_id':rid,'configuration_sha256':'a'*64}})
    assert result['outcome']=='needs_reconciliation' and result['execution_started'] is None


def test_archived_only_checkpoint_does_not_offer_resume():
    from services.lab_orchestrator.studio_entry import models
    w={'id':'granite-amd','model':'Granite','runtime_ready':True,'stale':False,'connectivity':'online','capabilities':{'start':True,'resume':True}}
    r={'worker':'granite-amd','run_id':'r','state':'paused','recipe':{},'checkpoints':[{'id':'checkpoint-000001','local_retained':False}]}
    assert models({'workers':[w],'runs':[r]})[0]['action']=='run'


def test_prepared_plan_does_not_attribute_idle_worker_telemetry_to_execution():
    run={'state':'prepared','step':3,'recipe':{'steps_max':4},'telemetry':[{'observed_at':100,'gpus':[{'used_bytes':123}]}]}
    assert project(run,{'stale':False,'connectivity':'online'})['telemetry']==[]


def test_fresh_worker_does_not_establish_a_stale_training_process():
    import time
    r=run('running');r['process_observation']={'observed_at':time.time()-50,'owned_process_alive':True}
    assert project(r,worker())['phase']=='unknown'
    r['process_observation']={'observed_at':time.time(),'owned_process_alive':True}
    assert project(r,worker())['phase']=='running'
    r['process_observation']['owned_process_alive']=False
    assert project(r,worker())['phase']=='unknown'


def test_terminal_process_checks_do_not_evict_recorded_execution(tmp_path):
    c=Controller(tmp_path/'ledger.sqlite3');rid='lab_'+'e'*32
    retain_runs(c,{'runs':[{'run_id':rid,'state':'running','step':1,'updated_at':1,'metrics':[{'at':1,'step':1,'training_loss':2}]}]},1)
    for n in range(2,90):
        retain_runs(c,{'runs':[{'run_id':rid,'state':'completed','step':4,'updated_at':2,'process_observation':{'observed_at':n,'owned_process_alive':False,'pid':10,'scope':'owned supervisor'}}]},n)
    rows=json.loads((c.state/'training-runs'/f'{rid}.json').read_text());assert len(rows)==2 and rows[0]['metrics'][0]['training_loss']==2
