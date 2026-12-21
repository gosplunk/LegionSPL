import json
from services.lab_orchestrator.studio import presentation, retain_runs, workspace
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator.granite_managed import recipe


def test_report_allowlist():
    r=presentation({'state':'completed','step':4,'log_tail':'secret 192.0.2.141 /home/operator', 'recipe':{'path':r'D:\\secret'},'metrics':[{'at':10,'step':1,'training_loss':.5,'secret':'token'},{'at':float('nan'),'step':2,'training_loss':1}], 'checkpoints':[{'id':'/secret'}]})
    assert r['metrics']==[{'at':10,'step':1,'training_loss':.5}]
    assert not any(x in json.dumps(r) for x in ['secret','192.168','/home','D:'])
    assert presentation({'state':'/secret'})['state']=='unknown'


def test_snapshot_persistence_and_retention(tmp_path):
    c=Controller(db=tmp_path/'ledger.sqlite3')
    for n in range(70):retain_runs(c,{'runs':[{'run_id':'lab_'+'a'*32,'step':n,'metrics':list(range(60)),'log_tail':'a'*13000}]},n)
    reopened=Controller(db=tmp_path/'ledger.sqlite3')
    rows=json.loads(next((reopened.state/'training-runs').glob('*.json')).read_text())
    assert len(rows)==64
    assert all(len(x['metrics'])==40 and len(x['log_tail'])==12000 for x in rows)
    assert rows[-1]['step']==69


def test_offline_preserves_plan_without_enabling_controls(tmp_path):
    c=Controller(db=tmp_path/'ledger.sqlite3')
    rid='lab_'+'a'*32
    c.ledger.put('granite_training_plan',rid,{'id':rid,'recipe':recipe(),'configuration_sha256':'a'*64})
    retain_runs(c,{'runs':[{'run_id':rid,'step':2,'state':'paused','metrics':[{'at':10,'step':2,'training_loss':.8}]}]},20)
    v=workspace(c)
    assert v['runs'][-1]['state']=='paused'
    assert v['runs'][-1]['connected'] is False
    assert v['workers'][0]['retained_qualification']['accepted']
    assert not any(v['workers'][1]['capabilities'].values())
    assert v['workers'][1]['managed_hook']['installed'] and 'installed' in v['workers'][1]['remedy']


def test_historical_recipe_does_not_inherit_managed_settings(tmp_path):
    v=workspace(Controller(db=tmp_path/'ledger.sqlite3'))
    r=v['runs'][0]
    assert r['historical'] and r['step']==1
    assert len(r['selected_ids'])==4
    assert 'learning_rate' not in r['recipe']
    assert 'limits' not in r['recipe']
    assert not r['metrics']
    assert r['presentation']['duration_seconds']>0


def test_fresh_failed_connection_never_enables_controls(tmp_path):
    import time
    c=Controller(db=tmp_path/'ledger.sqlite3')
    (c.state/'training-observation.json').write_text(json.dumps({'granite-amd':{'observed_at':time.time(),'connectivity':'offline','managed':{'qualified':True}}}))
    v=workspace(c)
    assert not v['workers'][0]['runtime_ready']


def test_imported_integrity_is_separate_from_trainer_readiness(tmp_path):
    from services.lab_orchestrator.worker import run_once
    c=Controller(db=tmp_path/'ledger.sqlite3')
    j=c.queue('studio_evidence',{},'fixture','studio-evidence-fixture')
    run_once(c,execute=lambda *a:{'outcome':'completed','counts':{'unique_examples':188,'admitted_train':126,'diagnostic_development':62,'release_assets':472},'jupiter':{'integrity':'verified','report_sha256':'a'*64,'observed_at':12}})
    v=workspace(c)
    assert v['evidence']['receipt_id']==j['id']
    assert v['evidence']['counts']['unique_examples']!=v['evidence']['counts']['release_assets']
    assert v['workers'][1]['integrity_evidence']['integrity']=='verified'
    assert not any(v['workers'][1]['capabilities'].values())
    assert not v['workers'][1]['runtime_ready']


def test_historical_presentation_uses_actual_microbatch_values(tmp_path):
    p=workspace(Controller(db=tmp_path/'ledger.sqlite3'))['runs'][0]['presentation']
    assert p['microbatches']==4 and p['step']==1 and len(p['microbatch_losses'])==4
    assert p['microbatch_losses'][0]==6.118390083312988
    assert not p['metrics'] and p['peak_allocated_bytes']==5180322816


def test_run_membership_uses_pinned_export_not_latest_browse(tmp_path):
    from services.lab_orchestrator.worker import run_once
    c=Controller(db=tmp_path/'ledger.sqlite3');rid='lab_'+'a'*32
    cfg=recipe();c.ledger.put('granite_training_plan',rid,{'id':rid,'recipe':cfg,'configuration_sha256':'a'*64})
    for index,sha in enumerate([cfg['export_sha256'],'b'*64]):
        c.queue('training_catalog',{'release':'curriculum-0.3.2-20261026','export':'granite42-3b-mixed-skills-short512'},'fixture','membership-'+str(index))
        run_once(c,execute=lambda *a,sha=sha,index=index:{'outcome':'completed','manifest_sha256':sha,'examples':[{'id':f'export{index}-lesson{n}'} for n in range(20)]})
    r=next(x for x in workspace(c)['runs'] if x['run_id']==rid)
    assert r['selected_ids']==[f'export0-lesson{n}' for n in range(16)]
    assert r['state']=='prepared' and r['step']==0


def test_failed_observation_automatically_recovers_without_manual_check(tmp_path, monkeypatch):
    from services.lab_orchestrator import worker, training
    c=Controller(db=tmp_path/'ledger.sqlite3')
    class Clock:
        tick=0
        def is_set(self):return self.tick>=10
        def wait(self,_):self.tick+=1
    clock=Clock();calls=[]
    monkeypatch.setattr(worker,'Controller',lambda:c)
    monkeypatch.setattr(worker.threading,'Event',lambda:clock)
    monkeypatch.setattr(worker.signal,'signal',lambda *a:None)
    monkeypatch.setattr(worker.time,'time',lambda:100+10*clock.tick)
    monkeypatch.setattr(worker,'heartbeat',lambda *a:None)
    monkeypatch.setattr(worker,'run_once',lambda *a,**kw:None)
    def observe(_):
        calls.append(clock.tick)
        return {'observations':{'granite-amd':{'connectivity':'offline' if len(calls)<=2 else 'online'}}}
    monkeypatch.setattr(training,'observe',observe)
    worker.collect_observations(c,clock)
    assert calls==[0,2,6,7,8,9]  # Backoff recovers to ten-second healthy cadence
    assert not c.ledger.list('lab_operation')


def test_telemetry_retained_after_failure_is_not_readiness(tmp_path, monkeypatch):
    from services.lab_orchestrator import training,granite_managed,transport
    c=Controller(db=tmp_path/'ledger.sqlite3');sample={'observed_at':100,'connectivity':'online','gpus':[{'used_bytes':321,'temperature_c':42}]}
    monkeypatch.setattr(training.transport,'python',lambda *a,**kw:dict(sample))
    monkeypatch.setattr(granite_managed,'observe',lambda:{'qualified':False,'runs':[]})
    training.observe(c)
    def failed(*a,**kw):raise transport.AccessBlocked('offline','SSH_UNREACHABLE')
    monkeypatch.setattr(training.transport,'python',failed)
    for _ in range(3):training.observe(c)
    w=training.status(c)['workers'][0]
    assert w['connectivity']=='offline' and w['gpus']==[]
    assert w['last_success']=={'observed_at':100,'gpus':sample['gpus']}
    assert not w['runtime_ready'] and not any(w['capabilities'].values())
    assert not c.ledger.list('lab_operation')


def test_old_online_sample_does_not_enable_controls(tmp_path):
    c=Controller(db=tmp_path/'ledger.sqlite3')
    (c.state/'training-observation.json').write_text(json.dumps({'granite-amd':{'observed_at':1,'connectivity':'online','gpus':[{'used_bytes':321}],'managed':{'qualified':True}}}))
    w=workspace(c)['workers'][0]
    assert w['stale'] and w['connectivity']=='online' and not w['runtime_ready']
    assert w['gpus'][0]['used_bytes']==321


def test_presentation_preserves_explicit_missing_loss_for_chart_breaks():
    rows=[{'at':10,'step':1,'training_loss':2.0},{'at':20,'step':2,'training_loss':None},{'at':30,'step':3,'training_loss':1.5}]
    assert presentation({'metrics':rows})['metrics']==rows


def test_presentation_retains_chart_continuity_boundaries_without_free_text():
    row={'at':10,'step':1,'training_loss':1,'attempt':2,'gap_before':True,'disconnected':True,'secret':'private'}
    assert presentation({'metrics':[row]})['metrics']==[{k:v for k,v in row.items() if k!='secret'}]
