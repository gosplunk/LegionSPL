"""Read projections only; fixtures never connect to a worker."""
from copy import deepcopy
import pytest
from services.lab_orchestrator.studio_entry import models
from services.lab_orchestrator.granite_managed import recipe
from scripts.model_library_metadata import model_family_metadata


def fixture(worker='granite-amd', state='prepared'):
    return {'workers':[{'id':worker,'model':'Ornith 1.5 9B' if worker=='jupiter' else 'Granite 4.2 3B',
                       'runtime_ready':True,'stale':False,'connectivity':'online','capabilities':{'start':True,'resume':True},
                       'retained_qualification':{'accepted':True},'remedy':'Complete managed trainer'}],
            'runs':[{'worker':worker,'run_id':'lab_'+'a'*32,'state':state,'recipe':recipe(),'checkpoints':[]}]}


@pytest.mark.parametrize('state,action,label',[('prepared','review','Review & start Granite'),('running','run','View live run'),('failed','run','Inspect run'),('completed','run','View results'),('needs_reconciliation','run','Inspect run')])
def test_model_next_action(state,action,label):
    value=fixture(state=state);original=deepcopy(value);m=models(value)[0]
    assert (m['action'],m['label'])==(action,label)
    assert value==original


@pytest.mark.parametrize('change',[{'stale':True},{'connectivity':'offline'},{'runtime_ready':False},{'capabilities':{'start':False}}])
def test_unavailable_never_offers_start(change):
    value=fixture();value['workers'][0].update(change)
    m=models(value)[0];assert m['action']=='setup'
    assert m['prerequisites'][0]['complete']  # retained proof survives outages


def test_jupiter_cpu_receipt_is_not_gpu_readiness():
    v=fixture('jupiter');w=v['workers'][0];w.update(runtime_ready=False,capabilities={'start':False,'resume':False},integrity_evidence={'integrity':'verified','cpu_data_path':{'status':'PASS_CPU_DATA_PATH_ONLY'}})
    m=models(v)[0];assert m['action']=='setup'
    assert [p['complete'] for p in m['prerequisites']]==[True,True,False,False,False,False]
    # Future supported evidence is consumed, not a permanent model-name block.
    w.update(runtime_ready=True,capabilities={'start':True,'resume':True})
    assert models(v)[0]['label']=='Review & start Ornith'


def test_resume_requires_capability_current_connection_and_checkpoint():
    v=fixture(state='paused');assert models(v)[0]['action']=='run'
    v['runs'][0]['checkpoints']=[{'id':'checkpoint-000001'}];assert models(v)[0]['action']=='resume'
    v['workers'][0]['capabilities']['resume']=False;assert models(v)[0]['action']=='run'
    v['workers'][0]['capabilities']['resume']=True;v['workers'][0]['stale']=True;assert models(v)[0]['action']=='run'


def test_pending_launch_and_active_run_take_priority():
    v=fixture();v['runs'][0]['launch_request']={'state':'queued'};assert models(v)[0]['label']=='View launch progress'
    v['runs'].append({**v['runs'][0],'state':'running','run_id':'other','launch_request':{}})
    assert models(v)[0]['run_id']=='other'


def test_logo_uses_existing_library_resolver():
    for worker,family in [('granite-amd','granite'),('jupiter','ornith')]:
        assert models(fixture(worker))[0]['logo_path']==model_family_metadata(family)['logo_path']


def test_duplicate_start_request_and_changed_configuration(tmp_path):
    from services.lab_orchestrator.controller import Controller
    from services.lab_orchestrator.training import start
    from spl_qlora_model_lab.store import Conflict
    c=Controller(db=tmp_path/'ledger.sqlite3');rid='lab_'+'b'*32
    c.ledger.put('granite_training_plan',rid,{'id':rid,'configuration_sha256':'c'*64,'recipe':recipe()})
    body={'run_id':rid,'configuration_sha256':'c'*64,'request_id':'granite-start-'+rid}
    a=start(c,body,'fixture');b=start(c,body,'fixture');assert a['id']==b['id']
    assert len(c.ledger.list('lab_operation'))==1
    with pytest.raises(Conflict):start(c,{**body,'configuration_sha256':'d'*64},'fixture')
    assert c.ledger.get('granite_training_plan',rid)['configuration_sha256']=='c'*64


def test_preflight_failure_preserves_reviewed_plan(tmp_path, monkeypatch):
    from services.lab_orchestrator.controller import Controller
    from services.lab_orchestrator.training import start
    from services.lab_orchestrator.worker import run_once
    from services.lab_orchestrator import granite_managed as adapter
    c=Controller(db=tmp_path/'ledger.sqlite3');rid='lab_'+'c'*32
    plan={'id':rid,'configuration_sha256':'d'*64,'recipe':recipe()}
    c.ledger.put('granite_training_plan',rid,plan)
    calls=[]
    def blocked(action, **args):
        calls.append((action,args))
        return {'state':'blocked','reason':'Competing GPU workload'}
    monkeypatch.setattr(adapter,'call',blocked)
    body={'run_id':rid,'configuration_sha256':'d'*64,'request_id':'granite-start-'+rid}
    request=start(c,body,'fixture')
    run_once(c,execute=lambda c,t,s:adapter.dispatch(c,t,s))
    assert c.inspect(request['id'])['state']=='blocked'
    assert c.ledger.get('granite_training_plan',rid)==plan
    assert start(c,body,'fixture')['id']==request['id']
    run_once(c,execute=lambda *a:pytest.fail('Blocked request replayed'))
    assert calls==[('start',{'run_id':rid,'configuration_sha256':'d'*64})]


def test_failed_preflight_returns_to_review_not_another_start():
    v=fixture();v['runs'][0]['launch_request']={'state':'blocked'}
    m=models(v)[0]
    assert m['label']=='Review launch check' and m['status']=='Check needed'


def test_jupiter_retained_qualification_is_separate_from_connectivity():
    from services.lab_orchestrator.jupiter_managed import retained_capabilities
    v=fixture('jupiter');w=v['workers'][0]
    w.update(runtime_ready=False,connectivity='offline',stale=True,capabilities={'start':False},retained_qualification=retained_capabilities())
    m=models(v)[0]
    assert [p['complete'] for p in m['prerequisites']]==[True,True,True,True,False,False]
    assert m['action']=='setup'
    assert m['prerequisites'][3]['status_label']=='Deployed'
