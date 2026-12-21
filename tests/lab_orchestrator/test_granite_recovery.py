import importlib.util,json,sys
from pathlib import Path
from unittest.mock import patch
import pytest
from tests.lab_orchestrator.test_granite_managed import agent_module
from services.lab_orchestrator.contracts import validate_operation

@pytest.fixture
def recovery(tmp_path):
 a=agent_module();a.ROOT=tmp_path;a.STATE=tmp_path/'managed';a.STATE.mkdir();a.RUNS=a.STATE/'runs';a.RUNS.mkdir();a.integrity=lambda:True
 p=a.directory(a.RECOVERY_SOURCE);p.mkdir();a.atomic(p/'configuration.json',{'recipe':a.RECIPE});a.atomic(p/'status.json',{'state':'completed','step':4});(p/'metrics.jsonl').write_text(json.dumps({'step':4,'training_loss':1.9841006100177765})+'\n')
 c=p/a.RECOVERY_CHECKPOINT;c.mkdir()
 for n in ['adapter.safetensors','optimizer.pt','rng.pt']:(c/n).write_bytes(b'isolated fixture only')
 a.atomic(c/'state.json',{'step':3,'cursor':12,'configuration_sha256':a.sha(p/'configuration.json'),'optimizer_boundary':True,'gradients_cleared':True})
 a.atomic(c/'manifest.json',{'step':3,'cursor':12,'configuration_sha256':a.sha(p/'configuration.json'),'recipe_sha256':a.sha(a.PACKAGE/'recipe.json'),'files':{n.name:a.sha(n) for n in c.iterdir()}});a.RECOVERY_MANIFEST=a.sha(c/'manifest.json')
 return a,p,c

def test_prepare_separate_idempotent_and_no_execution(recovery):
 a,source,c=recovery;before={str(f):f.read_bytes() for f in source.rglob('*') if f.is_file()};rid='lab_'+'b'*32
 with patch.object(a.subprocess,'Popen',side_effect=AssertionError('GPU dispatch forbidden')):
  first=a.command({'action':'prepare_recovery','run_id':rid,'actor':'Joe'});second=a.command({'action':'prepare_recovery','run_id':rid,'actor':'Joe'})
 assert first==second and first['state']=='prepared' and first['step']==3
 assert first['recovery']['updates_max']==1 and first['recovery']['restored_cursor']==12
 assert not (a.directory(rid)/'launch.json').exists();assert all(Path(n).read_bytes()==v for n,v in before.items())
 validate_operation('training_prepare_recovery',{})

def test_source_tamper_and_boundary_rejected(recovery):
 a,p,c=recovery;(c/'optimizer.pt').write_bytes(b'tampered')
 with pytest.raises(ValueError,match='integrity'):a.recovery_source()

def test_no_resume_or_duplicate_after_recovery_dispatch(recovery):
 a,p,c=recovery;rid='lab_'+'b'*32;r=a.command({'action':'prepare_recovery','run_id':rid,'actor':'Joe'});target=a.directory(rid)
 with patch.object(a.subprocess,'Popen',side_effect=AssertionError('No dispatch')):
  with pytest.raises(ValueError,match='one explicit start'):a.command({'action':'resume','run_id':rid,'configuration_sha256':r['configuration_sha256'],'checkpoint':a.RECOVERY_CHECKPOINT})
  a.atomic(target/'launch.json',{'attempt':1});assert a.command({'action':'start','run_id':rid,'configuration_sha256':r['configuration_sha256']})['state']=='needs_reconciliation'

def test_restore_reads_source_writes_only_new_run(recovery):
 a,p,c=recovery;rid='lab_'+'b'*32;a.command({'action':'prepare_recovery','run_id':rid,'actor':'Joe'});target=a.directory(rid)
 with patch.dict(sys.modules,{'agent':a}):
  spec=importlib.util.spec_from_file_location('test_recovery_trainer',Path('private_workers/granite/trainer.py'));t=importlib.util.module_from_spec(spec);spec.loader.exec_module(t)
 with patch.object(t,'restore',return_value=(3,12)) as restore:
  assert t.restore_start(target,a.RECOVERY_CHECKPOINT,object(),object())==(3,12,None)
  assert restore.call_args.args[:2]==(p,a.RECOVERY_CHECKPOINT)
 with patch.object(t,'restore',return_value=(2,8)):
  with pytest.raises(AssertionError):t.restore_start(target,a.RECOVERY_CHECKPOINT,object(),object())
