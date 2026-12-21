import copy,json
from pathlib import Path
import pytest
from services.lab_orchestrator.studio_recovery_evidence import verify,SOURCE,RECOVERY,latest
from services.lab_orchestrator.controller import Controller
D=Path(__file__).resolve().parents[2]/'docs/training-control/studio'
def evidence():
 return json.loads((D/'recovery-closeout/native-evidence.json').read_text()),json.loads((D/'recovery/source-checkpoint.json').read_text())['all_original_files']
def test_actual_retained_acceptance_without_tensor_loading():
 native,baseline=evidence();r=verify(native,baseline)
 assert r['verdict']=='PASS_SINGLE_BOUNDARY_GPU_RECOVERY' and r['optimizer_updates']==1
 assert r['loss_difference']==0 and all(r['checkpoint_payloads_byte_identical'].values())
 assert r['elapsed_seconds']==40.875596046447754
@pytest.mark.parametrize('change',['original','adapter','optimizer','rng','package','cursor','exit','loss','gradient','attempt'])
def test_incomplete_or_changed_evidence_never_qualified(change):
 native,baseline=evidence();r=native[RECOVERY]
 if change=='original':native[SOURCE]['files']['configuration.json']='0'*64
 elif change in ['adapter','optimizer','rng']:r['files']['checkpoint-000004/'+{'adapter':'adapter.safetensors','optimizer':'optimizer.pt','rng':'rng.pt'}[change]]='0'*64
 elif change=='package':native['package']['manifest_sha256']='0'*64
 elif change in ['cursor','exit']:
  name='status.json' if change=='cursor' else 'attempt-1-receipt.json';v=json.loads(r['texts'][name]);v['cursor' if change=='cursor' else 'exit_code']=13 if change=='cursor' else 1;r['texts'][name]=json.dumps(v)
 elif change in ['loss','gradient']:
  v=json.loads(r['texts']['metrics.jsonl']);v['training_loss' if change=='loss' else 'gradient_norm']+=.1;r['texts']['metrics.jsonl']=json.dumps(v)+'\n'
 else:r['texts']['attempt-2.json']='{}'
 with pytest.raises(AssertionError):verify(native,baseline)
def test_no_receipt_means_no_success_label(tmp_path):
 assert latest(Controller(tmp_path/'ledger.sqlite3'))=={}
