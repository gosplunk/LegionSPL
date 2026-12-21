import importlib.util,json,tempfile,unittest,sys
from pathlib import Path
from unittest.mock import patch
from services.lab_orchestrator import granite_managed as g
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator.contracts import validate_operation
ROOT=Path(__file__).resolve().parents[2]
def agent_module():
 spec=importlib.util.spec_from_file_location('granite_agent_test',ROOT/'private_workers/granite/agent.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
class ManagedTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.a=agent_module();self.a.STATE=Path(self.t.name);self.a.RUNS=self.a.STATE/'runs';self.a.RUNS.mkdir();self.a.integrity=lambda:True;self.rid='lab_'+'a'*32
 def tearDown(self):self.t.cleanup()
 def test_prepare_is_idempotent_and_never_spawns(self):
  with patch.object(self.a.subprocess,'Popen',side_effect=AssertionError('Unexpected launch')):
   a=self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'});b=self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'})
  self.assertEqual(a,b);self.assertEqual(a['state'],'prepared');self.assertFalse((self.a.RUNS/self.rid/'launch.json').exists())
 def test_path_and_operation_rejection(self):
  for rid in ['../x','lab_x','lab_'+'a'*32+'/x']:
   with self.assertRaises(ValueError):self.a.directory(rid)
  for args in [{'run_id':self.rid,'command':'rm'}, {'run_id':'../../x','configuration_sha256':'0'*64}]:
   with self.assertRaises(ValueError):validate_operation('training_launch',args)
 def test_changed_configuration_cannot_launch(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'})
  with self.assertRaises(ValueError):self.a.command({'action':'start','run_id':self.rid,'configuration_sha256':'0'*64})
 def test_ambiguous_dispatch_not_replayed(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'});p=self.a.RUNS/self.rid;(p/'launch.json').write_text('{}')
  with patch.object(self.a.subprocess,'Popen',side_effect=AssertionError('Replay')):
   r=self.a.command({'action':'start','run_id':self.rid,'configuration_sha256':self.a.sha(p/'configuration.json')})
  self.assertEqual(r['state'],'needs_reconciliation')
 def checkpoint(self,p,n):
  c=p/f'checkpoint-{n:06d}';c.mkdir()
  for f in ['adapter.safetensors','optimizer.pt','rng.pt','state.json']:(c/f).write_bytes(b'fixture')
  self.a.atomic(c/'manifest.json',{'files':{f.name:self.a.sha(f) for f in c.iterdir()},'step':n,'configuration_sha256':self.a.sha(p/'configuration.json')});return c
 def test_tampered_checkpoint_rejected(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'});p=self.a.RUNS/self.rid;c=self.checkpoint(p,1)
  self.a.verified_checkpoint(p,c.name);(c/'optimizer.pt').write_bytes(b'changed')
  with self.assertRaises(ValueError):self.a.verified_checkpoint(p,c.name)
 def test_retention_keeps_unpublished_and_two_latest(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'});p=self.a.RUNS/self.rid;cs=[self.checkpoint(p,i) for i in range(1,5)]
  for c in cs[1:]:self.a.command({'action':'ack','run_id':self.rid,'checkpoint':c.name,'manifest_sha256':self.a.sha(c/'manifest.json')})
  self.assertTrue(cs[0].exists());self.assertFalse(cs[1].exists());self.assertTrue(cs[2].exists() and cs[3].exists())
 def test_ack_mismatch_never_deletes(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'});p=self.a.RUNS/self.rid;c=self.checkpoint(p,1)
  with self.assertRaises(ValueError):self.a.command({'action':'ack','run_id':self.rid,'checkpoint':c.name,'manifest_sha256':'0'*64})
  self.assertTrue(c.exists());self.assertFalse((c/'nas.json').exists())
 def test_incomplete_attempt_cannot_reset_time_budget(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'});p=self.a.RUNS/self.rid;c=self.checkpoint(p,1)
  self.a.atomic(p/'status.json',{'state':'paused','step':1});self.a.atomic(p/'attempt-1.json',{'at':0})
  with self.assertRaisesRegex(ValueError,'cumulative wall budget'):
   self.a.command({'action':'resume','run_id':self.rid,'configuration_sha256':self.a.sha(p/'configuration.json'),'checkpoint':c.name})
 def test_stop_priority_and_no_unowned_control(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'})
  with self.assertRaises(ValueError):self.a.command({'action':'stop','run_id':self.rid})
  with patch.object(self.a,'live',return_value=True):
   self.a.command({'action':'stop','run_id':self.rid});self.a.command({'action':'checkpoint','run_id':self.rid})
  self.assertEqual(json.loads((self.a.RUNS/self.rid/'control.json').read_text())['action'],'stop')
 def test_stale_process_is_reconciliation_not_relaunch(self):
  self.a.command({'action':'prepare','run_id':self.rid,'actor':'Joe'});p=self.a.RUNS/self.rid
  self.a.atomic(p/'status.json',{'state':'running','step':1});self.a.atomic(p/'process.json',{'pid':99999999,'start_ticks':'0','boot':'invalid'})
  self.assertEqual(self.a.status(p)['state'],'needs_reconciliation')
 def test_receipt_prepare_uses_existing_ledger(self):
  c=Controller(Path(self.t.name)/'ledger.sqlite3');rid=self.rid
  with patch.object(g,'install'),patch.object(g,'call',return_value={'state':'prepared','configuration_sha256':'a'*64}):r=g.prepare(c,{'run_id':rid},{'actor':'Joe'})
  self.assertEqual(c.ledger.get('granite_training_plan',rid)['recipe']['steps_max'],4);self.assertFalse(r['training_started'])
 def test_nas_failure_retains_pending_offsets(self):
  c=Controller(Path(self.t.name)/'ledger.sqlite3')
  with patch.object(g,'call',side_effect=g.transport.AccessBlocked('offline','SSH_UNREACHABLE')):
   r=g.publish(c,{'runs':[{'run_id':self.rid,'checkpoints':[{'id':'checkpoint-000001','nas':None}]}]})
  self.assertEqual(len(r['blocked']),1);self.assertTrue(list(c.state.glob('*-nas.json')))
if __name__=='__main__':unittest.main()
