import tempfile,time,json,unittest
from pathlib import Path
from unittest.mock import patch
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator import training
from services.lab_orchestrator.worker import run_once
from spl_qlora_model_lab.store import Conflict
class TrainingTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.c=Controller(Path(self.temp.name)/'ledger.sqlite3')
 def tearDown(self):self.temp.cleanup()
 def test_missing_observations_block(self):
  s=training.status(self.c);self.assertEqual(len(s['workers']),2)
  self.assertTrue(all(w['stale'] and not w['runtime_ready'] for w in s['workers']))
  with self.assertRaises(ValueError):training.start(self.c,{},'Joe')
 def test_duplicate_and_cancel_persist(self):
  a=self.c.queue('training_observe',{},'Joe','training-test-001');b=self.c.queue('training_observe',{},'Joe','training-test-001')
  self.assertEqual(a['id'],b['id']);self.c.control(a['id'],'cancel','Joe')
  self.assertEqual(Controller(self.c.ledger.path).inspect(a['id'])['state'],'canceled')
 def test_observation_and_preflight_receipt(self):
  with patch('services.lab_orchestrator.granite_managed.observe',return_value={'qualified':False,'runs':[]}), patch.object(training.transport,'python',return_value={'connectivity':'online','observed_at':time.time(),'gpus':[],'runtime':{'phase':'FROZEN_NF4_BACKBONE_IDENTITY_MISMATCH'}}):
   args={'worker':'granite-amd','release':'curriculum-0.3.2-20261026','export':'granite42-3b-mixed-skills-short512'}
   j=self.c.queue('training_preflight',args,'Joe','training-test-002');run_once(self.c)
   r=Controller(self.c.ledger.path).inspect(j['id']);self.assertEqual(r['state'],'blocked');self.assertIn('configuration_sha256',r['receipts'][0]['result'])
   self.assertFalse(r['receipts'][0]['training_started'])
 def test_unsupported_settings(self):
  with self.assertRaises(ValueError):self.c.queue('training_preflight',{'worker':'granite-amd','epochs':1},'Joe','training-test-003')
 def test_history_bounds(self):
  for i in range(12):self.c.queue('training_observe',{},'Joe','training-page-%03d'%i)
  self.assertEqual(len(training.status(self.c)['jobs']),10);self.assertEqual(len(training.status(self.c,10)['jobs']),2)
 def test_offline_not_failed_training(self):
  with patch('services.lab_orchestrator.granite_managed.observe',return_value={'qualified':False,'runs':[]}), patch.object(training.transport,'python',side_effect=training.transport.AccessBlocked('offline','SSH_UNREACHABLE')):training.observe(self.c)
  w=training.status(self.c)['workers'][0];self.assertEqual(w['connectivity'],'offline');self.assertFalse(w['runtime_ready'])
