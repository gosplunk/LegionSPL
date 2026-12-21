import json,tempfile,time,unittest,copy
from pathlib import Path
from legionlab.generator import generate
from legionlab.ledger import Ledger
from legionlab.lifecycle import Cleanup,audit_retention
from legionlab.models import GateError,Pool
from legionlab.safety import load_config,fixture_limits,validate_config,live_gate
from test_lab import healthy
ROOT=Path(__file__).resolve().parents[1]

class PersistentTests(unittest.TestCase):
 def setUp(self):self.c=load_config(ROOT/'config/lab.v1.json')
 def test_all_pools_have_separate_private_storage(self):
  m=self.c['pool_indexes'];self.assertEqual(4,len(set(m.values())))
  self.assertNotEqual(m['PROMOTION'],m['TRAINING_GENERATION']);self.assertNotEqual(m['CONFIRMATION'],m['PROMOTION'])
 def test_fixture_must_survive_run_deadline(self):
  now=int(time.time());s=generate('dns','count_by',1,now-self.c['retention']['seconds']+800,index='legionbench_dev').to_dict()
  with self.assertRaises(GateError):fixture_limits(s,self.c,now)
 def test_relative_times_explicitly_recompiled(self):
  a=generate('dns','time_window',1,100000,index='legionbench_dev').to_dict();b=generate('dns','time_window',1,200000,index='legionbench_dev').to_dict()
  self.assertNotEqual(a['scenario_id'],b['scenario_id'])
  self.assertEqual(a['oracle'],b['oracle'])
  self.assertEqual(sorted(e['time']-100000 for e in a['events']),sorted(e['time']-200000 for e in b['events']))
 def test_policy_pending_expiration_is_eligible(self):
  s=healthy(self.c);s['physical_expiration_verification']='PENDING_OBSERVATION';live_gate(self.c,s)
 def test_missing_peer_policy_blocks(self):
  s=healthy(self.c);del s['peers']['pidx2']['indexes']['legionbench_dev']
  with self.assertRaises(GateError):live_gate(self.c,s)
 def test_archive_setting_blocks(self):
  s=healthy(self.c);s['peers']['pidx2']['indexes']['legionbench_dev']['settings']['coldToFrozenDir']='/archive'
  with self.assertRaises(GateError):live_gate(self.c,s)
 def test_single_hot_bucket_blocks(self):
  s=healthy(self.c);s['peers']['pidx3']['indexes']['legionbench_dev']['settings']['maxHotBuckets']='1'
  with self.assertRaises(GateError):live_gate(self.c,s)
 def test_completion_does_not_wait_for_retirement(self):
  with tempfile.TemporaryDirectory() as d:
   l=Ledger(Path(d));l.create_run('one',7200);l.complete('one');l.create_run('two',7200)
   self.assertEqual('COMPLETE',l.run('one')['state']);self.assertTrue(l.run('one')['stopped']);l.db.close()
 def test_two_worker_slots_distinct_and_bounded(self):
  with tempfile.TemporaryDirectory() as d:
   l=Ledger(Path(d))
   with l.worker_lock('one',slot=0),l.worker_lock('two',slot=1):
    with self.assertRaises(GateError):
     with l.worker_lock('three',slot=2):pass
    with self.assertRaises(GateError):
     with l.worker_lock('three',slot=0):pass
   l.db.close()
 def test_retention_audit_requires_policy_not_retirement(self):
  p=healthy(self.c)['peers']
  for v in p.values():v['physical_bytes']=4096
  r=audit_retention(self.c,p);self.assertFalse(r['ingestion_suspended']);self.assertEqual('PENDING_OBSERVATION',r['physical_expiration_verification'])
 def test_seven_day_policy_warns_at_day_six_and_blocks_at_day_seven(self):
  self.c['retention']['seconds']=604800
  peers=healthy(self.c)['peers']
  for peer in peers.values():peer['physical_bytes']=4096
  bucket={'oldest_event':time.time()-6.5*86400}
  peers['pidx1']['indexes']['legionbench_dev']['buckets']=[bucket]
  result=audit_retention(self.c,peers)
  self.assertFalse(result['ingestion_suspended']);self.assertTrue(result['warnings'])
  bucket['oldest_event']=time.time()-604801
  self.assertTrue(audit_retention(self.c,peers)['ingestion_suspended'])
 def test_live_local_cleanup_no_index_actions(self):
  with tempfile.TemporaryDirectory() as d:
   l=Ledger(Path(d));l.create_run('one',7200);l.register('one','index','legionbench_dev',{'owner':'synthetic_splunk_lab_v1','run':'one'})
   c=Cleanup(l,['pidx1']);p=c.execute('one',False)
   self.assertEqual('LOCAL_CLEANED',p['status']);self.assertFalse(l.objects('one')[0]['retired']);self.assertNotIn('retirement',str(p['actions']));l.db.close()

 def test_recent_realization_regenerates_byte_identically(self):
  from legionlab.generator import recent_realization,regenerate
  from legionlab.canonical import canonical
  old=generate('dns','time_window',1,100000).to_dict();s=recent_realization(old,9,int(time.time())-120,'legionbench_dev')
  self.assertEqual(canonical(s),canonical(regenerate(s)))
 def test_explicit_historical_request_is_not_rebased(self):
  from legionlab.generator import recent_realization
  from legionlab.models import LabError
  old=generate('dns','time_window',1,100000).to_dict();old['request']='Find events on 2020-01-01'
  with self.assertRaises(LabError):recent_realization(old,9,int(time.time())-120,'legionbench_dev')
 def test_candidate_rejects_invalid_cache_identity_before_execution(self):
  from legionlab.campaign import evaluate_cached
  with self.assertRaises(GateError):evaluate_cached(self.c,Path('/tmp'),'../bad','stats count')

 def test_generation_default_seed_is_allocated_and_recorded(self):
  from legionlab.cli import parser,dispatch
  with tempfile.TemporaryDirectory() as d:
   arguments=['--state',d,'generate','--count','1']
   a,code=dispatch(parser().parse_args(arguments));b,code=dispatch(parser().parse_args(arguments))
   self.assertNotEqual(a['first_seed'],b['first_seed']);self.assertNotEqual(a['paths'],b['paths'])
 def test_retention_configuration_disallows_foreign_index(self):
  self.c['indexes'][0]='main'
  with self.assertRaises(GateError):validate_config(self.c)
 def test_pool_storage_aliasing_is_rejected(self):
  self.c['pool_indexes']['PROMOTION']='legionbench_train'
  with self.assertRaises(GateError):validate_config(self.c)
