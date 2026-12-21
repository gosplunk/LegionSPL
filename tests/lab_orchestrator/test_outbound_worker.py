"""Isolated protocol/journal tests, not real Windows or training acceptance."""
import importlib.util,json,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator import outbound_worker as w
from spl_qlora_model_lab.store import Conflict
spec=importlib.util.spec_from_file_location('jupiter_agent',Path(__file__).resolve().parents[2]/'private_workers/jupiter/agent.py');agent=importlib.util.module_from_spec(spec);spec.loader.exec_module(agent)
class OutboundTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.c=Controller(Path(self.tmp.name)/'ledger.sqlite3');self.install='a'*32
  self.enrolled=w.enroll(self.c,{'installation_id':self.install,'hostname':'JUPITER'},'test-admin')
  self.cred=w.authenticate(self.c,'Bearer '+self.enrolled['credential'])
 def tearDown(self):self.tmp.cleanup()
 def body(self,sequence=1):return {'installation_id':self.install,'sequence':sequence,'observation':{'hostname':'JUPITER','platform':'Windows','agent_version':'test-fixture','gpus':[],'runtime':{'phase':'NATIVE_TRAINER_NOT_FOUND_IN_DISCOVERY_ROOTS'},'logs':[],'owned_processes':[]},'results':[]}
 def test_secret_scoped_and_not_retained(self):
  self.assertNotIn(self.enrolled['credential'],(self.c.state/'jupiter-credential.json').read_text())
  with self.assertRaises(PermissionError):w.authenticate(self.c,'Bearer nope')
  with self.assertRaises(Conflict):w.enroll(self.c,{'installation_id':self.install,'hostname':'JUPITER'},'other')
  w.revoke(self.c,'test-admin')
  with self.assertRaises(PermissionError):w.authenticate(self.c,'Bearer '+self.enrolled['credential'])
 def test_freshness_replay_and_forced_readiness(self):
  b=self.body();b['observation']['runtime']['eligible_for_training']=True;w.poll(self.c,self.cred,b)
  self.assertEqual(w.observation(self.c)['connectivity'],'online');self.assertFalse(w.observation(self.c)['runtime']['eligible_for_training'])
  w.poll(self.c,self.cred,b)
  b['observation']['runtime']['phase']='CHANGED'
  with self.assertRaises(Conflict):w.poll(self.c,self.cred,b)
  with patch.object(w.time,'time',return_value=time.time()+60):self.assertEqual(w.observation(self.c)['connectivity'],'offline')
 def test_bounds_and_identity(self):
  for mutation in ['logs','platform','hostname','sequence']:
   b=self.body()
   if mutation=='logs':b['observation']['logs']=[{'at':0,'code':'SAFE'}]*41
   elif mutation=='platform':b['observation']['platform']='Linux'
   elif mutation=='hostname':b['observation']['hostname']='OTHER'
   else:b['sequence']=-1
   with self.assertRaises((ValueError,PermissionError)):w.poll(self.c,self.cred,b)
 def test_existing_task_lease_delivery_and_reconnection(self):
  w.poll(self.c,self.cred,self.body())
  j=self.c.queue('jupiter_discover',{},'test-admin','outbound-test-001');t=self.c.ledger.claim('test-worker',operations=True)
  d={'job_id':j['id'],'operation':'jupiter_discover','arguments':{},'installation_id':self.install}
  self.c.ledger.put('lab_worker_dispatch',j['id'],d)
  response=w.poll(self.c,self.cred,self.body(2));self.assertEqual(response['jobs'],[d])
  restarted=Controller(self.c.ledger.path);self.assertEqual(w.poll(restarted,self.cred,self.body(3))['jobs'],[d])
  b=self.body(4);b['results']=[{'job_id':j['id'],'operation':'jupiter_discover','outcome':'completed','code':'NATIVE_DISCOVERY_OBSERVED'}]
  self.assertEqual(w.poll(restarted,self.cred,b)['acknowledged'],[j['id']]);self.assertEqual(w.poll(restarted,self.cred,self.body(5))['jobs'],[])
  self.assertEqual(w.dispatch(restarted,t,self.c.ledger.get('lab_operation',j['id']))['outcome'],'completed')
 def test_cancelled_job_not_delivered(self):
  j=self.c.queue('jupiter_logs',{},'test-admin','outbound-test-002');self.c.ledger.claim('test-worker',operations=True)
  self.c.ledger.put('lab_worker_dispatch',j['id'],{'job_id':j['id'],'operation':'jupiter_logs','arguments':{},'installation_id':self.install});self.c.control(j['id'],'cancel','test-admin')
  self.assertEqual(w.poll(self.c,self.cred,self.body())['jobs'],[])
 def test_agent_journal_no_replay_or_arbitrary_commands(self):
  root=Path(self.tmp.name);j={'job_id':'lab_'+'b'*32,'operation':'jupiter_discover','arguments':{},'installation_id':self.install};calls=[]
  a=agent.execute_job(root,j,calls.append);b=agent.execute_job(root,j,calls.append)
  self.assertEqual(a,b);self.assertEqual(calls,['jupiter_discover'])
  j['operation']='start'
  with self.assertRaises(ValueError):agent.execute_job(root,j,calls.append)
  j['job_id']='lab_'+'c'*32
  self.assertEqual(agent.execute_job(root,j,calls.append)['code'],'UNSUPPORTED_NATIVE_TRAINER_CAPABILITY');self.assertEqual(calls,['jupiter_discover'])
 def test_agent_uncertain_journal_is_not_relaunched(self):
  j={'job_id':'lab_'+'b'*32,'operation':'jupiter_discover','arguments':{},'installation_id':self.install};root=Path(self.tmp.name)
  with self.assertRaises(RuntimeError):agent.execute_job(root,j,lambda _:(_ for _ in ()).throw(RuntimeError('fixture crash')))
  self.assertEqual(agent.execute_job(root,j,lambda _:self.fail('replayed'))['code'],'OWNED_JOB_RECONCILIATION_REQUIRED')
 def test_unsupported_settings_rejected(self):
  with self.assertRaises(ValueError):self.c.queue('jupiter_discover',{'command':'anything'},'test-admin','outbound-test-003')
 def test_unavailable_metrics_are_not_zero(self):
  with patch.object(agent.shutil,'which',return_value=__file__),patch.object(agent,'run',return_value='RTX 3090, GPU-fixture, 1, 24576, 32, [N/A], [N/A], [N/A]\n'):
   rows,code=agent.telemetry();self.assertIsNone(rows[0]['power_w']);self.assertIsNone(rows[0]['utilization_percent']);self.assertEqual(rows[0]['vram_bytes'],24576*2**20)
 def test_discovery_never_executes_training(self):
  root=Path(self.tmp.name);(root/'train.py').write_text('raise RuntimeError("must never run")')
  (root/'discovery-roots.json').write_text(json.dumps([str(root)]));calls=[]
  with patch.object(agent,'run',side_effect=lambda args,**kw:(calls.append(args) or '')):
   r=agent.discover(root)
  self.assertFalse(r['eligible_for_training']);self.assertTrue(r['trainer_candidates'])
  self.assertFalse(any(str(root/'train.py') in x for cmd in calls for x in cmd))

 def test_campaign_typed_preparation_ack_preserves_exact_ownership(self):
  from services.lab_orchestrator import campaigns
  cid='lab_'+'c'*32;j=self.c.queue('campaign_comparison_prepare',{'campaign_id':cid},'Fixture Joe','campaign-native-prepare');rid=j['id'];cfg={'campaign_id':cid}
  self.c.ledger.put('ornith_comparison_plan',rid,{'id':rid,'config':cfg,'configuration_sha256':'f'*64})
  self.c.ledger.put('lab_worker_dispatch',rid,{'job_id':rid,'operation':'ornith_comparison_prepare','arguments':{'spec':cfg,'configuration_sha256':'f'*64},'installation_id':self.install})
  b=self.body();b['results']=[{'job_id':rid,'operation':'ornith_comparison_prepare','outcome':'completed','code':'COMPARISON_PREPARED_NO_INFERENCE'}]
  with patch.object(campaigns,'reserved_operation',return_value=False):
   with self.assertRaises(Conflict):w.poll(self.c,self.cred,b)
  b['sequence']=2
  with patch.object(campaigns,'reserved_operation',return_value=True):self.assertEqual(w.poll(self.c,self.cred,b)['acknowledged'],[rid])
  self.assertEqual(self.c.ledger.get('lab_worker_result',rid),b['results'][0])
  b['sequence']=3;b['results'][0]['operation']='training_launch'
  with self.assertRaises(Conflict):w.poll(self.c,self.cred,b)

 def test_successor_preparation_ack_maps_plan_to_prospective_campaign(self):
  from services.lab_orchestrator import campaigns
  cid='lab_'+'d'*32;pid='next_fixture';j=self.c.queue('campaign_next_prepare',{'plan_id':pid},'Fixture Joe','successor-native-prepare');rid=j['id'];cfg={'campaign_id':cid}
  self.c.ledger.put('campaign_next_plan',pid,{'id':pid,'preparation_id':rid,'target_campaign':cid})
  self.c.ledger.put('ornith_comparison_plan',rid,{'id':rid,'config':cfg,'configuration_sha256':'f'*64})
  self.c.ledger.put('lab_worker_dispatch',rid,{'job_id':rid,'operation':'ornith_comparison_prepare','arguments':{'spec':cfg,'configuration_sha256':'f'*64},'installation_id':self.install})
  b=self.body();b['results']=[{'job_id':rid,'operation':'ornith_comparison_prepare','outcome':'completed','code':'COMPARISON_PREPARED_NO_INFERENCE'}]
  with patch.object(campaigns,'reserved_operation',return_value=True):
   self.assertEqual(w.poll(self.c,self.cred,b)['acknowledged'],[rid])
   b['sequence']=2;self.assertEqual(w.poll(self.c,self.cred,b)['acknowledged'],[rid])
  self.assertEqual(len(self.c.ledger.list('lab_operation')),1)
