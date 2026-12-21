import unittest,tempfile,time,json,copy
from pathlib import Path
from unittest.mock import patch
from legionlab.factory.service import Consumer
from legionlab.factory.engine import Definition,realize
from legionlab.factory.interop import adapter,validate_authoritative
from legionlab.composition.qualification import persist,validate_environment
from legionlab.ledger import Ledger
from legionlab.models import GateError
from legionlab.safety import load_config
from legionlab.sources.transport import ingest
from legionlab.transport import HEC
from legionlab.canonical import digest
ROOT=Path(__file__).resolve().parents[1]
class RecoveryTests(unittest.TestCase):
 def setUp(self):self.cfg=load_config(ROOT/'config/lab.v1.json')
 def test_raw_interrupted_delivery_survives_restart_without_replay(self):
  with tempfile.TemporaryDirectory() as tmp:
   state=Path(tmp);ledger=Ledger(state);ledger.create_run('fault-run',3600);env=realize(Definition(61),int(time.time())-5000);fixture=env['sources'][0]['fixture']
   with patch('legionlab.sources.transport.live_gate'),patch.object(HEC,'_request',side_effect=ConnectionResetError('owned fault')) as request:
    with self.assertRaises(ConnectionResetError):ingest(self.cfg,ledger,lambda:{},fixture,'fault-run')
    self.assertEqual('AMBIGUOUS',ledger.db.execute('select state from batches').fetchone()[0]);self.assertEqual(1,request.call_count)
   ledger.db.close();reopened=Ledger(state)
   with patch('legionlab.sources.transport.live_gate'),patch.object(HEC,'_request') as request:
    with self.assertRaises(GateError):ingest(self.cfg,reopened,lambda:{},fixture,'fault-run')
    request.assert_not_called()
   reopened.db.close()
 def test_incomplete_ack_not_retried_as_new_delivery(self):
  with tempfile.TemporaryDirectory() as tmp:
   ledger=Ledger(Path(tmp));ledger.create_run('ack-fault',3600);fixture=realize(Definition(62),int(time.time())-5000)['sources'][0]['fixture'];calls=[]
   def request(path,body,channel):
    calls.append(path);return {'code':0,'ackId':7} if '/raw?' in path else {'acks':{}}
   with patch('legionlab.sources.transport.live_gate'),patch('legionlab.sources.transport.time.sleep'),patch.object(HEC,'_request',side_effect=request):
    with self.assertRaises(GateError):ingest(self.cfg,ledger,lambda:{},fixture,'ack-fault')
   self.assertEqual(1,sum('/raw?' in p for p in calls));self.assertEqual('AMBIGUOUS',ledger.db.execute('select state from batches').fetchone()[0]);ledger.db.close()
 def test_duplicate_acked_delivery_is_idempotent(self):
  with tempfile.TemporaryDirectory() as tmp:
   ledger=Ledger(Path(tmp));ledger.create_run('duplicate',3600);fixture=realize(Definition(63),int(time.time())-5000)['sources'][0]['fixture']
   def request(path,body,channel):return {'code':0,'ackId':7} if '/raw?' in path else {'acks':{'7':True}}
   with patch('legionlab.sources.transport.live_gate'),patch.object(HEC,'_request',side_effect=request):ingest(self.cfg,ledger,lambda:{},fixture,'duplicate')
   with patch('legionlab.sources.transport.live_gate'),patch.object(HEC,'_request') as request:
    result=ingest(self.cfg,ledger,lambda:{},fixture,'duplicate');request.assert_not_called();self.assertEqual(0,result['events'])
   ledger.db.close()
 def test_expired_run_recovery_is_scoped_and_durable(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);l=Ledger(root);l.create_run('environment-old',3600,now=time.time()-4000);l.create_run('unrelated',3600,max_active=2);l.db.close();c=Consumer(root,self.cfg)
   self.assertEqual(['environment-old'],c.recover()['runs']);c.recover(True);l=Ledger(root);self.assertEqual('CLEANUP_PENDING',l.run('environment-old')['state']);self.assertEqual(0,l.run('unrelated')['stopped']);l.db.close()
 def _admitted(self,state):
  c=Consumer(state,self.cfg);d=Definition(66);doc=c.register(d);env=realize(d,int(time.time())-5000);persist(state/'environments/manifests'/(env['environment_id']+'.json'),env)
  r={'environment_id':env['environment_id'],'status':'ADMITTED','finished_at':time.time(),'run':'environment-test','environment_hash':env['environment_hash'],'fixture_hash':env['fixture_hash'],'scenarios':[],'deployment_fingerprint':{'sha256':'old'}}
  persist(state/'environments/receipts/test.json',r);return c,doc['environment_id'],env,r
 def test_ta_change_invalidates_prepared_fixture(self):
  with tempfile.TemporaryDirectory() as tmp:
   c,eid,_,_=self._admitted(Path(tmp))
   with patch('legionlab.factory.calibration.fingerprint',return_value={'sha256':'new'}):self.assertEqual('CALIBRATION_CHANGED',c.fixture(eid,verify=True)['status'])
 def test_expired_fixture_requires_regeneration(self):
  with tempfile.TemporaryDirectory() as tmp:
   c,eid,env,r=self._admitted(Path(tmp))
   with patch('legionlab.factory.service.time.time',return_value=env['spec']['anchor']+self.cfg['retention']['seconds']+1000):self.assertEqual('EXPIRED',c.fixture(eid)['status'])
 def test_receipts_hide_oracle_reference_results_and_raw(self):
  with tempfile.TemporaryDirectory() as tmp:
   state=Path(tmp);c,eid,env,r=self._admitted(state);r.update(oracle='PRIVATE',reference_spl='PRIVATE',native_result='PRIVATE');(state/'environments/receipts/test.json').write_text(json.dumps(r));self.assertNotIn('PRIVATE',json.dumps(c.receipts(eid)))
 def test_shared_adapter_preserves_contract_dimensions_without_claim(self):
  env=realize(Definition(7),1700000000);a=adapter(env,env['tasks'][0]);self.assertEqual(env['use_class'],a['use_class']);self.assertIn('external_extractions',a)
  with self.assertRaises(GateError):validate_authoritative(a,'/nonexistent/shared-schema.json')
 def test_health_gate_prevents_any_owned_ingestion(self):
  from legionlab.composition.qualification import qualify
  env=realize(Definition(8),int(time.time())-5000)
  with tempfile.TemporaryDirectory() as tmp,patch('legionlab.factory.calibration.fingerprint',return_value={}),patch('legionlab.composition.qualification.observe',return_value={}),patch('legionlab.composition.qualification.live_gate',side_effect=GateError('health')),patch('legionlab.composition.qualification.ingest') as delivery:
   with self.assertRaises(GateError):qualify(env,self.cfg,Path(tmp))
   delivery.assert_not_called()
 def test_bucket_disappearance_is_not_proof_without_native_log(self):
  from legionlab.factory.retirement import record
  now=time.time();peer={'reachable':True,'remote_storage_verified':True,'archive_enabled':False,'indexes':{'legionbench_dev':{'buckets':[{'name':'db_100_90_0_fake-guid','latest_event':100,'oldest_event':90}]}}};first={'observed_at':now,'peers':{'pidx1':peer},'physical_bytes_observed':1000}
  with tempfile.TemporaryDirectory() as tmp:
   state=Path(tmp);self.assertEqual('PENDING_OBSERVATION',record(state,first,True)['status']);second=copy.deepcopy(first);second['peers']['pidx1']['indexes']['legionbench_dev']['buckets']=[];second['physical_bytes_observed']=0
   self.assertEqual('REMOVAL_REQUIRES_NATIVE_CAUSE_CORROBORATION',record(state,second,True)['removed_buckets'][0]['status'])
 def test_verified_retirement_requires_all_peer_storage_observations(self):
  from legionlab.factory.retirement import record
  now=time.time();peer={'reachable':True,'remote_storage_verified':True,'archive_enabled':False,'indexes':{'legionbench_dev':{'buckets':[{'name':'db_100_90_0_fake-guid','latest_event':100,'oldest_event':90}]}}};first={'observed_at':now,'peers':{'pidx1':peer},'physical_bytes_observed':1000}
  with tempfile.TemporaryDirectory() as tmp:
   record(Path(tmp),first,True);second=copy.deepcopy(first);second['peers']['pidx1']['indexes']['legionbench_dev']['buckets']=[]
   r=record(Path(tmp),second,True,[{'_raw':'legionbench_dev frozen db_100_90_0_fake-guid'}]);self.assertEqual('NATIVE_RETIREMENT_OBSERVED',r['status']);self.assertFalse(r['storage_change_is_retirement_proof'])
 def test_missing_peer_cannot_prove_bucket_retirement(self):
  from legionlab.factory.retirement import record
  now=time.time();peer={'reachable':True,'remote_storage_verified':True,'archive_enabled':False,'indexes':{'legionbench_dev':{'buckets':[{'name':'db_100_90_0_fake-guid','latest_event':100,'oldest_event':90}]}}};first={'observed_at':now,'peers':{'pidx1':peer},'physical_bytes_observed':1000}
  with tempfile.TemporaryDirectory() as tmp:
   record(Path(tmp),first,True);second=copy.deepcopy(first);second['peers']['pidx1']['indexes']['legionbench_dev']['buckets']=[]
   r=record(Path(tmp),second,True,[{'_raw':'legionbench_dev frozen db_100_90_0_fake-guid'}],expected_peers=['pidx1','pidx2']);self.assertEqual('PENDING_OBSERVATION',r['status'])
 def test_retirement_uses_configured_seven_day_policy(self):
  from legionlab.factory.retirement import record
  now=time.time();bucket={'name':'db_100_90_0_fake-guid','latest_event':now-3*86400,'oldest_event':now-3*86400}
  first={'observed_at':now,'peers':{'pidx1':{'indexes':{'legionbench_dev':{'buckets':[bucket]}}}},'physical_bytes_observed':1000}
  with tempfile.TemporaryDirectory() as tmp:
   result=record(Path(tmp),first,True,retention_seconds=604800)
   self.assertEqual([],result['eligible_buckets'])
   second=copy.deepcopy(first);second['peers']['pidx1']['indexes']['legionbench_dev']['buckets']=[]
   result=record(Path(tmp),second,True,retention_seconds=604800)
   self.assertEqual([],result['removed_buckets'])
 def test_lost_search_job_records_owned_cleanup_without_false_result(self):
  from legionlab.native import NativeClient,NativeError
  from legionlab.transport import protected_json
  with tempfile.TemporaryDirectory() as tmp:
   l=Ledger(Path(tmp));l.create_run('lost-job',3600)
   with patch('legionlab.native.protected_json',return_value={'username':'test','password':'unused'}),patch('legionlab.tls.verified_opener',return_value=None):n=NativeClient('https://example.invalid',ca_file='unused',credential_file='unused',ledger=l,run='lost-job')
   def call(path,method='GET',data=None):
    if path=='/services/search/jobs':return {'sid':'owned.1'}
    raise NativeError('Native HTTP 404: job disappeared')
   with patch.object(n,'call',side_effect=call):
    with self.assertRaises(NativeError):n.execute('search index=legionbench_dev source="owned" | stats count')
   self.assertEqual(1,l.db.execute("select count(*)from receipts where kind='search_cleanup_incomplete'").fetchone()[0]);self.assertEqual(1,len(l.objects('lost-job')));l.db.close()
 def test_graph_nat_membership_and_cloud_ownership_checked_independently(self):
  from legionlab.factory.integrity import validate_graph
  for complexity in ('SIMPLE','MODERATE','COMPLEX','ADVERSARIAL'):
   e=realize(Definition(91,source_count=10,complexity=complexity),1700000000);self.assertEqual('VERIFIED',validate_graph(e)['nat']);e['observations'][0]['src']='203.0.113.250'
   with self.assertRaises(GateError):validate_graph(e)
 def test_graph_distinguishes_claimed_endpoint_from_origin(self):
  from legionlab.factory.integrity import validate_graph
  e=realize(Definition(92,source_count=10,complexity='ADVERSARIAL'),1700000000);validate_graph(e);self.assertTrue(any(o['endpoint']!=o['origin_endpoint'] for o in e['observations']))
 def test_native_freeze_log_for_wrong_bucket_is_not_corrobation(self):
  from legionlab.factory.retirement import record
  now=time.time();peer={'reachable':True,'remote_storage_verified':True,'archive_enabled':False,'indexes':{'legionbench_dev':{'buckets':[{'name':'db_100_90_0_fake-guid','latest_event':100,'oldest_event':90}]}}};first={'observed_at':now,'peers':{'pidx1':peer},'physical_bytes_observed':1000}
  with tempfile.TemporaryDirectory() as tmp:
   record(Path(tmp),first,True);second=copy.deepcopy(first);second['peers']['pidx1']['indexes']['legionbench_dev']['buckets']=[]
   r=record(Path(tmp),second,True,[{'_raw':'legionbench_dev frozen db_100_90_10_fake-guid'}]);self.assertEqual('PENDING_OBSERVATION',r['status'])
 def test_receipt_disk_failure_cannot_leave_run_complete(self):
  from legionlab.composition.qualification import qualify,persist as original_persist
  env=realize(Definition(98,source_count=2,task_limit=1),int(time.time())-5000);expected=env['tasks'][0]['oracle']
  class FakeNative:
   queries=0;latencies=[]
   def __init__(self,run):self.run=run
   def execute(self,q):
    self.queries+=1
    if 'stats count AS n'in q:return [{'n':'0'}]
    if 'table _raw'in q:
     return [{'_raw':e['raw'],'legionlab_epoch':str(e['time']),'index':'legionbench_dev','source':'legionlab/'+self.run+'/'+s['fixture']['scenario_id'],'sourcetype':s['sourcetype'],'host':s['fixture']['host'],'splunk_server':'pidx1',**e['fields']} for s in env['sources']for e in s['fixture']['events']]
    return [] if 'by src'in q or '<1000'in q else expected
  def persist(path,value):
   if path.parent.name=='receipts':raise OSError('Owned simulated disk-full receipt failure')
   return original_persist(path,value)
  snapshot={'peers':{'pidx1':{'backend_version':{'VERSION':'9.3.2'}}}}
  with tempfile.TemporaryDirectory() as tmp,patch('legionlab.factory.calibration.fingerprint',return_value={}),patch('legionlab.composition.qualification.observe',return_value=snapshot),patch('legionlab.composition.qualification.live_gate'),patch('legionlab.composition.qualification.client',side_effect=lambda c,l,r:FakeNative(r)),patch('legionlab.composition.qualification.ingest',return_value={'status':'ACKED_NOT_VERIFIED'}),patch('legionlab.composition.qualification.persist',side_effect=persist):
   with self.assertRaises(OSError):qualify(env,self.cfg,Path(tmp))
   ledger=Ledger(Path(tmp));runs=[dict(r)for r in ledger.db.execute('select *from runs')];self.assertEqual(1,len(runs));self.assertEqual('CLEANUP_PENDING',runs[0]['state']);self.assertEqual(1,runs[0]['stopped']);self.assertFalse(list((Path(tmp)/'environments/receipts').glob('*.json')));ledger.db.close()
