import copy
import json
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch
from decimal import Decimal
from legionlab.canonical import canonical,digest
from legionlab.generator import generate
from legionlab.families import FAMILIES,LAYOUTS,environment,get
from legionlab.models import Pool,GateError,LabError
from legionlab.operations import OPERATIONS
from legionlab.contracts import validate,shared_status
from legionlab.oracle import reference
from legionlab.qualification import equal,cache_key,training_export,Qualification
from legionlab.safety import load_config,validate_config,namespace,fixture_limits,live_gate
from legionlab.ledger import Ledger
from legionlab.lifecycle import Cleanup,audit_retention,retirement_report
from legionlab.transport import HEC
from legionlab.compiler import pipeline,extract

ROOT=Path(__file__).resolve().parents[1]
ANCHOR=1792686500


def sample(**kwargs):
    args={'family':'fictional_vendor','op_name':'sum_by','seed':1,'anchor':ANCHOR};args.update(kwargs)
    return generate(**args).to_dict()


def healthy(config):
    return {'observed_at':time.time(),'authorized_lab_scope':True,'all_peers_up':True,'physical_retirement_supported':True,'physical_retention_safe':True,
      'physical_bytes':0,'hec_tls_verified':True,'narrow_credential':True,'peers':{p:{'reachable':True,'observed_at':time.time(),'disk_used_fraction':.2,'free_bytes':20*1024**3,'retention_seconds':config['retention']['seconds'],'archive_enabled':False,'indexes':{i:{'settings':{'frozenTimePeriodInSecs':str(config['retention']['seconds']),'repFactor':'auto','maxHotBuckets':'3','maxHotSpanSecs':'21600','maxHotIdleSecs':'3600','maxTotalDataSizeMB':'1024'}} for i in config['indexes']}} for p in config['topology']['peers']}}


class GeneratorTests(unittest.TestCase):
    def test_deterministic_bytes(self):self.assertEqual(canonical(sample()),canonical(sample()))
    def test_hashes_change_with_seed(self):self.assertNotEqual(sample()['fixture_hash'],sample(seed=2)['fixture_hash'])
    def test_hashes_change_with_environment(self):self.assertNotEqual(sample()['fixture_hash'],sample(layout='nested')['fixture_hash'])
    def test_all_family_layout_contracts(self):
        for family in FAMILIES:
            for layout in LAYOUTS:
                with self.subTest(family=family,layout=layout):validate(sample(family=family,layout=layout))
    def test_all_operations(self):
        for op in OPERATIONS:
            with self.subTest(op=op):
                s=sample(op_name=op);validate(s);self.assertEqual(s['oracle'],reference(s['events'],s['environment'],s['operation']))
    def test_tampered_fixture_rejected(self):
        s=sample();s['events'][0]['time']+=1
        with self.assertRaises(LabError):validate(s)
    def test_wrong_type_rejected(self):
        s=sample();s['events'][0]['event']['epoch']='bad';s['fixture_hash']=digest(s['events'])
        with self.assertRaises(LabError):validate(s)
    def test_pool_identities_disjoint(self):
        ss=[sample(pool=p) for p in Pool]
        self.assertEqual(5,len({s['scenario_id'] for s in ss}));self.assertEqual(5,len({s['seed'] for s in ss}));self.assertEqual(5,len({s['fixture_hash'] for s in ss}))
    def test_user_profile(self):
        s=sample(profile={'paths':{'entity':'arbitrary.Xel','amount':'arbitrary.Flux'},'vendor':'UnseenOrchard','timezone':'+05:30','time_format':'iso8601','population':5})
        validate(s);self.assertIn('+05:30',get(s['events'][0]['event'],s['environment']['fields']['display_time']['path']))
    def test_profile_path_injection_rejected(self):
        with self.assertRaises(LabError):sample(profile={'paths':{'entity':'x | collect index=main'}})
    def test_profile_path_collision_rejected(self):
        with self.assertRaises(LabError):sample(profile={'paths':{'entity':'same','amount':'same.child'}})
    def test_null_missing_empty_all_present(self):
        s=sample(op_name='null_counts');self.assertEqual({'empty','null','missing','value'},{r['kind'] for r in s['oracle']})
    def test_temporal_order_not_arrival(self):
        s=sample(op_name='previous');seq=[get(e['event'],'ordinal') for e in s['events']];self.assertNotEqual(sorted(seq),seq)
    def test_oracle_never_calls_native_or_compiler(self):
        s=sample()
        with patch('legionlab.compiler.pipeline',side_effect=AssertionError),patch('legionlab.native.HomelabCalibration.execute',side_effect=AssertionError):
            self.assertEqual(s['oracle'],reference(s['events'],s['environment'],s['operation']))
    def test_zero_denominator_null(self):self.assertTrue(any(r['value'] is None for r in sample(op_name='ratio_by')['oracle']))
    def test_training_separation(self):
        for p in (Pool.DEVELOPMENT,Pool.PROMOTION,Pool.CONFIRMATION):
            with self.assertRaises(GateError):training_export(sample(pool=p))
        self.assertEqual('TRAINING_GENERATION',training_export(sample(pool=Pool.TRAINING_GENERATION))['benchmark_use_class'])
    def test_shared_unavailable_explicit(self):self.assertFalse(shared_status(Path('/nonexistent/schema'))['shared_validated'])


class SemanticTests(unittest.TestCase):
    def test_precision_preserved(self):
        c={'value':'decimal'}
        self.assertFalse(equal([{'value':'9007199254740993'}],[{'value':'9007199254740992'}],c))
        self.assertFalse(equal([{'value':'0.3333333333333333333333333333'}],[{'value':'0.333333'}],c))
    def test_wire_numeric_coercion(self):self.assertTrue(equal([{'value':2}],[{'value':'2.0'}],{'value':'integer'}))
    def test_float_rejected(self):self.assertFalse(equal([{'value':'1.2'}],[{'value':1.2}],{'value':'decimal'}))
    def test_output_order_matters(self):self.assertFalse(equal([{'x':'a'},{'x':'b'}],[{'x':'b'},{'x':'a'}],{'x':'string'}))
    def test_nonnullable_missing(self):self.assertFalse(equal([{'x':'a'}],[{}],{'x':'string'}))
    def test_nullable_missing_equals_null(self):self.assertTrue(equal([{'x':None}],[{}],{'x':'decimal?'}))
    def test_extra_grouping_column_differs(self):self.assertFalse(equal([{'entity':'x'}],[{'partition':'x'}],{'entity':'string'}))
    def test_cache_invalidation(self):
        s=sample();k=cache_key(s,{'build':'a'},'x')
        self.assertNotEqual(k,cache_key(s,{'build':'b'},'x'));self.assertNotEqual(k,cache_key(s,{'build':'a'},'y'))
        self.assertNotEqual(k,cache_key(s,{'build':'a'},'x','v2'))
    def test_mutation_definitions_change_query(self):
        for name in OPERATIONS:
            s=sample(op_name=name);ref=pipeline(s['operation'],s['environment'])
            for m in s['mutations']:self.assertNotEqual(ref,m['pipeline'])
    def test_mock_native_results_qualify_not_admit(self):
        s=sample();rows=[]
        for e in s['events']:
            f=s['environment']['fields'];r={k:get(e['event'],f[k]['path']) for k in ('seq','entity','amount','status','partition')};r['epoch']=e['time'];rows.append(r)
        rows.sort(key=lambda r:r['seq'])
        class Fake:
            def __init__(self):self.answers=iter([rows,s['oracle'],[],[]])
            def execute(self,spl):return next(self.answers)
        with tempfile.TemporaryDirectory() as d:
            q=Qualification(Fake(),Path(d),{'build':'fake'})
            r=q.calibrate(s);self.assertEqual('CALIBRATED',r['status']);self.assertFalse(r['admitted'])
            self.assertTrue(all(m['status']=='KILLED' for m in r['mutations']))
            with self.assertRaises(GateError):q.admit_indexed()


class SafetyTests(unittest.TestCase):
    def setUp(self):self.c=load_config(ROOT/'config/lab.v1.json');self.c['mode']='offline'
    def test_namespace_protection(self):
        for s in ['main','_internal','_audit','customer','legionbench_../main','legionbench_*','legionbench_']:
            with self.assertRaises(GateError):namespace(s)
    def test_hard_retention_ceiling(self):
        self.c['retention']['seconds']=604801
        with self.assertRaises(GateError):validate_config(self.c)
    def test_config_ceiling_cannot_be_changed(self):
        self.c['retention']['ceiling_seconds']=999999
        with self.assertRaises(GateError):validate_config(self.c)
    def test_future_and_old_timestamps(self):
        s=sample();fixture_limits(s,self.c,ANCHOR+100)
        for now in (ANCHOR-1,ANCHOR+self.c['retention']['seconds']+100):
            with self.assertRaises(GateError):fixture_limits(s,self.c,now)
    def test_raw_byte_quota(self):
        self.c['limits']['raw_bytes_per_run']=2
        with self.assertRaises(GateError):fixture_limits(sample(),self.c,ANCHOR+100)
    def test_partial_cluster_failure(self):
        self.c['mode']='live';snap=healthy(self.c);snap['peers']['pidx2']['reachable']=False
        with self.assertRaises(GateError):live_gate(self.c,snap)
    def test_disk_quota_enforced(self):
        self.c['mode']='live';snap=healthy(self.c);snap['peers']['pidx1']['disk_used_fraction']=.81
        with self.assertRaises(GateError):live_gate(self.c,snap)
    def test_physical_expiration_pending_does_not_block(self):
        self.c['mode']='live';snap=healthy(self.c);snap['physical_retention_safe']=False
        live_gate(self.c,snap)
    def test_retention_no_vacuous_success(self):self.assertTrue(audit_retention(self.c,{})['ingestion_suspended'])
    def test_replica_and_remote_proof_required(self):
        result=retirement_report(['pidx1'],{'pidx1':{'reachable':True,'observed_at':time.time(),'index':'legionbench_test','index_definition_present':False,'owned_paths':[{'verified_absent':True}],'replicated_bucket_count':1,'remote_storage_verified':True}},'legionbench_test')
        self.assertFalse(result['physical_cleanup_verified'])
    def test_stale_proof_rejected(self):
        self.c['mode']='live';snap=healthy(self.c);snap['observed_at']=0
        with self.assertRaises(GateError):live_gate(self.c,snap)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.l=Ledger(self.root);self.l.create_run('test',7200)
        self.c=load_config(ROOT/'config/lab.v1.json');self.c['mode']='offline'
    def tearDown(self):self.l.db.close();self.tmp.cleanup()
    def test_idempotent_reservation(self):
        self.assertEqual('NEW',self.l.reserve('k','test',10,100,self.c['limits']))
        self.l.batch_state('k','ACKED','1');self.assertEqual('ACKED',self.l.reserve('k','test',10,100,self.c['limits']));self.assertEqual(10,self.l.run('test')['events'])
    def test_worker_interruption_durable(self):
        self.l.reserve('k','test',10,100,self.c['limits']);self.l.batch_state('k','SENDING')
        other=Ledger(self.root);self.assertEqual('SENDING',other.reserve('k','test',10,100,self.c['limits']));other.db.close()
    def test_atomic_quota(self):
        self.l.reserve('k','test',9999,100,self.c['limits'])
        with self.assertRaises(GateError):self.l.reserve('k2','test',2,100,self.c['limits'])
        self.assertEqual(9999,self.l.run('test')['events'])
    def test_stop_blocks_new_ingestion(self):
        self.l.stop('test')
        with self.assertRaises(GateError):self.l.reserve('k','test',1,10,self.c['limits'])
    def test_cleanup_ownership(self):
        with self.assertRaises(GateError):self.l.register('test','index','main',{'owner':'synthetic_splunk_lab_v1','run':'test'})
        with self.assertRaises(GateError):self.l.register('test','index','legionbench_test',{'owner':'someone_else','run':'test'})
    def test_cleanup_unknown_run(self):
        with self.assertRaises(GateError):Cleanup(self.l,[]).execute('unknown')
    def test_cleanup_staging_exact_owned_file(self):
        p=self.root/'staging/test/event.json';p.parent.mkdir(parents=True);p.write_text('owned')
        self.l.register('test','staging',str(p),{'owner':'synthetic_splunk_lab_v1','run':'test','content_hash':digest(p.read_bytes().hex())})
        cleanup=Cleanup(self.l,['pidx1']);self.assertEqual('DRY_RUN',cleanup.execute('test')['status']);self.assertTrue(p.exists())
        result=cleanup.execute('test',False);self.assertFalse(p.exists());self.assertFalse(result['physical_cleanup_verified'])
    def test_symlink_cleanup_rejected(self):
        p=self.root/'staging/test/alias';p.parent.mkdir(parents=True);p.symlink_to('/etc/hosts')
        with self.assertRaises(GateError):self.l.register('test','staging',str(p),{'owner':'synthetic_splunk_lab_v1','run':'test'})
    def test_cluster_cleanup_operator_required(self):
        self.l.register('test','index','legionbench_test',{'owner':'synthetic_splunk_lab_v1','run':'test'})
        r=Cleanup(self.l,['pidx1']).execute('test',False)
        self.assertEqual('LOCAL_CLEANED',r['status']);self.assertFalse(r['physical_cleanup_verified']);self.assertTrue(self.l.run('test')['stopped'])
    def test_seed_identity_collision(self):
        self.l.claim_seed('DEVELOPMENT:1','DEVELOPMENT','one')
        with self.assertRaises(GateError):self.l.claim_seed('DEVELOPMENT:1','DEVELOPMENT','two')
    def test_worker_lease_blocks_concurrent(self):
        with self.l.worker_lock('a'):
            with self.assertRaises(GateError):
                with self.l.worker_lock('b'):pass
    def test_active_run_limit(self):
        with self.assertRaises(GateError):self.l.create_run('second',7200)
    def test_ack_idempotency(self):
        s=generate('dns','sum_by',1,int(time.time())-120).to_dict();self.c['mode']='live';self.c['limits']['events_per_second']=100000
        calls=[]
        def request(path,body,channel):
            calls.append(path)
            return {'code':0,'ackId':7} if path.endswith('/event') else {'acks':{'7':True}}
        h=HEC(self.c,self.l,lambda:healthy(self.c),request)
        h.ingest(s,'test');first=len(calls);h.ingest(s,'test');self.assertEqual(first,len(calls))
    def test_ambiguous_delivery_never_replayed(self):
        s=generate('dns','sum_by',1,int(time.time())-120).to_dict();self.c['mode']='live'
        def broken(*args):raise ConnectionError('lost after send')
        h=HEC(self.c,self.l,lambda:healthy(self.c),broken)
        with self.assertRaises(ConnectionError):h.ingest(s,'test')
        with self.assertRaises(GateError):h.ingest(s,'test')
    def test_cleanup_changed_file_rejected(self):
        p=self.root/'staging/test/file';p.parent.mkdir(parents=True);p.write_text('a')
        self.l.register('test','staging',str(p),{'owner':'synthetic_splunk_lab_v1','run':'test','content_hash':digest(p.read_bytes().hex())});p.write_text('b')
        with self.assertRaises(GateError):Cleanup(self.l,[]).execute('test',False)

if __name__=='__main__':unittest.main()
