"""Mocked orchestration checks; these are not native indexed admission evidence."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from legionlab.admission import Admission
from legionlab.canonical import digest
from legionlab.contracts import validate
from legionlab.families import get
from legionlab.generator import generate
from legionlab.ledger import Ledger
from legionlab.lifecycle import Cleanup
from legionlab.models import GateError,LabError
from legionlab.native import NativeClient
from legionlab.safety import load_config
from test_lab import healthy

ROOT=Path(__file__).resolve().parents[1]


class AdmissionTests(unittest.TestCase):
    def test_duplicate_profile_is_exact_and_deterministic(self):
        from legionlab.canonical import canonical
        a=generate('dns','count_by',17,1792686500,profile={'duplicate_stride':10}).to_dict()
        b=generate('dns','count_by',17,1792686500,profile={'duplicate_stride':10}).to_dict()
        validate(a);self.assertEqual(a,b)
        self.assertLess(len({canonical(e) for e in a['events']}),len(a['events']))
    def test_fixture_context_does_not_mutate_family_catalog(self):
        a=generate('dns','count_by',17,1792686500).to_dict();h=a['fixture_hash']
        a['events'][0]['event']['context']['query']='tampered'
        b=generate('dns','count_by',17,1792686500).to_dict();self.assertEqual(h,b['fixture_hash'])
    def test_canonical_manifest_roundtrip_validates(self):
        from legionlab.canonical import canonical
        s=generate('dns','sum_by',5,1792686500).to_dict()
        validate(json.loads(canonical(s)))
    def test_physical_cleanup_cannot_pass_nonzero_or_unknown_bytes(self):
        from legionlab.lifecycle import retirement_report
        observation={'reachable':True,'observed_at':time.time(),'index':'legionbench_owned','index_definition_present':False,'owned_paths':[{'verified_absent':True}],'replicated_bucket_count':0,'remote_storage_verified':True,'physical_bytes':1}
        self.assertFalse(retirement_report(['pidx1'],{'pidx1':observation},'legionbench_owned')['physical_cleanup_verified'])
        observation['physical_bytes']=None
        self.assertFalse(retirement_report(['pidx1'],{'pidx1':observation},'legionbench_owned')['physical_cleanup_verified'])
    def test_full_mock_pipeline(self):
        s=generate('dns','sum_by',5,int(time.time())-120,index='legionbench_dev').to_dict()
        fields=s['environment']['fields'];rows=[]
        for e in s['events']:
            r={k:get(e['event'],fields[k]['path']) for k in ('seq','entity','amount','status','partition')};r['epoch']=e['time'];rows.append(r)
        rows.sort(key=lambda r:r['seq'])
        class FakeNative(NativeClient):
            def __init__(self):self.results=iter([[{'count':'0'}],[{'count':'52'}],[{'count':'52','index':'legionbench_dev','source':'legionlab/owned/'+s['scenario_id'],'sourcetype':s['environment']['sourcetype'],'splunk_server':'pidx1'}],rows,s['oracle'],[],[]])
            def execute(self,spl):return next(self.results)
        class FakeHEC:
            def __init__(self):self.sent=0
            def ingest(self,s,run):self.sent+=1
        c=load_config(ROOT/'config/lab.v1.json');c['mode']='live'
        with tempfile.TemporaryDirectory() as d:
            ledger=Ledger(Path(d));ledger.create_run('owned',7200)
            ledger.register('owned','index',s['environment']['index'],{'owner':'synthetic_splunk_lab_v1','run':'owned'})
            transport=FakeHEC();engine=Admission(c,ledger,transport,FakeNative(),lambda:healthy(c),{'build':'mock'},Path(d)/'cache')
            r=engine.qualify(s,'owned');self.assertEqual(1,transport.sent);self.assertEqual('ADMITTED',r['status']);self.assertTrue(r['cleanup_scheduled_in_ledger'])
            self.assertFalse(r['physical_cleanup_verified']);self.assertEqual(1,len(list((Path(d)/'cache/admitted').glob('*.json'))))
            ledger.db.close()
    def test_calibration_client_cannot_admit(self):
        from legionlab.native import HomelabCalibration
        with self.assertRaises(GateError):Admission({},None,None,HomelabCalibration(),None,{},Path('/tmp'))
    def test_injected_mutation_rejected(self):
        s=generate('dns','sum_by',5,int(time.time())-120,index='legionbench_dev').to_dict();s['mutations'][0]['pipeline']='collect index=main'
        with self.assertRaises(LabError):validate(s)
    def test_injected_extraction_path_rejected(self):
        s=generate('dns','sum_by',5,int(time.time())-120,index='legionbench_dev').to_dict()
        s['environment']['fields']['entity']['path']='client | collect index=main'
        s['typed_field_contract']['entity']['path']='client | collect index=main'
        with self.assertRaises(LabError):validate(s)
    def test_difficulty_not_model_failure(self):
        s=generate('dns','sum_by',5,int(time.time())-120,index='legionbench_dev').to_dict();s['difficulty']=6
        with self.assertRaises(LabError):validate(s)
    def test_persistent_index_is_never_removed_by_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            ledger=Ledger(Path(d));ledger.create_run('old',60,now=time.time()-1000)
            ledger.register('old','index','legionbench_dev',{'owner':'synthetic_splunk_lab_v1','run':'old'})
            cleanup=Cleanup(ledger,['pidx1']);r=cleanup.sweep(False,time.time()+10000)
            self.assertEqual('LOCAL_CLEANED',r['runs'][0]['status'])
            self.assertFalse(r['physical_cleanup_verified'])
            self.assertFalse(ledger.objects('old')[0]['retired'])
            self.assertTrue(cleanup.verify('old',None)['local_cleanup_verified'])
            ledger.db.close()
