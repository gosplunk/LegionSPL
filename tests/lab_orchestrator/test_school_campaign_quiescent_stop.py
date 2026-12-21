"""Read-only fictional controller delivery/ACK graph; no actual operations."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import types
import unittest

ROOT=Path(__file__).resolve().parents[2]
SOURCE=ROOT/'services/lab_orchestrator/school_campaign_execute.py'
BASE=Path(__file__).resolve().parent/'fixtures/school_campaign_execute_before_quiescent_stop.py'
pack=lambda value:json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
digest=lambda value:hashlib.sha256(pack(value)).hexdigest()


class Ledger:
    def __init__(self,values):self.values=values;self.writes=0
    def get(self,kind,key):
        try:return copy.deepcopy(self.values[(kind,key)])
        except KeyError:raise KeyError((kind,key)) from None
    def list(self,kind):return [copy.deepcopy(v) for (k,_),v in self.values.items() if k==kind]
    def put(self,*args):self.writes+=1;raise AssertionError('Read predicate cannot write')


class StopProofTests(unittest.TestCase):
    def setUp(self):
        tree=ast.parse(SOURCE.read_bytes())
        nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.Assign)) or isinstance(n,ast.Import) or isinstance(n,ast.ImportFrom) and n.level==0 and n.module=='pathlib']
        self.ns={'__package__':'services.lab_orchestrator','__name__':'fixture_stop_candidate','digest':digest,'Conflict':ValueError,'JOB_ID':re.compile('lab_[a-f0-9]{32}\\Z')}
        exec(compile(ast.Module(body=nodes,type_ignores=[]),str(SOURCE),'exec'),self.ns)
        n=self.ns;self.rid='lab_'+'a'*32;self.start='lab_'+'b'*32
        self.owner=dict(id=self.rid,program_id=n['PROGRAM'],worker='jupiter',kind='train',job_id=self.start,operation_sha256='f'*64)
        self.model=dict(worker_binding_sha256='1'*64,mapping_sha256='2'*64,handler_source_sha256='3'*64,observation_source_sha256='4'*64)
        self.start_envelope=dict(job_id=self.start,installation_id=n['INSTALLATION'],operation=n['OPERATION'],arguments=dict(program_id=n['PROGRAM'],decision_session=n['SESSION'],binding_sha256='1'*64,mapping_sha256='2'*64,kind='train',nonce='e'*32,issued_at=100,expires_at=200))
        self.started=dict(program_id=n['PROGRAM'],operation_id=self.rid,job_id=self.start,envelope_sha256=digest(self.start_envelope),association_sha256=digest(self.owner),reservation_sha256=self.owner['operation_sha256'],model_binding=self.model,model_reservation={'fixture':True},authenticated_readiness={'fixture':True})
        actor='fixture-controller';request='focused-stop-'+self.rid[4:]+'-7'
        self.control='lab_'+hashlib.sha256((actor+'\0'+request).encode()).hexdigest()[:32]
        record=dict(id=self.control,operation='school_control',arguments={'operation_id':self.rid,'action':'stop'},actor=actor,request_id=request)
        self.envelope=dict(job_id=self.control,installation_id=n['INSTALLATION'],operation='school_control',arguments={'run_id':self.rid,'control':'stop'})
        delivery=dict(program_id=n['PROGRAM'],operation_id=self.rid,job_id=self.control,envelope_sha256=digest(self.envelope),association_sha256=digest(self.owner),reservation_sha256=self.owner['operation_sha256'],start_delivery_sha256=digest(self.started))
        self.ack=dict(job_id=self.control,operation='school_control',outcome='completed',code='SCHOOL_FIXED_CONTROL_APPLIED')
        self.values={(n['DELIVERY'],self.start):self.started,('lab_worker_dispatch',self.start):self.start_envelope,
            ('lab_operation',self.control):record,(n['CONTROL_DELIVERY'],self.control):delivery,('lab_worker_dispatch',self.control):self.envelope,
            ('lab_worker_result',self.control):self.ack,('jupiter_focused_model_association',self.rid):self.owner}
        self.ledger=Ledger(self.values);self.c=types.SimpleNamespace(ledger=self.ledger)
        fixed=types.SimpleNamespace(ASSOCIATION='jupiter_focused_model_association',hash_value=lambda v:type(v) is str and re.fullmatch('[a-f0-9]{64}',v) is not None,association=lambda c,oid:c.ledger.get('jupiter_focused_model_association',oid))
        self.ns['fixed']=fixed
        source=dict(program_id=n['PROGRAM'],installation_id=n['INSTALLATION'],binding_sha256='1'*64,mapping_sha256='2'*64,handler_source_sha256='3'*64,observation_source_sha256='4'*64,enrolled_job_id=self.start,run_id=self.rid)
        proof=dict(schema='ROOT_BOUND_FOCUSED_STOP_APPLIED_V1',mode='STOP_APPLIED_ALREADY_QUIESCENT',action='stop',run_id=self.rid,start_job_id=self.start,control_job_id=self.control,
            control_commit_ref={'path':str(n['WORKER']/'jobs'/(self.control+'-focused-control-commit.json')),'sha256':'5'*64},
            owner_commit_ref={'path':str(n['WORKER']/'jobs'/(self.start+'-focused-owner-commit.json')),'sha256':'6'*64},publication_manifest_sha256='7'*64,control_writer_source_sha256='8'*64)
        self.row=dict(id=self.rid,state='paused',kind='train',attempt=1,process_alive=False,process_exited=True,publication={'verified':True,'attempt':1,'manifest_sha256':'7'*64},stop_applied=proof)
        self.live=dict(connectivity='online',stale=False,runtime={'school':{'runs':[],'campaign_execute':{'runs':[{'source':source,'observation':self.row}]}}})
        self.saved={name:sys.modules.get(name) for name in ('services','services.lab_orchestrator','services.lab_orchestrator.outbound_worker')}
        for name in ('services','services.lab_orchestrator'):
            module=types.ModuleType(name);module.__path__=[];sys.modules[name]=module
        outbound=types.ModuleType('services.lab_orchestrator.outbound_worker');outbound.observation=lambda c:copy.deepcopy(self.live)
        sys.modules[outbound.__name__]=outbound
        self.ns['time']=types.SimpleNamespace(time=lambda:(_ for _ in ()).throw(AssertionError('No new/current start clock gate')))
    def tearDown(self):
        for name,value in self.saved.items():
            if value is None:sys.modules.pop(name,None)
            else:sys.modules[name]=value
    def unresolved(self,intent='stop'):return self.ns['unresolved_owned_controls'](self.c,{'id':self.ns['PROGRAM'],'intent':intent})
    def held(self):
        try:result=self.unresolved()
        except ValueError:return
        self.assertTrue(result)
    def test_source_baseline_untouched_all_other_functions_identical(self):
        self.assertEqual(hashlib.sha256(BASE.read_bytes()).hexdigest(),'7e02c4a29cfe47836c7c9c41724908a70053007bd2c5806ac1fee0a67c401b1d')
        def functions(path):return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(path.read_bytes()).body if isinstance(n,ast.FunctionDef)}
        old=functions(BASE);new=functions(SOURCE)
        self.assertEqual(set(new)-set(old),{'_quiescent_stop_applied'})
        self.assertEqual([k for k in old if old[k]!=new[k]],['unresolved_owned_controls'])
    def test_complete_source_bound_delivered_stop_ack_settles_without_write_or_current_clock(self):
        before=copy.deepcopy(self.values);self.assertFalse(self.unresolved());self.assertEqual(self.values,before);self.assertEqual(self.ledger.writes,0)
        self.assertEqual(self.row['state'],'paused')
    def test_pause_still_settles_without_stop_proof(self):
        del self.row['stop_applied'];self.assertFalse(self.unresolved('pause'));self.held()
    def test_completed_native_status_unchanged_no_derived_proof_required(self):
        self.row.update(state='completed');del self.row['stop_applied'];self.assertFalse(self.unresolved())
    def test_missing_or_unqualified_wire_ack_holds(self):
        for change in [None,{'code':'OTHER'},{'outcome':'blocked'},{'operation':'school_campaign_execute'}]:
            with self.subTest(change=change):
                key=('lab_worker_result',self.control);old=self.values.pop(key)
                if change is not None:self.values[key]={**old,**change}
                self.held();self.values[key]=old
    def test_missing_or_wrong_control_delivery_holds(self):
        key=(self.ns['CONTROL_DELIVERY'],self.control);value=self.values.pop(key);self.held();self.values[key]=value
        for field in ('association_sha256','reservation_sha256','start_delivery_sha256','envelope_sha256'):
            old=value[field];value[field]='9'*64;self.held();value[field]=old
    def test_pause_control_cannot_be_presented_as_stop(self):
        self.values[('lab_operation',self.control)]['arguments']['action']='pause';self.held()
    def test_foreign_control_task_actor_request_hash_holds(self):
        self.values[('lab_operation',self.control)]['actor']='other-admin';self.held()
    def test_envelope_for_other_run_or_installation_holds(self):
        self.envelope['arguments']['run_id']='lab_'+'f'*32;self.held()
    def test_summary_wrong_owner_mode_action_schema_fields_holds(self):
        proof=self.row['stop_applied']
        for field,value in [('schema','OTHER'),('mode','MONOTONIC_CONTROL_REQUEST_PERSISTED'),('action','pause'),('run_id','lab_'+'f'*32),('start_job_id','lab_'+'f'*32),('control_job_id','not-a-job')]:
            with self.subTest(field=field):
                old=proof[field];proof[field]=value;self.held();proof[field]=old
        proof['verified']=True;self.held()
    def test_private_proof_ref_canonical_path_and_hash_required(self):
        proof=self.row['stop_applied']
        for field in ('control_commit_ref','owner_commit_ref'):
            original=copy.deepcopy(proof[field]);proof[field]['path']+='.';self.held();proof[field]=copy.deepcopy(original)
            proof[field]['sha256']='A'*64;self.held();proof[field]=original
    def test_exit_publication_or_attempt_absence_holds(self):
        for field,value in [('process_alive',True),('process_exited',False),('attempt',True),('state','unknown')]:
            old=self.row[field];self.row[field]=value;self.held();self.row[field]=old
        self.row['publication']['verified']=False;self.held()
    def test_publication_manifest_must_match_exact_derived_proof(self):
        self.row['stop_applied']['publication_manifest_sha256']='a'*64;self.held()
    def test_start_source_association_or_mapping_drift_holds(self):
        self.started['association_sha256']='9'*64;self.held()
    def test_start_envelope_static_binding_must_match_after_expiry(self):
        self.start_envelope['arguments']['mapping_sha256']='9'*64
        self.started['envelope_sha256']=digest(self.start_envelope)
        self.values[(self.ns['CONTROL_DELIVERY'],self.control)]['start_delivery_sha256']=digest(self.started)
        self.held()
    def test_default_generic_row_cannot_substitute_proof(self):
        self.live['runtime']['school']['runs']=[copy.deepcopy(self.row)]
        self.live['runtime']['school']['campaign_execute']['runs']=[];self.held()
    def test_stale_or_offline_poll_holds(self):
        self.live['stale']=True;self.held();self.live.update(stale=False,connectivity='offline');self.held()
    def test_no_owned_delivery_or_nonstop_intent_legacy_behavior(self):
        self.assertFalse(self.unresolved('run'))
        self.values.pop((self.ns['DELIVERY'],self.start));self.assertFalse(self.unresolved())


if __name__=='__main__':unittest.main()
