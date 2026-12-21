"""Independent local original-SQLite composition; no real Controller or transport."""
import ast,copy,hashlib,importlib.util,json,re,sys,types,unittest,sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

OP=Path(__file__).resolve().parents[2]
CAND=OP/'services/lab_orchestrator/school_campaign_execute.py'
BASE=Path(__file__).resolve().parent/'fixtures/school_campaign_execute_before_quiescent_stop.py'
EVID=OP
STORE=EVID/'spl_qlora_model_lab/store.py'
FIXED=OP/'services/lab_orchestrator/school_campaign_fixed_reservation.py'
CONTROLLER=EVID/'services/lab_orchestrator/controller.py'
CONTRACTS=OP/'services/lab_orchestrator/contracts.py'


def selected(path,ns,names=None):
    tree=ast.parse(path.read_bytes())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.Assign,ast.Import))
           or isinstance(n,ast.ImportFrom) and n.level==0 and n.module=='pathlib']
    if names is not None:nodes=[n for n in nodes if isinstance(n,ast.FunctionDef) and n.name in names]
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(path),'exec'),ns)
    return ns


class ActualSQLiteComposition(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        ns={'__name__':'original_sqlite_fixture','__file__':str(STORE)}
        exec(compile(STORE.read_bytes(),str(STORE),'exec'),ns)
        self.store=types.SimpleNamespace(**ns)
        connections=[];original_connect=ns['Ledger']._connect
        def tracked(instance):
            conn=original_connect(instance);connections.append(conn);return conn
        ns['Ledger']._connect=tracked
        self.addCleanup(lambda:[conn.close() for conn in connections])
        tick=[1000]
        ledger=ns['Ledger'](self.root/'ledger.sqlite3',min_free_bytes=0,clock=lambda:tick[0])
        self.ledger=ledger;digest=ns['digest'];self.digest=digest
        contract={'__name__':'services.lab_orchestrator.contracts','__package__':'services.lab_orchestrator'}
        exec(compile(CONTRACTS.read_bytes(),str(CONTRACTS),'exec'),contract)
        c=types.SimpleNamespace(ledger=ledger,registry_path=self.root/'registry.json')
        c.registry_path.write_text(json.dumps({'schema_version':'LEGION_HOSTS_V1','campaign_id':'fictional-campaign',
            'limits':{k:100 for k in ('canaries','events','model_calls','search_jobs','companion_cases')}}))
        methods={'hashlib':hashlib,'json':json,'re':re,'time':types.SimpleNamespace(time=lambda:1000),
                 'VERSION':contract['VERSION'],'CHECKPOINT':contract['CHECKPOINT'],'JOB_ID':contract['JOB_ID'],
                 'validate_operation':contract['validate_operation'],'Conflict':ns['Conflict']}
        original=next(n for n in ast.parse(CONTROLLER.read_bytes()).body if isinstance(n,ast.ClassDef) and n.name=='Controller')
        names=('queue','registry','inspect','reserve')
        for node in original.body:
            if isinstance(node,ast.FunctionDef) and node.name in names:
                exec(compile(ast.Module(body=[node],type_ignores=[]),str(CONTROLLER),'exec'),methods)
                setattr(c,node.name,types.MethodType(methods[node.name],c))
        self.c=c
        fixed=selected(FIXED,{'Conflict':ns['Conflict'],'canonical':ns['canonical'],'digest':digest})
        self.fixed=types.SimpleNamespace(**fixed)
        n=selected(CAND,{'__package__':'services.lab_orchestrator','__name__':'independent_sqlite_stop_candidate',
            'digest':digest,'Conflict':ns['Conflict'],'JOB_ID':contract['JOB_ID']})
        n['fixed']=self.fixed
        n['school']=types.SimpleNamespace(get=lambda c,p:{'id':p,'intent':'stop'})
        self.n=n;rid='lab_'+'a'*32;actor='fixture-admin';self.rid=rid
        early={}
        for name in ('services','services.lab_orchestrator'):
            early[name]=types.ModuleType(name);early[name].__path__=[]
        candidate_module=types.ModuleType('services.lab_orchestrator.school_campaign_execute')
        candidate_module.validate_arguments=n['validate_arguments'];early[candidate_module.__name__]=candidate_module
        ep=patch.dict(sys.modules,early);ep.start();self.addCleanup(ep.stop)
        ctl=c.queue('school_control',{'operation_id':rid,'action':'stop'},actor,'focused-stop-'+rid[4:]+'-7')
        args=dict(program_id=n['PROGRAM'],decision_session=n['SESSION'],binding_sha256='1'*64,
                  mapping_sha256='2'*64,kind='train',nonce='e'*32,issued_at=100,expires_at=200)
        tick[0]=1001
        start=c.queue(n['OPERATION'],args,actor,'school-'+rid[4:]);self.start=start['id'];self.jid=ctl['id']
        op={'id':rid,'program_id':n['PROGRAM'],'worker':'jupiter','kind':'train','cost':{'loads':1,'updates':32,'exposures':128},'payload':{'fixture':True}}
        owner={'id':rid,'program_id':n['PROGRAM'],'worker':'jupiter','kind':'train','job_id':self.start,
               'actor':actor,'request_id':'school-'+rid[4:],'operation_sha256':digest(op)}
        self.owner=owner
        ledger.put('school_operation',rid,op);ledger.put(self.fixed.ASSOCIATION,rid,owner)
        with ledger.transaction() as db:
            ledger._event(db,n['PROGRAM'],'PROGRAM_RESERVED',op)
            ledger._event(db,n['PROGRAM'],self.fixed.OWNER_EVENT,owner)
        model={key:('1'*64 if key=='worker_binding_sha256' else '2'*64 if key=='mapping_sha256' else
                '3'*64 if key=='handler_source_sha256' else '4'*64 if key=='observation_source_sha256' else '9'*64)
                for key in n['MODEL_FIELDS']}
        model.update(schema='JUPITER_FIXED_MODEL_BINDING_V1',program_id=n['PROGRAM'],decision_session=n['SESSION'],
                     installation_id=n['INSTALLATION'],execution_enabled=True)
        start_env=dict(job_id=self.start,installation_id=n['INSTALLATION'],operation=n['OPERATION'],arguments=args)
        started=dict(program_id=n['PROGRAM'],operation_id=rid,job_id=self.start,envelope_sha256=digest(start_env),
                     association_sha256=digest(owner),reservation_sha256=digest(op),model_binding=model,
                     model_reservation={'operation_id':rid,'reservation_sha256':digest(op),'cost':op['cost']},authenticated_readiness={'fictional':True})
        ledger.put(n['DELIVERY'],self.start,started);ledger.put('lab_worker_dispatch',self.start,start_env)
        task=ledger.claim('fictional-controller-worker',operations=True,lease_seconds=360)
        self.assertEqual(task['run_id'],self.jid)
        record=ledger.get('lab_operation',self.jid)
        # Original unchanged control() performs actual task/lease fence and atomically
        # stores real seven-field CONTROL_DELIVERY + exact outgoing envelope. Only
        # bounded result polling is suppressed; there is no actual HTTP worker.
        wait=n['wait_for_result'];n['wait_for_result']=lambda *a:{'fictional_pending':True}
        try:self.assertEqual(n['control'](c,task,record),{'fictional_pending':True})
        finally:n['wait_for_result']=wait
        self.ack=dict(job_id=self.jid,operation='school_control',outcome='completed',code='SCHOOL_FIXED_CONTROL_APPLIED')
        source=dict(program_id=n['PROGRAM'],installation_id=n['INSTALLATION'],binding_sha256='1'*64,mapping_sha256='2'*64,
                    handler_source_sha256='3'*64,observation_source_sha256='4'*64,enrolled_job_id=self.start,run_id=rid)
        proof=dict(schema='ROOT_BOUND_FOCUSED_STOP_APPLIED_V1',mode='STOP_APPLIED_ALREADY_QUIESCENT',action='stop',
            run_id=rid,start_job_id=self.start,control_job_id=self.jid,
            control_commit_ref={'path':str(n['WORKER']/'jobs'/(self.jid+'-focused-control-commit.json')),'sha256':'5'*64},
            owner_commit_ref={'path':str(n['WORKER']/'jobs'/(self.start+'-focused-owner-commit.json')),'sha256':'6'*64},
            publication_manifest_sha256='7'*64,control_writer_source_sha256='8'*64)
        self.row=dict(id=rid,state='paused',kind='train',attempt=1,process_alive=False,process_exited=True,
                      publication={'verified':True,'attempt':1,'manifest_sha256':'7'*64},stop_applied=proof)
        self.live=dict(connectivity='online',stale=False,runtime={'school':{'runs':[],
            'campaign_execute':{'runs':[{'source':source,'observation':self.row}]}}})
        modules={}
        for name in ('services','services.lab_orchestrator'):
            modules[name]=types.ModuleType(name);modules[name].__path__=[]
        outbound=types.ModuleType('services.lab_orchestrator.outbound_worker');outbound.observation=lambda c:copy.deepcopy(self.live)
        modules[outbound.__name__]=outbound
        patcher=patch.dict(sys.modules,modules);patcher.start();self.addCleanup(patcher.stop)
        self.state={'id':n['PROGRAM'],'intent':'stop'}
        self.assertEqual(set(ledger.get(n['CONTROL_DELIVERY'],self.jid)),
            {'program_id','operation_id','job_id','envelope_sha256','association_sha256','reservation_sha256','start_delivery_sha256'})
        self.assertEqual(ledger.get('lab_worker_dispatch',self.jid)['arguments'],{'run_id':rid,'control':'stop'})

    def unresolved(self):return self.n['unresolved_owned_controls'](self.c,self.state)
    def snapshot(self):
        with self.ledger._connect() as db:
            return {table:[tuple(r) for r in db.execute('SELECT * FROM '+table+' ORDER BY rowid')]
                    for table in ('entities','events','runs','tasks','receipts','attempts')}
    def acknowledge(self):self.ledger.put('lab_worker_result',self.jid,self.ack)
    def test_real_original_sqlite_delivery_and_ack_only_then_unchanged_paused_settles_readonly(self):
        self.assertTrue(self.unresolved());self.acknowledge();before=self.snapshot()
        self.assertFalse(self.unresolved());self.assertEqual(self.snapshot(),before);self.assertEqual(self.row['state'],'paused')
        record=self.ledger.get('lab_operation',self.jid)
        self.assertEqual(self.jid,'lab_'+hashlib.sha256((record['actor']+'\0'+record['request_id']).encode()).hexdigest()[:32])
    def test_original_sqlite_control_graph_is_immutable_and_predicate_readonly(self):
        self.acknowledge()
        for kind in ('lab_worker_dispatch','lab_operation','lab_worker_result'):
            with self.subTest(kind=kind):
                before=self.snapshot()
                with self.assertRaises(sqlite3.IntegrityError):
                    with self.ledger.transaction() as db:db.execute('DELETE FROM entities WHERE kind=? AND id=?',(kind,self.jid))
                self.assertEqual(self.snapshot(),before);self.assertFalse(self.unresolved())
    def test_actual_sqlite_reservation_digest_corruption_is_prevented(self):
        self.acknowledge();before=self.snapshot()
        with self.assertRaises(sqlite3.IntegrityError):
            with self.ledger.transaction() as db:
                db.execute("UPDATE entities SET body='{}' WHERE kind=? AND id=?",('school_operation',self.rid))
        self.assertEqual(self.snapshot(),before);self.assertFalse(self.unresolved())
    def test_actual_wrong_terminal_ack_never_settles(self):
        self.ledger.put('lab_worker_result',self.jid,{**self.ack,'outcome':'blocked'})
        before=self.snapshot();self.assertTrue(self.unresolved());self.assertEqual(self.snapshot(),before)
    def test_source_or_exit_or_pub_drift_holds_real_graph(self):
        self.acknowledge()
        for name,value in [('process_exited',False),('attempt',True),('process_alive',True)]:
            old=self.row[name];self.row[name]=value;self.assertTrue(self.unresolved());self.row[name]=old
        self.live['runtime']['school']['campaign_execute']['runs'][0]['source']['observation_source_sha256']='f'*64
        with self.assertRaises(self.store.Conflict):self.unresolved()


if __name__=='__main__':unittest.main()
