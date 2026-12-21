"""Fictional bodies in ORIGINAL temporary SQLite; no Controller/transport calls.

Accepted fixtures substitute only the private historical digest pins because
historical answer bodies are deliberately not copied into this source stage.
Production identity constants and actual metadata manifest linkage are checked
separately. All negative state tests use original immutable Ledger/schema.
"""
import ast
import contextlib
import copy
import gc
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

STAGE = Path(__file__).resolve().parents[2]
SOURCE = STAGE / 'services/lab_orchestrator/school_campaign_fixed_reservation.py'
BASELINE = STAGE / 'tests/fixtures/jupiter_native_predecessor_reservation_original.py'
STORE = STAGE / 'spl_qlora_model_lab/store.py'

from spl_qlora_model_lab import store
from services.lab_orchestrator import school, school_campaign_fixed_reservation as m
from services.lab_orchestrator import school_review_recovery as retry

assert hashlib.sha256(STORE.read_bytes()).hexdigest() == '5695522bc0dc9004c23743ec1a2da7750099de3b4a9493eb902cb96a6252a38c'
PRODUCTION_PINS = copy.deepcopy(m._NATIVE_PINS)


def graph():
    """Fictional answer-free native graph; stable actual IDs only for branch selection."""
    payload = dict(comparison_id=m._NATIVE_COMPARISON, model_loads=0,
                   training_updates=0, new_responses=0, records=['FIXTURE_NO_ANSWERS'])
    op = dict(id=m._NATIVE_ID, program_id=m.PROGRAM, worker='jupiter', kind='native',
              key='boundary-8-native', job_id=m._NATIVE_JOB, payload=payload,
              cost={'native_searches': 11}, authorization_sha256='a'*64, syllabus_sha256='b'*64)
    outcome = {'state': 'failed', 'records': ['FIXTURE_UNKNOWN_RETAINED']}
    result = dict(id=m._NATIVE_ID, state='failed', result=outcome, finished_at=123.0,
                  activity='FIXTURE_ORIGINAL_FAILED_NATIVE')
    comparison = dict(id=m._NATIVE_JOB, plan_id=m._NATIVE_ID,
                      comparison_id=m._NATIVE_COMPARISON,
                      bundle_sha256=store.digest(payload), result=copy.deepcopy(outcome))
    reconciliation = dict(id=m._NATIVE_JOB, plan_id=m._NATIVE_ID,
                          comparison_id=m._NATIVE_COMPARISON,
                          bundle_sha256=store.digest(payload),
                          original_receipt_sha256=store.digest(comparison),
                          searches_new=10, searches_total=11, records=['FIXTURE_UNKNOWN_RETAINED'])
    manifest = dict(artifact_kind='saved_answer_native_benchmark',
                    files={'evidence.json': store.digest(comparison)})
    publication = dict(id=m._NATIVE_JOB, manifest_sha256=store.digest(manifest),
                       path=m._NATIVE_NAS, verified_at=123.5)
    spec = dict(id=m._NATIVE_JOB, operation='school_execute',
                arguments={'operation_id': m._NATIVE_ID}, actor='admin',
                request_id='school-'+m._NATIVE_ID[4:], registry_sha256='c'*64)
    return dict(operation=op, result=result, comparison=comparison,
                reconciliation=reconciliation, publication=publication, spec=spec)


def pins(g):
    p = {k: store.digest(g[k]) for k in ('operation', 'result', 'comparison', 'reconciliation', 'publication')}
    p.update(comparison_result=store.digest(g['comparison']['result']),
             bundle=store.digest(g['operation']['payload']),
             manifest=store.digest({'artifact_kind':'saved_answer_native_benchmark',
                                    'files':{'evidence.json':store.digest(g['comparison'])}}))
    return p


def snapshot(ledger):
    with ledger._connect() as db:
        return list(db.iterdump())


class NativePredecessorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='FICTIONAL-native-predecessor-')
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(gc.collect)  # Original Ledger read contexts rely on GC for close on Windows.
        self.serial = 0
        self.s = dict(id=m.PROGRAM, worker='jupiter', actor='admin', intent='run',
                      control_revision=6, phase='Blocked', decision={'veto':True},
                      authorization='a'*64, syllabus_sha256='b'*64,
                      active=[m._NATIVE_ID], history=['UNCHANGED_FIXTURE_HISTORY'])

    def build(self, g=None, *, skip=(), run_state='COMPLETED', task_state='COMPLETED',
              fields=None, reserved=1, extra_task=False, run=True, task=True):
        self.serial += 1
        ledger = store.Ledger(Path(self.temp.name)/str(self.serial)/'isolated.db', min_free_bytes=0)
        g = graph() if g is None else copy.deepcopy(g)
        for name, kind, oid in (
            ('operation','school_operation',m._NATIVE_ID), ('result','school_result',m._NATIVE_ID),
            ('comparison','school_native_comparison_evidence',m._NATIVE_JOB),
            ('reconciliation','school_native_saved_answer_reconciliation',m._NATIVE_ID),
            ('publication','studio_native_publication',m._NATIVE_JOB),
            ('spec','lab_operation',m._NATIVE_JOB)):
            if name not in skip: ledger.put(kind,oid,g[name])
        with ledger.transaction() as db:
            if run:
                db.execute('INSERT INTO runs(id,campaign_id,checkpoint_id,state,created,updated) VALUES(?,?,?,?,?,?)',
                           (m._NATIVE_JOB,'FICTIONAL_CAMPAIGN','LEGION_OPERATION_V1',run_state,1,2))
            if task:
                db.execute('INSERT INTO tasks(run_id,case_id,state,available) VALUES(?,?,?,?)',
                           (m._NATIVE_JOB,m._NATIVE_JOB,task_state,1))
                for key,value in (fields or {}).items():
                    assert key in {'owner','lease','lease_until','case_id'}
                    db.execute('UPDATE tasks SET '+key+'=? WHERE run_id=?',(value,m._NATIVE_JOB))
            if extra_task:
                db.execute('INSERT INTO tasks(run_id,case_id,state,available) VALUES(?,?,?,?)',
                           (m._NATIVE_JOB,'unexpected-case','COMPLETED',1))
            for _ in range(reserved): ledger._event(db,m.PROGRAM,'PROGRAM_RESERVED',g['operation'])
        return types.SimpleNamespace(ledger=ledger),g

    def check(self, c, g, *, expected=None, s=None, old=None):
        with patch.object(m,'_NATIVE_PINS',pins(g) if expected is None else expected):
            return m._prior_active_settled(c,self.s if s is None else s,m._NATIVE_ID,
                                            {**g['operation'],**g['result']} if old is None else old)

    def test_real_sqlite_native_ack_accepts_without_writes_or_semantic_regrading(self):
        c,g = self.build(); before=snapshot(c.ledger)
        self.assertIsNone(self.check(c,g))
        self.assertEqual(snapshot(c.ledger),before)
        self.assertEqual(c.ledger.get('school_result',m._NATIVE_ID)['state'],'failed')
        self.assertEqual(c.ledger.list('school_publication'),[])
        self.assertEqual(c.ledger.get('school_native_saved_answer_reconciliation',m._NATIVE_ID)['records'],['FIXTURE_UNKNOWN_RETAINED'])

    def test_real_metadata_manifest_link_and_production_pins(self):
        manifest={'artifact_kind':'saved_answer_native_benchmark','files':{'evidence.json':PRODUCTION_PINS['comparison']}}
        self.assertEqual(store.digest(manifest),'62d80223516670cb1a1a72f9fcd10cd48292221882ebcd3c478962e73d04cf60')
        self.assertEqual(store.digest(manifest),PRODUCTION_PINS['manifest'])
        self.assertEqual(PRODUCTION_PINS['publication'],'642eb13b0e4a920a0b5e5fe53a4d044a504c97fe5f05622302a31c739131ce93')
        self.assertEqual(PRODUCTION_PINS,{
            'operation':'d2035a37eb49ab7eb30b03cbf10dae22e9b4c76fdd68f91c1e15ad24121ecdb6',
            'result':'0afe9ba6cf999ad06ca97b8274a563a8df8a433a429933954346f45c685610b6',
            'comparison':'a659ec8df0f71703c7d22c621135f3b1bf9cc0bda327f3d88c00d5fe4a61124e',
            'comparison_result':'bdefe9f57ab5f59dbf049624fd82f82dfd4757756d523665743daee668583258',
            'reconciliation':'08dc67d5a714731bb21fc1f6c12b210355e90bb113b2a65fc6cacb611791e7ca',
            'bundle':'19d95c67a1ed9e77176cb1228a9005eb053758a8e408ff0f2ed0671b1ac26a2f',
            'publication':'642eb13b0e4a920a0b5e5fe53a4d044a504c97fe5f05622302a31c739131ce93',
            'manifest':'62d80223516670cb1a1a72f9fcd10cd48292221882ebcd3c478962e73d04cf60'})
        c,g=self.build()
        with self.assertRaises(store.Conflict): self.check(c,g,expected=PRODUCTION_PINS)

    def test_every_required_entity_missing_is_hold(self):
        for name in ('operation','result','comparison','reconciliation','publication','spec'):
            with self.subTest(name=name):
                c,g=self.build(skip={name});before=snapshot(c.ledger)
                with self.assertRaises(store.Conflict):self.check(c,g)
                self.assertEqual(snapshot(c.ledger),before)

    def test_full_digest_pins_refuse_each_body_drift(self):
        for name in ('operation','result','comparison','reconciliation','publication'):
            with self.subTest(name=name):
                g=graph();expected=pins(g);g[name]['unreviewed']='DRIFT'
                c,g=self.build(g);before=snapshot(c.ledger)
                with self.assertRaises(store.Conflict):self.check(c,g,expected=expected)
                self.assertEqual(snapshot(c.ledger),before)

    def test_semantic_identity_drift_even_with_fixture_digest_resealed(self):
        cases=[('operation','id','foreign'),('operation','program_id','foreign'),
               ('operation','kind','train'),('operation','key','other'),('operation','worker','other'),
               ('operation','job_id','foreign'),('operation','authorization_sha256','d'*64),
               ('operation','syllabus_sha256','e'*64),('result','state','completed'),
               ('result','publication',{'verified':True}),('result','attempt',1),
               ('comparison','plan_id','foreign'),('comparison','id','foreign'),
               ('comparison','comparison_id','foreign'),('comparison','bundle_sha256','f'*64),
               ('reconciliation','plan_id','foreign'),('reconciliation','id','foreign'),
               ('reconciliation','comparison_id','foreign'),('reconciliation','bundle_sha256','f'*64),
               ('reconciliation','original_receipt_sha256','0'*64),
               ('reconciliation','searches_new',11),('reconciliation','searches_total',12),
               ('reconciliation','searches_new',True),('reconciliation','searches_total',True),
               ('publication','id','foreign'),('publication','path','/other/archive'),
               ('publication','manifest_sha256','f'*64),('publication','verified',True),
               ('publication','verified_at',True),('publication','verified_at',0),
               ('publication','verified_at',-1),('publication','verified_at','123'),
               ('spec','operation','school_campaign_execute'),('spec','arguments',{'operation_id':'foreign'}),
               ('spec','actor','other'),('spec','request_id','other-request'),('spec','id','foreign')]
        for name,key,value in cases:
            with self.subTest(name=name,key=key,value=value):
                g=graph();g[name][key]=value;c,g=self.build(g);before=snapshot(c.ledger)
                with self.assertRaises(store.Conflict):self.check(c,g)
                self.assertEqual(snapshot(c.ledger),before)

    def test_model_cost_and_bool_zero_never_enter_native_branch(self):
        for cost in ({'native_searches':10},{'native_searches':11,'loads':0},
                     {'native_searches':True},{'loads':1}):
            with self.subTest(cost=cost):
                g=graph();g['operation']['cost']=cost;c,g=self.build(g)
                with self.assertRaises(store.Conflict):self.check(c,g)
        for key in ('model_loads','training_updates','new_responses'):
            for value in (True,1,-1,0.0,None):
                with self.subTest(key=key,value=value):
                    g=graph();g['operation']['payload'][key]=value;c,g=self.build(g)
                    with self.assertRaises(store.Conflict):self.check(c,g)

    def test_result_relation_and_projected_overlay_refused(self):
        g=graph();g['result']['result']={'changed':'NO_REGRADE'};c,g=self.build(g)
        with self.assertRaises(store.Conflict):self.check(c,g)
        c,g=self.build();old={**g['operation'],**g['result'],'publication':{'verified':True}}
        with self.assertRaises(store.Conflict):self.check(c,g,old=old)
        altered=copy.deepcopy(self.s);altered['actor']='foreign'
        with self.assertRaises(store.Conflict):self.check(c,g,s=altered)

    def test_terminal_unleased_original_run_task_and_accounting_only(self):
        cases=[dict(run_state='RUNNING'),dict(run_state='CANCELLED'),
               dict(task_state='QUEUED'),dict(task_state='RUNNING'),dict(task=False),
               dict(fields={'owner':'retained-worker'}),dict(fields={'lease':'token'}),
               dict(fields={'lease_until':0}),dict(extra_task=True),
               dict(fields={'case_id':'foreign'}),dict(reserved=0),dict(reserved=2),
               dict(run=False,task=False)]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                c,g=self.build(**kwargs);before=snapshot(c.ledger)
                with self.assertRaises(store.Conflict):self.check(c,g)
                self.assertEqual(snapshot(c.ledger),before)

    def test_original_checkpoint_and_entity_storage_integrity_cannot_drift(self):
        c,g=self.build()
        with c.ledger.transaction() as db:
            db.execute('UPDATE runs SET checkpoint_id=? WHERE id=?',('foreign',m._NATIVE_JOB))
        with self.assertRaises(store.Conflict):self.check(c,g)
        c,g=self.build(skip={'publication'})
        with c.ledger.transaction() as db:
            db.execute('INSERT INTO entities VALUES(?,?,?,?,?)',
                       ('studio_native_publication',m._NATIVE_JOB,'f'*64,store.canonical(g['publication']),1))
        with self.assertRaisesRegex(store.Conflict,'Immutable entity digest differs'):self.check(c,g)

    def test_gpu_and_unrelated_native_publication_guard_unchanged(self):
        for kind in ('train','assess','baseline','native','review'):
            for verified in (False,None,1,'true'):
                with self.subTest(kind=kind,verified=verified):
                    old=dict(id='unrelated',kind=kind,program_id=m.PROGRAM,state='failed',publication={'verified':verified})
                    with self.assertRaises(store.Conflict):m._prior_active_settled(None,self.s,'unrelated',old)
            old=dict(id='unrelated',kind=kind,program_id=m.PROGRAM,state='failed',publication={'verified':True})
            self.assertIsNone(m._prior_active_settled(None,self.s,'unrelated',old))
        for old in (dict(program_id='foreign',state='failed',publication={'verified':True}),
                    dict(program_id=m.PROGRAM,state='running',publication={'verified':True})):
            with self.assertRaises(store.Conflict):m._prior_active_settled(None,self.s,'unrelated',old)

    def test_read_snapshot_is_explicit_and_all_sql_in_reader_is_readonly(self):
        c,g=self.build();traces=[];original=c.ledger._connect
        def connected():
            db=original();db.set_trace_callback(traces.append);return db
        with patch.object(c.ledger,'_connect',side_effect=connected):self.check(c,g)
        self.assertEqual(traces[0],'BEGIN')
        self.assertTrue(all(q.split()[0].upper() in {'BEGIN','SELECT','COMMIT'} for q in traces),traces)

    def test_original_accounting_and_other_function_asts_unchanged(self):
        old=ast.parse(BASELINE.read_text());new=ast.parse(SOURCE.read_text())
        oldfuncs={n.name:n for n in old.body if isinstance(n,ast.FunctionDef)}
        newfuncs={n.name:n for n in new.body if isinstance(n,ast.FunctionDef)}
        for name,node in oldfuncs.items():
            if name!='reserve_fixed':self.assertEqual(ast.dump(node),ast.dump(newfuncs[name]),name)
        before=ast.unparse(oldfuncs['reserve_fixed'])
        after=ast.unparse(newfuncs['reserve_fixed'])
        expected="need(old.get('program_id') == PROGRAM and old.get('state') in school.TERMINAL and ((old.get('publication') or {}).get('verified') is True), 'Prior active owner is not settled/published')"
        self.assertIn(expected,before)
        self.assertEqual(before.replace(expected,'_prior_active_settled(c, s, old_id, old)'),after)

    def test_whole_reservation_keeps_original_model_cost_caps_no_queue_or_history_change(self):
        c,g=self.build();original=snapshot(c.ledger)
        plan={'envelope':dict.fromkeys(school.COUNTERS,0)}
        plan['envelope'].update(loads=2,updates=32,exposures=128,responses=12,native_searches=11)
        inputs=dict(original_authorization_sha256=self.s['authorization'],original_syllabus_sha256=self.s['syllabus_sha256'],
                    plan_ref={'fixture':'plan'},runtime_package_ref={'fixture':'runtime'},
                    root_prospective_authority_ref={'fixture':'authority'},runtime_acceptance_ref={'fixture':'accepted'},
                    runtime_publication_ref={'fixture':'published'},operations={k:dict(run_id='lab_'+v*32,
                        configuration_projection_sha256='c'*64,configuration_derivation='focused-worker-derived-v1')
                        for k,v in [('train','2'),('assess','3')]})
        fixed=copy.deepcopy(self.s)
        with patch.multiple(school,locked=lambda c:contextlib.nullcontext(),get=lambda *args:copy.deepcopy(fixed),
                            retained_start=lambda *args:{'actor':'admin'},syllabus=lambda *args:plan,
                            operation=lambda *args:{**g['operation'],**g['result']},create=True), \
             patch.object(m,'_load_inputs',return_value=(inputs,'d'*64)), \
             patch.object(m,'_NATIVE_PINS',pins(g)), \
             patch.object(m,'time',types.SimpleNamespace(time=lambda:1793867000.0)), \
             patch.object(retry,'assert_retry',return_value=None):
            first=m.reserve_fixed(c,'train');second=m.reserve_fixed(c,'assess')
            again=m.reserve_fixed(c,'train')
            self.assertEqual(again,dict(first,created=False))
            self.assertEqual(first['operation']['cost'],{'loads':1,'updates':32,'exposures':128})
            self.assertEqual(second['operation']['cost'],{'loads':1,'responses':12})
            with self.assertRaises(store.Conflict):
                changed=copy.deepcopy(inputs);changed['operations']['train']['run_id']='lab_'+'4'*32
                with patch.object(m,'_load_inputs',return_value=(changed,'d'*64)):m.reserve_fixed(c,'train')
        self.assertEqual(self.s,fixed)
        self.assertEqual(c.ledger.get('school_result',m._NATIVE_ID),g['result'])
        self.assertEqual(c.ledger.get('studio_native_publication',m._NATIVE_JOB),g['publication'])
        self.assertEqual(c.ledger.list('school_publication'),[])
        with c.ledger._connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM runs').fetchone()[0],1)
            # Original fictional native only; never queued new jobs.
            costs=[json.loads(r[0])['cost'] for r in db.execute("SELECT body FROM events WHERE event='PROGRAM_RESERVED'")]
        self.assertEqual(costs,[{'native_searches':11},{'loads':1,'updates':32,'exposures':128},{'loads':1,'responses':12}])
        self.assertNotEqual(original,snapshot(c.ledger))  # Only actual fixture reservations appended.


if __name__=='__main__':unittest.main(verbosity=2)
