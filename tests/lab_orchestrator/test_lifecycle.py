"""Explicit simulation of controller faults; no native/model/ingestion work."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator import contracts, transport
from services.lab_orchestrator.worker import run_once
from spl_qlora_model_lab.store import Conflict, Ledger


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'existing-model-lab.sqlite3'
        self.c=Controller(self.path)

    def queue(self,request='test-request-0001'):
        return self.c.queue('inventory',{},'fixture-admin',request)

    def test_concurrent_duplicate_dispatch_has_one_authoritative_record(self):
        with ThreadPoolExecutor(max_workers=5) as pool:
            result=list(pool.map(lambda _:self.queue(),range(10)))
        self.assertEqual(len({r['id'] for r in result}),1)
        self.assertEqual(len(self.c.jobs()),1)
        with self.assertRaises(Conflict):
            self.c.queue('worker_readiness',{'worker':'jupiter'},'fixture-admin','test-request-0001')

    def test_receipt_cannot_change_frozen_actor_arguments_or_registry(self):
        self.queue();task=self.c.ledger.claim('worker',operations=True)
        spec=self.c.ledger.get('lab_operation',task['run_id'])
        receipt={'schema_version':contracts.VERSION,'job_id':task['run_id'],'case_id':task['case_id'],
                 'operation':spec['operation'],'arguments':spec['arguments'],'actor':spec['actor'],
                 'registry_sha256':spec['registry_sha256'],'outcome':'completed','result':{'mode':'SIMULATED'},
                 'started_at':1.0,'finished_at':2.0,'evidence_class':'diagnostic_development','training_started':False}
        for key,value in [('actor','forged-admin'),('registry_sha256','a'*64),('operation','companion_regression')]:
            bad=dict(receipt,**{key:value})
            with self.subTest(field=key),self.assertRaises(Conflict):self.c.ledger.finish_operation(task,bad)
        self.c.ledger.finish_operation(task,receipt)
        self.assertEqual(self.c.ledger.receipt_count(task['run_id']),1)

    def test_model_and_operation_workers_cannot_claim_each_others_tasks(self):
        j=self.queue();self.c.ledger.create_run('model-run','model-campaign','real-checkpoint',['model-case'])
        self.assertEqual(self.c.ledger.claim('model-owner')['run_id'],'model-run')
        self.assertEqual(self.c.ledger.claim('operation-owner',operations=True)['run_id'],j['id'])
        self.assertEqual([r['id'] for r in self.c.ledger.runs()],['model-run'])
        self.assertEqual([r['id'] for r in self.c.ledger.runs(operations=True)],[j['id']])

    def test_pause_resume_cancel_revoke_actual_fenced_lease(self):
        j=self.queue();task=self.c.ledger.claim('worker',operations=True)
        self.c.control(j['id'],'pause','fixture-admin')
        with self.assertRaises(Conflict):self.c.ledger.heartbeat(task)
        self.assertIsNone(self.c.ledger.claim('other',operations=True))
        self.c.control(j['id'],'resume','fixture-admin')
        fresh=self.c.ledger.claim('other',operations=True)
        self.assertNotEqual(task['lease'],fresh['lease'])
        self.c.control(j['id'],'cancel','fixture-admin')
        with self.assertRaises(Conflict):self.c.ledger.heartbeat(fresh)
        self.assertEqual(self.c.inspect(j['id'])['state'],'canceled')

    def test_restart_preserves_immutable_receipt_and_attribution(self):
        j=self.queue()
        result=run_once(self.c,execute=lambda *_:{'outcome':'completed','fixture':'SIMULATED_NO_NATIVE_WORK'})
        before=result['completion_digest']
        reopened=Controller(self.path).inspect(j['id'])
        self.assertEqual(reopened['completion_digest'],before)
        self.assertEqual(reopened['receipts'][0]['actor'],'fixture-admin')
        self.assertEqual(reopened['receipts'][0]['result']['fixture'],'SIMULATED_NO_NATIVE_WORK')
        self.assertFalse(reopened['receipts'][0]['training_started'])
        self.assertIsNone(run_once(Controller(self.path)))

    def test_expired_lease_recovers_and_stale_completion_is_rejected(self):
        self.queue();clock=[1000.0];self.c.ledger.clock=lambda:clock[0]
        # The queued task was created with the real clock; make it available in
        # this explicit simulated time domain before claiming.
        with self.c.ledger.transaction() as db:db.execute('UPDATE tasks SET available=0')
        task=self.c.ledger.claim('old',lease_seconds=5,operations=True)
        clock[0]+=6
        self.assertEqual(self.c.jobs()[0]['state'],'needs_reconciliation')
        fresh=self.c.ledger.claim('new',operations=True)
        with self.assertRaises(Conflict):self.c.ledger.heartbeat(task)
        self.assertEqual(fresh['attempt'],2)

    def test_reserved_external_attempt_is_not_replayed_after_simulated_crash(self):
        self.queue();task=self.c.ledger.claim('crashed',lease_seconds=1,operations=True)
        self.c.reserve(task,events=52,canaries=1,search_jobs=8)
        with self.c.ledger.transaction() as db:db.execute('UPDATE tasks SET lease_until=0')
        execute=mock.Mock(side_effect=AssertionError('Must never redispatch uncertain external work'))
        result=run_once(Controller(self.path),execute=execute)
        execute.assert_not_called()
        self.assertEqual(result['state'],'needs_reconciliation')
        self.assertEqual(self.c.consumed()['events'],52)

    def test_validation_budget_cannot_be_raised_by_request_or_parallel_claim(self):
        for i in range(4):self.queue('budget-request-'+str(i))
        tasks=[self.c.ledger.claim(str(i),operations=True) for i in range(4)]
        def reserve(task):
            try:self.c.reserve(task,canaries=1,events=100,search_jobs=10,model_calls=2);return True
            except Conflict:return False
        with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(reserve,tasks))
        self.assertEqual(sum(results),3)
        self.assertEqual(self.c.consumed(),{'canaries':3,'events':300,'search_jobs':30,'model_calls':6,'companion_cases':0})
        with self.assertRaises(ValueError):self.c.reserve(tasks[0],events=-1)

    def test_driver_exception_secrets_are_not_persisted_or_returned(self):
        self.queue();execute=mock.Mock(side_effect=RuntimeError('SENTINEL_PRIVATE_SECRET'))
        result=run_once(self.c,execute=execute)
        self.assertEqual(result['state'],'failed')
        self.assertNotIn('SENTINEL_PRIVATE_SECRET',json.dumps(result))
        self.assertNotIn('SENTINEL_PRIVATE_SECRET',self.path.read_bytes().decode(errors='ignore'))

    def test_offline_dependency_receipt_is_blocked_and_other_job_runs(self):
        self.queue('blocked-inventory-0001')
        first=run_once(self.c,execute=mock.Mock(side_effect=transport.AccessBlocked('offline','REMOTE_TIMEOUT')))
        self.assertEqual(first['state'],'blocked')
        self.assertEqual(first['receipts'][0]['result']['availability'],'offline')
        self.queue('independent-inventory-0002')
        second=run_once(self.c,execute=lambda *_:{'outcome':'completed','mode':'SIMULATED'})
        self.assertEqual(second['state'],'completed')


class ClosedContracts(unittest.TestCase):
    def test_arbitrary_commands_and_unfrozen_splits_are_rejected(self):
        cases=[('exec',{'command':'uname -a'}),('inventory',{'command':'id'}),
               ('curriculum_verify',{'release':'../../private'}),
               ('curriculum_compatibility',{'release':contracts.RELEASE,'worker':'jupiter','export':'protected-final-test'}),
               ('worker_readiness',{'worker':'192.0.2.45'}),
               ('native_development',{'scenario_id':'id;whoami'}),
               ('model_probe',{'worker':'jupiter','model':'$(id)'})]
        for operation,args in cases:
            with self.subTest(operation=operation),self.assertRaises(ValueError):contracts.validate_operation(operation,args)

    def test_host_key_mismatch_fails_closed_without_password_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'id_ed25519_49').touch()
            p=mock.MagicMock();p.__enter__.return_value=p
            p.communicate.return_value=(b'',b'Host key verification failed.');p.returncode=255
            with mock.patch.object(transport,'SSH_ROOT',root),mock.patch.object(transport.subprocess,'Popen',return_value=p) as spawn:
                with self.assertRaises(transport.AccessBlocked) as raised:transport.execute('curriculum',['hostname'])
            self.assertEqual(raised.exception.code,'SSH_HOST_IDENTITY_REJECTED')
            argv=spawn.call_args.args[0]
            self.assertIn('StrictHostKeyChecking=yes',argv);self.assertIn('ForwardAgent=no',argv);self.assertIn('BatchMode=yes',argv)

    def test_unreadable_key_storage_is_auth_blocked_before_connection(self):
        with mock.patch.object(transport.Path,'exists',side_effect=PermissionError('fixture directory access')),mock.patch.object(transport.subprocess,'Popen') as spawn:
            with self.assertRaises(transport.AccessBlocked) as raised:transport.execute('curriculum',['hostname'])
        self.assertEqual(raised.exception.code,'SSH_KEY_STORAGE_UNREADABLE')
        self.assertEqual(raised.exception.state,'authentication_blocked');spawn.assert_not_called()

    def test_missing_key_is_precise_and_does_not_connect(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(transport,'SSH_ROOT',Path(directory)),mock.patch.object(transport.subprocess,'Popen') as spawn:
            with self.assertRaises(transport.AccessBlocked) as raised:transport.execute('rpi3',['hostname'])
        self.assertEqual(raised.exception.code,'SSH_KEY_NOT_BOOTSTRAPPED');spawn.assert_not_called()

    def test_remote_timeout_is_bounded_and_child_is_reaped(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'id_ed25519_49').touch();p=mock.MagicMock();p.__enter__.return_value=p;p.pid=777
            p.communicate.side_effect=[subprocess.TimeoutExpired('fixture-ssh',1),(b'',b'')]
            with mock.patch.object(transport,'SSH_ROOT',root),mock.patch.object(transport.subprocess,'Popen',return_value=p),mock.patch.object(transport.os,'killpg') as kill:
                with self.assertRaises(transport.AccessBlocked) as raised:transport.execute('curriculum',['hostname'],timeout=1)
            self.assertEqual(raised.exception.code,'REMOTE_TIMEOUT');kill.assert_called_once();self.assertEqual(p.communicate.call_count,2)


if __name__=='__main__':unittest.main()
