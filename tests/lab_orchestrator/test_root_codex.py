"""Isolated root-boundary contracts. Never invokes the real provider or workers."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from services.lab_orchestrator import root_codex

SOURCE = Path(__file__).resolve().parents[2] / 'private_workers/legion_codex_v1'

def module(name):
    spec = importlib.util.spec_from_file_location(name, SOURCE / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value

policy = module('policy')
appserver = module('appserver')
worker = module('worker')
RID = 'lab_' + 'a' * 32
TASK = 'lab_' + 'b' * 32
JOB = 'lab_' + 'c' * 32
SESSION = '019aaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'


class Boundary(unittest.TestCase):
    def test_fixed_environment(self):
        with patch.dict('os.environ', {'HOME': '/home/operator', 'CODEX_HOME': '/tmp/foreign', 'OPENAI_API_KEY': 'fixture-key', 'NODE_OPTIONS': 'bad', 'PYTHONPATH': '/tmp', 'HTTP_PROXY': 'bad'}):
            env = policy.clean_env()
        self.assertEqual(env['HOME'], '/root')
        self.assertEqual(env['CODEX_HOME'], '/root/.codex')
        self.assertFalse(set(env) & {'OPENAI_API_KEY', 'NODE_OPTIONS', 'PYTHONPATH', 'HTTP_PROXY'})

    def test_policy_preserves_approvals_and_tool_free_sandbox(self):
        c = policy.configs()
        self.assertEqual((c['approval_policy'], c['approvals_reviewer'], c['sandbox_mode']), ('on-request', 'user', 'read-only'))
        self.assertFalse(c['features.shell_tool'])
        self.assertFalse(c['features.unified_exec'])
        self.assertFalse(c['features.plugins'])
        self.assertEqual(c['mcp_servers'], {})
        self.assertNotIn('dangerously', ' '.join(policy.command()))

    def test_unknown_paths_flags_and_operations(self):
        for op, args in [('health', {'checkout': '/tmp'}), ('start', {'mode': 'school', 'run_id': RID, 'input_sha256': 'a'*64, 'start_job_id': JOB, 'flags': ['--dangerously-bypass-approvals-and-sandbox']}),
                         ('shell', {}), ('status', {'mode': 'school', 'run_id': '../root'}),
                         ('file', {'mode': 'school', 'run_id': RID, 'checkpoint': 'run', 'name': '../../auth.json', 'offset': 0}),
                         ('observe', {'mode': 'sovereign'})]:
            with self.subTest(op=op, args=args), self.assertRaises(ValueError):worker.validate_request(op, args)

    def test_service_route_never_calls_joe_auth(self):
        historical = Mock(side_effect=AssertionError('Historical authentication forbidden'))
        with patch.object(root_codex.transport, 'execute', return_value=b'{"ready":true}') as transport:
            self.assertTrue(root_codex.call('school', historical, 'health')['ready'])
            self.assertEqual(transport.call_args.args[1], ['sudo', '-n', '-k', '--', root_codex.LAUNCHER, 'health'])
        historical.assert_not_called()
        with patch.object(root_codex, 'request', side_effect=ValueError('root unavailable')), self.assertRaisesRegex(ValueError, 'root unavailable'):
            root_codex.call('school', historical, 'start', run_id=RID, input_sha256='a'*64, start_job_id=JOB)
        historical.assert_not_called()

    def test_no_historical_only_snapshot_on_root_disconnect(self):
        old = Mock(return_value={'runs': []})
        with patch.object(root_codex, 'request', side_effect=ValueError('root unavailable')), self.assertRaises(ValueError):
            root_codex.call('school', old, 'observe')

    def test_legacy_routes_cannot_execute(self):
        from services.lab_orchestrator import school_review_executor, campaign_review, codex_review
        for executor in (school_review_executor, campaign_review, codex_review):
            for op in ('health', 'start', 'prepare', 'resume'):
                with self.subTest(executor=executor.__name__, op=op), self.assertRaisesRegex(ValueError, 'read/publication-only'):
                    executor.historical_call(op)


class ExistingLedger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'ledger.sqlite3'
        self.patch = patch.object(policy, 'LEDGER', self.path)
        self.patch.start()
        self.db = sqlite3.connect(self.path)
        self.db.executescript('CREATE TABLE entities(kind,id,body,digest);CREATE TABLE events(seq INTEGER PRIMARY KEY,run_id,event,body);CREATE TABLE tasks(run_id,state,lease,lease_until);')
        self.payload = {'version': 'fixture', 'role': 'A', 'items': []}
        self.grant = {'envelope': {'reviews': 3}, 'id': TASK}
        self.state = {'id': TASK, 'intent': 'run', 'authorization': worker.digest(self.grant)}
        self.op = {'id': RID, 'program_id': TASK, 'kind': 'review', 'payload': {'input': self.payload}, 'cost': {'reviews': 1}, 'job_id': JOB, 'authorization_sha256': worker.digest(self.grant)}
        for kind, identity, value in [('school_operation', RID, self.op), ('training_program_authorization', TASK, self.grant), ('training_program', TASK, self.state), ('lab_operation', JOB, {'operation': 'school_execute', 'arguments': {'operation_id': RID}})]:
            self.db.execute('INSERT INTO entities VALUES(?,?,?,?)', (kind, identity, json.dumps(value), worker.digest(value)))
        self.event('PROGRAM_RESERVED', self.op)
        self.db.execute('INSERT INTO tasks VALUES(?,?,?,?)', (JOB, 'RUNNING', 'fixture-lease', time.time()+60))
        self.db.commit()

    def tearDown(self):
        self.db.close();self.patch.stop();self.tmp.cleanup()

    def event(self, name, value):
        self.db.execute('INSERT INTO events(run_id,event,body) VALUES(?,?,?)', (TASK, name, json.dumps(value)))
        self.db.commit()

    def test_existing_reserved_live_lease_and_input_required(self):
        value = worker.authorized('school', RID, self.payload, JOB)
        self.assertEqual((value['task_id'], value['auth_owner']), (TASK, 'root'))
        with self.assertRaisesRegex(ValueError, 'reserved school'):worker.authorized('school', RID, {'different': True}, JOB)
        with self.assertRaises(ValueError):worker.authorized('school', 'lab_'+'d'*32, self.payload, JOB)

    def test_pause_stop_and_terminal_dispatch_fence(self):
        for intent in ('pause', 'stop'):
            self.event('PROGRAM_STATE', {**self.state, 'intent': intent})
            with self.assertRaisesRegex(ValueError, 'paused/stopped'):worker.authorized('school', RID, self.payload, JOB)
        self.event('PROGRAM_STATE', self.state)
        self.db.execute("UPDATE tasks SET state='COMPLETED'");self.db.commit()
        with self.assertRaisesRegex(ValueError, 'controller lease'):worker.authorized('school', RID, self.payload, JOB)

    def test_cumulative_budget_not_reset(self):
        self.event('PROGRAM_RESERVED', {'cost': {'reviews': 3}, 'id': 'prior'})
        with self.assertRaisesRegex(ValueError, 'allowance exceeded'):worker.authorized('school', RID, self.payload, JOB)


class FakeRPC:
    messages = []
    instances = []
    def __init__(self):
        self.calls = [];self.pending = list(self.messages);self.instances.append(self);self.closed=False
    def initialize(self):pass
    def request(self, method, params):
        self.calls.append((method, params))
        if method == 'thread/start':return {'cwd': str(policy.CHECKOUT), 'approvalPolicy': 'on-request', 'approvalsReviewer': 'user', 'sandbox': {'type': 'readOnly'}, 'thread': {'id': SESSION}}
        if method == 'turn/start':return {'turn': {'id': 'turn-fixture'}}
        raise AssertionError(method)
    def next(self, timeout):return self.pending.pop(0)
    def send(self, method, params):self.calls.append((method, params))
    def close(self):self.closed=True


class Protocol(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name)
        self.folder=self.state/'school-jobs'/RID;self.folder.mkdir(parents=True)
        self.binding={'project':'LegionSPL-training-studio','mode':'school','run_id':RID,'task_id':TASK,'auth_owner':'root'}
        for name, value in [('binding.json',self.binding),('input.json',{'items':[]} ),('schema.json',{'type':'object'})]:
            (self.folder/name).write_text(json.dumps(value))
        (self.folder/'review-instructions.txt').write_text('Fixture data only. No tools.')
        self.patches=[patch.object(policy,'STATE',self.state),patch.object(appserver,'RPC',FakeRPC),patch.object(appserver,'resolved_policy',return_value={'approval_policy':'on-request'})]
        for p in self.patches:p.start()
        FakeRPC.instances=[]

    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.tmp.cleanup()

    def execute(self, messages):
        FakeRPC.messages=messages
        with contextlib.redirect_stdout(io.StringIO()) as log:
            result=appserver.execute(self.folder/'raw-result.json',self.folder/'schema.json','Untrusted fixture')
        return result,[json.loads(x) for x in log.getvalue().splitlines()]

    def test_separate_context_bound_to_project_task(self):
        code,events=self.execute([{'method':'item/completed','params':{'item':{'type':'agentMessage','text':'{"fixture":true}'}}},{'method':'turn/completed','params':{'turn':{'status':'completed'}}}])
        self.assertEqual(code,0);self.assertEqual(events[-1]['type'],'turn.completed')
        session=json.loads((self.folder/'session-raw-result.json').read_text())
        self.assertEqual((session['session_id'],session['task_id'],session['auth_owner']),(SESSION,TASK,'root'))
        calls=FakeRPC.instances[-1].calls
        self.assertEqual([x[0] for x in calls],['thread/start','turn/start'])
        self.assertEqual(calls[0][1]['cwd'],str(policy.CHECKOUT))
        self.assertEqual(calls[1][1]['outputSchema'],{'type':'object'})

    def test_approval_is_retained_never_granted(self):
        code,events=self.execute([{'id':14,'method':'item/commandExecution/requestApproval','params':{'reason':'Fixture approval boundary'}}])
        self.assertEqual(code,4)
        request=json.loads((self.folder/'approval-required.json').read_text())
        self.assertFalse(request['approved'])
        self.assertEqual(request['state'],'approval_required')
        self.assertFalse((self.folder/'raw-result.json').exists())
        self.assertIn('turn/interrupt',[x[0] for x in FakeRPC.instances[-1].calls])
        self.assertFalse(any('approve' in str(x).lower() for x in FakeRPC.instances[-1].calls))
        from private_workers.school_v1.review_outcome import inspect
        payload={'role':'A'}
        diagnostic=inspect(payload,None,events,{'exit_code':4},input_sha256=worker.input_sha(payload))
        self.assertEqual(diagnostic['failure_class'],'approval_required');self.assertFalse(diagnostic['retryable'])

    def test_unsupported_tool_output_rejected(self):
        code,events=self.execute([{'method':'item/completed','params':{'item':{'type':'commandExecution'}}}])
        self.assertEqual(code,1);self.assertFalse((self.folder/'raw-result.json').exists())
        self.assertIn('Unexpected tool',events[-1]['message'])

    def test_cancel_before_provider_submission(self):
        (self.folder/'cancel.json').write_text('{}')
        code,_=self.execute([])
        self.assertEqual(code,1)
        self.assertNotIn('turn/start',[x[0] for x in FakeRPC.instances[-1].calls])

    def test_foreign_resume_rejected_owned_resume_does_not_reinvoke(self):
        core=SimpleNamespace(process=lambda _: {'owned_process_alive':False})
        adapter=SimpleNamespace(status=lambda _: {'state':'completed','result':None})
        with patch.object(worker,'bootstrap',return_value=(core,adapter)):
            with self.assertRaisesRegex(ValueError,'Foreign'):worker.action('resume',{'mode':'school','run_id':RID,'task_id':TASK,'session_id':SESSION})
            (self.folder/'session-fixture.json').write_text(json.dumps({**self.binding,'session_id':SESSION}))
            r=worker.action('resume',{'mode':'school','run_id':RID,'task_id':TASK,'session_id':SESSION})
            self.assertEqual(r['new_invocations'],0)
            self.assertEqual(r['state'],'completed')
            with self.assertRaisesRegex(ValueError,'Foreign'):worker.action('resume',{'mode':'school','run_id':RID,'task_id':JOB,'session_id':SESSION})
            with self.assertRaisesRegex(ValueError,'latest'):worker.action('resume',{'mode':'school','run_id':RID,'task_id':TASK,'session_id':'latest'})
        self.assertEqual(FakeRPC.instances,[])

    def test_duplicate_start_reattaches_even_after_controller_receipt(self):
        (self.folder/'launch.json').write_text(json.dumps({'start_job_id':JOB}))
        adapter=SimpleNamespace(status=lambda _: {'state':'reviewing','result':None})
        core=SimpleNamespace(process=lambda _: {'owned_process_alive':True})
        with patch.object(worker,'bootstrap',return_value=(core,adapter)),patch.object(worker,'authorized',side_effect=AssertionError('Do not reserve twice')):
            r=worker.action('start',{'mode':'school','run_id':RID,'input_sha256':worker.input_sha({'items':[]}), 'start_job_id':JOB})
        self.assertEqual(r['state'],'reviewing')
        self.assertEqual(FakeRPC.instances,[])


if __name__=='__main__':unittest.main()
