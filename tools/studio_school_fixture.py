"""Isolated Docker acceptance host for the real Studio handler and program ledger.

Not a production service. Requires an empty dedicated volume and explicit marker;
all production executors/transports are denied. The native simulator is mounted
from tests only, never selected by the production worker.
"""
import json
import os
from pathlib import Path
import sys
import threading
import time
from http.server import ThreadingHTTPServer

ROOT=Path('/school-fixture')
assert os.environ.get('LEGION_SCHOOL_ISOLATED_TEST')=='1' and (ROOT/'ISOLATED_TEST_ONLY').read_text().strip()=='NO_PRODUCTION_EXECUTORS'
assert not Path('/home/operator/.local/state/legion-orchestrator/ssh').exists()
assert not any(Path('/dev').glob('nvidia*')) and not Path('/dev/kfd').exists()
os.environ['MODEL_LAB_DB']=str(ROOT/'ledger.sqlite3')
os.environ['SOC_UI_AUTH_ENABLED']='1';os.environ['SOC_UI_AUTH_INITIALIZED']='1'
sys.path[:0]=['/app','/app/scripts',str(ROOT)]
import web_ui_server as web
credentials=json.loads((ROOT/'login.json').read_text())
os.environ['SOC_UI_AUTH_USERS_JSON']=json.dumps([{**credentials,'password':web._hash_password(credentials['password']),'role':'admin'}])
from services.lab_orchestrator import school,school_native,school_review_executor,transport,worker,studio,school_view
from services.lab_orchestrator.controller import Controller
import executors
executors.ROOT=Path('/app')
c=Controller();executors.prepare(c);e=executors.Executors(c,seconds=6)

def denied(*a,**k):raise AssertionError('ISOLATED fixture forbids production/native/provider execution')
transport.execute=denied;transport.python=denied;school_native.call=denied;school_native.outbound=denied;school_native.execute_native=denied;school_review_executor.call=denied
school_native.readiness=e.ready
base=json.loads((ROOT/'workspace.json').read_text())
def workspace(controller,comparison_id=None):
    v=json.loads(json.dumps(base));v.update(fixture=True,programs=[],campaigns=[],comparisons=[],runs=[],codex_reviews=[])
    now=time.time();v['activity'].update(jobs=[],logs=[],counts={'running':0,'queued':0,'unknown':0,'attention':0},generated_at=now,primary_id=None,poll_interval_seconds=1)
    for w in v['workers']:w.update(connectivity='online',stale=False,observed_at=now)
    return school_view.attach(v,school.project(controller))
studio.workspace=workspace
halt=threading.Event();freeze=False

def loop():
    while not halt.wait(.25):
        if freeze:continue
        try:
            school.tick(c)
            for _ in range(4):
                if worker.run_once(c,execute=e.execute) is None:break
            e.observe()
        except Exception as exc:
            with (ROOT/'errors.log').open('a') as f:f.write(repr(exc)+'\n')
threading.Thread(target=loop,daemon=True).start()
class Handler(web.Handler):
    def do_POST(self):
        global freeze
        if self.path=='/__fixture/control':
            body=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0'))))
            e.seconds=body.get('seconds',e.seconds);e.scenario=body.get('scenario',e.scenario);e.waiting=set(body.get('waiting',e.waiting));freeze=body.get('freeze',freeze)
            self._json(200,{'fixture':True});return
        if self.path not in {'/login','/api/lab/school-control'}:
            self._json(403,{'error':'isolated_test_route_only'});return
        return super().do_POST()
    def do_GET(self):
        if not self.path.startswith(('/training','/login','/assets/','/api/lab/studio','/api/lab/school-launch-status','/favicon')):
            self._json(403,{'error':'isolated_test_route_only'});return
        return super().do_GET()
server=ThreadingHTTPServer(('0.0.0.0',8787),Handler);server.tls_enabled=False
server.serve_forever()
