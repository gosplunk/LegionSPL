"""Real HTTP disconnect, durable allowance and receipt polling; no real model."""
import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import sqlite3
import threading
from types import SimpleNamespace
import uuid
from integrations.legion_companion.vision import Vision
from integrations.legion_companion.workflow import Workflow


def test_dispatched_image_request_disconnect_stays_uncertain_without_retry(tmp_path,monkeypatch):
    import scripts.model_provider_config as config
    database=tmp_path/'exchange.sqlite'
    operation=str(uuid.uuid4());requests=[]
    with sqlite3.connect(database) as db:
        db.execute('CREATE TABLE workflow_receipts(operation_id TEXT PRIMARY KEY,principal TEXT,case_id TEXT,kind TEXT,native_id TEXT,result TEXT)')
        db.execute('INSERT INTO workflow_receipts VALUES(?,?,?,?,?,NULL)',(operation,'fixture-user','fixture-case','analyze_attachments',''))
    class Provider(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if self.path=='/api/show':
                data=json.dumps({'capabilities':['vision','completion']}).encode();self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data);return
            assert self.path=='/api/generate'
            with sqlite3.connect(database) as db:saved=json.loads(db.execute('SELECT result FROM workflow_receipts').fetchone()[0])
            requests.append({'model':body['model'],'reserved_models':saved['budget']['models']})
            # Request was accepted; its acknowledgment is deliberately lost.
            self.close_connection=True
    server=ThreadingHTTPServer(('127.0.0.1',0),Provider);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    connection={'role':'OLLAMA_MODEL_PEER_REVIEWER_2','provider':'ollama','model':'isolated-disconnect-fixture',
        'connection_id':'isolated-loopback','endpoint':'http://127.0.0.1:'+str(server.server_port),'verify_tls':True,'runner':'ollama','api_key':''}
    monkeypatch.setattr(config,'resolve_role_assignment',lambda *a,**k:connection)
    workflow=object.__new__(Workflow);workflow.exchange=SimpleNamespace(db=lambda:sqlite3.connect(database),_validate=lambda *args:None)
    @contextmanager
    def assignments():
        from scripts.investigation_context import MODELS
        token=MODELS.set({})
        try:yield
        finally:MODELS.reset(token)
    workflow.service=SimpleNamespace(investigation_model_assignments=assignments);workflow.worker_id='isolated-worker';workflow.vision=Vision({'vision_role':'peer_reviewer_2'})
    image={'evidence_id':'isolated-retained-image','mime':'image/png','sha256':'a'*64,'data_base64':base64.b64encode(b'isolated-transport-only-not-a-decoder-fixture').decode()}
    payload={'operation_id':operation,'selected_evidence_refs':[image['evidence_id']],'input_images':[image],
        'limits':{'max_context_tokens':4096,'max_output_tokens':256}}
    snapshot={'manifest':{'original_question':'Isolated transport uncertainty test'},'evidence':[],
        'activities':[{'type':'evidence_intake','content':{'evidence_id':image['evidence_id']}}]}
    try:
        workflow._vision_worker('fixture-user',snapshot,payload)
        receipt=workflow.status('fixture-user',operation)
        assert receipt['state']=='uncertain' and receipt['executed'] is None
        assert receipt['budget']['models']==1 and receipt['budget']['searches']==0
        for _ in range(2):assert workflow.status('fixture-user',operation)==receipt
        assert requests==[{'model':'isolated-disconnect-fixture','reserved_models':1}]
    finally:server.shutdown();server.server_close();thread.join(timeout=2)
