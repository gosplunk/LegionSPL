"""Real local HTTP provider boundaries and durable SQLite receipts; no inference."""
import base64
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/"scripts")]
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import sqlite3
import threading
from types import SimpleNamespace
import uuid
import pytest
from integrations.legion_companion.vision import Vision
from integrations.legion_companion.workflow import Workflow
from integrations.legion_companion.diagnostics import read, Journal

@pytest.mark.parametrize('mode,expected,stage', [
    ('http','failed','provider_response'), ('disconnect','uncertain','provider_dispatch'), ('timeout','uncertain','provider_dispatch'),
    ('malformed','failed','provider_response'), ('incomplete','failed','completion_normalization'),
    ('schema','failed','schema_validation'), ('success','completed',None),
    ('persistence','uncertain','persistence'), ('revoked_before','failed','authorization_before'),
    ('revoked_after','failed','authorization_after')])
def test_real_http_and_durable_diagnostics(tmp_path,monkeypatch,mode,expected,stage):
    import scripts.model_provider_config as config
    database=tmp_path/'exchange.sqlite';operation=str(uuid.uuid4());requests=[]
    with sqlite3.connect(database) as db:
        db.execute('CREATE TABLE workflow_receipts(operation_id TEXT PRIMARY KEY,principal TEXT,case_id TEXT,kind TEXT,native_id TEXT,result TEXT)')
        db.execute('INSERT INTO workflow_receipts VALUES(?,?,?,?,?,NULL)',(operation,'alice','private-case','analyze_attachments',''))
    class Provider(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if self.path=='/api/show':data={'capabilities':['vision']};status=200
            else:
                requests.append(body)
                assert body['images']==[base64.b64encode(b'original-image-transport-fixture').decode()]
                if mode=='timeout':
                    __import__('time').sleep(.2);self.close_connection=True;return
                if mode=='disconnect':self.close_connection=True;return
                status=500 if mode=='http' else 200
                data={'error':'runner process has terminated; secret-DO-NOT-LOG'} if mode=='http' else {'model':'fixture-vision:1','done':mode!='incomplete','response':json.dumps({'findings':[{'text':'Fixture observation','evidence_refs':['image-1']}],'hypotheses':[],'limitations':['Fixture, no model call']})}
                if mode=='schema':data['response']='{"findings": "secret-DO-NOT-LOG"}'
            raw=b'not-json secret-DO-NOT-LOG' if mode=='malformed' and self.path!='/api/show' else json.dumps(data).encode()
            self.send_response(status);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    server=ThreadingHTTPServer(('127.0.0.1',0),Provider);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    if mode=='timeout':
        import scripts.model_provider_transport as transport
        original=transport._request
        def bounded(*args,**kwargs):
            if args[1]=='/api/generate':kwargs.update(timeout=.1,deadline=__import__('time').monotonic()+.1)
            return original(*args,**kwargs)
        monkeypatch.setattr(transport,'_request',bounded)
    monkeypatch.setattr(config,'resolve_role_assignment',lambda *a,**k:{'role':'OLLAMA_MODEL_PEER_REVIEWER_2','provider':'ollama','model':'fixture-requested:1','connection_id':'fixture','endpoint':'http://127.0.0.1:'+str(server.server_port),'verify_tls':True,'runner':'ollama','api_key':''})
    class FailingConnection(sqlite3.Connection):
        def execute(self,sql,params=()):
            if mode=='persistence' and sql.startswith('UPDATE workflow_receipts') and json.loads(params[0]).get('state')=='completed':raise sqlite3.OperationalError('secret-DO-NOT-LOG')
            return super().execute(sql,params)
    workflow=object.__new__(Workflow)
    authorization=[]
    def authorize(*args):
        authorization.append(True)
        if mode=='revoked_before' or mode=='revoked_after' and len(authorization)==3:
            raise PermissionError('secret-DO-NOT-LOG')
    workflow.exchange=SimpleNamespace(db=lambda:sqlite3.connect(database,factory=FailingConnection),_validate=authorize)
    @contextmanager
    def assignments():
        from scripts.investigation_context import MODELS
        token=MODELS.set({})
        try:yield
        finally:MODELS.reset(token)
    workflow.service=SimpleNamespace(investigation_model_assignments=assignments);workflow.worker_id='worker';workflow.vision=Vision({'vision_role':'peer_reviewer_2'})
    image={'evidence_id':'image-1','sha256':'a'*64,'mime':'image/png','data_base64':base64.b64encode(b'original-image-transport-fixture').decode()}
    payload={'operation_id':operation,'base_revision':7,'selected_evidence_refs':['image-1'],'input_images':[image],'limits':{'max_context_tokens':4096,'max_output_tokens':256}}
    snapshot={'manifest':{'original_question':'Inspect screenshot'},'evidence':[],'activities':[{'type':'evidence_intake','content':{'evidence_id':'image-1'}}]}
    try:
        workflow._vision_worker('alice',snapshot,payload)
        result=workflow.status('alice',operation)
        assert result['state']==expected
        diag=read(workflow.exchange.db,operation)
        assert diag['dispatch_attempted'] is (mode!='revoked_before')
        if mode!='revoked_before':assert diag['requested_model']=='fixture-requested:1'
        assert diag['response_received'] is (mode not in {'disconnect','timeout','revoked_before'})
        assert diag['completion_validated'] is (mode in {'success','persistence','revoked_after'})
        if stage:assert diag['failed_stage']==stage
        if mode=='http':assert diag['http_status']==500 and diag['error_code']=='provider_runner_terminated'
        assert 'secret-DO-NOT-LOG' not in json.dumps(diag)
        if mode=='success':
            call=result['analysis']['actual_calls'][0]
            assert call['model']=='fixture-vision:1' and call['case_revision']==7
            assert call['image_inputs']==[{'evidence_id':'image-1','sha256':'a'*64,'mime':'image/png'}]
        for _ in range(3):assert workflow.status('alice',operation)==result
        workflow.worker_id='restarted-worker'
        assert workflow.status('alice',operation)['state'] in {expected,'uncertain'}
        assert workflow.status('bob',operation) is None
        assert len(requests)==(0 if mode=='revoked_before' else 1)
    finally:server.shutdown();server.server_close();thread.join(timeout=2)

def test_journal_redacts_untrusted_values_and_is_bounded(tmp_path):
    db=lambda:sqlite3.connect(tmp_path/'private.sqlite')
    journal=Journal(db,'op')
    for _ in range(40):journal.record('queue_wait',requested_model='secret\nbase64 image',provider='ollama',unexpected='secret')
    journal.failure(RuntimeError('secret prompt and credentials'))
    saved=read(db,'op')
    assert len(saved['events'])==24 and 'secret' not in json.dumps(saved)

def test_configuration_image_qualification_requires_native_persisted_continuation(tmp_path):
    from integrations.legion_companion.endpoint import Endpoint
    from integrations.legion_companion.configuration import Configuration
    from legion_companion import contracts as c
    from types import SimpleNamespace
    manager=Configuration(tmp_path/'private')
    analysis={'review_id':'op','actual_calls':[{'model':'fixture-vision:1','image_inputs':[{'evidence_id':'image-1','sha256':'a'*64}]}], 'coverage':{'consumed':1,'selected':1,'retained':1}}
    receipt={'operation_id':'op','state':'completed','analysis_kind':'image','analysis':analysis,'diagnostics':{'completion_validated':True}}
    with pytest.raises(c.Error):manager.qualify('image_analysis',receipt)
    exchange=SimpleNamespace(workflow=SimpleNamespace(status=lambda *a:receipt),mapped=lambda p:'alice',status=lambda *a:receipt)
    endpoint=Endpoint(exchange,'x'*48);endpoint.configuration=manager
    endpoint.status('alice','op')
    assert not manager._read('qualification.json',{}).get('image_analysis')
    snapshot={'manifest':{'workspace_id':'w','origin_instance_id':'o','case_id':'c'},'activities':[{'type':'model_analysis','operation_id':'op','activity_id':'native-note','content':dict(analysis,reviewed_revision=7,untrusted_evidence=True)}]}
    endpoint._qualify_imported_images('native-alice',snapshot)
    saved=manager._read('qualification.json',{})['image_analysis']
    assert saved['state']=='completed' and saved['continuation_confirmed'] is True
    assert saved['native_activity_id']=='native-note' and saved['case_revision']==7
    # Forged/mismatched imported analysis never qualifies another completion.
    snapshot['activities'][0]['content']['review_id']='different-op'
    before=manager._read('qualification.json',{})
    endpoint._qualify_imported_images('native-alice',snapshot)
    assert manager._read('qualification.json',{})==before

def test_provider_grammar_avoids_repetition_expansion_but_retained_schema_stays_strict():
    from integrations.legion_companion.vision import SCHEMA,provider_schema
    from jsonschema import Draft202012Validator
    original=json.dumps(SCHEMA,sort_keys=True)
    schema=provider_schema()
    assert 'maxLength' not in json.dumps(schema)
    assert json.dumps(SCHEMA,sort_keys=True)==original and 'maxLength' in original
    too_long={'findings':[{'text':'x'*2001,'evidence_refs':['image']}],'hypotheses':[],'limitations':[]}
    assert Draft202012Validator(schema).is_valid(too_long)
    assert not Draft202012Validator(SCHEMA).is_valid(too_long)
