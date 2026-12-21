"""Real loopback HTTPS boundary tests, synthetic identities and retained evidence."""
import copy
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import socket
import ssl
import subprocess
import threading
import uuid
from urllib.parse import urlsplit,parse_qs
import pytest
from conftest import ALICE,BOB,ALL,publication,base,configuration
from legion_companion import contracts as c
from legion_companion.api import route
from legion_companion.service import Companion,Principal
from legion_companion.storage import SQLiteObjects,ProtectedFiles
from legion_companion.transport import HTTPSJSON,LegionClient,SearchJobs
from integrations.legion_companion.exchange import Exchange
from integrations.legion_companion.endpoint import Endpoint
from integrations.legion_companion.verifier import BrokerVerifier


@pytest.fixture
def network(tmp_path):
 cert=tmp_path/'certificate.pem';key=tmp_path/'key.pem'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(key),'-out',str(cert),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
 state=dict(drop_ack=False,expired=False,job_reads=0,search_dispatches=0)
 config=configuration();service=Companion(SQLiteObjects(tmp_path/'objects.db'),ProtectedFiles(tmp_path/'files'),config)
 service.principal_resolver=lambda subject:{'alice':ALICE,'bob':BOB,'integration':Principal('integration',{'legion_case_read','legion_case_publish'})}[subject]
 integration=Principal('integration',{'legion_case_publish','legion_case_read'})
 endpoint_box={}
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def send(self,body,status=200):
   raw=json.dumps(body).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  def handle_request(self):
   url=urlsplit(self.path);query={k:v[-1] for k,v in parse_qs(url.query).items()}
   length=int(self.headers.get('Content-Length','0'));body=c.parse(self.rfile.read(length)) if length else {}
   try:
    if url.path.startswith('/api/companion/'):
     result=endpoint_box['endpoint'].handle(self.command,self.path,dict(self.headers),body);self.send(result);return
    actor={'Bearer fixture-alice':ALICE,'Bearer fixture-bob':BOB,'Bearer fixture-integration':integration}.get(self.headers.get('Authorization'))
    c.require(actor,'Authentication required.','unauthenticated',401)
    if url.path.startswith('/services/search/jobs/'):
     c.require(self.command=='GET','Search dispatch is forbidden in this harness.','forbidden',403)
     c.require(actor.subject=='alice','Job not accessible.','not_found',404)
     c.require(not state['expired'],'Job expired.','not_found',404)
     state['job_reads']+=1
     if url.path.endswith('/results'):
      start=int(query.get('offset',0));count=int(query.get('count',50))
      self.send({'results':[{'_time':'2026-10-26T12:00:00Z','result':'failed','duplicate':'same'} for _ in range(6)][start:start+count]})
     else:self.send({'entry':[{'acl':{'owner':'alice','app':'search'},'content':dict(isDone=True,dispatchState='DONE',search='search index=fixture result=failed',earliestTime='1793000000',latestTime='1793003600',resultCount=6)}]})
     return
    if self.command=='POST' and '/search/jobs' in url.path:state['search_dispatches']+=1;raise AssertionError('search dispatch')
    prefix='/services/legion_companion/v1'
    c.require(url.path.startswith(prefix),'Resource missing.','not_found',404)
    result=route(service,actor,self.command,url.path[len(prefix):],query,body)
    if state['drop_ack'] and url.path.endswith('/publications'):
     state['drop_ack']=False;self.connection.shutdown(socket.SHUT_RDWR);self.connection.close();return
    self.send(result)
   except c.Error as exc:self.send(exc.body(),exc.status)
  do_GET=handle_request
  do_POST=handle_request
 server=ThreadingHTTPServer(('127.0.0.1',0),Handler);context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(cert,key)
 server.socket=context.wrap_socket(server.socket,server_side=True)
 thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
 url='https://localhost:'+str(server.server_port)
 clients={name:HTTPSJSON(url,'Bearer fixture-'+name,ca_bundle=str(cert)) for name in ['alice','bob','integration']}
 verifier=BrokerVerifier(clients['integration'],{'alice':'legion-alice','bob':'legion-bob'})
 exchange=Exchange(tmp_path/'exchange.db',dict(workspace_id='isolated-lab',origin_instance_id=configuration()['origin_instances'][0],principal_mappings={'alice':'legion-alice','bob':'legion-bob'}),verifier)
 endpoint_box['endpoint']=Endpoint(exchange,'fixture-legion-integration-token-'+'x'*32)
 service.legion=LegionClient(HTTPSJSON(url,'Bearer '+endpoint_box['endpoint'].token,ca_bundle=str(cert)),url)
 service.jobs=SearchJobs(clients['alice'])
 yield service,exchange,clients,state,url,cert
 server.shutdown();server.server_close();thread.join(3)


def test_real_https_publish_note_import_reopen_and_lost_ack(network):
 s,exchange,clients,state,url,cert=network;bundle=publication();prefix='/services/legion_companion/v1'
 state['drop_ack']=True
 with pytest.raises(c.Error) as exc:clients['alice'].request('POST',prefix+'/publications',bundle)
 assert exc.value.status==503
 result=clients['alice'].request('POST',prefix+'/publications',bundle);key=result['case_key']
 snap=clients['alice'].request('GET',prefix+'/cases/'+key)
 note=base(s,key,text='HTTPS round trip annotation\n  original formatting')
 clients['alice'].request('POST',prefix+'/cases/'+key+'/notes',note)
 result=clients['alice'].request('POST',prefix+'/cases/'+key+'/continue',base(s,key))
 assert result['state']=='completed' and result['url'].startswith(url+'/companion/cases/')
 assert 'token' not in result['url'] and 'alice' not in result['url']
 locator=result['url'].rsplit('/',1)[1];opened=exchange.open('legion-alice',locator)
 assert opened['manifest']==bundle['manifest'] and opened['evidence']==bundle['evidence'] and opened['history']==bundle['history']
 assert opened['activities'][0]['content']['text']==note['text']
 assert state['search_dispatches']==0
 for _ in range(3):clients['alice'].request('GET',prefix+'/cases/'+key);exchange.open('legion-alice',locator)
 assert state['search_dispatches']==0
 with pytest.raises(c.Error) as exc:clients['bob'].request('GET',prefix+'/cases/'+key+'/export')
 assert exc.value.status==404


def test_retained_job_snapshot_survives_expiry_and_context_denial(network):
 s,exchange,clients,state,url,cert=network;bundle=publication();key=s.publish(ALICE,bundle)['case_key']
 preview=s.preview_job(ALICE,key,'fixture-existing-job')
 payload=base(s,key,kind='search_results',caption='Selected existing results',sid='fixture-existing-job',ordinals=[1,3],job_sha256=preview['job_sha256'])
 result=s.intake(ALICE,key,payload)
 records=s.detail(ALICE,key)['activities'][0]['content']['records']
 assert [r['ordinal'] for r in records]==[1,3]
 assert records[0]['fields']==records[1]['fields'] and records[0]['record_id']!=records[1]['record_id']
 state['expired']=True
 assert s.detail(ALICE,key)['activities'][0]['content']['records']==records
 assert s.intake(ALICE,key,payload)==result # idempotent replay does not need an expired SID
 with pytest.raises(c.Error) as exc:s.preview_job(ALICE,key,'fixture-existing-job')
 assert exc.value.status==404
 state['expired']=False
 # A job read with Bob's actual transport credentials cannot borrow Alice's context.
 jobs=SearchJobs(clients['bob'])
 with pytest.raises(c.Error) as exc:jobs.preview(BOB,'fixture-existing-job')
 assert exc.value.status==404 and state['search_dispatches']==0


def test_tls_chain_hostname_and_forged_actor(network):
 s,exchange,clients,state,url,cert=network
 with pytest.raises(c.Error):HTTPSJSON(url,'Bearer fixture-alice').request('GET','/services/legion_companion/v1/capabilities')
 with pytest.raises(c.Error):HTTPSJSON(url.replace('localhost','127.0.0.1'),'Bearer fixture-alice',ca_bundle=str(cert)).request('GET','/services/legion_companion/v1/capabilities')
 bundle=publication();key=s.publish(ALICE,bundle)['case_key']
 with pytest.raises(c.Error) as exc:clients['alice'].request('POST','/services/legion_companion/v1/cases/'+key+'/notes',dict(base(s,key,text='forged'),actor='bob'))
 assert exc.value.status==422


def test_scoped_delegated_publication_and_actor_mapping(network):
 from integrations.legion_companion.publisher import PublisherClient
 s,exchange,clients,state,url,cert=network
 bundle=publication('delegated-real-contract');publisher=PublisherClient(clients['integration'],'legion-alice')
 result=publisher.request('POST','/services/legion_companion/v1/publications',bundle)
 key=result['case_key'];assert s.detail(ALICE,key)['manifest']==bundle['manifest']
 request=s._value('activity','request-'+s._opkey(ALICE,'publish',bundle['operation_id']))
 assert request['actor']=='alice' and request['integration_actor']=='integration'
 with pytest.raises(c.Error) as exc:PublisherClient(clients['bob'],'legion-alice').request('POST','/services/legion_companion/v1/publications',publication('forged-delegation'))
 assert exc.value.status==403
