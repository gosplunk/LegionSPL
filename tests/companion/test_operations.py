import copy
import uuid
import pytest
from conftest import ALICE,BOB,ADMIN,base,publication
from legion_companion import contracts as c
from integrations.legion_companion.exchange import Exchange


def review_payload(s,key,kind='review_case'):
 return base(s,key,kind=kind,selected_evidence_refs=['record:original-0','record:original-1'],limits=dict(max_records=100,max_context_tokens=16384,max_output_tokens=2048))


class ContractWorkflow:
 """An isolated workflow port; fixture producers are explicitly named."""
 def __init__(self):self.reviews=0;self.searches=0;self.image_calls=0;self.lost_ack=False
 def capabilities(self):return dict(review_case=True,collect_evidence=True,analyze_attachments=False,vision=False)
 def collect(self,principal,snap,payload):self.searches+=1;return dict(operation_id=payload['operation_id'],state='completed',resulting_revision=2,publication='pending')
 def review(self,principal,snap,payload):
  self.reviews+=1
  if self.lost_ack:raise TimeoutError()
  return dict(operation_id=payload['operation_id'],state='partial',analysis=dict(review_id='fixture-review-'+str(self.reviews),
   actual_calls=[dict(call_id='fixture-call-1',role='reviewer',provider='isolated-contract-fixture',model='fixture-local-text-model',status='completed')],
   consumed_evidence_refs=['record:original-0'],coverage=dict(consumed=1,selected=2,retained=6),
   limitations=['Isolated contract fixture; no real model inference.','Only one retained record consumed.'],findings=['A selected snapshot contains result=failed.'],
   hypotheses=['A later successful login is unestablished.'],supporting_references=['record:original-0'],prompt_template_sha256='a'*64))
 def analyze_images(self,*args):self.image_calls+=1;raise AssertionError('vision unavailable')


class LocalPort:
 def __init__(self,exchange):self.exchange=exchange;self.calls=0
 def capabilities(self):return dict(self.exchange.capabilities(),available=True)
 def submit(self,actor,snap,payload):self.calls+=1;return self.exchange.execute(actor.subject,snap,payload)


def connect(s,bundle,tmp_path):
 def verify(principal,key,execute,snapshot):
  actor={'legion-alice':ALICE,'legion-bob':BOB}[principal]
  s._allow(actor,key,'execute' if execute else 'read')
  return dict(allowed=True,manifest_sha256=snapshot['manifest_sha256'],published_at=s.detail(actor,key).get('published_at'))
 workflow=ContractWorkflow()
 exchange=Exchange(tmp_path/'exchange.db',dict(workspace_id='isolated-lab',origin_instance_id=bundle['manifest']['origin_instance_id'],principal_mappings={'alice':'legion-alice','bob':'legion-bob'},execution_policy_approved=True),verify,workflow=workflow)
 s.legion=LocalPort(exchange)
 return exchange,workflow


def test_review_zero_searches_partial_actual_attribution_and_duplicate(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 payload=review_payload(s,key);result=s.execute(ALICE,key,payload)
 assert result['state']=='partial'
 assert workflow.reviews==1 and workflow.searches==0
 assert s.execute(ALICE,key,payload)==result and workflow.reviews==1
 analysis=s.detail(ALICE,key)['activities'][0]
 assert analysis['type']=='model_analysis' and analysis['content']['coverage']==dict(consumed=1,selected=2,retained=6)
 assert analysis['content']['actual_calls'][0]['model']=='fixture-local-text-model'
 # Opening and refreshing both systems performs no workflow calls.
 for _ in range(3):s.detail(ALICE,key);s.list_cases(ALICE)
 assert workflow.reviews==1 and workflow.searches==0
 assert s.operation(ALICE,result['operation_key'])['state']=='partial'


def test_lost_dispatch_ack_never_reexecutes(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path);workflow.lost_ack=True
 payload=review_payload(s,key);result=s.execute(ALICE,key,payload)
 assert result['state']=='uncertain' and workflow.reviews==1
 assert s.execute(ALICE,key,payload)['state']=='uncertain' and workflow.reviews==1
 assert exchange.execute('alice',s.detail(ALICE,key),payload)['state']=='uncertain'
 assert workflow.reviews==1


def test_crash_after_dispatch_fence_before_send_stays_uncertain(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 s.fault=lambda key:(_ for _ in ()).throw(RuntimeError('process interruption')) if key.startswith('dispatch-') else None
 payload=review_payload(s,key)
 with pytest.raises(RuntimeError):s.execute(ALICE,key,payload)
 s.fault=lambda _:None
 assert s.execute(ALICE,key,payload)['state']=='uncertain'
 assert workflow.reviews==0


def test_gather_actual_expansion_and_limits_are_enforced(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 payload=base(s,key,kind='collect_evidence',selected_evidence_refs=['record:original-0'],questions='Was there a success?',entities=bundle['manifest']['entities'],
  proposed_sources=bundle['manifest']['scope']['sources'],absolute_bounds=dict(earliest=1793000000,latest=1793007200),
  expansion=dict(time_expanded=True,sources_added=[],entities_added=[],confirmed_by_analyst=False),limits=dict(max_searches=3,max_runtime_seconds=120,max_retained_rows=100,max_retained_bytes=1048576))
 with pytest.raises(c.Error):s.execute(ALICE,key,payload)
 assert workflow.searches==0
 payload['expansion']['confirmed_by_analyst']=True
 result=s.execute(ALICE,key,payload)
 assert result['state']=='completed' and result['resulting_revision']==2 and result['publication']=='pending'
 assert workflow.searches==1 and workflow.reviews==0
 assert s.execute(ALICE,key,payload)==result and workflow.searches==1
 too_many=copy.deepcopy(payload);too_many['operation_id']=str(uuid.uuid4());too_many['limits']['max_searches']=4
 with pytest.raises(c.Error):s.execute(ALICE,key,too_many)
 assert workflow.searches==1


def test_missing_vision_unavailable_without_ocr_fallback(saved,tmp_path):
 import base64,io
 from PIL import Image
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 data=io.BytesIO();Image.new('RGB',(4,4),'red').save(data,format='PNG')
 s.intake(ALICE,key,base(s,key,kind='image',caption='screenshot',mime='image/png',data_base64=base64.b64encode(data.getvalue()).decode()))
 eid=s.detail(ALICE,key)['activities'][0]['content']['evidence_id']
 payload=review_payload(s,key,'analyze_attachments');payload['selected_evidence_refs']=[eid]
 result=s.execute(ALICE,key,payload)
 assert result['state']=='unavailable' and result['executed'] is False
 assert workflow.reviews==0 and workflow.searches==0 and workflow.image_calls==0


def test_shared_exchange_revalidates_all_reads_and_polling(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 result=exchange.import_snapshot('alice',s.detail(ALICE,key),str(uuid.uuid4()))
 with pytest.raises(c.Error):exchange.open('legion-bob',result['locator'])
 policy=copy.deepcopy(bundle['policy']);policy.update(owner='bob',readers=[],annotators=[],executors=[])
 s.set_policy(ADMIN,key,dict(operation_id=str(uuid.uuid4()),expected_policy_version=1,policy=policy,archived=False))
 with pytest.raises(c.Error) as exc:exchange.open('legion-alice',result['locator'])
 assert exc.value.status==404
 with pytest.raises(c.Error) as exc:exchange.status('alice',result['operation_id'])
 assert exc.value.status==404


def test_forged_exchange_auth_and_authority_rejected(saved,tmp_path):
 from integrations.legion_companion.endpoint import Endpoint
 s,bundle,key=saved;exchange,_=connect(s,bundle,tmp_path);endpoint=Endpoint(exchange,'x'*48)
 with pytest.raises(c.Error) as exc:endpoint.handle('POST','/api/companion/v1/import',{},dict(schema_version=c.PROTOCOL))
 assert exc.value.status==401
 with pytest.raises(c.Error) as exc:endpoint.handle('GET','/companion/cases/missing',{},user=None)
 assert exc.value.status==401
 snap=s.detail(ALICE,key);snap['manifest']['origin_instance_id']='another-instance'
 snap['manifest_sha256']=c.digest(snap['manifest']);snap['case_key']=c.case_key(snap['manifest'])
 with pytest.raises(c.Error) as exc:exchange.import_snapshot('alice',snap,str(uuid.uuid4()))
 assert exc.value.code=='authority_mismatch'


def test_safe_status_reconciliation_never_resubmits(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 original=s.legion.submit
 payload=review_payload(s,key)
 def lost_response(actor,snapshot,request):
  result=original(actor,snapshot,request)
  s.legion.remote_result=result
  raise c.Error('timeout','Lost response after committed review.',503)
 s.legion.submit=lost_response
 s.legion.status=lambda actor,operation:s.legion.remote_result
 result=s.execute(ALICE,key,payload)
 assert result['state']=='uncertain' and workflow.reviews==1
 resolved=s.operation(ALICE,result['operation_key'])
 assert resolved['state']=='partial' and workflow.reviews==1 and workflow.searches==0
 assert len([a for a in s.detail(ALICE,key)['activities'] if a['type']=='model_analysis'])==1
 assert s.execute(ALICE,key,payload)['state']=='partial' and workflow.reviews==1


def test_poll_reports_remote_uncertainty_without_repeating_execution(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 def running(principal,snapshot,payload):
  workflow.reviews+=1
  return {'operation_id':payload['operation_id'],'state':'running','executed':None}
 workflow.review=running
 s.legion.status=lambda actor,operation:exchange.status(actor.subject,operation)
 workflow.status=lambda principal,operation:{'operation_id':operation,'state':'uncertain','executed':None,
     'message':'Isolated dispatched-provider disconnect; status never re-executes.'}
 payload=review_payload(s,key);submitted=s.execute(ALICE,key,payload)
 assert submitted['state']=='running' and workflow.reviews==1
 for _ in range(2):
  status=s.operation(ALICE,submitted['operation_key'])
  assert status['state']=='uncertain' and status['executed'] is None
 assert s.execute(ALICE,key,payload)['state']=='uncertain'
 assert s.detail(ALICE,key)['operations'][0]['state']=='uncertain'
 assert len(s._scan('activity',key,'uncertainty'))==1
 # Reload/offline reads retain the observation without another model invocation.
 s.legion=None
 assert s.operation(ALICE,submitted['operation_key'])['state']=='uncertain'
 assert s.detail(ALICE,key)['operations'][0]['state']=='uncertain'
 assert workflow.reviews==1 and workflow.searches==0


def test_uncertainty_does_not_block_later_confirmed_resolution(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 workflow.review=lambda principal,snapshot,payload:dict(operation_id=payload['operation_id'],state='running')
 payload=review_payload(s,key);submitted=s.execute(ALICE,key,payload)
 remote=dict(operation_id=payload['operation_id'],state='uncertain',executed=None)
 s.legion.status=lambda actor,operation:remote
 assert s.operation(ALICE,submitted['operation_key'])['state']=='uncertain'
 remote.update(state='running')
 assert s.operation(ALICE,submitted['operation_key'])['state']=='uncertain'
 remote.update(state='failed',message='Confirmed provider failure; fixture only.')
 assert s.operation(ALICE,submitted['operation_key'])['state']=='failed'
 assert s.detail(ALICE,key)['operations'][0]['state']=='failed'
 assert s.execute(ALICE,key,payload)['state']=='failed'
 assert s.legion.calls==1
 assert len(s._scan('activity',key,'uncertainty'))==1
 assert len(s._scan('activity',key,'resolution'))==1


def test_uncertain_observation_rejects_wrong_operation_and_unauthorized_read(saved,tmp_path):
 s,bundle,key=saved;exchange,workflow=connect(s,bundle,tmp_path)
 workflow.review=lambda principal,snapshot,payload:dict(operation_id=payload['operation_id'],state='running')
 payload=review_payload(s,key);submitted=s.execute(ALICE,key,payload)
 s.legion.status=lambda actor,operation:dict(operation_id=str(uuid.uuid4()),state='uncertain')
 assert s.operation(ALICE,submitted['operation_key'])['state']=='running'
 assert not s._scan('activity',key,'uncertainty')
 with pytest.raises(c.Error):s.operation(BOB,submitted['operation_key'])
 assert not s._scan('activity',key,'uncertainty')
 assert s.legion.calls==1
