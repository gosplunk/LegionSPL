"""Native intake/publication failures use durable observations, never inference."""
import base64,copy
import pytest
from conftest import ALICE,BOB,base
from test_intake import image_bytes
from legion_companion import contracts as c


def setup_vision(saved):
 s,bundle,key=saved
 s.intake(ALICE,key,base(s,key,kind='image',mime='image/png',data_base64=base64.b64encode(image_bytes()).decode(),caption='Isolated fixture'))
 content=s.detail(ALICE,key)['activities'][0]['content'];image=content['evidence_id']
 payload=base(s,key,kind='analyze_attachments',selected_evidence_refs=[image],limits={'max_records':1,'max_context_tokens':4096,'max_output_tokens':256})
 class Legion:
  submissions=0;status_reads=0
  def capabilities(self):return {'available':True,'features':{'vision':True,'analyze_attachments':True}}
  def submit(self,actor,snapshot,request):
   self.submissions+=1;return {'operation_id':request['operation_id'],'state':'running','executed':None}
  def status(self,actor,operation):
   self.status_reads+=1
   return {'operation_id':operation,'state':'completed','analysis':{'review_id':operation,'actual_calls':[{'call_id':'fixture-call','role':'fixture_vision','provider':'isolated-fixture','model':'fixture-not-a-real-model','status':'completed','case_revision':1,'image_inputs':[{'evidence_id':image,'sha256':content['sha256'],'mime':content['mime']}]}],
      'consumed_evidence_refs':[image],'supporting_references':[image],'coverage':{'consumed':1,'selected':1,'retained':7},'findings':['Isolated fixture result'],'hypotheses':[],'limitations':['Fixture only'],'prompt_template_sha256':'a'*64}}
 s.legion=Legion()
 return s,key,payload


def test_protected_image_retrieval_failure_is_durable_before_dispatch(saved):
 s,key,payload=setup_vision(saved);read=s.files.read
 def missing(*a):raise c.Error('missing','sensitive-private-path',503)
 s.files.read=missing
 result=s.execute(ALICE,key,payload)
 assert result['state']=='failed' and result['executed'] is False
 assert result['diagnostics']['stage']=='attachment_retrieval'
 assert 'sensitive' not in str(result) and s.legion.submissions==0
 s.files.read=read;s.legion=None
 assert s.operation(ALICE,result['operation_key'])==result
 assert s.execute(ALICE,key,payload)==result


@pytest.mark.parametrize('failure',['validation','publication','lost_ack'])
def test_native_publication_observation_survives_reopen_and_yields_to_resolution(saved,failure):
 s,key,payload=setup_vision(saved);submitted=s.execute(ALICE,key,payload);opkey=submitted['operation_key']
 original=s._analysis
 def fail(*a):
  if failure=='lost_ack':original(*a)
  raise c.Error('invalid_receipt' if failure=='validation' else 'storage_unavailable','sensitive-private-body',422 if failure=='validation' else 503)
 s._analysis=fail
 result=s.operation(ALICE,opkey)
 assert result['state']=='uncertain' and result['executed'] is None
 assert result['diagnostics']['stage']=='analysis_'+('publication' if failure=='lost_ack' else failure)
 assert 'sensitive' not in str(result)
 assert s._value('activity','receipt-'+opkey)['result']['state']=='running'
 remote=s.legion;s.legion=None
 assert s.operation(ALICE,opkey)['state']=='uncertain'
 assert s.detail(ALICE,key)['operations'][0]['state']=='uncertain'
 with pytest.raises(c.Error):s.operation(BOB,opkey)
 s.legion=remote;s._analysis=original
 resolved=s.operation(ALICE,opkey)
 assert resolved['state']=='completed'
 assert s._value('activity','native-uncertain-'+opkey)['result']['state']=='uncertain'
 assert s._value('activity','receipt-'+opkey)['result']['state']=='running'
 assert s.execute(ALICE,key,payload)['state']=='completed' and remote.submissions==1
 assert len([a for a in s.detail(ALICE,key)['activities'] if a['type']=='model_analysis'])==1


def test_oversized_vision_transport_is_rejected_with_a_durable_input_receipt(saved,monkeypatch):
 s,key,payload=setup_vision(saved)
 monkeypatch.setattr(c,'MAX_BODY',4097)
 result=s.execute(ALICE,key,payload)
 assert result['state']=='failed' and result['executed'] is False
 assert result['diagnostics']['stage']=='input_validation' and s.legion.submissions==0


def test_invalid_synchronous_receipt_is_durable_and_never_reexecutes(saved):
 s,key,payload=setup_vision(saved);calls=[]
 def invalid(*a):
  calls.append(True);return {'operation_id':payload['operation_id'],'state':'completed','analysis':None}
 s.legion.submit=invalid
 result=s.execute(ALICE,key,payload)
 assert result['state']=='uncertain' and result['diagnostics']['stage']=='analysis_validation'
 assert s.execute(ALICE,key,payload)['state']=='uncertain' and len(calls)==1
 assert s.operation(ALICE,result['operation_key'])['state']=='completed' and len(calls)==1


def test_native_vision_rejects_a_mismatched_original_image_hash(saved):
 s,key,payload=setup_vision(saved);status=s.legion.status
 def wrong(actor,operation):
  result=status(actor,operation);result['analysis']['actual_calls'][0]['image_inputs'][0]['sha256']='0'*64;return result
 s.legion.status=wrong
 submitted=s.execute(ALICE,key,payload);result=s.operation(ALICE,submitted['operation_key'])
 assert result['state']=='uncertain' and result['diagnostics']['stage']=='analysis_validation'
 assert not [a for a in s.detail(ALICE,key)['activities'] if a['type']=='model_analysis']
 assert s.legion.submissions==1
