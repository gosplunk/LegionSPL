from pathlib import Path
import base64,hashlib,json,sys
import pytest
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
import integrations.legion_companion
from integrations.legion_companion.vision import Vision
from legion_companion import contracts as c


def connection():
    return {'role':'OLLAMA_MODEL_SECURITY_REVIEWER','provider':'ollama','model':'isolated-fixture-vision:1',
        'connection_id':'isolated-test-node','endpoint':'http://127.0.0.1:11434','verify_tls':True,'runner':'ollama','api_key':''}


def test_missing_vision_is_unavailable_without_model_or_metadata_requests(monkeypatch):
    import scripts.model_provider_transport as transport
    monkeypatch.setattr(transport,'_request',lambda *a,**k:pytest.fail('Missing vision must not call a provider'))
    assert Vision({}).available() is False


def test_text_only_configured_model_is_not_silently_used_as_vision(monkeypatch):
    import scripts.model_provider_config as config
    import scripts.model_provider_transport as transport
    calls=[]
    monkeypatch.setattr(config,'resolve_role_assignment',lambda *a,**k:connection())
    monkeypatch.setattr(transport,'_request',lambda target,path,**kw:(calls.append(path),{'capabilities':['completion']})[1])
    vision=Vision({'vision_role':'security_reviewer'})
    assert not vision.available() and not vision.available()
    assert calls==['/api/show']


def test_actual_image_bytes_and_producer_receipt_use_existing_configured_role(monkeypatch):
    import scripts.model_provider_config as config
    import scripts.model_provider_transport as transport
    from scripts.case_operation_budget import operation_budget
    from scripts.investigation_search_budget import claim_search_dispatch
    from scripts.inference_tasks import tracked_investigation
    calls=[];allowances=[]
    monkeypatch.setattr(config,'resolve_role_assignment',lambda *a,**k:connection())
    raw=b'isolated-image-transport-contract-not-a-native-decode-test'
    image={'evidence_id':'retained-image-original','sha256':hashlib.sha256(raw).hexdigest(),'mime':'image/png','data_base64':base64.b64encode(raw).decode()}
    def request(target,path,**kw):
        calls.append(path)
        if path=='/api/show':return {'capabilities':['completion','vision']}
        assert path=='/api/generate' and allowances[-1]['models']==1 and allowances[-1]['searches']==0
        assert kw['payload']['images']==[image['data_base64']]
        assert kw['payload']['options']['num_predict']==256
        with pytest.raises(PermissionError):claim_search_dispatch('splunk_run_query')
        return {'model':'isolated-fixture-vision:1','done':True,'done_reason':'stop','response':json.dumps({
            'findings':[{'text':'Isolated fixture producer result, not live inference.','evidence_refs':[image['evidence_id']]}],
            'hypotheses':[],'limitations':['Explicitly isolated transport contract fixture.']})}
    monkeypatch.setattr(transport,'_request',request)
    vision=Vision({'vision_role':'security_reviewer'})
    snapshot={'manifest':{'original_question':'Inspect retained screenshot'},'evidence':[],
              'activities':[{'type':'evidence_intake','content':{'evidence_id':image['evidence_id']}}]}
    payload={'operation_id':'isolated-vision-operation','input_images':[image],'selected_evidence_refs':[image['evidence_id']],
             'limits':{'max_context_tokens':4096,'max_output_tokens':256}}
    with tracked_investigation(payload['operation_id']),operation_budget({'models':1,'searches':0,'seconds':120,'checks':1},{},
            started_at=__import__('time').time(),persist=lambda receipt:allowances.append(receipt)):
        result=vision.run(snapshot,payload,lambda:None)
    assert result['state']=='completed' and result['searches_dispatched']==0
    assert result['analysis']['actual_calls'][0]['model']=='isolated-fixture-vision:1'
    assert result['analysis']['consumed_evidence_refs']==[image['evidence_id']]
    assert calls==['/api/show','/api/generate']


def test_vision_rejects_a_configured_tls_bypass(monkeypatch):
    import scripts.model_provider_config as config
    monkeypatch.setattr(config,'resolve_role_assignment',lambda *a,**k:dict(connection(),endpoint='https://vision.example',verify_tls=False))
    assert Vision({'vision_role':'security_reviewer'}).available() is False
