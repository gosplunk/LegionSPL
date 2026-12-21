"""CPU fixtures only: authorization boundary and published checkpoint identity."""
import json
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school_campaign_control as api,school_native
from services.lab_orchestrator.school_campaign_policy import PROGRAM,POLICY_SHA256

def state():return {'id':PROGRAM,'worker':'jupiter','authorization':'retained-grant','campaign_selection_policy_sha256':POLICY_SHA256,
                    'phase':'Paused','intent':'pause','module_index':0,'next_action':'resume','active':[],'lineage':{'kind':'original'},'history':[]}
def body(action='status'):return {'program_id':PROGRAM,'installation_id':'fixture-installation','action':action}
CREDENTIAL={'installation_id':'fixture-installation'}
@pytest.mark.parametrize('mutation',[{'program_id':'other'},{'installation_id':'other'},{'action':'start'},{'new_allowance':1}])
def test_control_refuses_other_identity_or_new_authority(mutation):
 with pytest.raises((ValueError,PermissionError)):api.control(None,CREDENTIAL,{**body(),**mutation})

def test_status_is_read_only_and_pause_uses_existing_owner():
 with patch('services.lab_orchestrator.school.get',return_value=state()),patch('services.lab_orchestrator.school.control')as control,patch('services.lab_orchestrator.outbound_worker.observation',return_value={'connectivity':'online'}):
  result=api.control(None,CREDENTIAL,body());assert result['program_id']==PROGRAM;control.assert_not_called()
  api.control(None,CREDENTIAL,body('pause'));control.assert_called_once_with(None,{'program_id':PROGRAM,'action':'pause'},'enrolled-jupiter-local-control')

def test_unapproved_program_refused():
 with patch('services.lab_orchestrator.school.get',return_value={**state(),'authorization':None}):
  with pytest.raises(PermissionError):api.control(None,CREDENTIAL,body())

def test_archive_keeps_typed_manifest_bound_checkpoint():
 selected={'kind':'adapter','operation_id':'fixture','checkpoint':'checkpoint-000003','manifest_sha256':'fixture-only'}
 row={'kind':'train','checkpoint':selected,'observed_at':1,'publication':{'attempt':1,'manifest_sha256':'fixture-only'}}
 with patch('services.lab_orchestrator.transport.python',return_value={'status.json':json.dumps({'state':'completed','checkpoint':'checkpoint-000003'})}):
  out=school_native.load_jupiter_archive(row);assert out['checkpoint']==selected
 with patch('services.lab_orchestrator.transport.python',return_value={'status.json':json.dumps({'state':'completed','checkpoint':'checkpoint-000002'})}):
  with pytest.raises(Exception,match='checkpoint and native identity differ'):school_native.load_jupiter_archive(row)
