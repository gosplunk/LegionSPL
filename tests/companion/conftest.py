import copy
import sys
from pathlib import Path
from datetime import datetime,timezone,timedelta
import pytest
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT),str(ROOT/'splunk_app/agent_smith/bin'),str(ROOT/'splunk_app/agent_smith/bin/vendor')]
from legion_companion.service import Companion,Principal
from legion_companion.storage import SQLiteObjects,ProtectedFiles
from legion_companion import contracts as c

ORIGIN='a9307b47-1052-4471-934e-6c633db40af1'
ALL={'legion_case_'+x for x in ['read','annotate','publish','execute']}
ALICE=Principal('alice',ALL)
BOB=Principal('bob',ALL)
ADMIN=Principal('operator',{'legion_case_admin'})

def configuration():
 return dict(workspace_id='isolated-lab',origin_instances=[ORIGIN],
  sharing_policies={'isolated-evidence':{'publishers':['alice','bob'],'audience':['alice','bob'],'max_retention_days':30}},
  integration_principals=['integration'],principal_mappings={'alice':'legion-alice','bob':'legion-bob'})

def publication(case_id='case-original-101',revision=1,shared=False):
 import uuid
 created='2026-10-26T12:00:00Z';expires=(datetime.now(timezone.utc)+timedelta(days=7)).isoformat().replace('+00:00','Z')
 return dict(schema_version=c.PROTOCOL,operation_id=str(uuid.uuid4()),expected_parent=revision-1 or None,
  manifest=dict(schema_version='legion.case/1.0',workspace_id='isolated-lab',origin_instance_id=ORIGIN,case_id=case_id,
   revision=revision,parent_revision=revision-1 or None,title='Authentication failures on lab-host',original_question='Which records require follow-up?',
   owner={'issuer':'legion-local','subject':'legion-alice'},status='open',scope=dict(connection_id='isolated-splunk',sources=[{'index':'fixture','sourcetype':'authentication'}],earliest=1793000000,latest=1793003600,time_basis='absolute'),
   entities=[{'type':'host','value':'lab-host'}],brief='Isolated test evidence. Two duplicate rows retain different original record identities.',open_questions=['Was there a later successful login?'],
   evidence_ids=['evidence-original-1'],source_node_ids=['node-original-1'],created_at=created,updated_at=created,expires_at=expires),
  evidence=[dict(schema_version='legion.evidence/1.0',evidence_id='evidence-original-1',case_id=case_id,packet_ref='evidence:original-packet',
   executed_search=dict(spl='search index=fixture sourcetype=authentication host="lab-host" result="failed"',earliest=1793000000,latest=1793003600,execution_principal='fixture-reader',sid='fixture-job-1',execution_status='complete'),
   records=[dict(record_id='record:original-'+str(i),ordinal=i,fields={'_time':'2026-10-26T09:14:31Z','host':'lab-host','user':'svc-backup','result':'failed'}) for i in range(6)],
   coverage=dict(returned_rows=15,retained_rows=6,complete_result_set=False,selection_method='analyst_selected'),provenance={'kind':'splunk_result_snapshot','source_node_id':'node-original-1'})],
  history=[dict(type='created',node_id='node-original-1',recorded_at='2026-10-26T11:59:00Z',text='Original local case created by fixture analyst.')],
  policy=dict(owner='alice',readers=['bob'] if shared else [],annotators=['bob'] if shared else [],executors=['bob'] if shared else [],sharing_policy_id='isolated-evidence',retention_days=30))

@pytest.fixture
def env(tmp_path):
 store=SQLiteObjects(tmp_path/'objects.sqlite3');files=ProtectedFiles(tmp_path/'protected')
 service=Companion(store,files,configuration())
 return service,store,files

@pytest.fixture
def saved(env):
 service,store,files=env;bundle=publication();result=service.publish(ALICE,bundle)
 return service,bundle,result['case_key']

def base(service,key,**extra):
 import uuid
 snap=service.detail(ALICE,key)
 return dict(operation_id=str(uuid.uuid4()),base_revision=snap['manifest']['revision'],base_manifest_sha256=snap['manifest_sha256'],**extra)
