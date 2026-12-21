from unittest.mock import patch
from services.lab_orchestrator.controller import Controller
from services.lab_orchestrator import codex_connection as connection,worker
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
def test_real_queue_path_is_deduplicated_local_only(tmp_path):
 c=Controller(tmp_path/'fixture.db',ROOT/'config/lab-registry.v1.json')
 first=connection.queue(c,'fixture-admin');again=connection.queue(c,'fixture-admin');assert first['id']==again['id']
 with patch.object(connection.root_codex,'request',return_value={'ready':True,'auth_owner':'root','effective_uid':0,'codex_home':'/root/.codex'}) as call:
  worker.run_once(c)
  call.assert_called_once_with('health')
 result=connection.status(c)
 assert result['ready'] and result['provider_calls']==0 and result['job_state']=='completed'
 assert not c.ledger.list('school_operation') and result['retained_live_completion'] is None

def test_wrong_identity_and_missing_sudo_are_actionable(tmp_path):
 c=Controller(tmp_path/'fixture.db',ROOT/'config/lab-registry.v1.json')
 with patch.object(connection.root_codex,'request',return_value={'ready':True,'auth_owner':'operator','effective_uid':1000,'codex_home':'/home/operator/.codex'}):
  r=connection.check(c,'fixture-admin');assert not r['ready'] and 'identity' in r['message']
 with patch.object(connection.root_codex,'request',side_effect=ValueError('sudo authorization missing')):
  r=connection.check(c,'fixture-admin');assert not r['ready'] and 'sudo authorization missing' in r['message']
 assert len(c.ledger.list('codex_connection_check'))==2
