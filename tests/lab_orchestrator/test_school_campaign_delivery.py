"""Report publication smoke check on an isolated temporary directory."""
import io,json
from unittest.mock import patch
from services.lab_orchestrator.school_campaign_status import REMOTE,NAS
def test_four_reports_hash_verified_without_production_promotion(tmp_path,capsys):
 value={'best_lineage':{'kind':'original'},'best_checkpoint_publication':{'kind':'original_base_reference'},
        'score_components':{'best':{'summary':{'denominator':12,'task_correct':0,'semantic':{'UNKNOWN':12}}}},
        'latest_checkpoint_run_id':'ISOLATED_FIXTURE','last_checkpoint':{'checkpoint':'checkpoint-000001'},
        'latest_checkpoint_publication':{'verified':True},'resume_command':'ISOLATED_TEST_ONLY'}
 raw=json.dumps(value)
 payload={'raw':raw,'sha256':__import__('hashlib').sha256(raw.encode()).hexdigest(),'handoff':'ISOLATED TEST HANDOFF'}
 with patch('sys.stdin',io.StringIO(json.dumps(payload))):exec(compile(REMOTE.replace(NAS,str(tmp_path)),'<isolated-report-publication-test>','exec'),{})
 result=json.loads(capsys.readouterr().out);assert result['verified']and len(result['files'])==4
 assert json.loads((tmp_path/'BEST_CANDIDATE.json').read_text())['production_promoted']is False
 assert json.loads((tmp_path/'LIVE_STATUS.json').read_text())==value
 assert not list(tmp_path.glob('*.partial*'))

def test_resumed_checkpoint_does_not_inherit_prior_attempt_durability():
 from services.lab_orchestrator.school_campaign_delivery import enrich
 class L:
  def get(self,*args):raise KeyError()
 class C:
  ledger=L()
  def inspect(self,*args):return {'receipts':[]}
 old={'verified':True,'attempt':1,'path':'ISOLATED_PRIOR_ATTEMPT'}
 op={'id':'ISOLATED_TRAIN','job_id':'ISOLATED_JOB','kind':'train','attempt':2,'checkpoint':{'checkpoint':'checkpoint-000032'},'publication':old,'last_progress_at':10}
 result=enrich(C(),{},[op],{'best_lineage':{'kind':'original'}})
 assert result['latest_checkpoint_publication']['verified']is False
 assert result['latest_checkpoint_publication']['backup_pending']is True
 assert result['latest_checkpoint_publication']['last_verified_prior_publication']==old
 op['publication']={**old,'attempt':2}
 assert enrich(C(),{},[op],{'best_lineage':{'kind':'original'}})['latest_checkpoint_publication']['verified']is True
