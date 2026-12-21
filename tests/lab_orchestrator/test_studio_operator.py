import pytest
from services.lab_orchestrator.studio_operator import results,project,start
from services.lab_orchestrator.controller import Controller

def pair(before,after,**extra):return {'before':{'correct':before,'answer':'before'},'after':{'correct':after,'answer':'after'},**extra}
def test_counts_do_not_confuse_unchanged_correct_and_incorrect():
 rows=[pair(False,True),pair(True,False),pair(True,True),pair(False,False),{'before':{'state':'failed'},'after':{'correct':True}},pair(None,True)]
 r=results(rows);assert r['evaluated']==4 and r['total']==6;assert r['before_correct']==r['after_correct']==2
 assert r['counts']==dict(improved=1,regressed=1,unchanged_correct=1,unchanged_incorrect=1,failed=1,ungraded=1)
 assert r['verdict']=='Insufficient evidence' and 'failed answers' in r['next_action']
@pytest.mark.parametrize('rows,label', [([pair(False,True)],'Improved'),([pair(False,True),pair(True,False)],'Mixed'),([pair(True,True)],'No measured improvement'),([pair(False,False)],'No measured improvement'),([],'Insufficient evidence'),([pair(True,True,comparable=False)],'Insufficient evidence')])
def test_descriptive_verdicts_are_scoped(rows,label):assert results(rows)['verdict']==label

def test_actual_missing_plan_is_not_launchable(tmp_path):
 c=Controller(tmp_path/'ledger.sqlite3');state={'runs':[{'run_id':'trial','worker':'granite-amd','state':'completed','selected_ids':list(range(16)),'checkpoints':[{'nas':True}]},{'run_id':'recovery','worker':'granite-amd','state':'completed','recovery':{'updates_max':1}}],'evaluations':[],'recovery_qualification':{'verdict':'PASS_SINGLE_BOUNDARY_GPU_RECOVERY'}}
 v=project(c,state);assert v['lessons']==16 and v['training_run']=='trial' and v['recovery_tested']
 assert not v['comparison']['ready'] and v['comparison']['question_count'] is None
 before=c.ledger.runs()
 with pytest.raises(ValueError,match='setup is incomplete'):start(c,{'plan_id':'x','configuration_sha256':'x','request_id':'x'})
 assert c.ledger.runs()==before
