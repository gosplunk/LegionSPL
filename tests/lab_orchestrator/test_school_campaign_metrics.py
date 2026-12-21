"""No-model evidence fixtures: UNKNOWN isolation and actual continuation requirements."""
from unittest.mock import patch
from services.lab_orchestrator.school_campaign_metrics import scores,unattended_evidence
def test_components_never_credit_completed_json_as_semantic_pass():
 op={'id':'fixture-assess','answers':[{'question_id':'fixture-q','answer':'{"query":"x"}','state':'completed','generated_tokens':8,'elapsed_seconds':2}]}
 with patch('services.lab_orchestrator.school.operation',return_value=op),patch('services.lab_orchestrator.school.syllabus',return_value={'benchmark_version':'fixture'}),patch('services.lab_orchestrator.school.curriculum',return_value={'assessment_pool':[{'id':'fixture-q','record':{'pack':'syntax'}}]}):
  class Ledger:
   def get(self,*args):raise KeyError()
  class C:ledger=Ledger()
  v=scores(C(),{},'fixture-assess')
  assert v['summary']['task_correct']==0 and v['summary']['semantic']=={'UNKNOWN':1}and v['summary']['output_contract']=={'FAIL':1}

def test_unattended_requires_published_real_cycle_next_update_and_restore():
 h={'id':'fixture-decision','training_id':'train1','assessment_id':'assess','planned':4,'at':10}
 class Ledger:
  def get(self,*args):return {**h,'candidate_accepted':False}
 class C:ledger=Ledger()
 ops=[{'id':'train1','kind':'train','updates':3,'checkpoint':{'checkpoint':'checkpoint-000003'},'publication':{'verified':True}},
      {'id':'assess','kind':'assess','state':'completed','answers':[{}]*4,'publication':{'verified':True}},
      {'id':'train2','kind':'train','updates':1,'started_at':11,'events':[]}]
 s={'history':[h]}
 assert not unattended_evidence(C(),s,ops)['ready']
 ops[-1]['events']=[{'event':'checkpoint_restored','updates':1,'attempt':2}]
 assert unattended_evidence(C(),s,ops)['ready']
 ops[1]['publication']['verified']=False
 assert not unattended_evidence(C(),s,ops)['ready']
