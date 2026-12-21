import copy
import unittest
from services.lab_orchestrator.school_campaign_policy import PROGRAM,POLICY_SHA256,apply

class CampaignSelectionTests(unittest.TestCase):
    def setUp(self):
        self.s={'id':PROGRAM,'campaign_selection_policy_sha256':POLICY_SHA256,'lineage':{'kind':'original'},'candidate_lineage':{'kind':'adapter','checkpoint':'candidate'}}
        self.d={'counts':{'improved':4},'comparable':4,'planned':4,'veto':False,'action':'advance','checkpoint_retained':self.s['candidate_lineage']}
        self.rows=[{'question_id':str(i),'subject':'fields','before':{'state':'completed','answer':'index=legionbench_dev | stats count','native':{'status':'incorrect'}},
                    'after':{'state':'completed','answer':'index=legionbench_dev | stats count','native':{'status':'correct'}}}for i in range(4)]
    def test_complete_native_improvement_can_select(self):
        r=apply(self.s,self.d,self.rows)
        self.assertFalse(r['veto']);self.assertEqual(r['counts']['improved'],4)
        self.assertEqual(r['checkpoint_retained'],self.s['candidate_lineage'])
    def test_advisory_pass_cannot_resolve_unknown_native(self):
        self.rows[3]['after']['native']={'status':'not_executable'}
        r=apply(self.s,self.d,self.rows)
        self.assertTrue(r['veto']);self.assertEqual(r['comparable'],3)
        self.assertEqual(r['questions'][3]['after'],'needs_review')
        self.assertEqual(r['checkpoint_retained'],self.s['lineage'])
    def test_incomplete_output_cannot_be_scored_as_native_pass(self):
        self.rows[2]['after']['state']='output_limit'
        r=apply(self.s,self.d,self.rows)
        self.assertFalse(r['veto']);self.assertEqual(r['counts']['stayed_incorrect'],1);self.assertEqual(r['questions'][2]['semantic_after'],'UNKNOWN');self.assertEqual(r['questions'][2]['contract_after'],'FAIL');self.assertEqual(r['checkpoint_retained'],self.s['lineage'])
    def test_baseline_contract_failure_stays_semantic_unknown(self):
        self.rows[0]['before']['state']='output_limit'
        r=apply(self.s,self.d,self.rows)
        self.assertTrue(r['candidate_accepted'])
        self.assertEqual(r['questions'][0]['semantic_before'],'UNKNOWN')
        self.assertEqual(r['questions'][0]['contract_before'],'FAIL')
    def test_infrastructure_failure_is_not_counted_as_model_learning(self):
        self.rows[0]['before']['state']='execution_failed'
        r=apply(self.s,self.d,self.rows)
        self.assertTrue(r['veto']);self.assertFalse(r['candidate_accepted'])
    def test_prose_is_not_cleaned_into_a_native_answer(self):
        self.rows[0]['after']['answer']='I can answer.\n```spl\nindex=legionbench_dev | stats count\n```'
        r=apply(self.s,self.d,self.rows)
        self.assertFalse(r['candidate_accepted'])
        self.assertEqual(r['questions'][0]['contract_after'],'FAIL')
    def test_tie_retains_prior_supported_parent(self):
        for x in self.rows:x['before']['native']['status']='correct'
        r=apply(self.s,self.d,self.rows)
        self.assertEqual(r['checkpoint_retained'],self.s['lineage'])
        self.assertEqual(r['counts']['stayed_correct'],4)
    def test_regression_rejects_even_with_net_gain(self):
        self.rows[0]['before']['native']['status']='correct'
        self.rows[0]['after']['native']['status']='incorrect'
        r=apply(self.s,self.d,self.rows)
        self.assertFalse(r['veto']);self.assertEqual(r['action'],'remediate')
        self.assertEqual(r['checkpoint_retained'],self.s['lineage'])
    def test_existing_review_objection_remains_veto(self):
        self.d['veto']=True
        self.assertTrue(apply(self.s,self.d,self.rows)['veto'])
    def test_missing_question_cannot_improve_denominator(self):
        r=apply(self.s,self.d,self.rows[:3])
        self.assertTrue(r['veto'])
    def test_other_program_untouched_and_inputs_immutable(self):
        before=copy.deepcopy((self.s,self.d,self.rows))
        apply(self.s,self.d,self.rows)
        self.assertEqual((self.s,self.d,self.rows),before)
        self.s['id']='another-program'
        self.assertIs(apply(self.s,self.d,self.rows),self.d)
if __name__=='__main__':unittest.main()
