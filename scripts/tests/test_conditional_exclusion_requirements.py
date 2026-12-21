"""Natural exclusion is exact NOT; alternative inequality needs native proof.

The scalar witness is conservative: backend controls did not demonstrate a
multivalue difference for the tested search/where != and NOT equality forms.
"""
import copy
import os
import unittest
from unittest.mock import Mock,patch
from analyst_requirements import build_analyst_requirement_contract
from conditional_negation_proof import verify_conditional_negation,eligible_probe,proven_negation_query
from intent_scope import evaluate_candidate_intent
from scripts.tests.test_explicit_clause_requirements import CASES,args

class ConditionalExclusionRequirements(unittest.TestCase):
 def setUp(self):
  from scripts.inference_tasks import tracked_investigation
  self.tracking=tracked_investigation('natural-exclusion-proof-control');self.tracking.__enter__()
  self.addCleanup(self.tracking.__exit__,None,None,None)
  self.question,self.query=CASES[0]
  self.contract=build_analyst_requirement_contract(self.question)
  self.state={'question':self.question,'supported':True,'analyst_requirement_contract':self.contract.to_dict(),
   'final_plan':{'selected_tool':'splunk_run_query','tool_args':args(self.query)}}
  self.data={'structured':{'results':[{'_cn_events':'12','_cn_present_0':'12','_cn_multi_0':'0'}],'total_rows':1,'truncated':False}}
  self.env=patch('environment_profile.validate_query_against_environment',return_value=(True,'ok'));self.env.start();self.addCleanup(self.env.stop)
 def evaluate(self,query,strategy=None):
  return evaluate_candidate_intent(self.contract,args(query),field_strategy=strategy)
 def test_exact_requested_not_and_presence_need_no_scalar_or_backend_assumption(self):
  exact=self.query.replace('payload.Kind!="Machine"','payload.Kind=* NOT payload.Kind="Machine"')
  for query in [exact,exact.replace('payload.Kind=* NOT payload.Kind="Machine"','| where isnotnull(\'payload.Kind\') AND NOT \'payload.Kind\'="Machine"')]:
   self.assertTrue(self.evaluate(query)['passed'])
   state=copy.deepcopy(self.state);state['final_plan']['tool_args']['query']=query
   runner=Mock(side_effect=AssertionError('exact identity needs no diagnostic'))
   self.assertEqual(verify_conditional_negation(state,runner),{})
   runner.assert_not_called()
  for query in [exact.replace('payload.Kind=* ',''),exact.replace('Machine','Other'),exact.replace('payload.Kind=*','Other=*'),exact.replace('payload.Kind=* NOT','payload.Kind=* OR NOT')]:
   self.assertFalse(self.evaluate(query)['passed'],query)
 def test_exclusion_without_presence_intentionally_retains_missing_fields(self):
  question=self.question.replace(' and require payload.Kind to be present','')
  contract=build_analyst_requirement_contract(question)
  self.assertFalse(contract.population_authority.unresolved_population_terms)
  exact=self.query.replace('payload.Kind!="Machine"','NOT payload.Kind="Machine"')
  self.assertTrue(evaluate_candidate_intent(contract,args(exact))['passed'])
  self.assertFalse(evaluate_candidate_intent(contract,args(self.query))['passed'])
  state=copy.deepcopy(self.state);state.update(question=question,analyst_requirement_contract=contract.to_dict())
  state['final_plan']['tool_args']['query']=exact
  runner=Mock(side_effect=AssertionError('exact NOT retains missing without diagnostics'))
  self.assertEqual(verify_conditional_negation(state,runner),{});runner.assert_not_called()

 def test_search_and_where_inequality_use_complete_native_witness_once(self):
  for query in [self.query,self.query.replace('payload.Kind!="Machine"','| where isnotnull(\'payload.Kind\') AND \'payload.Kind\'!="Machine"')]:
   state=copy.deepcopy(self.state);state['final_plan']['tool_args']['query']=query
   before=copy.deepcopy(state);initial=self.evaluate(query)
   self.assertFalse(initial['passed']);self.assertTrue(any('conditional_exclusion_scalar_domain' in x for x in initial['failures']))
   self.assertFalse(any('UNAUTHORIZED' in x for x in initial['failures']))
   runner=Mock(return_value=self.data);update=verify_conditional_negation(state,runner)
   self.assertEqual(runner.call_count,1);probe,timeout=runner.call_args.args
   self.assertEqual(probe['row_limit'],1);self.assertLessEqual(timeout,15)
   self.assertNotIn('Machine',probe['query']);self.assertIn("mvcount('payload.Kind')",probe['query'])
   final=self.evaluate(query,update['field_strategy_output']);self.assertTrue(final['passed'],final['failures'])
   self.assertEqual(state,before)
   self.assertEqual(verify_conditional_negation({**state,**update},runner),{});self.assertEqual(runner.call_count,1)
 def test_missing_null_multivalue_incomplete_evidence_remains_unproven(self):
  for mutation in [('missing','_cn_present_0','11'),('null','_cn_present_0','0'),('mv','_cn_multi_0','1'),('malformed','_cn_events',True),('empty','_cn_events','0'),('incomplete',None,None)]:
   data=copy.deepcopy(self.data)
   if mutation[1]:data['structured']['results'][0][mutation[1]]=mutation[2]
   else:data['structured']['truncated']=True
   update=verify_conditional_negation(self.state,Mock(return_value=data))
   self.assertFalse(self.evaluate(self.query,update.get('field_strategy_output'))['passed'],mutation)
 def test_wrong_population_time_lineage_and_ambiguous_where_cannot_probe(self):
  wrong=[self.query.replace('index=alpha','index=other'),self.query.replace('Machine','Other'),
         self.query.replace('payload.Kind','payload.kind'),self.query.replace('dc(actor.Id)','count'),
         self.query.replace('payload.Kind!="Machine"','| where \'payload.Kind\'!="Machine" OR Other=1'),
         self.query.replace('payload.Kind!="Machine"','| eval payload.Kind=Other | where \'payload.Kind\'!="Machine"')]
  for query in wrong:
   state=copy.deepcopy(self.state);state['final_plan']['tool_args']['query']=query;runner=Mock(return_value=self.data)
   self.assertEqual(verify_conditional_negation(state,runner),{},query);runner.assert_not_called()
  state=copy.deepcopy(self.state);state['final_plan']['tool_args']['earliest_time']='1790604001';runner=Mock(return_value=self.data)
  self.assertEqual(verify_conditional_negation(state,runner),{});runner.assert_not_called()
 def test_reverse_witness_cannot_cross_request_scope_window_predicate_or_suffix(self):
  update=verify_conditional_negation(self.state,Mock(return_value=self.data))
  strategy=update['field_strategy_output']
  for query in [self.query.replace('index=alpha','index=other'),self.query.replace('Machine','Other'),
                self.query+' | table Zone actors']:
   self.assertIsNone(proven_negation_query(self.contract,args(query),strategy),query)
  changed=args(self.query);changed['earliest_time']='1790604001'
  self.assertIsNone(proven_negation_query(self.contract,changed,strategy))
  contract=build_analyst_requirement_contract(self.question.replace('Machine','Other'))
  self.assertIsNone(proven_negation_query(contract,args(self.query.replace('Machine','Other')),strategy))
  from scripts.inference_tasks import tracked_investigation
  with tracked_investigation('another-authorized-investigation'):
   self.assertIsNone(proven_negation_query(self.contract,args(self.query),strategy))
  with patch('runtime_config.get_splunk_mcp_url',return_value='https://another-backend.example/services/mcp'):
   self.assertIsNone(proven_negation_query(self.contract,args(self.query),strategy))

 def test_actual_ingest_final_validator_receives_native_witness_without_rewrite(self):
  import langgraph_multi_model_soc as mm
  profile={'indexes':[{'index':'alpha','sourcetypes':['CaseType']}], 'sourcetype_to_indexes':{'CaseType':['alpha']}}
  where_query=self.query.replace('payload.Kind!="Machine"','| where isnotnull(\'payload.Kind\') AND \'payload.Kind\'!="Machine"')
  for query,multi,expected in [(self.query,'0',True),(where_query,'0',True),(self.query,'1',False)]:
   data=copy.deepcopy(self.data);data['structured']['results'][0]['_cn_multi_0']=multi
   with patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), \
    patch.object(mm,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile), \
    patch.object(mm,'_apply_learning_assets',side_effect=lambda question,plan:plan),patch.object(mm,'_call_ollama_json',side_effect=AssertionError('no models')),patch.object(mm,'run_splunk_query_args',return_value=data) as runner:
    state=mm.ingest_question({'question':self.question});plan=copy.deepcopy(self.state['final_plan']);plan['tool_args']['query']=query
    state.update(supported=True,final_plan=plan,writer_output=copy.deepcopy(plan),field_strategy_output={'roles':{}})
    result=mm.validate_final_plan_node(state)
    self.assertEqual(result['validation_ok'],expected,result.get('validation_reason'))
    self.assertEqual(runner.call_count,1)
    if expected:self.assertEqual(result['final_plan']['tool_args']['query'],query)
 def test_actual_writer_and_repair_payload_explain_exclusion_without_mutating_contract(self):
  from spl_writer_prompt import build_writer_user_payload,build_writer_system_prompt,build_repair_system_prompt
  before=self.contract.to_dict()
  for compact in [False,True]:
   payload=build_writer_user_payload(question=self.question,planner_output={},analyst_requirement_contract=before,compact=compact,allow_template_fallback=False)
   guide=payload['requirement_identifier_guide']['population_operator_meanings']
   self.assertIn('NOT (field=value)',guide['not_eq']);self.assertIn('separately requested field presence',guide['not_eq'])
   self.assertIn('not_eq',[p['operator']for p in payload['analyst_requirement_contract']['population_authority']['predicates']])
  for prompt in [build_writer_system_prompt(compact=True),build_repair_system_prompt(intent='analyze',compact=True)]:
   self.assertIn('not_eq means exclude',prompt);self.assertIn('does not mean strict !=',prompt)
  self.assertEqual(self.contract.to_dict(),before)
if __name__=='__main__':unittest.main()
