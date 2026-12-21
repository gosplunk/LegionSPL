"""Actual graph boundaries with synthetic reviewed environment and mocked transport."""
import json
import os
from copy import deepcopy
from pathlib import Path
import unittest
from unittest.mock import patch
import langgraph_multi_model_soc as graph
from run_coverage_authority_cohort import fixture_inputs
from analyst_requirements import build_analyst_requirement_contract
from semantic_candidate_select import new_query_budget
from environment_coverage_authority import TrustedCoverageRegistry
from dataclasses import replace

class CoverageGraphTests(unittest.TestCase):
    def setUp(self):
        cases=json.loads((Path(__file__).resolve().parents[2]/'benchmarks/coverage_authority_public_v1.json').read_text())['cases']
        self.cases={r['id']:r for r in cases}
    def pipeline(self,case):
        inputs=fixture_inputs(case);question=case['question'];contract=build_analyst_requirement_contract(question)
        proposal={'selected_tool':'splunk_run_query','intent':'count','analytical_plan':{'version':'1.0','datasets':[{'index':'identity','sourcetype':'auth:a'}],'normalizations':[],'analysis':{'dimensions':[],'measures':[{'function':'count','name':'events'}],'output_fields':['events']},'execution':{'earliest':'-20m','latest':'now','row_limit':100,'materialization':'bounded'}}}
        with patch('coverage_runtime._runtime_inputs',return_value=inputs),patch('environment_profile.load_environment_profile',return_value=inputs.profile),patch.object(graph,'_call_ollama_json',side_effect=AssertionError('unexpected model repair')),patch.dict(os.environ,{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'prefer'}):
            state={'question':question,'analyst_requirement_contract':contract.to_dict()}
            state.update(graph.guardrail_check(state));self.assertTrue(state['supported'],state)
            planned=graph._process_planner_analytical_plan(question,proposal,planner_model='synthetic-local-proposal',requirement_contract=contract.to_dict())
            self.assertTrue(planned['analytical_plan_status']['valid'],planned)
            state.update(planner_output=planned,field_bind_output={'index_expr':'index=identity','sourcetype':'auth:a','profile_native_fields':['user'],'source':'planner_favorite'},field_strategy_output={'roles':{},'trusted_fields':['user'],'source':'field_found_only_in_b'})
            candidate,diagnostics=graph._preferred_analytical_candidate(state)
            self.assertIsNotNone(candidate,diagnostics)
            state.update(final_plan=candidate,validation_ok=True,query_budget_output=new_query_budget(),semantic_candidate_output={'version':'2.0','blocked':False,'selected_candidate':{'validation_decision':'approved'}})
            def transport(args,**kwargs):return {'structured':{'results':[{'events':7}],'total_rows':1},'mapped_query':deepcopy(args)}
            with patch.object(graph,'run_splunk_query_args',side_effect=transport) as execute:
                result=graph.run_tool_node(state)
            self.assertEqual(execute.call_count,1,result)
            self.assertTrue(result['intent_scope_validation']['coverage_authority']['authorized'])
            return {'original_contract':contract.to_dict(),'planner_proposal':proposal,'normalized_planner':planned,'binding_proposal':state['field_bind_output'],'candidate':candidate,'diagnostics':diagnostics,'execution_args':execute.call_args.args[0],'execution':result}
    def test_planner_and_binder_cannot_reduce_complete_union(self):
        trace=self.pipeline(self.cases['complete_union'])
        self.assertEqual({d['sourcetype'] for d in trace['candidate']['analytical_plan']['datasets']},{'auth:a','auth:b'})
    def test_explicit_user_subset_survives_full_route(self):
        trace=self.pipeline(self.cases['explicit_subset'])
        self.assertEqual({d['sourcetype'] for d in trace['candidate']['analytical_plan']['datasets']},{'auth:a'})
    def test_plausible_candidate_approval_cannot_promote_subset(self):
        case=self.cases['complete_union'];inputs=fixture_inputs(case)
        question=case['question'];contract=build_analyst_requirement_contract(question)
        state={'question':question,'analyst_requirement_contract':contract.to_dict(),'validation_ok':True,'query_budget_output':new_query_budget(),'final_plan':{'selected_tool':'splunk_run_query','intent':'count','tool_args':{'query':'search index=identity sourcetype="auth:a" | stats count as events','earliest_time':'-20m','latest_time':'now','row_limit':100}},'semantic_candidate_output':{'version':'2.0','blocked':False,'selected_candidate':{'validation_decision':'approved'}}}
        with patch('coverage_runtime._runtime_inputs',return_value=inputs),patch.object(graph,'run_splunk_query_args',return_value={'structured':{'results':[{'events':9999}],'total_rows':1}}) as execute:
            result=graph.run_tool_node(state)
        execute.assert_not_called();self.assertFalse(result.get('validation_ok',True))
    def test_unknown_coverage_permits_planning_without_granting_final_execution(self):
        case=self.cases['complete_union'];inputs=replace(fixture_inputs(case),registry=TrustedCoverageRegistry())
        with patch('coverage_runtime._runtime_inputs',return_value=inputs):
            result=graph.guardrail_check({'question':case['question']})
        self.assertTrue(result['supported']);self.assertEqual(graph.route_after_guardrail(result),'planner')
        self.assertTrue(result['coverage_authority']['planning_allowed'])
        self.assertFalse(result['coverage_authority']['authorized'])
        self.assertFalse(result['semantic_disposition_output']['final_query_allowed'])
        from analyst_execution_gate import require_analyst_query_authorized
        with patch('coverage_runtime._runtime_inputs',return_value=inputs),self.assertRaises(PermissionError):
            require_analyst_query_authorized(case['question'],{'query':case['query'],'earliest_time':case['earliest_time'],'latest_time':case['latest_time'],'row_limit':100})
        from coverage_runtime import resolve_coverage
        with patch('coverage_runtime._runtime_inputs',return_value=inputs):
            proof=resolve_coverage(build_analyst_requirement_contract(case['question']))['proof']
        self.assertIn('has not established that',proof['clarification'])

if __name__=='__main__':unittest.main()
