from __future__ import annotations
import copy
import os
import unittest
from unittest.mock import patch

import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract
from question_intelligence import infer_analytical_shape_hints
from spl_plan_migration import validate_planner_analytical_plan
from spl_planner_context import planner_shape_guidance

REGION = 'Using only index=botsv3, sourcetype="aws:cloudtrail", count distinct API operation names grouped by AWS region. Return exactly these columns: awsRegion operations.'
GENERIC = 'Using only index=main, count events grouped by HostName. Return exactly these columns: HostName count.'


def plan(question=GENERIC):
    region = question == REGION
    return {'version':'1.3', 'datasets':[{'index':'botsv3' if region else 'main', **({'sourcetype':'aws:cloudtrail'} if region else {}), 'filters':[]}],
            'analysis':{'dimensions':['awsRegion' if region else 'HostName'], 'measures':[{'name':'operations' if region else 'count', 'function':'dc' if region else 'count', 'field':'operation' if region else ''}], 'ranking':[], 'output_fields':['awsRegion','operations'] if region else ['HostName','count']},
            'execution':{'earliest':'-7d','latest':'now','row_limit':100}}


class PlannerProjectionAuthorityTests(unittest.TestCase):
    def test_exact_aliases_survive_actual_planner_producer_without_repair(self):
        for question in (REGION, GENERIC):
            with self.subTest(question=question):
                contract=build_analyst_requirement_contract(question).to_dict()
                candidate=plan(question)
                with patch.object(graph, 'RAG_ENABLED', False), patch.object(graph, '_call_ollama_json', return_value={'selected_tool':'splunk_run_query','intent':'generic','tool_args':{'earliest_time':'-7d','latest_time':'now','row_limit':100}, 'analytical_plan':candidate}) as call:
                    result=graph.planner_node({'question':question,'analyst_requirement_contract':contract})
                self.assertEqual(call.call_count, 1)
                payload=call.call_args.kwargs['user_payload'];hints=payload['question_shape_hints']
                self.assertEqual(hints['output_fields'], candidate['analysis']['output_fields'])
                self.assertEqual(hints['output_name_authority'], 'analyst_exact_projection')
                self.assertNotIn('dimensions', hints)
                self.assertEqual(hints['advisory_alias_hints']['output_fields'], infer_analytical_shape_hints(question)['output_fields'])
                self.assertTrue(result['planner_output']['analytical_plan_status']['valid'])
                self.assertEqual(result['planner_output']['analytical_plan']['analysis']['output_fields'], candidate['analysis']['output_fields'])
                self.assertIn('preserving spelling and case', call.call_args.kwargs['system_prompt'])

    def test_wrong_case_or_canonical_output_alias_still_fails(self):
        for question, output in ((REGION,['aws_region','distinct_operation']), (GENERIC,['hostname','count'])):
            candidate=plan(question);candidate['analysis']['output_fields']=output
            candidate['analysis']['dimensions']=[output[0]]
            candidate['analysis']['measures'][0]['name']=output[1]
            result=validate_planner_analytical_plan(question,candidate,requirement_contract=build_analyst_requirement_contract(question))
            self.assertFalse(result['valid'])
            self.assertIn('EXACT_OUTPUT_SCHEMA_MISMATCH',result['errors'])

    def test_multi_measure_ratio_references_preserved_without_alias_guessing(self):
        question='Using only index=main, report success rate. Return exactly these columns: service ok total pct.'
        hints={'dimensions':['service_role'], 'output_fields':['service_role','successful','all_events','success_pct'],
               'measures':[{'function':'count','name_hint':'successful','condition':{'field':'status','operator':'eq','value':'ok'}},{'function':'count','name_hint':'all_events'}],
               'ratios':[{'name':'success_pct','numerator':'successful','denominator':'all_events'}], 'intersections':[{'name':'overlap','fields':['left_values','right_values']}]}
        original=copy.deepcopy(hints)
        projected=planner_shape_guidance(hints,build_analyst_requirement_contract(question))
        self.assertEqual(hints,original)
        self.assertEqual(projected['ratios'],hints['ratios'])
        self.assertEqual(projected['intersections'],hints['intersections'])
        self.assertEqual(projected['output_fields'],['service','ok','total','pct'])
        self.assertEqual(projected['semantic_dimensions'],['service_role'])
        self.assertEqual(projected['measures'][0]['condition'],hints['measures'][0]['condition'])
        self.assertNotIn('name_hint',projected['measures'][0])
        self.assertEqual(projected['measures'][0]['advisory_name_hint'],'successful')

    def test_no_exact_projection_preserves_ordinary_guidance(self):
        hints=infer_analytical_shape_hints('Count events by host')
        self.assertEqual(planner_shape_guidance(hints,build_analyst_requirement_contract('Count events by host')), hints)

    @patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "enforce"})
    def test_repair_receives_same_projection_authority(self):
        contract=build_analyst_requirement_contract(REGION).to_dict()
        invalid=plan(REGION);invalid['analysis']['output_fields']=['aws_region','distinct_operation']
        with patch.object(graph,'_call_ollama_json',return_value={'analytical_plan':plan(REGION)}) as call:
            result=graph._process_planner_analytical_plan(REGION,{'selected_tool':'splunk_run_query','analytical_plan':invalid},planner_model='local-planner',requirement_contract=contract)
        self.assertEqual(call.call_count,1)
        self.assertEqual(call.call_args.kwargs['user_payload']['question_shape_hints']['output_fields'],['awsRegion','operations'])
        self.assertTrue(result['analytical_plan_status']['repair_succeeded'])

if __name__ == '__main__': unittest.main()
