"""Actual planner validation/repair boundary preserves declarations and meaning."""
import copy
import os
import unittest
from unittest.mock import patch

import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract
from spl_plan_migration import normalize_analytical_plan_candidate,validate_planner_analytical_plan
from spl_plan_compiler import analytical_plan_to_tool_args

QUESTION='Using only index=main, count events where Kind is not Service, grouped by Kind. Rename the output group to identity_kind. Return exactly these columns: identity_kind count.'


def plan():
    return {'version':'1.3','datasets':[{'index':'main','filters':[{'field':'Kind','operator':'neq','value':'Service'}]}],
            'normalizations':[{'output':'identity_kind','kind':'native','fields':['Kind']}],
            'analysis':{'dimensions':['identity_kind'],'measures':[{'name':'count','function':'count'}],'output_fields':['identity_kind','count']},
            'execution':{'earliest':'-7d','latest':'now','row_limit':100}}


class PlannerBindingDiagnosticsTests(unittest.TestCase):
    def validate(self, candidate):
        return validate_planner_analytical_plan(QUESTION,candidate,requirement_contract=build_analyst_requirement_contract(QUESTION))

    def test_explicit_alias_producers_pass_but_same_projection_wrong_measure_stays_invalid(self):
        candidate=plan();good=self.validate(candidate)
        self.assertTrue(good['valid'],good['errors'])
        self.assertEqual(good['output_binding_diagnostics']['unbound_declared_outputs'],[])
        candidate['analysis']['measures'][0]['name']='events';original=copy.deepcopy(candidate)
        bad=self.validate(candidate)
        self.assertFalse(bad['valid']);self.assertEqual(candidate,original)
        self.assertIn('PLAN_OUTPUT_BINDING_INCONSISTENCY',bad['errors'])
        self.assertNotIn('EXACT_OUTPUT_SCHEMA_MISMATCH',bad['errors'])
        self.assertEqual(bad['output_binding_diagnostics']['declared_output_fields'],['identity_kind','count'])
        self.assertEqual(bad['output_binding_diagnostics']['produced_output_fields'],['identity_kind','events'])
        self.assertEqual(bad['output_binding_diagnostics']['unbound_declared_outputs'],['count'])

    def test_wrong_requested_spelling_still_has_exact_projection_failure(self):
        candidate=plan();candidate['analysis']['output_fields']=['identity_kind','events'];candidate['analysis']['measures'][0]['name']='events'
        result=self.validate(candidate);self.assertFalse(result['valid']);self.assertIn('EXACT_OUTPUT_SCHEMA_MISMATCH',result['errors'])
        self.assertFalse(result['output_binding_diagnostics']['declared_matches_requested'])

    @patch.dict(os.environ, {"AGTSMITH_ANALYTICAL_PLANNER_MODE": "enforce"})
    def test_repair_receives_original_plan_and_declared_versus_produced_diagnostics(self):
        candidate=plan();candidate['analysis']['measures'][0]['name']='events';before=copy.deepcopy(candidate)
        with patch.object(graph,'_call_ollama_json',return_value={'analytical_plan':plan()}) as call:
            result=graph._process_planner_analytical_plan(QUESTION,{'selected_tool':'splunk_run_query','analytical_plan':candidate},planner_model='assigned-local',requirement_contract=build_analyst_requirement_contract(QUESTION).to_dict())
        payload=call.call_args.kwargs['user_payload'];self.assertEqual(payload['invalid_analytical_plan'],before)
        self.assertEqual(payload['output_binding_diagnostics']['unbound_declared_outputs'],['count'])
        self.assertTrue(result['analytical_plan_status']['repair_succeeded'])

    def test_standard_symbols_are_lossless_and_keep_values_case_and_source_unchanged(self):
        for symbol,canonical in [('=','eq'),('==','eq'),('!=','neq'),('<','lt'),('<=','lte'),('>','gt'),('>=','gte')]:
            with self.subTest(symbol=symbol):
                candidate=plan();candidate['datasets'][0]['filters'][0].update(operator=symbol,value='ServiceCASE');before=copy.deepcopy(candidate)
                normalized=normalize_analytical_plan_candidate(QUESTION,candidate)
                self.assertEqual(candidate,before)
                predicate=normalized['datasets'][0]['filters'][0]
                self.assertEqual(predicate,{'field':'Kind','operator':canonical,'value':'ServiceCASE'})
                result=self.validate(candidate)
                self.assertEqual(result['predicate_operator_corrections'][0]['before'],symbol)
                self.assertEqual(result['predicate_operator_corrections'][0]['after'],canonical)
        symbolic=plan();symbolic['datasets'][0]['filters'][0]['operator']='!='
        self.assertTrue(self.validate(symbolic)['valid'])
        self.assertEqual(analytical_plan_to_tool_args(normalize_analytical_plan_candidate(QUESTION,symbolic)),analytical_plan_to_tool_args(normalize_analytical_plan_candidate(QUESTION,plan())))

    def test_all_predicate_slots_normalize_but_unknown_negation_does_not(self):
        candidate=plan();analysis=candidate['analysis'];analysis['pre_aggregation_predicates']=[{'field':'Kind','operator':'!=','value':'Service'}];analysis['post_aggregation_predicates']=[{'field':'count','operator':'>=','value':1}];analysis['measures'][0]['condition']={'field':'Kind','operator':'==','value':'User'}
        normalized=normalize_analytical_plan_candidate(QUESTION,candidate)
        self.assertEqual(normalized['analysis']['pre_aggregation_predicates'][0]['operator'],'neq')
        self.assertEqual(normalized['analysis']['post_aggregation_predicates'][0]['operator'],'gte')
        self.assertEqual(normalized['analysis']['measures'][0]['condition']['operator'],'eq')
        for unknown in ('NOT','not_equal_or_missing','<>'):
            bad=plan();bad['datasets'][0]['filters'][0]['operator']=unknown
            result=self.validate(bad);self.assertFalse(result['valid']);self.assertTrue(any('operator_not_allowed' in x for x in result['errors']))
            self.assertEqual(result['predicate_operator_corrections'],[])

if __name__=='__main__':unittest.main()
