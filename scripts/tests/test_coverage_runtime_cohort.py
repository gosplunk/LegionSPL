"""Synthetic-reviewed positives paired with population and trust adversaries."""
import json
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from run_coverage_authority_cohort import fixture_inputs,run
from analyst_requirements import build_analyst_requirement_contract
from analyst_execution_gate import require_analyst_query_authorized
from intent_scope import authoritative_scalar_plan
from spl_plan_compiler import analytical_plan_to_tool_args

COHORT=Path(__file__).resolve().parents[2]/'benchmarks/coverage_authority_public_v1.json'

class CoverageRuntimeCohortTests(unittest.TestCase):
    def setUp(self):self.cases=json.loads(COHORT.read_text())['cases']

    def test_fixed_population_and_trust_adversaries(self):
        report=run(self.cases)
        for row in report['cases']:
            with self.subTest(case=row['id']):self.assertTrue(row['passed'],row['reason'])
        self.assertEqual(report['false_acceptances'],0)
        self.assertEqual(report['false_rejections'],0)

    def test_contract_plan_compiler_gate_preserves_full_union_and_explicit_subset(self):
        for case_id,expected in [('complete_union',{'auth:a','auth:b'}),('explicit_subset',{'auth:a'})]:
            case=next(c for c in self.cases if c['id']==case_id)
            with self.subTest(case=case_id),patch('coverage_runtime._runtime_inputs',return_value=fixture_inputs(case)):
                contract=build_analyst_requirement_contract(case['question']);original=deepcopy(contract.to_dict())
                plan=authoritative_scalar_plan(contract)
                self.assertIsNotNone(plan)
                self.assertEqual({d['sourcetype'] for d in plan['datasets']},expected)
                args=analytical_plan_to_tool_args(plan)['tool_args']
                self.assertTrue(require_analyst_query_authorized(case['question'],args,requirement_contract=contract)['passed'])
                self.assertEqual(contract.to_dict(),original,'certificate must supplement immutable analyst authority')
                if len(expected)>1:
                    bad=deepcopy(plan);bad['datasets']=bad['datasets'][:1]
                    with self.assertRaises(PermissionError):require_analyst_query_authorized(case['question'],analytical_plan_to_tool_args(bad)['tool_args'])
                else:
                    bad=deepcopy(plan);bad['datasets'].append({'index':'identity','sourcetype':'auth:b'})
                    with self.assertRaises(PermissionError):require_analyst_query_authorized(case['question'],analytical_plan_to_tool_args(bad)['tool_args'])

    def test_fresh_execution_check_does_not_trust_prior_plan_or_proof(self):
        case=self.cases[0]
        with patch('coverage_runtime._runtime_inputs',return_value=fixture_inputs(case)):
            plan=authoritative_scalar_plan(build_analyst_requirement_contract(case['question']))
            args=analytical_plan_to_tool_args(plan)['tool_args']
            self.assertTrue(require_analyst_query_authorized(case['question'],args)['passed'])
        stale=deepcopy(case);stale['inventory_change']='add_c'
        with patch('coverage_runtime._runtime_inputs',return_value=fixture_inputs(stale)):
            with self.assertRaises(PermissionError):require_analyst_query_authorized(case['question'],args,analytical_plan=plan)

    def test_reviewed_count_does_not_authorize_failed_authentication_or_field_count(self):
        case=self.cases[0]
        with patch('coverage_runtime._runtime_inputs',return_value=fixture_inputs(case)):
            for question in ['Count failed authentication events in the last 20 minutes.','Count all authentication events in the last 20 minutes.']:
                args={'query':case['query'].replace('count AS','count(user) AS'),'earliest_time':'-20m','latest_time':'now','row_limit':100}
                with self.subTest(question=question),self.assertRaises(PermissionError):require_analyst_query_authorized(question,args)

if __name__=='__main__':unittest.main()
