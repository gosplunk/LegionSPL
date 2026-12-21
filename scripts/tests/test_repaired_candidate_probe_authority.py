"""Changed repair proposals and restricted caps keep exact execution authority."""
import copy
import os
import unittest
from unittest.mock import patch
import langgraph_multi_model_soc as mm
from analyst_requirements import build_analyst_requirement_contract
from result_collection_budget import build_result_collection_budget, restrict_candidate_collection_budget
from scripts.tests import test_spl_candidate_validation as parser_fixtures


class RepairedCandidateProbeAuthority(unittest.TestCase):
    def setUp(self):
        self.question = 'Count events with method=POST in index=web sourcetype=access_combined over the last24 hours.'
        self.question = self.question.replace('last24', 'last 24')
        self.contract = build_analyst_requirement_contract(self.question).to_dict()
        self.valid = parser_fixtures.LangGraphPhase4IntegrationTests()._candidate('writer_model')
        self.strategy = {'roles': {'method': {'semantic_role': 'http_method', 'binding_status': 'verified', 'trusted_fields': ['method'], 'normalization': {'output': 'method', 'kind': 'native', 'fields': ['method']}}}, 'trusted_fields': ['method']}

    def repair_attempt(self, mutation):
        original = copy.deepcopy(self.valid)
        original['tool_args']['query'] = original['tool_args']['query'].replace('stats count as', 'stats count( as')
        repaired = mutation(copy.deepcopy(self.valid['tool_args']))
        state = {'question': self.question, 'supported': True, 'validation_ok': True, 'field_strategy_output': self.strategy, 'analyst_requirement_contract': self.contract, 'planner_output': {'analytical_plan': self.valid['analytical_plan']}, 'result_collection_budget': build_result_collection_budget(self.contract)}
        def rescore(_state, candidate, **kwargs):
            candidate['semantic_coverage'] = copy.deepcopy(self.valid['semantic_coverage'])
            return candidate
        replies = [{'status': 'SPL_PARSE_FAILED', 'passed': False, 'available': True, 'reason_code': 'SPL_PARSE_SYNTAX_REJECTED'}, {'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True, 'reason_code': 'SPL_PARSE_PASSED'}]
        with patch.dict(os.environ, {'AGTSMITH_ANALYTICAL_PLANNER_MODE': 'prefer'}), patch.object(mm, '_collect_semantic_candidates', return_value=[original]), patch('spl_candidate_validation.validate_spl_with_parser', side_effect=replies), patch.object(mm, '_score_candidate_for_selection', side_effect=rescore), patch.object(mm, 'attempt_query_repair_once', return_value={'ok': True, 'attempted': True, 'args': repaired, 'source': 'model_repair'}) as repair, patch.object(mm, 'run_splunk_query_args', return_value={'structured': {'results': [{'request_count': '3'}], 'total_rows': 1, 'truncated': False}}) as transport:
            result = mm.semantic_candidate_select_node(state)
        self.assertEqual(repair.call_count, 1)
        return result, transport

    def test_actual_changed_parser_repair_runs_exact_valid_candidate_once(self):
        result, transport = self.repair_attempt(lambda args: args)
        self.assertTrue(result['validation_ok'], result.get('validation_reason'))
        self.assertEqual(transport.call_count, 1)
        self.assertEqual(transport.call_args.args[0]['query'], self.valid['tool_args']['query'])

    def test_changed_wrong_population_time_and_invalid_cap_never_execute(self):
        for change in [lambda args: dict(args, query=args['query'].replace('method="POST"', 'method="GET"')),
                       lambda args: dict(args, query=args['query'].replace('| stats', 'earliest=-1h | stats')),
                       lambda args: dict(args, row_limit=201)]:
            result, transport = self.repair_attempt(change)
            transport.assert_not_called();self.assertFalse(result['validation_ok'])

    def test_execution_budget_restriction_never_widens_or_sanitizes_invalid_caps(self):
        budget = build_result_collection_budget(self.contract, requested_limit=4)
        candidate = copy.deepcopy(self.valid);before = copy.deepcopy(candidate)
        restricted = restrict_candidate_collection_budget(candidate, budget)
        self.assertEqual(candidate, before)
        self.assertEqual(restricted['tool_args'], dict(before['tool_args'], row_limit=4))
        self.assertEqual(restricted['collection_budget_adjustments'][0]['before'], 100)
        for cap in [1, 3, 201, True, 0]:
            candidate['tool_args']['row_limit'] = cap
            self.assertEqual(restrict_candidate_collection_budget(candidate, budget)['tool_args']['row_limit'], cap)
        candidate['tool_args']['row_limit'] = 10
        self.assertEqual(restrict_candidate_collection_budget(candidate, build_result_collection_budget(self.contract))['tool_args']['row_limit'], 10)

    def test_native_rank_caps_bound_initial_completion_and_reused_execution(self):
        from scripts.tests.test_native_analyst_contract import CASES, args, strategy, explicit_lexical_control
        for term, expected_caps in [('rarest', [4]), ('top_protocol', [5, 6])]:
            case = next(case for case in CASES if term in case['id'])
            contract = build_analyst_requirement_contract(case['question']).to_dict()
            rows = ([{'eventName': f'op{i}', 'principals': str(i)} for i in range(4)] if term == 'rarest' else [{'Protocol': 'tcp', 'DestinationPort': str(80+i), 'sources': str(100-i)} for i in range(6)])
            candidate = {'selected_tool': 'splunk_run_query', 'intent': 'search', 'source': 'injected_control', 'tool_args': args(case, explicit_lexical_control(case, case['reference_query'])), 'semantic_coverage': {'passed': True, 'static_score': 1.0, 'hard_failures': [], 'spec': {'output_fields': list(rows[0])}}}
            state = {'question': case['question'], 'supported': True, 'validation_ok': True, 'analyst_requirement_contract': contract, 'field_strategy_output': strategy(case), 'result_collection_budget': build_result_collection_budget(contract)}
            def transport(query_args, **kwargs):
                cap = query_args['row_limit']
                return {'structured': {'results': rows[:cap], 'total_rows': len(rows), 'truncated': len(rows) > cap}}
            with patch.dict(os.environ, {'AGTSMITH_ANALYTICAL_PLANNER_MODE': 'prefer'}), patch.object(mm, '_collect_semantic_candidates', return_value=[candidate]), patch('spl_candidate_validation.validate_spl_with_parser', return_value={'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True}), patch.object(mm, 'run_splunk_query_args', side_effect=transport) as run:
                selected = mm.semantic_candidate_select_node(state)
                self.assertTrue(selected['validation_ok'], selected.get('validation_reason'))
                final = mm.run_tool_node({**state, **selected})
            self.assertEqual([call.args[0]['row_limit'] for call in run.call_args_list], expected_caps)
            self.assertEqual(candidate['tool_args']['row_limit'], 100)
            self.assertEqual(selected['final_plan']['tool_args']['row_limit'], expected_caps[-1])
            self.assertEqual(final['splunk_data']['structured']['results'], rows)

    def test_explicit_small_cap_stays_incomplete_and_wrong_scope_stays_blocked(self):
        from scripts.tests.test_native_analyst_contract import CASES, args, strategy, explicit_lexical_control
        case = next(case for case in CASES if 'region_operation' in case['id'])
        contract = build_analyst_requirement_contract(case['question']).to_dict()
        for wrong in [False, True]:
            query = case['reference_query'].replace('index=botsv3', 'index=other') if wrong else case['reference_query']
            candidate = {'selected_tool': 'splunk_run_query', 'source': 'injected_control', 'tool_args': args(case, query), 'semantic_coverage': {'passed': True, 'static_score': 1.0, 'hard_failures': []}}
            state = {'question': case['question'], 'supported': True, 'validation_ok': True, 'analyst_requirement_contract': contract, 'field_strategy_output': strategy(case), 'result_collection_budget': build_result_collection_budget(contract, requested_limit=1)}
            with patch.dict(os.environ, {'AGTSMITH_ANALYTICAL_PLANNER_MODE': 'prefer'}), patch.object(mm, '_collect_semantic_candidates', return_value=[candidate]), patch('spl_candidate_validation.validate_spl_with_parser', return_value={'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True}), patch.object(mm, 'run_splunk_query_args', return_value={'structured': {'results': [{'awsRegion': 'region1', 'operations': '4'}], 'total_rows': 15, 'truncated': True}}) as run:
                selected = mm.semantic_candidate_select_node(state)
            self.assertFalse(selected['validation_ok'])
            self.assertEqual(run.call_count, 0 if wrong else 1)
            if not wrong:self.assertEqual(run.call_args.args[0]['row_limit'], 1)


if __name__ == '__main__':unittest.main()
