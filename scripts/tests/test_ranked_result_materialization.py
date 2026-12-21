"""A query-level requested top-K does not turn truncated transport green."""
from copy import deepcopy
import os
import unittest
from unittest.mock import Mock, patch

from analyst_requirements import build_analyst_requirement_contract
from ranked_result_materialization import materialize_ranked_result
from scripts.tests.test_native_analyst_contract import CASES, args, strategy


class RankedResultMaterializationTests(unittest.TestCase):
    def setUp(self):
        self.case = next(case for case in CASES if 'rarest_operations' in case['id'])
        self.question = self.case['question']
        self.query = 'search index=botsv3 sourcetype="aws:cloudtrail" | stats dc(userIdentity.arn) as principals by eventName | sort principals str(eventName)'
        self.args = dict(args(self.case, self.query), row_limit=4)
        self.contract = build_analyst_requirement_contract(self.question)
        self.candidate = {'selected_tool': 'splunk_run_query', 'tool_args': self.args, 'intent': 'search', 'source': 'writer_model'}
        self.state = {'supported': True, 'question': self.question, 'analyst_requirement_contract': self.contract.to_dict(),
                      'field_strategy_output': strategy(self.case)}

    def test_only_explicit_proven_rank_is_materialized_with_original_provenance(self):
        original = deepcopy(self.candidate)
        changed = materialize_ranked_result(self.state, self.candidate)
        self.assertEqual(changed['tool_args']['query'], self.query + ' | head 4')
        self.assertEqual(self.candidate, original)
        self.assertEqual(changed['tool_args']['row_limit'], 4)
        record = changed['ranked_result_materialization']
        self.assertEqual(record['original_tool_args'], original['tool_args'])
        self.assertEqual(record['requested_limit'], 4)
        self.assertTrue(record['original_semantics_proven'])
        self.assertTrue(record['materialized_semantics_proven'])
        self.assertTrue(record['backend_completeness_required'])
        self.assertFalse(record['transport_cap_changed'])
        self.assertIs(materialize_ranked_result(self.state, changed), changed)

    def test_wrong_or_partial_sort_population_time_projection_caps_and_existing_bounds_are_not_fixed(self):
        queries = [self.query.replace('sort principals str(eventName)', 'sort -principals str(eventName)'),
                   self.query.replace('sort principals str(eventName)', 'sort principals'),
                   self.query.replace('botsv3', 'other'), self.query.replace('aws:cloudtrail', 'AWS:CloudTrail'),
                   self.query.replace('dc(userIdentity.arn)', 'count'),
                   self.query.replace('stats dc', 'head 100 | stats dc'),
                   self.query + ' | head 2', self.query + ' | head 5', self.query + ' | head 4',
                   self.query + ' | eval principals=0', self.query + ' | where principals>0',
                   self.query + ' | table eventName', self.query + ' | outputlookup forbidden.csv']
        for query in queries:
            candidate = deepcopy(self.candidate); candidate['tool_args']['query'] = query
            with self.subTest(query=query):
                self.assertIs(materialize_ranked_result(self.state, candidate), candidate)
        for key, value in [('row_limit', 3), ('row_limit', 201), ('row_limit', True), ('earliest_time', '0')]:
            candidate = deepcopy(self.candidate); candidate['tool_args'][key] = value
            self.assertIs(materialize_ranked_result(self.state, candidate), candidate)
        self.assertIs(materialize_ranked_result(dict(self.state, question='Count all events by host in index=botsv3.'), self.candidate), self.candidate)
        self.assertIs(materialize_ranked_result(dict(self.state, question=''), self.candidate), self.candidate)
        forged = deepcopy(self.state)
        forged['analyst_requirement_contract']['population_authority']['question_sha256'] = 'forged'
        self.assertIs(materialize_ranked_result(forged, self.candidate), self.candidate)
        from result_collection_budget import build_result_collection_budget
        for requested in (1, 3):
            limited = dict(self.state, result_collection_budget=build_result_collection_budget(self.contract.to_dict(), requested_limit=requested))
            self.assertIs(materialize_ranked_result(limited, self.candidate), self.candidate)
        with patch.dict(os.environ, {'AGTSMITH_MAX_RESULT_ROWS': '3'}):
            limited = dict(self.state, result_collection_budget=build_result_collection_budget(self.contract.to_dict()))
        self.assertIs(materialize_ranked_result(limited, self.candidate), self.candidate)

    def test_correct_projection_and_sort_level_bound_are_distinguished(self):
        projected = deepcopy(self.candidate)
        projected['tool_args']['query'] += ' | table eventName principals'
        self.assertEqual(materialize_ranked_result(self.state, projected)['tool_args']['query'], projected['tool_args']['query'] + ' | head 4')
        bounded = deepcopy(self.candidate)
        bounded['tool_args']['query'] = self.query.replace('sort principals', 'sort 4 principals')
        self.assertIs(materialize_ranked_result(self.state, bounded), bounded)

    def test_real_native_producer_mcp_selector_reuse_and_terminal_complete_only_after_head(self):
        import langgraph_multi_model_soc as graph
        import minimal_question_to_answer as transport
        from scripts.mcp_dispatch_ledger import tracked_mcp_dispatches
        profile = {'indexes': [{'index': 'botsv3', 'sourcetypes': ['aws:cloudtrail']}], 'sourcetype_to_indexes': {'aws:cloudtrail': ['botsv3']}}
        rows = [{'eventName': f'Operation{i}', 'principals': '1'} for i in range(4)]
        for partial in (False, True):
            def mcp_call(client, headers, payload):
                if payload['method'] == 'initialize':
                    return 200, {}
                supplied = payload['params']['arguments']
                self.assertEqual(supplied['query'], self.query + ' | head 4')
                self.assertEqual(supplied['row_limit'], 4)
                return 200, {'result': {'structuredContent': {'results': rows, 'total_rows': 5 if partial else 4, 'truncated': partial}}}
            with self.subTest(partial=partial), patch.dict(os.environ, {'LANGGRAPH_ENABLE_QUERY_REPAIR': '0', 'AGTSMITH_TEMPLATE_OVERRIDE': 'never'}), patch.object(
                graph, 'load_environment_profile', return_value=profile), patch('spl_structure_validate.load_environment_profile', return_value=profile), patch.object(
                graph, '_apply_learning_assets', side_effect=lambda question, plan: plan), patch.object(graph, '_call_ollama_json', side_effect=AssertionError('generation forbidden')), patch(
                'spl_candidate_validation.validate_spl_with_parser', return_value={'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True}), patch.object(
                graph, 'run_splunk_query_args', side_effect=transport.run_splunk_query_args), patch.object(transport, '_mcp_headers', return_value={}), patch.object(
                transport, 'mcp_call', side_effect=mcp_call), tracked_mcp_dispatches() as ledger:
                state = graph.ingest_question({'question': self.question})
                state.update(supported=True, final_plan=deepcopy(self.candidate), writer_output=deepcopy(self.candidate), field_strategy_output=strategy(self.case))
                validation = graph.validate_final_plan_node(state)
                self.assertTrue(validation['validation_ok'], validation.get('validation_reason'))
                selected = graph.semantic_candidate_select_node({**state, **validation})
                self.assertEqual(selected['validation_ok'], not partial, selected.get('validation_reason'))
                self.assertEqual(ledger['total_dispatched'], 1)
                self.assertEqual(state['writer_output']['tool_args']['query'], self.query)
                if partial:
                    self.assertEqual(selected['semantic_candidate_output']['selected_candidate']['live_evidence']['status'], 'probe_incomplete')
                    continue
                executed = graph.run_tool_node({**state, **validation, **selected})
                self.assertEqual(executed['splunk_data']['structured']['results'], rows)
                self.assertEqual(ledger['total_dispatched'], 1)  # No duplicate final dispatch.
                with patch.object(graph, '_summarize_with_timeout', side_effect=ValueError('offline controlled summary fallback')):
                    terminal = graph.summarize_node({**state, **validation, **selected, **executed})['output']
                self.assertTrue(terminal['transport_results_complete'])
                self.assertTrue(terminal['requested_answer_complete'])
                self.assertEqual(terminal['ranked_result_materialization']['original_tool_args']['query'], self.query)
                self.assertEqual(terminal['result_completeness_scope'], 'materialized_requested_ranked_prefix')
                self.assertIn('All `4` requested ranked rows', terminal['summary'])


if __name__ == '__main__':
    unittest.main()
