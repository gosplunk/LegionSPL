"""Native complete-population type witnesses never borrow authority from samples."""
from copy import deepcopy
import unittest
from unittest.mock import patch, Mock
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from numeric_sort_proof import verify_numeric_sort, proven_numeric_fields
from scripts.tests.test_native_analyst_contract import CASES, args, strategy


class NumericSortPopulationProof(unittest.TestCase):
    def setUp(self):
        self.case = next(c for c in CASES if 'top_protocol' in c['id'])
        self.contract = build_analyst_requirement_contract(self.case['question'])
        query = self.case['reference_query'].replace('num(DestinationPort)', 'DestinationPort')
        self.args = args(self.case, query)
        self.state = {'supported': True, 'question': self.case['question'], 'analyst_requirement_contract': self.contract.to_dict(), 'final_plan': {'selected_tool': 'splunk_run_query', 'tool_args': self.args}, 'field_strategy_output': strategy(self.case)}
        self.data = {'structured': {'results': [{'_ns_events': '35', '_ns_present_0': '35', '_ns_numeric_0': '35', '_ns_multi_0': '0', '_ns_present_1': '35', '_ns_multi_1': '0', '_ns_lexical_1': '35'}], 'truncated': False, 'total_rows': 1}}
        self.binding = patch('conditional_negation_proof._active_binding', return_value={'investigation_id': 'sort-unit', 'endpoint_sha256': 'sort-endpoint'}); self.binding.start(); self.addCleanup(self.binding.stop)
        self.env = patch('environment_profile.validate_query_against_environment', return_value=(True, 'ok')); self.env.start();self.addCleanup(self.env.stop)

    def test_complete_native_probe_enables_same_unmodified_candidate(self):
        runner = Mock(return_value=self.data)
        update = verify_numeric_sort(self.state, runner)
        self.assertEqual(runner.call_count, 1)
        probe, timeout = runner.call_args.args
        self.assertEqual(probe['earliest_time'], self.args['earliest_time'])
        self.assertIn("EventCode=3 | stats count(eval(isnotnull('Protocol') AND isnotnull('DestinationPort'))) as _ns_events", probe['query'])
        self.assertIn("isnum('DestinationPort')", probe['query'])
        self.assertEqual(probe['row_limit'], 1);self.assertLessEqual(timeout, 15)
        report = evaluate_candidate_intent(self.contract, self.args, field_strategy=update['field_strategy_output'])
        self.assertTrue(report['passed'], report['failures'])
        self.assertEqual(self.state['final_plan']['tool_args'], self.args)
        self.assertEqual(update['query_budget_output']['used'], 1)
        self.assertEqual(verify_numeric_sort({**self.state, **update}, runner), {})
        self.assertEqual(runner.call_count, 1)
        without_search = dict(self.args, query=self.args['query'].removeprefix('search '))
        self.assertEqual(proven_numeric_fields(self.contract, without_search, update['field_strategy_output']), {'DestinationPort'})

    def test_writer_defers_only_the_verifiable_numeric_gap_without_granting_authority(self):
        import langgraph_multi_model_soc as graph
        for wrong_direction in (False, True):
            candidate = deepcopy(self.state['final_plan'])
            if wrong_direction:
                candidate['tool_args']['query'] = candidate['tool_args']['query'].replace('-sources', '+sources')
            state = {**self.state, 'planner_output': {'selected_tool': 'splunk_run_query'}}
            with patch.object(graph, '_preferred_analytical_candidate', return_value=(None, {})), patch.object(
                graph, '_template_override_mode', return_value='never'
            ), patch.object(graph, 'retrieve_saved_query_shortcut', return_value={}), patch.object(
                graph, 'RAG_ENABLED', False
            ), patch.object(graph, '_call_ollama_json', return_value=deepcopy(candidate)), patch.object(
                graph, '_revise_writer_if_invalid', side_effect=lambda question, proposal, **kwargs: proposal
            ) as repair:
                output = graph.writer_node(state)
            self.assertEqual(repair.call_count, 1 if wrong_direction else 0)
            self.assertFalse(graph._analyst_requirement_report(state, output['writer_output'])['passed'])
            self.assertEqual(bool(output['writer_output'].get('pending_native_verification')), not wrong_direction)

    def test_scope_time_and_source_changes_cannot_reuse_witness(self):
        update = verify_numeric_sort(self.state, Mock(return_value=self.data));witness = update['field_strategy_output']
        mutations = [dict(self.args, earliest_time='0'), dict(self.args, query=self.args['query'].replace('EventCode=3', 'EventCode=22')),
                     dict(self.args, query=self.args['query'].replace('DestinationPort', 'SourcePort'))]
        for changed in mutations:
            self.assertFalse(proven_numeric_fields(self.contract, changed, witness))

    def test_incomplete_empty_nonnumeric_missing_and_multivalue_evidence_fail(self):
        for mutation in ['truncated', 'missing', 'nonnumeric', 'multivalue', 'empty', 'error']:
            data = deepcopy(self.data)
            if mutation == 'truncated': data['structured']['truncated'] = True
            elif mutation == 'missing': data['structured']['results'][0]['_ns_present_0'] = '34'
            elif mutation == 'nonnumeric': data['structured']['results'][0]['_ns_numeric_0'] = '34'
            elif mutation == 'multivalue': data['structured']['results'][0]['_ns_multi_0'] = '1'
            elif mutation == 'empty': data['structured']['results'][0]['_ns_events'] = '0'
            else: data['error'] = 'backend failure'
            update = verify_numeric_sort(self.state, Mock(return_value=data))
            self.assertFalse(proven_numeric_fields(self.contract, self.args, update.get('field_strategy_output', {})), mutation)

    def test_unsafe_wrong_scope_explicit_string_sort_and_disabled_requests_never_probe(self):
        variants = [self.args['query'] + ' | outputlookup forbidden.csv', self.args['query'].replace('EventCode=3', 'EventCode=22'),
                    self.args['query'].replace('+DestinationPort', '+str(DestinationPort)'), self.args['query'].replace('-sources', '+sources')]
        for query in variants:
            state = deepcopy(self.state);state['final_plan']['tool_args']['query'] = query; runner = Mock(return_value=self.data)
            self.assertEqual(verify_numeric_sort(state, runner), {});runner.assert_not_called()
        self.assertEqual(verify_numeric_sort(dict(self.state, supported=False), Mock()), {})

    def test_relative_time_cannot_borrow_a_changing_population_witness(self):
        for earliest, latest in [('-7d', 'now'), ('1790604000', 'now')]:
            state = deepcopy(self.state)
            state['final_plan']['tool_args'].update(earliest_time=earliest, latest_time=latest)
            runner = Mock(return_value=self.data)
            self.assertEqual(verify_numeric_sort(state, runner), {})
            runner.assert_not_called()

    def test_budget_exhaustion_and_timeout_do_not_grant_proof_or_repeat(self):
        for budget in [{'limit': 0}, {'limit': 5, 'used': 0, 'evidence_probe_seconds': 45}]:
            runner = Mock();verify_numeric_sort(dict(self.state, query_budget_output=budget), runner);runner.assert_not_called()
        runner = Mock(side_effect=TimeoutError())
        update = verify_numeric_sort(self.state, runner)
        self.assertFalse(proven_numeric_fields(self.contract, self.args, update['field_strategy_output']))
        self.assertEqual(verify_numeric_sort({**self.state, **update}, runner), {})
        self.assertEqual(runner.call_count, 1)

    def test_malformed_population_count_types_do_not_prove_ordering(self):
        for value in [True, False, 35.5, 35.0, '35.5', '-1', '3e1']:
            data = deepcopy(self.data)
            for name in ['_ns_events', '_ns_present_0', '_ns_numeric_0']:
                data['structured']['results'][0][name] = value
            update = verify_numeric_sort(self.state, Mock(return_value=data))
            self.assertFalse(proven_numeric_fields(self.contract, self.args, update['field_strategy_output']), value)

    def test_cancellation_propagates_and_scalar_probe_respects_minimum_row_cap(self):
        from scripts.investigation_context import InvestigationCancelled
        runner = Mock(side_effect=InvestigationCancelled('cancelled'))
        with self.assertRaises(InvestigationCancelled):
            verify_numeric_sort(self.state, runner)
        self.assertEqual(runner.call_args.args[0]['row_limit'], 1)

    def test_actual_validation_node_consumes_produced_witness(self):
        import langgraph_multi_model_soc as mm
        with patch.object(mm, 'run_splunk_query_args', return_value=self.data) as run, patch.object(mm, '_validate_final_plan_with_numeric_evidence', side_effect=lambda state: {'proof_passed': evaluate_candidate_intent(self.contract, self.args, field_strategy=state['field_strategy_output'])['passed']}):
            output = mm.validate_final_plan_node(self.state)
        self.assertTrue(output['proof_passed']);self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.kwargs['max_attempts'], 1)

    def test_real_ingest_validation_and_execution_gate_share_witness(self):
        import os
        import langgraph_multi_model_soc as mm
        from analyst_execution_gate import require_analyst_query_authorized
        profile = {'indexes': [{'index': 'windows_sysmon', 'sourcetypes': ['XmlWinEventLog']}], 'sourcetype_to_indexes': {'XmlWinEventLog': ['windows_sysmon']}}
        rows = [{'Protocol': 'tcp', 'DestinationPort': str(80+i), 'sources': str(100-i)} for i in range(6)]
        def transport(query_args, **kwargs):
            if '_ns_events' in query_args['query']:
                return self.data
            cap = query_args['row_limit']
            return {'structured': {'results': rows[:cap], 'total_rows': len(rows), 'truncated': len(rows) > cap}}
        for implicit in (False, True):
            with self.subTest(implicit=implicit), patch.dict(os.environ, {'LANGGRAPH_ENABLE_QUERY_REPAIR': '0', 'AGTSMITH_TEMPLATE_OVERRIDE': 'never'}), patch.object(mm, 'load_environment_profile', return_value=profile), patch('spl_structure_validate.load_environment_profile', return_value=profile), patch.object(mm, '_apply_learning_assets', side_effect=lambda question, plan: plan), patch.object(mm, '_call_ollama_json', side_effect=AssertionError('generation forbidden')), patch('spl_candidate_validation.validate_spl_with_parser', return_value={'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True}), patch.object(mm, 'run_splunk_query_args', side_effect=transport) as run:
                state = mm.ingest_question({'question': self.case['question']})
                plan = dict(deepcopy(self.state['final_plan']), intent='search', source='injected_control')
                # Inject the same request-owned cap a genuine writer boundary freezes.
                plan['tool_args']['row_limit'] = state['result_collection_budget']['row_limit']
                expected_query = plan['tool_args']['query'].replace(
                    'sort 0 -sources +Protocol +DestinationPort', 'sort -sources Protocol DestinationPort'
                ) + ' | table Protocol DestinationPort sources'
                plan['tool_args']['query'] = expected_query.removeprefix('search ') if implicit else expected_query
                original = deepcopy(plan)
                state.update(supported=True, final_plan=deepcopy(plan), writer_output=deepcopy(plan), field_strategy_output=strategy(self.case))
                result = mm.validate_final_plan_node(state)
                self.assertTrue(result['validation_ok'], (result.get('validation_reason'), run.call_count, result.get('field_strategy_output'), result.get('final_plan')))
                self.assertEqual(result['final_plan']['tool_args']['query'], expected_query)
                self.assertEqual(state['final_plan'], original)
                self.assertEqual(run.call_count, 1)
                witness = result['field_strategy_output']['numeric_sort_witness']
                self.assertEqual(witness['candidate_input_query'], original['tool_args']['query'])
                require_analyst_query_authorized(self.case['question'], result['final_plan']['tool_args'], requirement_contract=state['analyst_requirement_contract'], field_strategy=result['field_strategy_output'])
                selected = mm.semantic_candidate_select_node({**state, **result})
                self.assertTrue(selected['validation_ok'], selected.get('validation_reason'))
                final = mm.run_tool_node({**state, **result, **selected})
                self.assertEqual(final['splunk_data']['structured']['results'], rows)
                self.assertEqual([call.args[0]['row_limit'] for call in run.call_args_list], [1, 5, 6])
                # The witness survives native normalization and repeated validation;
                # complete selector evidence supplies final results without replay.
                mm.validate_final_plan_node({**state, **result, **selected})
                self.assertEqual(run.call_count, 3)
                self.assertEqual(witness['probe_args']['earliest_time'], original['tool_args']['earliest_time'])

    def test_implicit_search_does_not_normalize_away_wrong_authority_or_invalid_caps(self):
        import langgraph_multi_model_soc as mm
        for kind in ('population', 'time', 'command', 'cap', 'bool_cap'):
            state = deepcopy(self.state)
            args = state['final_plan']['tool_args']
            args['query'] = args['query'].removeprefix('search ')
            if kind == 'population': args['query'] = args['query'].replace('EventCode=3', 'EventCode=22')
            elif kind == 'time': args['earliest_time'] = '0'
            elif kind == 'command': args['query'] += ' | unknown_command'
            elif kind == 'cap': args['row_limit'] = 201
            else: args['row_limit'] = True
            original = deepcopy(state['final_plan'])
            with patch.object(mm, 'run_splunk_query_args', return_value=self.data) as run, patch.object(mm, '_validate_final_plan_with_numeric_evidence', return_value={}):
                result = mm.validate_final_plan_node(state)
            run.assert_not_called()
            self.assertNotIn('numeric_sort_witness', result.get('field_strategy_output', {}))
            self.assertEqual(state['final_plan'], original)

    def test_absolute_time_identity_accepts_only_proven_equivalent_instants(self):
        update = verify_numeric_sort(self.state, Mock(return_value=self.data))
        witness = update['field_strategy_output']
        for earliest, latest in [('2026-09-28T14:00:00Z', '2026-09-29T14:00:00Z'),
                                 ('2026-09-28T10:00:00-04:00', '2026-09-29T10:00:00-04:00')]:
            changed = dict(self.args, earliest_time=earliest, latest_time=latest)
            self.assertEqual(proven_numeric_fields(self.contract, changed, witness), {'DestinationPort'})
        for earliest, latest in [('1790604001', '1790690400'),
                                 ('2026-09-28T10:00:00+04:00', '2026-09-29T10:00:00+04:00'),
                                 ('2026-09-28T14:00:00Z', '2026-09-29T14:00:01Z'),
                                 ('2026-09-28T14:00:00', '2026-09-29T14:00:00'),
                                 ('-24h', 'now')]:
            changed = dict(self.args, earliest_time=earliest, latest_time=latest)
            self.assertFalse(proven_numeric_fields(self.contract, changed, witness))
            state = deepcopy(self.state);state['final_plan']['tool_args'] = changed
            run = Mock(return_value=self.data)
            verify_numeric_sort(state, run)
            run.assert_not_called()

    def test_search_keyword_separator_normalization_preserves_literal_body(self):
        from spl_query_normalize import normalize_search_prefix
        body = 'index=windows_sysmon message="search  literal\tvalue" | stats count'
        for prefix in ('search ', 'search\t', 'search\n', 'SeArCh \n\t'):
            self.assertEqual(normalize_search_prefix(prefix + body), 'search ' + body)
        self.assertEqual(normalize_search_prefix('searcher="search  literal"'), 'search searcher="search  literal"')
        self.assertEqual(normalize_search_prefix('| tstats count where index=x'), '| tstats count where index=x')
        for prefix in ('search\t', 'SeArCh\n'):
            state = deepcopy(self.state)
            state['final_plan']['tool_args']['query'] = prefix + self.args['query'].removeprefix('search ')
            runner = Mock(return_value=self.data)
            update = verify_numeric_sort(state, runner)
            self.assertEqual(runner.call_count, 1)
            self.assertTrue(runner.call_args.args[0]['query'].startswith('search index='))
            self.assertEqual(proven_numeric_fields(self.contract, self.args, update['field_strategy_output']), {'DestinationPort'})


if __name__ == '__main__':unittest.main()
