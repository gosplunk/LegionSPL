"""Native conditional Boolean proof: real producers, bounded evidence, no rewrite."""
from copy import deepcopy
import os
import unittest
from unittest.mock import Mock, patch

from analyst_requirements import build_analyst_requirement_contract
from conditional_negation_proof import eligible_probe, probe_spec, proven_negation_query, verify_conditional_negation
from intent_scope import evaluate_candidate_intent, selection_atoms, UnprovenScope
from selection_ast import parse_selection, project_scalar_negations
from scripts.tests.test_native_analyst_contract import CASES, args, strategy


class SelectionRepresentationTests(unittest.TestCase):
    def test_ast_preserves_field_case_quotes_and_search_where_precedence(self):
        expression = 'SourceIp="NOT OR" AND Status=200 OR Status=201'
        node = parse_selection(expression)
        self.assertEqual(node.branches(), [[('SourceIp', '=', 'NOT OR'), ('Status', '=', '200')], [('SourceIp', '=', 'NOT OR'), ('Status', '=', '201')]])
        self.assertEqual(parse_selection(expression, where=True).branches(), [[('SourceIp', '=', 'NOT OR'), ('Status', '=', '200')], [('Status', '=', '201')]])
        self.assertEqual(parse_selection(node.spl()).branches(), node.branches())
        node = parse_selection('NOT ((userIdentity.type="AWSService"))')
        projected, population, fields = project_scalar_negations(node)
        self.assertEqual(fields, {'userIdentity.type'})
        self.assertEqual(projected.branches(), [[('userIdentity.type', '!=', 'AWSService')]])
        self.assertEqual(population.kind, 'true')
        with self.assertRaisesRegex(UnprovenScope, 'negated_selection'):
            selection_atoms(node.spl())  # A parsed NOT is not approval.

    def test_unknown_or_excessive_grammar_does_not_silently_drop_terms(self):
        for text in ['NOT (a=1 OR b=2)', 'NOT NOT a=1', 'NOT a!=1', 'NOT a=*', 'NOT a=foo*']:
            with self.subTest(text=text), self.assertRaises(UnprovenScope):
                project_scalar_negations(parse_selection(text))
        for text in ['a=1 [search index=other]', 'a=', 'NOT', '(' * 40 + 'a=1' + ')' * 40]:
            with self.subTest(text=text), self.assertRaises(UnprovenScope):
                parse_selection(text)
        with self.assertRaisesRegex(UnprovenScope, 'boolean_proof_budget'):
            parse_selection(' AND '.join('(a=1 OR a=2)' for _ in range(5))).branches()


class ConditionalNegationProofTests(unittest.TestCase):
    def setUp(self):
        from scripts.inference_tasks import tracked_investigation
        self.tracking = tracked_investigation('conditional-negation-unit-request')
        self.tracking.__enter__()
        self.addCleanup(self.tracking.__exit__, None, None, None)
        self.case = next(case for case in CASES if 'identity_nonservice' in case['id'])
        self.question = self.case['question']
        self.contract = build_analyst_requirement_contract(self.question)
        self.query = ('search index=botsv3 sourcetype="aws:cloudtrail" NOT userIdentity.type=AWSService '
                      'NOT eventSource=kms.amazonaws.com | stats count by userIdentity.type | rename userIdentity.type AS identity_type')
        self.args = args(self.case, self.query)
        self.state = {'supported': True, 'question': self.question, 'analyst_requirement_contract': self.contract.to_dict(),
                      'final_plan': {'selected_tool': 'splunk_run_query', 'tool_args': self.args}, 'field_strategy_output': strategy(self.case)}
        self.data = {'structured': {'results': [{'_cn_events': '11', '_cn_present_0': '11', '_cn_multi_0': '0',
                                               '_cn_present_1': '11', '_cn_multi_1': '0'}], 'truncated': False, 'total_rows': 1}}
        self.env = patch('environment_profile.validate_query_against_environment', return_value=(True, 'ok'))
        self.env.start(); self.addCleanup(self.env.stop)

    def test_native_complete_witness_proves_unmodified_query_and_is_not_repeated(self):
        before = deepcopy(self.state)
        self.assertFalse(evaluate_candidate_intent(self.contract, self.args)['passed'])
        runner = Mock(return_value=self.data)
        update = verify_conditional_negation(self.state, runner)
        self.assertEqual(runner.call_count, 1)
        probe, timeout = runner.call_args.args
        self.assertEqual(probe['row_limit'], 1)
        self.assertEqual(probe['earliest_time'], self.args['earliest_time'])
        self.assertLessEqual(timeout, 15)
        self.assertIn('search (index=botsv3 AND sourcetype="aws:cloudtrail") | stats', probe['query'])
        self.assertIn("mvcount('userIdentity.type')", probe['query'])
        self.assertNotIn('NOT', probe['query'])
        report = evaluate_candidate_intent(self.contract, self.args, field_strategy=update['field_strategy_output'])
        self.assertTrue(report['passed'], report['failures'])
        self.assertIn('conditional_scalar_search_negation', [item['kind'] for item in report['intent_scope']['transformations']])
        self.assertEqual(before, self.state)
        self.assertEqual(verify_conditional_negation({**self.state, **update}, runner), {})
        self.assertEqual(runner.call_count, 1)

    def test_null_missing_multivalue_empty_population_partial_and_malformed_evidence_block(self):
        for name, value in [('missing', '10'), ('null', '0'), ('multivalue', '1'), ('empty_population', '0'),
                            ('boolean', True), ('float', 11.0), ('fraction', '11.5'), ('negative', '-1'), ('exponent', '1e1'), ('omitted', None), ('truncated', True), ('error', True)]:
            data = deepcopy(self.data); row = data['structured']['results'][0]
            if name in {'missing', 'null'}: row['_cn_present_0'] = value
            elif name == 'multivalue': row['_cn_multi_1'] = value
            elif name == 'truncated': data['structured']['truncated'] = True
            elif name == 'error': data['error'] = 'backend failed'
            elif name == 'omitted': del row['_cn_present_1']
            else: row['_cn_events'] = value
            update = verify_conditional_negation(self.state, Mock(return_value=data))
            with self.subTest(name=name):
                self.assertIsNone(proven_negation_query(self.contract, self.args, update.get('field_strategy_output', {})))
                self.assertFalse(evaluate_candidate_intent(self.contract, self.args, field_strategy=update.get('field_strategy_output', {}))['passed'])
        # Presence is isnotnull, not a nonempty-value restriction invented by Smith.
        spec = probe_spec(self.contract, self.args)
        self.assertNotIn('!=""', spec['args']['query'])

    def test_scope_time_lineage_and_output_mutations_cannot_probe_or_borrow_proof(self):
        update = verify_conditional_negation(self.state, Mock(return_value=self.data))
        mutations = [self.query.replace('botsv3', 'other'), self.query.replace('aws:cloudtrail', 'AWS:CloudTrail'),
                     self.query.replace('userIdentity.type', 'useridentity.type'), self.query.replace('AWSService', 'IAMUser'),
                     self.query.replace('NOT userIdentity.type=AWSService', '(NOT userIdentity.type=AWSService OR host=elsewhere)'),
                     self.query.replace(' NOT userIdentity.type', ' | eval userIdentity.type="AssumedRole" | search NOT userIdentity.type'),
                     self.query.replace('stats count by', 'stats dc(eventSource) by'), self.query + ' | outputlookup forbidden.csv',
                     self.query.replace('identity_type', 'wrong_alias'), self.query.replace('NOT eventSource=', 'NOT (eventSource=')]
        for query in mutations:
            state = deepcopy(self.state); state['final_plan']['tool_args']['query'] = query
            run = Mock(return_value=self.data)
            with self.subTest(query=query):
                self.assertEqual(verify_conditional_negation(state, run), {})
                run.assert_not_called()
                self.assertIsNone(proven_negation_query(self.contract, state['final_plan']['tool_args'], update['field_strategy_output']))
        for earliest, latest in [('0', self.args['latest_time']), ('2018-08-20T00:00:01Z', '2018-08-21T00:00:00Z'),
                                 ('2018-08-20T00:00:00', '2018-08-21T00:00:00'), ('-24h', 'now'),
                                 (self.args['latest_time'], self.args['earliest_time']),
                                 (self.args['earliest_time'], self.args['earliest_time']), ('NaN', 'Infinity')]:
            changed = dict(self.args, earliest_time=earliest, latest_time=latest)
            state = deepcopy(self.state); state['final_plan']['tool_args'] = changed
            run = Mock(return_value=self.data)
            self.assertEqual(verify_conditional_negation(state, run), {})
            run.assert_not_called()
            self.assertIsNone(proven_negation_query(self.contract, changed, update['field_strategy_output']))

    def test_equivalent_absolute_time_search_prefix_and_parentheses_survive_handoff(self):
        update = verify_conditional_negation(self.state, Mock(return_value=self.data))
        for query in [self.query.replace('index=botsv3', 'index="botsv3"'), self.query.removeprefix('search '),
                      self.query.replace('search ', 'SeArCh\n', 1), self.query.replace('NOT userIdentity.type=AWSService', 'NOT (((userIdentity.type=AWSService)))')]:
            changed = dict(self.args, query=query, earliest_time='2018-08-19T20:00:00-04:00', latest_time='2018-08-20T20:00:00-04:00')
            self.assertTrue(proven_negation_query(self.contract, changed, update['field_strategy_output']))

    def test_timeout_cancellation_budget_and_invalid_caps_never_produce_authority(self):
        for cap in [True, 0, -1, 1.5, '1', 201]:
            state = deepcopy(self.state);state['final_plan']['tool_args']['row_limit'] = cap
            run = Mock(return_value=self.data)
            self.assertEqual(verify_conditional_negation(state, run), {})
            run.assert_not_called()
        for budget in [{'limit': 0}, {'limit': 5, 'used': 0, 'evidence_probe_seconds': 45}]:
            run = Mock(); verify_conditional_negation(dict(self.state, query_budget_output=budget), run)
            run.assert_not_called()
        run = Mock(side_effect=TimeoutError())
        update = verify_conditional_negation(self.state, run)
        self.assertFalse(proven_negation_query(self.contract, self.args, update['field_strategy_output']))
        self.assertEqual(verify_conditional_negation({**self.state, **update}, run), {})
        self.assertEqual(run.call_count, 1)
        from scripts.investigation_context import InvestigationCancelled
        with self.assertRaises(InvestigationCancelled):
            verify_conditional_negation(self.state, Mock(side_effect=InvestigationCancelled('cancelled')))

    def test_request_cap_one_and_complete_probe_receipt_are_preserved_at_mcp_boundary(self):
        import minimal_question_to_answer as transport
        from scripts.mcp_dispatch_ledger import tracked_mcp_dispatches
        from result_collection_budget import build_result_collection_budget, require_collection_within_budget
        state = deepcopy(self.state)
        state['final_plan']['tool_args']['row_limit'] = 1
        state['result_collection_budget'] = build_result_collection_budget(self.contract.to_dict(), requested_limit=1)
        def runner(args, timeout):
            require_collection_within_budget(args, state['result_collection_budget'])
            return transport.run_splunk_query_args(args, intent='conditional_negation_population_probe', timeout_seconds=timeout, max_attempts=1)
        with tracked_mcp_dispatches() as ledger, patch.object(transport, '_mcp_headers', return_value={}), patch.object(
            transport, 'mcp_call', side_effect=[(200, {}), (200, {'result': {'structuredContent': self.data['structured']}})]) as call:
            result = verify_conditional_negation(state, runner)
        self.assertTrue(proven_negation_query(self.contract, self.args, result['field_strategy_output']))
        self.assertEqual(call.call_count, 2)  # initialize + one actual diagnostic
        self.assertEqual(ledger['total_dispatched'], 1)
        self.assertEqual(ledger['calls'][0]['row_limit'], 1)
        self.assertEqual(ledger['calls'][0]['status'], 'completed')
        self.assertEqual(ledger['calls'][0]['purpose'], 'conditional_negation_population_probe')
        for invalid in ({}, dict(state['result_collection_budget'], operator_cap=0), dict(state['result_collection_budget'], owner='model')):
            run = Mock(return_value=self.data)
            self.assertEqual(verify_conditional_negation(dict(state, result_collection_budget=invalid), run), {})
            run.assert_not_called()

    def test_evaluator_model_or_unbound_witness_does_not_become_native_authority(self):
        update = verify_conditional_negation(self.state, Mock(return_value=self.data))
        for key, value in [('source', 'evaluator'), ('source', 'planner'), ('complete', 'true'), ('fingerprint', 'unbound')]:
            strategy_value = deepcopy(update['field_strategy_output'])
            strategy_value['conditional_negation_witness'][key] = value
            self.assertFalse(evaluate_candidate_intent(self.contract, self.args, field_strategy=strategy_value)['passed'])
        unrelated = {'numeric_sort_witness': update['field_strategy_output']['conditional_negation_witness']}
        self.assertIsNone(proven_negation_query(self.contract, self.args, unrelated))

    def test_closed_cross_request_and_backend_changed_context_cannot_reuse_witness(self):
        from scripts.inference_tasks import tracked_investigation
        update = verify_conditional_negation(self.state, Mock(return_value=self.data))
        for request_id in ('', 'a-different-authenticated-request'):
            with tracked_investigation(request_id):
                self.assertIsNone(proven_negation_query(self.contract, self.args, update['field_strategy_output']))
        with patch('runtime_config.get_splunk_mcp_url', return_value='https://other-backend.example:8089/services/mcp'):
            self.assertIsNone(proven_negation_query(self.contract, self.args, update['field_strategy_output']))
        run = Mock(return_value=self.data)
        self.assertEqual(verify_conditional_negation(dict(self.state, investigation_id='old-request'), run), {})
        run.assert_not_called()

    def test_writer_defers_only_the_complete_verifiable_obligation(self):
        import langgraph_multi_model_soc as graph
        for wrong in (False, True):
            candidate = deepcopy(self.state['final_plan'])
            if wrong: candidate['tool_args']['query'] = self.query.replace('AWSService', 'IAMUser')
            state = {**self.state, 'planner_output': {'selected_tool': 'splunk_run_query'}}
            with patch.object(graph, '_preferred_analytical_candidate', return_value=(None, {})), patch.object(
                graph, '_template_override_mode', return_value='never'), patch.object(graph, 'retrieve_saved_query_shortcut', return_value={}), patch.object(
                graph, 'RAG_ENABLED', False), patch.object(graph, '_call_ollama_json', return_value=deepcopy(candidate)), patch.object(
                graph, '_revise_writer_if_invalid', side_effect=lambda question, proposal, **kwargs: proposal) as repair:
                output = graph.writer_node(state)
            self.assertEqual(repair.call_count, int(wrong))
            self.assertEqual(bool(output['writer_output'].get('pending_native_verification')), not wrong)
            self.assertFalse(graph._analyst_requirement_report(state, output['writer_output'])['passed'])

    def test_actual_ingest_validator_selector_and_final_execution_share_proof(self):
        import langgraph_multi_model_soc as graph
        from analyst_execution_gate import require_analyst_query_authorized
        profile = {'indexes': [{'index': 'botsv3', 'sourcetypes': ['aws:cloudtrail']}], 'sourcetype_to_indexes': {'aws:cloudtrail': ['botsv3']}}
        rows = [{'identity_type': 'AssumedRole', 'count': '7'}, {'identity_type': 'IAMUser', 'count': '3'}]
        def transport(query_args, **kwargs):
            if '_cn_events' in query_args['query']:
                return self.data
            return {'structured': {'results': rows, 'total_rows': 2, 'truncated': False}}
        with patch.dict(os.environ, {'LANGGRAPH_ENABLE_QUERY_REPAIR': '0', 'AGTSMITH_TEMPLATE_OVERRIDE': 'never'}), patch.object(
            graph, 'load_environment_profile', return_value=profile), patch('spl_structure_validate.load_environment_profile', return_value=profile), patch.object(
            graph, '_apply_learning_assets', side_effect=lambda question, plan: plan), patch.object(graph, '_call_ollama_json', side_effect=AssertionError('generation forbidden')), patch(
            'spl_candidate_validation.validate_spl_with_parser', return_value={'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True}), patch.object(graph, 'run_splunk_query_args', side_effect=transport) as run:
            state = graph.ingest_question({'question': self.question})
            plan = dict(deepcopy(self.state['final_plan']), intent='search', source='injected_control')
            state.update(supported=True, final_plan=plan, writer_output=deepcopy(plan), field_strategy_output=strategy(self.case))
            result = graph.validate_final_plan_node(state)
            self.assertTrue(result['validation_ok'], result.get('validation_reason'))
            self.assertEqual(result['final_plan']['tool_args']['query'], self.query)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.kwargs['max_attempts'], 1)
            require_analyst_query_authorized(self.question, result['final_plan']['tool_args'], requirement_contract=state['analyst_requirement_contract'], field_strategy=result['field_strategy_output'])
            selected = graph.semantic_candidate_select_node({**state, **result})
            self.assertTrue(selected['validation_ok'], selected.get('validation_reason'))
            final = graph.run_tool_node({**state, **result, **selected})
            self.assertEqual(final['splunk_data']['structured']['results'], rows)
            self.assertEqual(run.call_count, 2)  # One witness, one final result; no duplicate search.
            graph.validate_final_plan_node({**state, **result, **selected})
            self.assertEqual(run.call_count, 2)


if __name__ == '__main__':
    unittest.main()
