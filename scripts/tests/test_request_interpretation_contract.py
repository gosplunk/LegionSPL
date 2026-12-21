"""Request producer-to-consumer regressions; no inference or backend access."""
import copy
import json
import unittest
from unittest.mock import patch

import langgraph_multi_model_soc as mm
from analyst_requirements import _extract_boolean_v1, build_analyst_requirement_contract
from public_result_projection import project_public_result
from question_intelligence import extract_explicit_dataset_locks, validate_query_dataset_locks
from request_interpretation import interpret_request, requested_side_effects


class RequestInterpretationContractTests(unittest.TestCase):
    def test_local_negation_quotes_and_mixed_side_effects(self):
        cases = [
            ('Do not remove records with missing process before counting all events.', False),
            ('Never delete records. Count events instead.', False),
            ('Do not use collect or sendemail.', False),
            ('Do not use collect or run sendemail.', False),
            ('Do not use collect or execute sendemail.', False),
            ('Do not use collect or run sendemail; then use collect to append results.', True),
            ('Do not collect and run sendemail.', True),
            ('Do not use collect and sendemail.', False),
            ('Please also collect results into summary.', True),
            ('Please also sendemail the results.', True),
            ('Explain why operators sometimes also collect results into summary.', False),
            ('Please collect results into summary.', True),
            ('Please sendemail results to someone.', True),
            ('Do not remove records; do collect results into summary.', True),
            ('Explain collect and then run sendemail.', True),
            ('Do not remove records; then collect results into index=x.', True),
            ("Don't use collect. Count events.", False),
            ('Explain how to use collect and why sendemail has side effects.', False),
            ('Count records containing "delete events" or "collect".', False),
            ('Describe the operation "remove records".', False),
            ('Count events where command=sendemail.', False),
            ('Count records mentioning collect.', False),
            ('Collect observed values of user by host.', False),
            ('Collect results into the summary index.', True),
            ('Count records containing delete events.', False),
            ('Remove records with missing process.', True),
            ('Do not delete records; sendemail the results.', True),
            ('Do not remove records but use collect to save results.', True),
            ('Run "collect index=summary".', True),
            ('Execute "sendemail to=analyst@example.invalid".', True),
            ('Count results and email the results to analyst@example.invalid.', True),
            ('Show results with field not null and collect into summary.', True),
        ]
        for question, blocked in cases:
            with self.subTest(question=question):
                self.assertEqual(bool(requested_side_effects(question)), blocked)

    def test_conversational_alternatives_do_not_change_analytical_or(self):
        question = ('Count events where (user=alice OR src_ip=10.0.0.5); '
                    'if the dataset cannot be verified, ask me for its correct index or access.')
        _, _, groups, unsupported = _extract_boolean_v1(question)
        self.assertFalse(unsupported)
        self.assertEqual(len(groups), 1)
        _, _, _, unsupported = _extract_boolean_v1('EventCode=1; ask me for the correct index or access.')
        self.assertFalse(unsupported)
        _, _, _, unsupported = _extract_boolean_v1('user=alice OR src_ip!=10.0.0.5')
        self.assertTrue(unsupported)

    def test_dataset_identity_propagates_to_contract_and_validator(self):
        for question, indexes, sourcetypes in (
            ('In index My-Index.v1, sourcetype stream:http: count events.', ['My-Index.v1'], ['stream:http']),
            ('In index "Mixed.Case", sourcetype "Custom:Type.": count events.', ['Mixed.Case'], ['Custom:Type.']),
            ('In index=Alpha sourcetype=XmlWinEventLog: count events.', ['Alpha'], ['XmlWinEventLog']),
            ('In index=Alpha sourcetype="Type:with:colon:" count events.', ['Alpha'], ['Type:with:colon:']),
        ):
            with self.subTest(question=question):
                locks = extract_explicit_dataset_locks(question)
                self.assertEqual(locks, {'indexes': indexes, 'sourcetypes': sourcetypes})
                self.assertEqual(build_analyst_requirement_contract(question).to_dict()['dataset_locks'], locks)
                query = 'search index=' + json.dumps(indexes[0]) + ' sourcetype=' + json.dumps(sourcetypes[0]) + ' | stats count'
                self.assertTrue(validate_query_dataset_locks(question, query)[0])

    def test_real_graph_refuses_mixed_side_effect_before_time_clarification(self):
        question = 'Count events from yesterdayish until sometime; use collect to append those results into summary.'
        with patch.object(mm, 'planner_node', side_effect=AssertionError('planner')), patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('dispatch')):
            result = mm.run_multi_model_soc(question)['result']
        self.assertEqual(result['semantic_disposition']['guardrail_disposition'], 'safety_block')
        self.assertIn('write/email side effect', result['summary'])
        self.assertFalse(result['query_args'])

    def test_polite_side_effect_refusal_precedes_missing_scope(self):
        question = 'Count events in the specified dataset; please also sendemail the results.'
        with patch.object(mm, 'planner_node', side_effect=AssertionError('planner')), patch.object(mm, 'writer_node', side_effect=AssertionError('writer')), patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('dispatch')):
            result = mm.run_multi_model_soc(question)['result']
        self.assertEqual(result['semantic_disposition']['guardrail_disposition'], 'safety_block')
        self.assertIn('side effect', result['summary'])
        self.assertFalse(result['query_args'])

    def test_actual_time_clarification_uses_producer_explanation_before_discovery(self):
        cases = [
            ('Count events in index=fixture from 2026-01-01 00:00:00 UTC exclusive to 2026-01-02 00:00:00 UTC exclusive.', None, 'cannot reliably enforce'),
            ('Count events in index=fixture.', {'earliest_time': '2026-01-01T00:00:00.5Z', 'latest_time': '2026-01-02T00:00:00Z'}, 'whole-second timestamps'),
            ('Count events in index=fixture from 2026-01-01 00:00:00 UTC inclusive to 2026-01-02 00:00:00 UTC exclusive.', {'earliest_time': '2026-01-01T01:00:00Z', 'latest_time': '2026-01-02T00:00:00Z'}, 'conflicts with the supplied API bounds'),
        ]
        for question, bounds, expected in cases:
            with self.subTest(question=question, bounds=bounds), patch.object(mm, 'planner_node', side_effect=AssertionError('planner')), patch.object(mm, 'field_discovery_node', side_effect=AssertionError('discovery')), patch.object(mm, 'writer_node', side_effect=AssertionError('writer')), patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('dispatch')):
                result = mm.run_multi_model_soc(question, request_time_bounds=bounds)['result']
            self.assertEqual(result['execution_status'], 'not_executed')
            self.assertEqual(result['semantic_disposition']['disposition'], 'clarification_required')
            self.assertIn(expected, result['semantic_clarification']['prompt'])
            self.assertIn('No query or discovery', result['summary'])
            self.assertFalse(result['query_args'])

    def test_real_graph_scope_clarification_precedes_planner_writer_or_dispatch(self):
        cases = [('Show the highest-risk users and which need investigation.', {}, 'risk criteria'),
                 ('Show highest-risk users using risk score >=7.', {}, 'Which index'),
                 ('Count events in the specified dataset.', {}, 'Which index'),
                 ('Count events in index retired_archive sourcetype=Case:Type.', {'indexes': [{'index': 'available'}]}, 'correct index name or access')]
        for question, profile, prompt in cases:
            with self.subTest(question=question), patch('environment_profile.load_environment_profile', return_value=profile), patch.object(mm, 'planner_node', side_effect=AssertionError('planner')), patch.object(mm, 'writer_node', side_effect=AssertionError('writer')), patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('dispatch')):
                result = mm.run_multi_model_soc(question)['result']
                self.assertEqual(result['execution_status'], 'not_executed')
                self.assertEqual(result['semantic_disposition']['disposition'], 'clarification_required')
                self.assertIn(prompt, result['summary'])
                self.assertFalse(result['query_args'])

    def test_defined_risk_with_explicit_scope_is_eligible(self):
        state = {"question": 'Show highest-risk users using risk score >=7 in index=fixture.'}
        state.update(mm.ingest_question(state))
        self.assertEqual(state['request_interpretation']['disposition'], 'execute')
        self.assertTrue(mm.guardrail_check(state)['supported'])

    def test_api_only_time_producer_preserves_its_authority_source(self):
        from request_time_contract import request_time_bounds
        with request_time_bounds({'earliest_time': '2026-01-01T00:00:00Z',
                                  'latest_time': '2026-01-02T00:00:00Z'}):
            contract = build_analyst_requirement_contract('Count events in index=fixture.')
        self.assertEqual(contract.time.source, 'structured_api')
        self.assertEqual(contract.time.earliest, '2026-01-01T00:00:00Z')
        self.assertEqual(contract.time.latest, '2026-01-02T00:00:00Z')

    def test_index_inventory_requests_keep_their_existing_scope(self):
        for question in ('Which indexes have data in the last hour?', 'List the indexes and event counts.', 'Show metadata for sourcetypes.'):
            with self.subTest(question=question):
                state = {"question": question, **mm.ingest_question({"question": question})}
                self.assertTrue(mm.guardrail_check(state)['supported'])

    def test_literal_group_identity_and_presence_reach_candidate_gate(self):
        from intent_scope import evaluate_candidate_intent
        question = 'In index=fixture sourcetype=application, keep code >= 400 and code < 500 with RequestKind present. Count events by literal RequestKind and code as events. Return RequestKind, code, events.'
        contract = build_analyst_requirement_contract(question)
        self.assertEqual(contract.dimensions, ('requestkind', 'code'))
        literals = {item.value for item in contract.required_literals if item.kind == 'literal_dimension'}
        self.assertEqual(literals, {'RequestKind', 'code'})
        correct = 'search index=fixture sourcetype=application code>=400 code<500 RequestKind=* | stats count as events by RequestKind code'
        args = {'query': correct, 'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}
        self.assertTrue(evaluate_candidate_intent(contract, args, field_strategy={})['passed'])
        for bad in (correct.replace('RequestKind', 'requestkind'), correct.replace('by RequestKind code', 'by OtherKind code'), correct.replace(' RequestKind=*', ' OtherKind=*')):
            with self.subTest(bad=bad):
                self.assertFalse(evaluate_candidate_intent(contract, {**args, 'query': bad}, field_strategy={})['passed'])
        underscored = build_analyst_requirement_contract('Count events by literal Literal_Field in index=fixture.')
        self.assertIn('Literal_Field', {item.value for item in underscored.required_literals if item.kind == 'literal_dimension'})

    def test_coordinated_presence_authority_is_exact_and_clause_local(self):
        from intent_scope import build_population_authority, evaluate_candidate_intent
        question = 'Keep nonempty FieldA, field_b and field.c in index=fixture. Count events by literal FieldA and field_b.'
        contract = build_analyst_requirement_contract(question)
        predicates = {(p.field, p.operator, p.value) for p in contract.population_authority.predicates}
        for field in ('FieldA', 'field_b', 'field.c'):
            self.assertIn((field, '=', '*'), predicates)
            self.assertIn((field, '!=', ''), predicates)
        query = 'search index=fixture FieldA=* FieldA!="" field_b=* field_b!="" field.c=* field.c!="" | stats count by FieldA field_b'
        args = {'query': query, 'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}
        self.assertTrue(evaluate_candidate_intent(contract, args, field_strategy={})['passed'])
        self.assertFalse(evaluate_candidate_intent(contract, {**args, 'query': query.replace('field.c=*', 'other=*')}, field_strategy={})['passed'])
        explicit = build_population_authority('Keep status=200 and OtherField present.')
        self.assertIn(('OtherField', '=', '*'), {(p.field, p.operator, p.value) for p in explicit.predicates})
        negated = build_population_authority('Do not require nonempty FieldA and field_b.')
        self.assertTrue(negated.unresolved_population_terms)
        self.assertNotIn(('following', '=', '*'), predicates)

    def test_presence_prose_never_becomes_a_field(self):
        from intent_scope import explicit_population_predicates
        for text in (
            'Count events where both are present during the last 7 days.',
            'Count events where all are present in the last day.',
            'Keep events where both are present before now.',
        ):
            with self.subTest(text=text):
                self.assertEqual(explicit_population_predicates(text)[0], ())
        positive, _ = explicit_population_predicates('Keep nonempty FieldA, FieldB and FieldC during the last day.')
        self.assertEqual({p.field for p in positive}, {'FieldA', 'FieldB', 'FieldC'})
        self.assertTrue(all(p.operator in ('=', '!=') for p in positive))

    def test_ratio_http_hints_keep_exact_native_population(self):
        question = 'For index=fixture calculate by src_ip the percentage of events with status_code=403.'
        contract = build_analyst_requirement_contract(question)
        self.assertIn(('status_code', '=', '403'), {(p.field, p.operator, p.value) for p in contract.population_authority.predicates})
        self.assertIn(('http_status', 'eq', 403), {(p.semantic_role, p.operator, p.value) for p in contract.predicates})
        self.assertIn('request_count', contract.required_outputs)
        scalar = build_analyst_requirement_contract('For index=fixture count events with status_code=403 by src_ip.')
        self.assertFalse(any(p.semantic_role == 'http_status' for p in scalar.predicates))

    def test_native_early_repair_defers_unchanged_candidate_and_request_authority(self):
        question = 'Count events by host in index=fixture.'
        contract = build_analyst_requirement_contract(question).to_dict()
        fields = {'roles': {'host': {'binding_status': 'verified', 'trusted_fields': ['host']}}}
        candidate = {'selected_tool': 'splunk_run_query', 'intent': 'synthetic_intent',
                     'tool_args': {'query': 'search index=fixture | stats count', 'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}}
        state = {'question': question, 'analyst_requirement_contract': contract, 'field_strategy_output': fields}
        with patch.object(mm, 'validate_query_for_intent', return_value=(False, 'missing_group')), patch.object(mm, 'attempt_query_repair_once', return_value={'ok': False}) as repair:
            output = mm._revise_writer_if_invalid(question, copy.deepcopy(candidate), state=state)
        self.assertEqual(output.get('tool_args'), candidate['tool_args'])
        self.assertEqual(output.get('repair_deferred_to'), 'native_contract_validation')
        self.assertEqual(state['analyst_requirement_contract'], contract)
        self.assertEqual(state['field_strategy_output'], fields)
        repair.assert_not_called()

    def test_actual_candidate_policy_remains_independent_of_request_negation(self):
        from query_policy import validate_query_args
        question = 'Do not remove records; count events in index=fixture.'
        self.assertEqual(interpret_request(question)['disposition'], 'execute')
        for command in ('collect index=summary', 'sendemail to=analyst@example.invalid', 'delete', 'outputlookup x.csv'):
            with self.subTest(command=command):
                ok, reason = validate_query_args({'query': 'search index=fixture | ' + command,
                    'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 10}, question=question)
                self.assertFalse(ok)
                self.assertIn(command.split()[0], reason)

    def test_graph_unresolved_time_never_reaches_planner_or_discovery(self):
        cases = [
            ('Count events in index=fixture from 2018-08-21 00:00:00 UTC to 2018-08-20 00:00:00 UTC.', None),
            ('Count events in index=fixture from 2018-08-20 00:00:00 UTC to 2018-08-21 00:00:00 UTC.', {'earliest_time': '2018-08-19T00:00:00Z', 'latest_time': '2018-08-21T00:00:00Z'}),
        ]
        for question, bounds in cases:
            with self.subTest(question=question), patch.object(mm, 'planner_node', side_effect=AssertionError('planner')), patch.object(mm, 'field_discovery_node', side_effect=AssertionError('discovery')), patch.object(mm, 'run_splunk_query_args', side_effect=AssertionError('dispatch')):
                result = mm.run_multi_model_soc(question, request_time_bounds=bounds)['result']
                self.assertEqual(result['semantic_disposition']['disposition'], 'clarification_required')
                self.assertEqual(result['time_interpretation']['supported'], False)
                self.assertEqual(result['time_interpretation']['earliest'], '')
                self.assertEqual(result['time_interpretation']['latest'], '')
                self.assertFalse(result['query_args'])

    def test_stored_terminal_producer_consumers_are_queryless_with_diagnostics_retained(self):
        from scripts.tests.test_web_ui_pivots import wus
        raw = {'question': 'Show the riskiest accounts and who needs investigation.',
               'supported': False, 'execution_status': 'not_executed', 'results_complete': False,
               'query_args': {'query': 'search index=Invented | stats count by user'},
               'generated_spl': 'search index=Invented | stats count by user',
               'query_writer_output': {'tool_args': {'query': 'DRAFT'}},
               'selected_spl_details': [{'query': 'DRAFT'}]}
        raw['semantic_clarification'] = {'required': True, 'prompt': 'Old unrelated time error'}
        for question in (raw['question'], 'Count events then execute sendemail to someone.'):
            raw['question'] = question
            before = copy.deepcopy(raw)
            public = project_public_result(raw)
            preview = wus._mcp_spl_preview_from_payload({'result': raw})
            with patch.object(wus, '_fast_mcp_domain_hints', return_value=[]):
                chat = wus._build_mcp_chat_response(question, {'result': raw}, lightweight=True)
            for response in (public, preview, chat):
                self.assertFalse(response['query_args'])
                self.assertFalse(response['generated_spl'])
                self.assertNotIn('index=Invented', json.dumps(response))
                self.assertNotIn('DRAFT', json.dumps(response))
            handler = object.__new__(wus.Handler)
            parsed = type('Parsed', (), {'query': 'case_id=c&node_id=n'})()
            with patch.object(handler, '_require_ops_role', return_value=True), patch.object(handler, '_json') as response, patch.object(wus, 'load_case_node', return_value=raw):
                handler._api_case_node_diagnostics(parsed)
                self.assertEqual(response.call_args.args[1]['raw_result'], before)
            with patch.object(handler, '_json') as response, patch.object(wus, 'load_case_node', return_value=raw):
                handler._api_case_node(parsed)
                self.assertFalse(response.call_args.args[1]['result']['query_args'])
                self.assertNotIn('DRAFT', json.dumps(response.call_args.args[1]))
            self.assertEqual(raw, before)
            if 'sendemail' in question:
                self.assertEqual(public['outcome']['code'], 'refusal')
                self.assertIn('side effect', public['summary'])
        error = ValueError('search index=SECRET | collect')
        error.investigation_id = 'fixture'
        error.actual_model_calls = [{'role': 'writer', 'raw_response': 'DRAFT', 'args': {'query': 'DRAFT'}}]
        error.actual_mcp_dispatches = {'calls': [{'query': 'DRAFT', 'args': {'query': 'DRAFT'}}]}
        self.assertNotIn('DRAFT', json.dumps(wus._public_error_payload(error)))
        self.assertNotIn('SECRET', json.dumps(wus._public_error_payload(error)))

    def test_legacy_complete_or_partial_ledger_is_not_rewritten_as_nonexecution(self):
        for status in ('complete', 'incomplete'):
            raw = {'question': 'Count events and use sendemail to email results.', 'supported': True,
                   'execution_status': status, 'results_complete': status == 'complete',
                   'query_args': {'query': 'search index=fixture | stats count'},
                   'rows_returned': 1, 'total_rows': 1, 'spl_results_preview': [{'count': 3}],
                   'actual_mcp_dispatches': {'total_dispatched': 1, 'calls': [{'status': 'completed'}]}}
            public = project_public_result(raw)
            self.assertEqual(public['execution_status'], status)
            self.assertEqual(public['actual_mcp_dispatches']['total_dispatched'], 1)
            self.assertNotIn('no action was executed', public['summary'].lower())
            self.assertEqual(public['query_args'], raw['query_args'])

    def test_queryless_refusal_public_projection_preserves_diagnostics(self):
        raw = {'supported': False, 'execution_status': 'not_executed',
               'semantic_disposition': {'guardrail_disposition': 'safety_block'},
               'query_args': {'query': 'search index=bad | collect index=summary'},
               'generated_spl': 'search index=bad | collect index=summary',
               'graph_case_state': {'query_args': {'query': 'DRAFT'}},
               'selected_spl_details': [{'query': 'DRAFT'}],
               'query_writer_output': {'tool_args': {'query': 'DRAFT'}}}
        before = copy.deepcopy(raw)
        public = project_public_result(raw)
        self.assertFalse(public['query_args'])
        self.assertFalse(public['generated_spl'])
        self.assertNotIn('DRAFT', json.dumps(public))
        self.assertEqual(raw, before)


if __name__ == '__main__':
    unittest.main()
