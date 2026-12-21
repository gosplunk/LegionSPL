from copy import deepcopy
import unittest
from unittest.mock import patch
import post_execution_diagnostics as diagnostics

QUESTION = 'Count events in index=fixture over the last hour'
ARGS = {'query': 'search index=fixture | stats count', 'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10}

class DiagnosticRetryAuthorityTests(unittest.TestCase):
    def run_probe(self, query, response=None):
        def result(args, **kwargs):
            return response if response is not None else {'mapped_query': deepcopy(args), 'structured': {'results': [{'count': 1}], 'total_rows': 1}}
        with patch('minimal_question_to_answer.run_splunk_query_args', side_effect=result) as transport:
            output = diagnostics._run_diag_query(query, tool_args=ARGS, label='retry', analyst_question=QUESTION)
            return output, transport

    def test_authorized_answer_retry_requires_matching_executed_arguments(self):
        output, transport = self.run_probe(ARGS['query'])
        self.assertTrue(output['ok'])
        transport.assert_called_once()

    def test_unauthorized_retry_never_executes(self):
        output, transport = self.run_probe('search index=fixture host=alpha | stats count')
        self.assertFalse(output['ok'])
        transport.assert_not_called()

    def test_transport_mutation_cannot_be_promoted(self):
        changed = {**ARGS, 'query': 'search index=fixture host=alpha | stats count'}
        output, _ = self.run_probe(ARGS['query'], {'mapped_query': changed, 'structured': {'results': [{'count': 1}]}})
        self.assertFalse(output['ok'])
        self.assertIn('arguments_mismatch', output['error'])
        self.assertFalse(output['_splunk_data'])

    def test_missing_execution_provenance_cannot_be_promoted(self):
        output, _ = self.run_probe(ARGS['query'], {'structured': {'results': [{'count': 1}]}})
        self.assertFalse(output['ok'])

    def test_promotion_boundary_rechecks_even_a_successful_probe(self):
        for narrowed in (False, True):
            with self.subTest(narrowed=narrowed):
                query = 'search index=fixture | stats count as events'
                if narrowed:
                    query = 'search index=fixture host=alpha | stats count as events'
                promoted_args = {**ARGS, 'query': query}
                def probe(q, **kw):
                    return {'ok': True, 'query_budget': {}, '_splunk_data': {
                        'mapped_query': promoted_args,
                        'structured': {'results': [{'events': 1}], 'total_rows': 1}}}
                with patch.object(diagnostics, '_run_diag_query', side_effect=probe), patch.object(
                    diagnostics, '_query_with_fallback_extractions', return_value=query
                ), patch.object(diagnostics, '_required_native_predicate', return_value=('isnotnull(user)', ['user'])):
                    result = diagnostics.run_post_execution_diagnostics(
                        question=QUESTION, plan={'selected_tool': 'splunk_run_query', 'tool_args': ARGS},
                        splunk_data={'structured': {'results': [], 'total_rows': 0}},
                        field_strategy={'fallback_extractions': ['rex field=_raw irrelevant']},
                        query_budget={}, allow_retry=True)
                self.assertEqual(result['retry_applied'], not narrowed)
                if narrowed:
                    self.assertFalse(result['retry_splunk_data'])
                    self.assertFalse(result['retry_plan'])
                else:
                    self.assertEqual(result['retry_plan']['tool_args'], promoted_args)

    def test_diagnostic_population_probe_stays_distinct(self):
        with patch('minimal_question_to_answer.run_splunk_query_args', return_value={'structured': {'results': [{'host': 'alpha'}]}}) as transport:
            output = diagnostics._run_diag_query('search index=fixture host=alpha | head 1', tool_args=ARGS, label='native_inventory')
        self.assertTrue(output['ok'])
        transport.assert_called_once()

if __name__ == '__main__': unittest.main()
