"""Regex role visibility survives the real server's public-result boundary."""
import json
import unittest

from scripts.public_result_projection import project_public_result
from scripts.investigation_progress import journey_rail_state_from_result


class RegexPublicProjectionTests(unittest.TestCase):
    def test_public_journey_and_shared_model_roles_survive_without_internal_contracts(self):
        result = {'question': 'Count events', 'supported': True, 'execution_status': 'complete',
                  'results_complete': True, 'rows_returned': 1, 'total_rows': 1,
                  'query_args': {'query': 'search index=foo | stats count'},
                  'spl_results_preview': [{'count': 5}], 'regex_needed': True,
                  'node_timings_ms': {'writer': 10, 'regex_extraction': 24},
                  'regex_validation': {'passed': True, 'status': 'validated', 'representative_events': ['private-event']},
                  'regex_telemetry': {'number_of_slots': 1, 'validation_result': 'passed', 'retries': 0, 'pattern': 'private-pattern'},
                  'regex_model_resolution': {'role': 'regex_sme', 'mode': 'inherit', 'provider': 'ollama', 'model': 'shared',
                    'endpoint': 'https://user:private-credential@fixture/path?secret=private-query', 'healthy': True,
                    'runtime_settings': {'authorization': 'private-auth'}},
                  'regex_requests': [{'representative_events': ['private-event']}],
                  'regex_results': [{'pattern': 'private-pattern'}],
                  'actual_model_calls': [{'role': 'writer', 'model': 'shared', 'success': True},
                                         {'role': 'regex_sme', 'model': 'shared', 'success': True}]}
        view = project_public_result(result)
        state = journey_rail_state_from_result(view)
        self.assertIn('regex_extraction', state['completed_nodes'])
        self.assertNotIn('regex_extraction', state['skipped_nodes'])
        self.assertEqual(view['regex_model_resolution']['mode'], 'inherit')
        self.assertEqual(view['regex_model_resolution']['endpoint'], 'https://fixture/path')
        self.assertEqual(view['regex_validation'], {'passed': True, 'status': 'validated'})
        workflow = {row['stage']: row for row in view['model_workflow']}
        self.assertEqual(workflow['writer']['model'], workflow['regex_sme']['model'])
        self.assertEqual(workflow['regex_sme']['label'], 'Regex SME')
        for private in ('private-event', 'private-pattern', 'private-credential', 'private-query', 'private-auth'):
            self.assertNotIn(private, json.dumps(view))
        self.assertEqual(project_public_result(view)['regex_model_resolution'], view['regex_model_resolution'])


if __name__ == '__main__':
    unittest.main()
