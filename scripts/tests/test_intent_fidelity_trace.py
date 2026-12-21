"""Trace privacy, boundedness, and noninterference with synthetic payloads."""
import json
import hashlib
import unittest
from unittest.mock import patch

import intent_fidelity_trace as trace


class IntentFidelityTraceTests(unittest.TestCase):
    def test_binding_observations_and_raw_evidence_are_not_logged(self):
        update = {'field_strategy_output': {'roles': {'user': {'semantic_binding': {
            'binding_status': 'verified', 'trusted_fields': ['actor'],
            'observed_values': ['SYNTHETIC_PRIVATE_SENTINEL'],
            'evidence': [{'raw_sample': 'SYNTHETIC_PRIVATE_SENTINEL'}],
        }}}}}
        record = trace.boundary_record('field_strategy', {}, update)
        self.assertNotIn('SYNTHETIC_PRIVATE_SENTINEL', json.dumps(record))
        self.assertIn('actor', json.dumps(record))

    def test_malformed_execution_shapes_do_not_crash_trace(self):
        for structured in (None, [], {'results': None}, {'results': 'invalid'}):
            with self.subTest(structured=structured):
                record = trace.boundary_record('execution', {}, {'splunk_data': {'structured': structured}})
                self.assertIn('execution', record)

    def test_trace_strings_are_bounded_with_truncation_digest(self):
        question = 'synthetic ' * 100000
        record = trace.boundary_record('ingest_question', {'question': question}, {})
        encoded = json.dumps(record)
        self.assertLess(len(encoded), 65536)
        self.assertIn('truncated', encoded)
        self.assertIn('sha256', encoded)
        self.assertIn(hashlib.sha256(question.encode()).hexdigest(), encoded)

    def test_trace_failure_never_replaces_successful_node_output(self):
        update = {'supported': True, 'final_plan': {'intent': 'synthetic'}}
        function = trace.traced_node('synthetic', lambda state: update)
        with patch.object(trace, 'boundary_record', side_effect=ValueError('synthetic private message')):
            result = function({})
        self.assertTrue(result['supported'])
        self.assertEqual(result['final_plan'], update['final_plan'])
        self.assertNotIn('synthetic private message', json.dumps(result))

    def test_node_exception_still_propagates(self):
        def fail(_state):
            raise ValueError('node failure')
        with self.assertRaisesRegex(ValueError, 'node failure'):
            trace.traced_node('synthetic', fail)({})

    def test_safe_query_semantics_and_origin_remain_available(self):
        update = {'final_plan': {'tool_args': {'query': 'search index=fixture host=alpha | stats count', 'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10}}}
        record = trace.boundary_record('writer', {}, update)
        self.assertEqual(record['candidates']['final_plan']['tool_args'], update['final_plan']['tool_args'])
        self.assertTrue(any(item.get('field') == 'host' and item.get('authority') == 'UNVERIFIED_PROPOSAL' for item in record['restrictions']))

    def test_deep_and_broad_payloads_are_bounded(self):
        nested = {'values': ['synthetic ' * 1000] * 100}
        for _ in range(30):
            nested = {'nested': nested}
        record = trace.boundary_record('planner', {}, {'raw_planner_proposal': nested})
        self.assertLess(len(json.dumps(record).encode()), trace.MAX_RECORD_BYTES)
        self.assertIn('trace_truncated', json.dumps(record))

    def test_credentials_in_nested_model_metadata_are_omitted(self):
        record = trace.boundary_record('planner', {}, {'raw_planner_proposal': {
            'analytical_plan': {'metadata': {'authorization': 'SYNTHETIC_CREDENTIAL'}}}})
        self.assertNotIn('SYNTHETIC_CREDENTIAL', json.dumps(record))

    def test_scope_reconciliation_and_selected_evidence_are_traceable(self):
        update = {
            'planner_output': {'scope_reconciliation': {'reason': 'restore_explicit_population', 'discarded_proposal': {'datasets': [{'index': 'narrow'}]}}},
            'field_bind_output': {'restriction_provenance': [{'authority': 'UNVERIFIED_PROPOSAL', 'field': 'host'}]},
            'requirement_validation_output': {'passed': True, 'intent_scope': {'passed': True, 'restrictions': [{'field': 'index', 'authority': 'USER_EXPLICIT'}]}},
            'semantic_candidate_output': {'selected_candidate_id': 'candidate1', 'selected_candidate': {
                'live_evidence': {'status': 'RESULT_VALIDATION_PASSED', 'rows_returned': 1, '_probe_data': {'results': [{'user': 'SYNTHETIC_PRIVATE_SENTINEL'}]}},
                'parser_validation': {'passed': True, 'reason_code': 'SPL_PARSE_PASSED', 'messages': ['SYNTHETIC_PRIVATE_SENTINEL']},
            }},
        }
        record = trace.boundary_record('candidate_selection', {}, update)
        self.assertIn('scope_reconciliation', record['candidates']['planner_output'])
        self.assertIn('restriction_provenance', record['candidates']['field_bind_output'])
        self.assertTrue(record['requirement_validation_output']['intent_scope']['passed'])
        self.assertEqual(record['candidate_evidence']['live_evidence']['rows_returned'], 1)
        self.assertNotIn('SYNTHETIC_PRIVATE_SENTINEL', json.dumps(record))
