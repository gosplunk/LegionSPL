"""Presentation summaries stay grounded and leave execution/raw evidence intact."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from public_result_projection import project_public_result


def record(**changes):
    result = {'question': 'Count events grouped by index for the last hour.',
              'selected_tool': 'splunk_run_query', 'supported': True,
              'execution_status': 'complete', 'results_complete': True,
              'query_args': {'query': 'search index=* | stats count by index',
                             'earliest_time': '-1h', 'latest_time': 'now'},
              'spl_results_preview': [{'index': 'enphase', 'count': 384},
                                      {'index': 'linux', 'count': 12080}],
              'rows_returned': 2, 'total_rows': 2,
              'summary': 'Raw diagnostic values remain in the saved record.',
              'actual_model_calls': []}
    result.update(changes)
    return result


class PublicSummaryTests(unittest.TestCase):
    def summary(self, **changes):
        return project_public_result(record(**changes))['summary']

    def test_index_counts_are_english_and_raw_records_remain_intact(self):
        raw = record(); before = copy.deepcopy(raw); public = project_public_result(raw)
        self.assertEqual(public['summary'], 'The search returned event counts grouped by index for the last hour.')
        self.assertEqual(raw, before)
        self.assertEqual(public['query_args'], raw['query_args'])
        self.assertEqual(public['spl_results_preview'], raw['spl_results_preview'])
        self.assertNotIn('384', public['summary'])
        self.assertNotIn('Additional returned rows', public['summary'])
        self.assertEqual(project_public_result(public)['summary'], public['summary'])

    def test_preview_does_not_establish_number_of_indexes_or_total_events(self):
        text = self.summary(rows_returned=100, total_rows=100)
        self.assertNotIn('2 indexes', text)
        self.assertNotIn('100 events', text)
        self.assertNotIn('12464', text)
        self.assertEqual(text, 'The search returned event counts grouped by index for the last hour.')

    def test_unrecognized_rows_are_factual_not_significant(self):
        text = self.summary(spl_results_preview=[{'anything': 'value'}], rows_returned=52, total_rows=52)
        self.assertEqual(text, 'The search returned 52 result rows for the last hour. See the supporting results table.')

    def test_partial_and_preview_totals_are_not_complete_events(self):
        text = self.summary(execution_status='incomplete', results_complete=False, supported=False,
                            rows_returned=25, total_rows=100)
        self.assertIn('Partial results contain event counts grouped by index', text)
        self.assertIn('Results are incomplete', text)
        self.assertIn('25 of 100 reported result rows were received', text)
        self.assertNotIn('100 events', text)
        self.assertNotIn('25 indexes', text)

    def test_partial_unknown_shape_does_not_claim_complete(self):
        text = self.summary(execution_status='incomplete', results_complete=False, supported=False,
                            spl_results_preview=[{'host': 'a'}], rows_returned=3, total_rows=None)
        self.assertIn('3 result rows', text)
        self.assertIn('Results are incomplete', text)

    def test_empty_rows_do_not_establish_absence_of_events(self):
        text = self.summary(spl_results_preview=[], rows_returned=0, total_rows=0)
        self.assertIn('no result rows for the last hour', text)
        self.assertIn('does not establish that no underlying events exist', text)

    def test_scalar_zero_is_not_empty(self):
        args = {**record()['query_args'], 'query': 'search index=* | stats count'}
        text = self.summary(query_args=args, spl_results_preview=[{'count': 0}], rows_returned=1, total_rows=1)
        self.assertIn('an event count', text)
        self.assertNotIn('no result rows', text)

    def test_recorded_time_wins_over_question_and_handles_snap_absolute_missing(self):
        for earliest, latest, expected in [('-24h', 'now', 'for the last day'),
                                           ('-60m', 'now', 'for the last hour'),
                                           ('-1h@h', 'now', 'from `-1h@h` to `now`'),
                                           ('1760000000', '1760003600', 'from `1760000000` to `1760003600`')]:
            text = self.summary(query_args={**record()['query_args'], 'earliest_time': earliest, 'latest_time': latest})
            self.assertIn(expected, text)
        text = self.summary(query_args={'query': record()['query_args']['query']})
        self.assertNotIn('last hour', text)
        self.assertIn('execution time window was not recorded', text)

    def test_count_field_distinct_and_transforms_are_not_event_counts(self):
        for query in ['search index=* | stats count(host) as count by index',
                      'search index=* | stats dc(host) as count by index',
                      'search index=* | stats count by index | eval count=count*2',
                      'search index=* | stats count by index | stats sum(count) as count by index',
                      'search index=* "| stats count by index"',
                      'search index=* ``` | stats count by index | head 2 ``` | table index count',
                      'search index=* [search index=* | stats count by index]']:
            with self.subTest(query=query):
                text = self.summary(query_args={**record()['query_args'], 'query': query})
                self.assertNotIn('event counts', text)
                self.assertIn('2 result rows', text)

    def test_simple_alias_and_generating_count_are_recognized(self):
        for query in ['search index=* | stats count as events by index | sort - events',
                      '| tstats count as events by index']:
            text = self.summary(query_args={**record()['query_args'], 'query': query},
                                spl_results_preview=[{'index': 'a', 'events': 42}], rows_returned=1)
            self.assertIn('event counts grouped by index', text)

    def test_same_search_absolute_evidence_bounds_take_priority(self):
        text = self.summary(evidence={'query_or_args': {'query': record()['query_args']['query']},
                                      'time_window': {'earliest_time': '123', 'latest_time': '456'}})
        self.assertIn('from `123` to `456`', text)
        self.assertNotIn('last hour', text)
        text = self.summary(evidence={'query_or_args': {'query': 'search index=another'},
                                      'time_window': {'earliest_time': '123', 'latest_time': '456'}})
        self.assertIn('last hour', text)

    def test_inferred_question_window_is_not_execution_evidence(self):
        text = self.summary(query_args={'query': record()['query_args']['query']},
                            time_interpretation={'earliest': '-1h', 'latest': 'now'})
        self.assertNotIn('last hour', text)
        self.assertIn('execution time window was not recorded', text)

    def test_diagnostic_adjudication_bounds_do_not_change_public_scope(self):
        raw = record(final_adjudication={'selected_args': {'query': record()['query_args']['query'],
                                                          'earliest_time': '123', 'latest_time': '456'}})
        public = project_public_result(raw)
        self.assertIn('last hour', public['summary'])
        self.assertEqual(project_public_result(public)['summary'], public['summary'])
        self.assertEqual(raw['final_adjudication']['selected_args']['earliest_time'], '123')

    def test_missing_unknown_and_conflicting_counts_are_preview_counts(self):
        for count in [None, -1, True, 'invalid', 1]:
            text = self.summary(rows_returned=count, spl_results_preview=[{'a': 1}, {'a': 2}])
            self.assertIn('preview contains 2 result rows', text)
            self.assertIn('complete returned row count was not recorded', text)

    def test_existing_deterministic_metadata_answer_is_preserved(self):
        text = 'The metadata inventory lists available sourcetypes for this environment.'
        self.assertEqual(self.summary(summary=text, summary_quality_reason='metadata_profile_deterministic_summary',
                                      selected_tool='splunk_get_metadata'), text)

    def test_untrusted_narrative_remains_diagnostic_and_no_model_is_called(self):
        raw = record(summary='Invented upward trend proves an intrusion.', summary_quality_reason='summary_quality_ok')
        public = project_public_result(raw)
        self.assertNotIn('intrusion', public['summary'])
        self.assertEqual(raw['summary'], 'Invented upward trend proves an intrusion.')
        self.assertEqual(public['summary_presentation']['model_call_count'], 0)

    def test_failure_blocked_and_clarification_are_not_counts(self):
        for changes in [{'execution_status': 'error', 'supported': False},
                        {'execution_status': 'not_executed', 'supported': False},
                        {'execution_status': 'incomplete', 'results_complete': False, 'supported': False,
                         'semantic_disposition': {'guardrail_disposition': 'authority_block'}}]:
            self.assertNotIn('event counts', self.summary(**changes))
        text = self.summary(semantic_clarification={'required': True, 'prompt': 'Which index should be searched?'})
        self.assertEqual(text, 'Which index should be searched?')

    def test_result_data_can_complete_without_completing_requested_analysis(self):
        self.assertIn('do not complete the requested analysis', self.summary(requested_answer_complete=False))


if __name__ == '__main__':
    unittest.main()
