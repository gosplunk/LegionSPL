"""Native metadata probes cannot exceed authoritative request row bounds."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import spl_field_strategy as strategy

class FieldProbeRequestBoundsTests(unittest.TestCase):
    def setUp(self): strategy.clear_field_verification_cache()

    def test_live_probe_default_and_requested_limits(self):
        for limit, expected_head in ((200,50), (100,50), (10,10)):
            with patch('minimal_question_to_answer.run_splunk_query_args', return_value={}) as backend:
                strategy._default_live_verifier('telemetry','XmlWinEventLog','-1d','now',max_row_limit=limit)
            args = backend.call_args.args[0]
            self.assertEqual(args['row_limit'],limit)
            self.assertIn(f'| head {expected_head} | fields * | fieldsummary maxvals=1',args['query'])

    def test_invalid_limits_never_reach_backend(self):
        for value in (0,-1,True,None,'100',1.5):
            with patch('minimal_question_to_answer.run_splunk_query_args') as backend:
                with self.assertRaises(ValueError):
                    strategy._default_live_verifier('telemetry','XmlWinEventLog','-1d','now',max_row_limit=value)
                backend.assert_not_called()

    def test_resolver_propagates_minimum_request_bound(self):
        bound={'sourcetype':'XmlWinEventLog','index_expr':'index=telemetry','indexes':['telemetry']}
        for kwargs,expected in (({},200),({'max_row_limit':100},100)):
            with patch.object(strategy,'_default_live_verifier',return_value={'structured':{'results':[]}}) as probe:
                strategy.resolve_field_strategy('Count events.',{},field_bind_output=bound,profile={},**kwargs)
            self.assertEqual(probe.call_args.kwargs['max_row_limit'],expected)
            strategy.clear_field_verification_cache()
        with patch.object(strategy,'_default_live_verifier',return_value={}) as probe:
            strategy.resolve_field_strategy('Count events. Row limit: 80.',
                {'tool_args':{'row_limit':100},'constraints':{'max_row_limit':200}},field_bind_output=bound,profile={})
        self.assertEqual(probe.call_args.kwargs['max_row_limit'],80)

    def test_generated_planner_limits_have_no_metadata_authority(self):
        bound={'sourcetype':'XmlWinEventLog','index_expr':'index=telemetry','indexes':['telemetry']}
        for value in (0, 6, 100):
            strategy.clear_field_verification_cache()
            with patch.object(strategy,'_default_live_verifier',return_value={}) as probe:
                strategy.resolve_field_strategy('Count events.',{'tool_args':{'row_limit':value}},field_bind_output=bound,profile={})
            self.assertEqual(probe.call_args.kwargs['max_row_limit'],200)
        with patch.object(strategy,'_default_live_verifier') as probe:
            with self.assertRaises(ValueError):
                strategy.resolve_field_strategy('Count events.',{},max_row_limit=0,profile={})
            probe.assert_not_called()

    def test_semantic_aggregate_sample_is_bounded_but_output_is_one_row(self):
        request={'index':'telemetry','sourcetype':'access_combined','expression':'method','semantic_role':'http_method','max_row_limit':10}
        with patch('minimal_question_to_answer.run_splunk_query_args',return_value={}) as backend:
            strategy._default_semantic_value_verifier(request)
        args=backend.call_args.args[0]
        self.assertIn('head 10',args['query'])
        self.assertEqual(args['row_limit'],1)

if __name__ == '__main__': unittest.main()
