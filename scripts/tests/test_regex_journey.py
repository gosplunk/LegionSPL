"""Regex specialization remains visible even when both roles share one model."""
from __future__ import annotations

import unittest

from scripts.investigation_progress import (
    NODE_ACTIVE_ROLE, PLAYBOOK_FLOW_NODES, REGEX_GRAPH_NODES,
    graph_node_duration_ms, journey_node_for_graph_node,
    journey_rail_state_from_result, progress_for_multi_model_node,
)


class RegexJourneyTests(unittest.TestCase):
    def test_specialist_nodes_share_a_distinct_journey_stage(self):
        for node in REGEX_GRAPH_NODES:
            self.assertEqual(journey_node_for_graph_node(node), 'regex_extraction')
            self.assertEqual(progress_for_multi_model_node(node)['title'], 'Regex Extraction')
        self.assertEqual(NODE_ACTIVE_ROLE['generate_regex'], 'regex_sme')
        self.assertEqual(NODE_ACTIVE_ROLE['validate_regex'], '')
        self.assertIn('regex_extraction', {node['id'] for node in PLAYBOOK_FLOW_NODES})

    def test_no_regex_pipeline_skips_specialist_stage(self):
        result = {'stage_logs': [{'stage': 'writer', 'duration_ms': 10}]}
        state = journey_rail_state_from_result(result)
        self.assertIn('regex_extraction', state['skipped_nodes'])
        self.assertNotIn('regex_extraction', state['completed_nodes'])

    def test_inherited_physical_model_keeps_separate_stages_and_timing(self):
        result = {
            'regex_needed': True,
            'stage_logs': [
                {'stage': 'writer', 'model': 'shared:model', 'duration_ms': 10},
                {'stage': 'regex_extraction', 'model': 'shared:model', 'duration_ms': 24,
                 'summary': 'Regex SME · Validated'},
            ],
        }
        state = journey_rail_state_from_result(result)
        self.assertIn('writer', state['completed_nodes'])
        self.assertIn('regex_extraction', state['completed_nodes'])
        self.assertNotIn('regex_extraction', state['skipped_nodes'])
        self.assertEqual(state['timings_ms']['regex_extraction'], 24)
        self.assertEqual(state['timings_ms']['writer'], 10)

    def test_graph_duration_fields_use_existing_stream_contract(self):
        self.assertEqual(graph_node_duration_ms('generate_regex', {'generate_regex_duration_ms': 37}), 37)


if __name__ == '__main__':
    unittest.main()
