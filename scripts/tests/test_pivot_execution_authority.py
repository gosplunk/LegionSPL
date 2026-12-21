from copy import deepcopy
import unittest
from pivot_execution_authority import require_pivot_query_authorized

PARENT = 'Count events in index=fixture over the last hour'
CHILD = 'Count events in index=fixture host=alpha over the last hour'

def fixture():
    args = {'query': 'search index=fixture | stats count', 'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10}
    return {'root_question': PARENT, 'base_query_args': args}, {'target_type': 'host', 'target_values': ['alpha'], 'query_args': {**args, 'query': 'search index=fixture host=alpha | stats count'}}

class PivotExecutionAuthorityTests(unittest.TestCase):
    def test_explicit_child_preserves_parent_and_selected_entity(self):
        context, candidate = fixture()
        proof = require_pivot_query_authorized(CHILD, context, candidate)
        self.assertEqual(proof['authority'], 'USER_SELECTED_EXPLICIT_CHILD')
        self.assertNotEqual(proof['parent_query_sha256'], proof['execution_query_sha256'])

    def test_saved_query_and_signature_do_not_supply_missing_authority(self):
        context, candidate = fixture()
        candidate['signature'] = 'host|followup|alpha'
        with self.assertRaises(PermissionError):
            require_pivot_query_authorized('Investigate this host', context, candidate)

    def test_extra_filter_cannot_hide_in_saved_candidate(self):
        context, candidate = fixture()
        candidate['query_args']['query'] = 'search index=fixture host=alpha sourcetype=preferred | stats count'
        with self.assertRaises(PermissionError):
            require_pivot_query_authorized(CHILD, context, candidate)

    def test_time_change_is_rejected_even_with_matching_child_question(self):
        context, candidate = fixture()
        candidate['query_args']['earliest_time'] = '-2h'
        with self.assertRaisesRegex(PermissionError, 'time_scope_changed'):
            require_pivot_query_authorized(CHILD.replace('last hour', 'last 2 hours'), context, candidate)

    def test_selected_entity_must_match_child_authority(self):
        context, candidate = fixture()
        candidate['target_values'] = ['beta']
        with self.assertRaisesRegex(PermissionError, 'selected_entity_mismatch'):
            require_pivot_query_authorized(CHILD, context, candidate)

    def test_invalid_parent_cannot_be_laundered_by_valid_child(self):
        context, candidate = fixture()
        context['base_query_args']['query'] = candidate['query_args']['query']
        with self.assertRaises(PermissionError):
            require_pivot_query_authorized(CHILD, context, candidate)

    def test_no_mutation_of_saved_authority(self):
        context, candidate = fixture()
        before = deepcopy((context, candidate))
        require_pivot_query_authorized(CHILD, context, candidate)
        self.assertEqual(before, (context, candidate))

if __name__ == '__main__': unittest.main()
