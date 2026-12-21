"""Question-owned field and ranked-set capture at the native graph boundary."""
import copy
import os
import unittest
from unittest.mock import patch

import langgraph_multi_model_soc as mm
import spl_structure_validate
from analyst_requirements import build_analyst_requirement_contract


QUESTION = (
    'Using only index=audit, sourcetype="cloud:audit", rank the four operation names '
    'with the fewest distinct principal identifiers. Group by operation, order principals '
    'ascending, then operation alphabetically ascending. Count distinct principal.id '
    'values, not events. Return exactly these columns: operation principals. '
    'Supplied absolute window: from 2020-01-01T00:00:00Z to 2020-01-02T00:00:00Z. '
    'Row limit: 100. Disclosed available fields: _time, operation, principal.id, principal.type, _raw.'
)
QUERY = ('search index=audit sourcetype="cloud:audit" '
         '| stats dc(principal.id) as principals by operation '
         '| sort 0 principals, str(operation) | head 4')
PROFILE = {'indexes': [{'index': 'audit', 'sourcetypes': ['cloud:audit']}],
           'sourcetype_to_indexes': {'cloud:audit': ['audit']}}


class NativeRankedFieldContractTests(unittest.TestCase):
    def validate(self, query, *, question=QUESTION):
        # Use the same ingest producer and deterministic validation consumer as
        # the dispatcher graph. Only external assets and generation are fenced.
        state = mm.ingest_question({'question': question})
        args = {'query': query, 'earliest_time': '2020-01-01T00:00:00Z',
                'latest_time': '2020-01-02T00:00:00Z', 'row_limit': 100}
        plan = {'selected_tool': 'splunk_run_query', 'tool_args': args,
                'intent': 'search', 'source': 'writer_model'}
        state.update(supported=True, writer_output=copy.deepcopy(plan),
                     final_plan=copy.deepcopy(plan), field_strategy_output={})
        with patch.dict(os.environ, {'LANGGRAPH_ENABLE_QUERY_REPAIR': '0',
                                     'AGTSMITH_TEMPLATE_OVERRIDE': 'never'}), \
             patch.object(mm, 'load_environment_profile', return_value=PROFILE), \
             patch('spl_structure_validate.load_environment_profile', return_value=PROFILE), \
             patch.object(mm, 'ranked_approved_learning_records', return_value=[]), \
             patch.object(mm, '_call_ollama_json', side_effect=AssertionError('no generation')):
            result = mm.validate_final_plan_node(state)
        return state, result

    def test_complete_dotted_field_and_rank_survive_ingest_and_validation(self):
        state, result = self.validate(QUERY)
        contract = state['analyst_requirement_contract']
        self.assertEqual([(m['function'], m.get('field')) for m in contract['measures']],
                         [('dc', 'principal.id')])
        self.assertEqual(contract['ranking'], {'direction': 'asc', 'limit': 4})
        self.assertTrue(result['validation_ok'], result)
        self.assertEqual(result['final_plan']['tool_args']['query'], QUERY)

    def test_close_incorrect_queries_remain_rejected(self):
        variants = {
            'wrong_field': QUERY.replace('dc(principal.id)', 'dc(principal.type)'),
            'truncated_field': QUERY.replace('dc(principal.id)', 'dc(principal)'),
            'wrong_measure': QUERY.replace('dc(principal.id)', 'count'),
            'missing_limit': QUERY.replace(' | head 4', ''),
            'wrong_limit': QUERY.replace('head 4', 'head 5'),
            'smaller_head_before': QUERY.replace('head 4', 'head 3 | head 4'),
            'smaller_head_after': QUERY + ' | head 3',
            'smaller_sort': QUERY.replace('sort 0', 'sort 2'),
            'earlier_different_sort': QUERY.replace('| sort 0', '| sort 5 operation | sort 0'),
            'head_before_sort': QUERY.replace('| sort 0', '| head 4 | sort 0'),
            'wrong_direction': QUERY.replace('sort 0 principals', 'sort 0 - principals'),
            'wrong_tie': QUERY.replace('principals, str(operation)', 'principals, -str(operation)'),
            'wrong_group': QUERY.replace('by operation', 'by principal.type'),
            'wrong_population': QUERY.replace(' | stats', ' principal.type=service | stats'),
            'wrong_scope': QUERY.replace('index=audit', 'index=other'),
            'unsafe': QUERY + ' | outputlookup stolen.csv',
        }
        for label, query in variants.items():
            with self.subTest(label=label):
                _, result = self.validate(query)
                self.assertFalse(result['validation_ok'], result)

    def test_nonrestricting_caps_preserve_the_correct_prefix(self):
        for query in (QUERY.replace('sort 0', 'sort 4'),
                      QUERY.replace('sort 0', 'sort 5'), QUERY + ' | head 5'):
            with self.subTest(query=query):
                _, result = self.validate(query)
                self.assertTrue(result['validation_ok'], result)

    def test_field_punctuation_never_truncates_identifier(self):
        for clause in ('Count distinct principal.id values, not events.',
                       'Count distinct principal.id values.',
                       'Count distinct principal.id.',
                       'Count distinct principal.id values by operation.'):
            with self.subTest(clause=clause):
                contract = build_analyst_requirement_contract(clause)
                self.assertEqual([(m.function, m.field) for m in contract.measures],
                                 [('dc', 'principal.id')])
        # An unsupported trailing phrase must not produce a partial field.
        contract = build_analyst_requirement_contract('Count distinct principal.id mysterious wording')
        self.assertFalse(any(m.field == 'principal' for m in contract.measures))

    def test_rank_limit_requires_same_explicit_clause(self):
        for clause in ('Rank operation names with the fewest principals over four days.',
                       'Show four fields. Rank operation names with the fewest principals.'):
            self.assertNotIn('limit', dict(build_analyst_requirement_contract(clause).ranking))
        contract = build_analyst_requirement_contract(
            'Rank the 201 operation names with the fewest principals.')
        self.assertEqual(dict(contract.ranking)['limit'], 201)


if __name__ == '__main__':
    unittest.main()
