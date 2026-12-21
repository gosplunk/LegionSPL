"""Documented aggregate synonyms preserve source, ranking and scope obligations."""
import unittest
from analyst_requirements import build_analyst_requirement_contract, _query_aggregate_output_bindings
from intent_scope import evaluate_candidate_intent
from spl_semantic_coverage import _spl_aggregate_calls
from scripts.tests.test_native_analyst_contract import CASES, args, strategy, explicit_lexical_control


class AggregateSynonymProof(unittest.TestCase):
    def setUp(self):
        self.case = next(case for case in CASES if 'rarest' in case['id'])
        self.contract = build_analyst_requirement_contract(self.case['question'])
        self.query = explicit_lexical_control(self.case, self.case['reference_query']).replace('dc(', 'distinct_count(')

    def check(self, query):
        return evaluate_candidate_intent(self.contract, args(self.case, query), field_strategy=strategy(self.case))

    def test_documented_synonym_has_same_measure_and_output_binding(self):
        self.assertEqual(_spl_aggregate_calls(self.query), [('dc', 'userIdentity.arn')])
        self.assertEqual(_query_aggregate_output_bindings(self.query), [('dc', 'userIdentity.arn', 'principals')])
        self.assertTrue(self.check(self.query)['passed'], self.check(self.query)['failures'])
        self.assertTrue(self.check(self.query.replace('distinct_count(', 'DISTINCT_COUNT('))['passed'])

    def test_synonym_does_not_relax_source_case_measure_or_ranking(self):
        for old, new in [('userIdentity.arn', 'useridentity.arn'), ('userIdentity.arn', 'userIdentity.type'),
                         ('distinct_count(', 'count('), ('+principals', '-principals'), ('head 4', 'head 3')]:
            with self.subTest(old=old, new=new):
                changed = self.query.replace(old, new)
                self.assertNotEqual(changed, self.query)
                self.assertFalse(self.check(changed)['passed'])

    def test_unknown_or_approximate_aggregate_not_granted_exact_cardinality(self):
        for function in ['estdc', 'dcish', 'count_distinct']:
            self.assertFalse(self.check(self.query.replace('distinct_count', function))['passed'])


if __name__ == '__main__':
    unittest.main()
