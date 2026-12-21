"""Search field names and eval/where identifiers have different quote semantics."""
import unittest
from intent_scope import selection_atoms, UnprovenScope, evaluate_candidate_intent
from analyst_requirements import build_analyst_requirement_contract
from scripts.tests.test_native_analyst_contract import CASES, args, strategy


class WhereFieldQuoteProof(unittest.TestCase):
    def test_dotted_where_source_requires_single_quoted_identifier(self):
        self.assertEqual(selection_atoms("'userIdentity.type' != \"AWSService\"", where=True), [('useridentity.type', '!=', 'AWSService')])
        for expression in ['userIdentity.type != "AWSService"', '"userIdentity.type" != "AWSService"', 'isnotnull(userIdentity.type)', 'in(userIdentity.type,"AWSService")']:
            with self.subTest(expression=expression), self.assertRaises(UnprovenScope):
                selection_atoms(expression, where=True)

    def test_quoted_fields_remain_fields_and_quoted_values_remain_values(self):
        for expression in ["field='other_field'", "'field'=other_field", '"field"="other_field"', "field IN ('other_field')"]:
            with self.subTest(expression=expression), self.assertRaises(UnprovenScope):
                selection_atoms(expression, where=True)
        self.assertEqual(selection_atoms('EventCode=3', where=True), [('eventcode', '=', '3')])
        self.assertEqual(selection_atoms('userIdentity.type!="AWSService"'), [('useridentity.type', '!=', 'AWSService')])

    def test_native_scope_proof_does_not_certify_unquoted_eval_dotted_fields(self):
        case = next(case for case in CASES if 'nonservice' in case['id'])
        contract = build_analyst_requirement_contract(case['question'])
        prefix = 'search index=botsv3 sourcetype="aws:cloudtrail" | where '
        suffix = ' | stats count by userIdentity.type | rename userIdentity.type as identity_type'
        for quoted in [True, False]:
            field = "'userIdentity.type'" if quoted else 'userIdentity.type'
            query = prefix + field + ' != "AWSService" AND eventSource != "kms.amazonaws.com"' + suffix
            result = evaluate_candidate_intent(contract, args(case, query), field_strategy=strategy(case))
            self.assertEqual(result['passed'], quoted, result['failures'])


if __name__ == '__main__':
    unittest.main()
