"""Fresh output-lineage adversaries: executing a count is not displaying it."""
import unittest
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent

class OutputLineageTests(unittest.TestCase):
    def report(self, question, query):
        contract=build_analyst_requirement_contract(question)
        return evaluate_candidate_intent(contract, {'query':query,
            'earliest_time':contract.time.earliest,'latest_time':contract.time.latest,'row_limit':20})

    def test_removed_count_cannot_satisfy_answer(self):
        question='Count events in index=fixture over the last hour'
        for stage in ('fields - count','table host'):
            self.assertFalse(self.report(question,f'search index=fixture | stats count | {stage}')['passed'])
        self.assertTrue(self.report(question,'search index=fixture | stats count as total | fields total')['passed'])

    def test_auxiliary_correct_count_does_not_authorize_filtered_display_count(self):
        question='Count events in index=fixture over the last hour'
        query='search index=fixture | stats count(eval(host="alpha")) AS count count AS total | fields count'
        self.assertFalse(self.report(question,query)['passed'])

    def test_time_bin_cannot_round_measures_or_unrequested_fields(self):
        question='Count events in index=fixture over time over the last hour'
        base='search index=fixture | bin _time span=1h | stats count AS events by _time'
        self.assertTrue(self.report(question,base)['passed'])
        for stage in ('bin events span=10','bin host span=10'):
            self.assertFalse(self.report(question,f'{base} | {stage}')['passed'])

    def test_literal_count_field_remains_visible(self):
        question='Count non-null host values in index=fixture over the last hour'
        self.assertTrue(self.report(question,'search index=fixture | stats count(host) as present | table present')['passed'])
        self.assertFalse(self.report(question,'search index=fixture | stats count(host) as present | fields host')['passed'])

if __name__=='__main__':unittest.main()
