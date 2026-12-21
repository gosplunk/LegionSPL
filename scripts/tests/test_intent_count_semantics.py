"""Fresh paired count-intent diagnostics; no evaluation-corpus input."""
import sys
import unittest
from copy import deepcopy
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyst_requirements import build_analyst_requirement_contract, validate_plan_requirements, evaluate_candidate_requirements
from spl_plan_migration import normalize_analytical_plan_candidate
from spl_plan_compiler import analytical_plan_to_tool_args
from spl_query_schema import parse_analytical_plan


def candidate(function='count', field='', name='events'):
    measure = {'function': function, 'name': name}
    if field:
        measure['field'] = field
    return {'version':'1.0', 'datasets':[{'index':'main'}],
            'analysis':{'measures':[measure], 'output_fields':[name]},
            'execution':{'earliest':'-24h','latest':'now','row_limit':20,'materialization':'bounded'}}


class CountIntentSemanticsTests(unittest.TestCase):
    def test_question_owned_count_modes_are_distinct(self):
        cases = [
            ('Count events in index=main', [('count','')]),
            ('Count non-null user values in index=main', [('count','user')]),
            ('Count non-null values of ticket_id in index=main', [('count','ticket_id')]),
            ('Count distinct user values in index=main', [('dc','user')]),
            ('How many distinct users made POST requests?', [('dc','user')]),
            ('Count unique hosts in index=main', [('dc','host')]),
            ('Count unique ticket_id values in index=main', [('dc','ticket_id')]),
            ('Count events and distinct user values in index=main', [('count',''),('dc','user')]),
            ('Count non-null user values by host in index=main', [('count','user')]),
            ('Count non-null user values where status=503 in index=main', [('count','user')]),
            ('Sum of duration in index=main', [('sum','duration')]),
            ('Average of duration in index=main', [('avg','duration')]),
        ]
        for question, expected in cases:
            with self.subTest(question=question):
                contract = build_analyst_requirement_contract(question)
                self.assertEqual([(m.function,m.field) for m in contract.measures], expected)

    def test_explicit_field_count_survives_normalization(self):
        question = 'Count non-null ticket_id values in index=main'
        normalized = normalize_analytical_plan_candidate(question, candidate(field='ticket_id'))
        self.assertEqual([(m['function'],m.get('field','')) for m in normalized['analysis']['measures']], [('count','ticket_id')])
        self.assertIn('count(ticket_id)', analytical_plan_to_tool_args(normalized)['tool_args']['query'])

    def test_unrequested_model_field_is_not_authorized(self):
        question = 'Count events in index=main'
        normalized = normalize_analytical_plan_candidate(question, candidate(field='ticket_id'))
        self.assertEqual([(m['function'],m.get('field','')) for m in normalized['analysis']['measures']], [('count','')])

    def test_event_count_contract_rejects_field_count_plan_and_spl(self):
        question = 'Count events in index=main'
        contract = build_analyst_requirement_contract(question)
        bad = candidate(field='ticket_id')
        self.assertFalse(validate_plan_requirements(contract,parse_analytical_plan(bad))['passed'])
        for alias in ('events','count'):
            args = {'query':f'search index=main | stats count(ticket_id) AS {alias}', 'earliest_time':'-24h','latest_time':'now','row_limit':20}
            self.assertFalse(evaluate_candidate_requirements(contract,args)['passed'])

    def test_field_count_contract_rejects_event_count_and_wrong_field(self):
        question = 'Count non-null ticket_id values in index=main'
        contract = build_analyst_requirement_contract(question)
        for field in ('', 'other_id'):
            with self.subTest(field=field):
                bad = candidate(field=field)
                self.assertFalse(validate_plan_requirements(contract,parse_analytical_plan(bad))['passed'])
                self.assertFalse(evaluate_candidate_requirements(contract,analytical_plan_to_tool_args(bad)['tool_args'])['passed'])

    def test_conditional_field_count_preserves_field_and_condition(self):
        question = 'Count non-null ticket_id values where status>=500 in index=main'
        correct = candidate(field='ticket_id')
        condition = {'field':'status','operator':'gte','value':500}
        correct['analysis']['measures'][0]['condition'] = condition
        normalized = normalize_analytical_plan_candidate(question, correct)
        first = normalized['analysis']['measures'][0]
        self.assertEqual(first.get('field'), 'ticket_id')
        self.assertEqual(first.get('condition'), condition)
        contract = build_analyst_requirement_contract(question)
        args = analytical_plan_to_tool_args(correct)['tool_args']
        self.assertTrue(evaluate_candidate_requirements(contract,args,allow_unverified_semantic_aliases=True)['passed'])

    def test_unrequested_condition_cannot_narrow_count(self):
        question = 'Count non-null ticket_id values in index=main'
        contract = build_analyst_requirement_contract(question)
        narrowed = candidate(field='ticket_id')
        narrowed['analysis']['measures'][0]['condition'] = {'field':'status','operator':'gte','value':500}
        self.assertFalse(validate_plan_requirements(contract,parse_analytical_plan(narrowed))['passed'])
        self.assertFalse(evaluate_candidate_requirements(contract,analytical_plan_to_tool_args(narrowed)['tool_args'])['passed'])

    def test_explicit_distinct_is_not_event_count_plus_distinct(self):
        question = 'Count distinct ticket_id values in index=main'
        for proposal in (candidate('dc','ticket_id','distinct_ticket_id'), candidate()):
            with self.subTest(proposal=proposal):
                normalized = normalize_analytical_plan_candidate(question, proposal)
                self.assertEqual([(m['function'],m.get('field','')) for m in normalized['analysis']['measures']], [('dc','ticket_id')])


    def test_platform_hints_do_not_turn_measure_or_filter_fields_into_grouping(self):
        from question_intelligence import infer_analytical_shape_hints
        questions = [
            'Count events in index _internal with sourcetype splunkd in the last 20 minutes',
            'Count non-null host values in index _internal in the last 20 minutes',
            'Count non-null host values in index=linux',
        ]
        for question in questions:
            with self.subTest(question=question):
                self.assertEqual(infer_analytical_shape_hints(question)['dimensions'], [])
                self.assertEqual(build_analyst_requirement_contract(question).dimensions, ())
        self.assertEqual(infer_analytical_shape_hints('Count events in index _internal by sourcetype')['dimensions'], ['sourcetype'])
        self.assertEqual(infer_analytical_shape_hints('Count non-null host values in index=linux by sourcetype')['dimensions'], ['sourcetype'])


    def test_positive_set_or_proof_preserves_every_branch_and_polarity(self):
        from analyst_requirements import RequiredPredicate, _query_has_required_predicate
        from spl_semantic_coverage import _spl_has_predicate
        predicate = RequiredPredicate('http_status', 'in', [501,504])
        good = ['search index=main (status=501 OR status=504)', 'search index=main | where (status=501 OR status=504)']
        bad = [
            'search index=main status=501 status=504',
            'search index=main (status=501 OR status=505)',
            'search index=main (status=501 OR host=other)',
            'search index=main (status=501 OR status=504 OR status=505)',
            'search index=main (status=501 OR status=504) status!=501',
        ]
        for query in good + bad:
            with self.subTest(query=query):
                expected = query in good
                self.assertEqual(_query_has_required_predicate(query, {'status'}, predicate), expected)
                self.assertEqual(_spl_has_predicate(query, 'status:in:["501","504"]'), expected)


    def test_combined_counts_preserve_separately_requested_event_count(self):
        cases = [
            ('Count events and distinct user values in index=main', {('count',''),('dc','user')}),
            ('Count events and count non-null ticket_id values in index=main', {('count',''),('count','ticket_id')}),
        ]
        for question, expected in cases:
            with self.subTest(question=question):
                normalized = normalize_analytical_plan_candidate(question, candidate())
                measures = normalized['analysis']['measures']
                self.assertEqual({(m['function'],m.get('field','')) for m in measures}, expected)
                self.assertEqual(next(m for m in measures if m['name']=='events')['function'], 'count')
                self.assertNotIn('field', next(m for m in measures if m['name']=='events'))


if __name__ == '__main__':
    unittest.main()
