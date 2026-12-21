"""Synthetic compiler diagnostics authored without evaluation corpus material."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from spl_plan_compiler import compile_analytical_plan, assess_analytical_plan_capability
from spl_query_schema import parse_analytical_plan, validate_analytical_plan


def plan():
    return {'version': '1.0', 'datasets': [{'index': 'main', 'sourcetype': 'network'}],
            'analysis': {'measures': [{'function': 'count', 'name': 'events'}], 'output_fields': ['events']},
            'execution': {'earliest': '-15m', 'latest': 'now', 'row_limit': 20, 'materialization': 'bounded'}}


class ForensicCompilerSemanticsTests(unittest.TestCase):
    def test_assignment_and_expression_have_distinct_quoting(self):
        candidate = plan()
        candidate['normalizations'] = [{'output': 'http.status', 'kind': 'native', 'fields': ['status-code']}]
        self.assertIn('eval "http.status"=\'status-code\'', self.compile(candidate))

    def compile(self, candidate):
        self.assertEqual(validate_analytical_plan(parse_analytical_plan(candidate)), (True, []))
        self.assertTrue(assess_analytical_plan_capability(candidate).supported)
        return compile_analytical_plan(candidate)

    def test_branch_cidr_uses_search_predicate(self):
        candidate = plan()
        candidate['datasets'][0]['filters'] = [{'field': 'src_ip', 'operator': 'cidr', 'value': '192.0.2.0/24'}]
        self.assertIn('src_ip="192.0.2.0/24"', self.compile(candidate))

    def test_eval_identifiers_preserve_punctuation(self):
        for field in ('http.status', 'http-status', 'http:status'):
            with self.subTest(field=field):
                candidate = plan()
                candidate['analysis']['pre_aggregation_predicates'] = [{'field': field, 'operator': 'gte', 'value': 500}]
                self.assertIn("where '" + field + "'>=500", self.compile(candidate))

    def test_normalization_identifiers_preserve_punctuation(self):
        candidate = plan()
        candidate['normalizations'] = [{'output': 'status', 'kind': 'coalesce', 'fields': ['http.status', 'http-status']}]
        self.assertIn("coalesce('http.status','http-status')", self.compile(candidate))

    def test_count_field_preserves_missing_field_semantics(self):
        candidate = plan()
        candidate['analysis']['measures'][0]['field'] = 'user'
        self.assertIn('stats count(user) as events', self.compile(candidate))

    def test_conditional_count_field_preserves_missing_field_semantics(self):
        candidate = plan()
        candidate['analysis']['measures'][0].update(field='user', condition={'field': 'status', 'operator': 'eq', 'value': 500})
        self.assertIn('count(eval(if(status=500,user,null()))) as events', self.compile(candidate))

    def test_literal_match_does_not_expand_sql_wildcards(self):
        for operator, literal in [('contains', 'job_worker'), ('prefix', '95%'), ('suffix', '_done')]:
            with self.subTest(operator=operator):
                candidate = plan()
                candidate['analysis']['pre_aggregation_predicates'] = [{'field': 'process', 'operator': operator, 'value': literal}]
                self.assertNotIn('like(', self.compile(candidate))
                self.assertIn('match(process,', self.compile(candidate))

    def test_ranking_retains_primary_then_secondary_keys(self):
        candidate = plan()
        candidate['analysis']['measures'].append({'function': 'dc', 'field': 'user', 'name': 'users'})
        candidate['analysis']['output_fields'].append('users')
        candidate['analysis']['ranking'] = [{'field': 'events', 'direction': 'desc', 'limit': 10}, {'field': 'users', 'direction': 'asc', 'limit': 10}]
        self.assertIn('sort 0 -events,+users', self.compile(candidate))

    def test_invalid_count_field_is_rejected(self):
        candidate = plan()
        candidate['analysis']['measures'][0]['field'] = 'user | delete'
        valid, reasons = validate_analytical_plan(parse_analytical_plan(candidate))
        self.assertFalse(valid)
        self.assertIn('measure_field_invalid:events', reasons)

    def test_plain_count_remains_event_count(self):
        self.assertIn('stats count as events', self.compile(plan()))


class ForensicCoverageRoundTripTests(unittest.TestCase):
    def test_supported_predicates_round_trip_and_reject_changed_intent(self):
        from spl_semantic_coverage import _spl_has_predicate
        for field, operator, value in [('http.status', 'gte', 500), ('http:status', 'gte', 500), ('src_ip', 'cidr', '192.0.2.0/24'), ('process', 'contains', 'job_worker.exe')]:
            with self.subTest(field=field, operator=operator):
                candidate = plan()
                target = candidate['datasets'][0] if operator == 'cidr' else candidate['analysis']
                target['filters' if operator == 'cidr' else 'pre_aggregation_predicates'] = [{'field': field, 'operator': operator, 'value': value}]
                query = compile_analytical_plan(candidate)
                self.assertTrue(_spl_has_predicate(query, f'{field}:{operator}:{str(value).lower()}'))
                self.assertFalse(_spl_has_predicate(query, f'{field}:{operator}:different'))

    def test_cidr_requires_cidr_semantics_in_its_command_context(self):
        from spl_semantic_coverage import _spl_has_predicate
        signature = 'src_ip:cidr:192.0.2.0/24'
        for query in ['search index=main | where src_ip="192.0.2.0/24"', 'search index=main cidrmatch("192.0.2.0/24",src_ip)', 'search index=main | eval text="src_ip=192.0.2.0/24"']:
            with self.subTest(query=query):
                self.assertFalse(_spl_has_predicate(query, signature))
        self.assertTrue(_spl_has_predicate('search index=main | where cidrmatch("192.0.2.0/24",src_ip)', signature))

    def test_requirement_checker_accepts_quoted_fields_and_search_cidr(self):
        from analyst_requirements import RequiredPredicate, _query_has_required_predicate
        self.assertTrue(_query_has_required_predicate("search index=main | where 'http.status'>=500", {'http.status'}, RequiredPredicate('http_status', 'gte', 500)))
        self.assertTrue(_query_has_required_predicate('search index=main src_ip="192.0.2.0/24"', {'src_ip'}, RequiredPredicate('src_ip', 'cidr', '192.0.2.0/24')))
        self.assertFalse(_query_has_required_predicate('search index=main | where src_ip="192.0.2.0/24"', {'src_ip'}, RequiredPredicate('src_ip', 'cidr', '192.0.2.0/24')))

    def test_field_count_is_not_interchangeable_with_event_count(self):
        from spl_semantic_coverage import _spl_measures
        self.assertEqual(_spl_measures('search index=main | stats count(user) as n'), {'count:user'})
        self.assertEqual(_spl_measures('search index=main | stats count as n'), {'count:*'})
        self.assertEqual(_spl_measures('search index=main | stats count(eval(status=500)) as n'), {'count:*'})
        self.assertEqual(_spl_measures('search index=main | stats count(eval(if(status=500,user,null()))) as n'), {'count:user'})


    def test_complete_coverage_accepts_all_repaired_plan_families(self):
        from spl_plan_compiler import analytical_plan_to_tool_args
        from spl_semantic_coverage import evaluate_semantic_coverage
        from copy import deepcopy
        cases = []
        candidate = plan()
        candidate['datasets'][0]['filters'] = [{'field': 'src_ip', 'operator': 'cidr', 'value': '192.0.2.0/24'}]
        cases.append(candidate)
        for field, operator, value in [('custom:status', 'gte', 500), ('process', 'contains', 'job_worker.exe')]:
            candidate = plan()
            candidate['analysis']['pre_aggregation_predicates'] = [{'field': field, 'operator': operator, 'value': value}]
            cases.append(candidate)
        candidate = plan()
        candidate['analysis']['measures'][0]['field'] = 'user'
        cases.append(candidate)
        candidate = plan()
        candidate['analysis']['measures'].append({'function': 'dc', 'field': 'user', 'name': 'users'})
        candidate['analysis']['output_fields'].append('users')
        candidate['analysis']['ranking'] = [{'field': 'events', 'direction': 'desc', 'limit': 10}, {'field': 'users', 'direction': 'asc', 'limit': 10}]
        cases.append(candidate)
        for candidate in cases:
            with self.subTest(plan=candidate):
                args = analytical_plan_to_tool_args(candidate)['tool_args']
                report = evaluate_semantic_coverage(question='Analyze activity', analytical_plan=candidate, query_args=args)
                self.assertTrue(report['passed'], report['validation_failures'])
                self.assertEqual(report['static_score'], 1.0)
        args = analytical_plan_to_tool_args(candidate)['tool_args']
        for bad_sort in ('sort 0 +users,-events', 'sort 0 -events | sort 0 +users'):
            changed = deepcopy(args)
            changed['query'] = changed['query'].replace('sort 0 -events,+users', bad_sort)
            report = evaluate_semantic_coverage(question='Analyze activity', analytical_plan=candidate, query_args=changed)
            self.assertFalse(report['passed'])
            self.assertIn('shape:ranking_priority_mismatch', report['validation_failures'])


if __name__ == '__main__':
    unittest.main()
