"""Regressions for production contract and inventory failures in the diagnostic."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from environment_profile import normalize_query_sourcetype_identities, validate_query_against_environment, apply_environment_query_constraints
from question_intelligence import canonical_semantic_role, infer_analytical_shape_hints
import langgraph_multi_model_soc as mm

class WorkflowContractRepairTests(unittest.TestCase):
    def test_nonpredicate_or_does_not_block_knowledge_shape(self):
        for question in (
            'Count distinct principal ARNs recorded in userIdentity.arn. Do not count events or identity types.',
            'Sum bytes by action, excluding records whose bytes value is missing or nonnumeric.',
        ):
            contract = build_analyst_requirement_contract(question)
            self.assertFalse(any(x.kind == 'unsupported_boolean_expression' for x in contract.required_literals))

    def test_disjoint_excluded_status_range_preserves_positive_meaning(self):
        for wording in ('count HTTP 4xx records by status code, excluding 5xx and successes',
                        'count HTTP 4xx responses, excluding 5xx responses'):
            contract = build_analyst_requirement_contract(wording)
            self.assertEqual([(x.operator, x.value) for x in contract.predicates], [('gte', 400), ('lt', 500)])
            self.assertFalse(any(x.kind == 'unsupported_boolean_expression' for x in contract.required_literals))
            for query in ('search index=web | where status>=400 AND status<500 | stats count by status',
                          'search index=web | where (status>=400 AND status<500) | stats count by status'):
                report = evaluate_candidate_requirements(contract, {'query': query}, allow_unverified_semantic_aliases=True)
                self.assertFalse(any('REQUIRED_PREDICATE_MISSING' in x for x in report['failures']), report)
        for wording in ('anything except 4xx responses', 'count HTTP 4xx responses excluding 4xx'):
            contract = build_analyst_requirement_contract(wording)
            self.assertTrue(any(x.kind == 'unsupported_boolean_expression' for x in contract.required_literals))

    def test_explicit_exact_columns_do_not_add_template_outputs(self):
        contract = build_analyst_requirement_contract(
            'Count events by host. Return exactly these columns: host count.')
        self.assertEqual(contract.required_outputs, ('host', 'count'))
        rejected = evaluate_candidate_requirements(contract, {'query': 'search index=foo | stats count as events by host'})
        self.assertIn('EXACT_OUTPUT_SCHEMA_MISMATCH', rejected['failures'])

    def test_source_identity_requires_unique_observed_mapping(self):
        profile = {'indexes': [{'index': 'telemetry', 'sourcetypes': ['XmlWinEventLog']}],
                   'sourcetype_to_indexes': {'XmlWinEventLog': ['telemetry']}}
        for value in ('xmlwineventlog', 'XMLWINEVENTLOG', 'XmlWinEventLog'):
            query = normalize_query_sourcetype_identities(f'search index=telemetry sourcetype="{value}" EventCode=3', profile)
            self.assertIn('sourcetype="XmlWinEventLog"', query)
            self.assertIn('EventCode=3', query)
            with patch('environment_profile.load_environment_profile', return_value=profile):
                self.assertTrue(validate_query_against_environment({'query': query})[0])
                self.assertFalse(validate_query_against_environment({'query': query.replace('telemetry', 'other')})[0])
        colliding = {'indexes': [{'index': 'a', 'sourcetypes': ['XmlWinEventLog', 'xmlwineventlog']}]}
        original = 'search index=a sourcetype="XMLWINEVENTLOG"'
        self.assertEqual(normalize_query_sourcetype_identities(original, colliding), original)
        unknown = 'search index=a sourcetype="notobserved"'
        self.assertEqual(normalize_query_sourcetype_identities(unknown, profile), unknown)

    def test_explicit_population_is_not_replaced_by_profile_template(self):
        profile = {"indexes": [{"index": "windows_sysmon", "sourcetypes": ["XmlWinEventLog"]},
                               {"index": "botsv3", "sourcetypes": ["XmlWinEventLog"]}],
                   "sourcetype_to_indexes": {"XmlWinEventLog": ["windows_sysmon", "botsv3"]}}
        question = 'Using only index=windows_sysmon sourcetype="XmlWinEventLog", count EventCode=3 by DestinationPort.'
        proposal = 'search index=windows_sysmon sourcetype="XmlWinEventLog" EventCode=3 | stats count by DestinationPort'
        with patch('environment_profile.load_environment_profile', return_value=profile):
            self.assertEqual(apply_environment_query_constraints(question, 'sysmon_network_activity', proposal), proposal)
            invalid = proposal.replace('index=windows_sysmon', 'index=botsv3')
            self.assertEqual(apply_environment_query_constraints(question, 'sysmon_network_activity', invalid), invalid)

    def test_sort_direction_is_not_a_grouping_dimension(self):
        hints = infer_analytical_shape_hints('Find the busiest destination ports, breaking ties by DestinationPort ascending. Return count.')
        self.assertNotIn('destinationport_ascending', hints['dimensions'])
        self.assertEqual(canonical_semantic_role('awsRegion'), canonical_semantic_role('AWS region'))

    def test_unchanged_structural_recovery_does_not_regenerate(self):
        from test_analytical_plan_authority import _state, _plan
        plan = _plan(dimensions=('host',), output_fields=('host', 'request_count'))
        plan['datasets'][0]['filters'] = [{'semantic_role': 'http_method', 'operator': 'eq', 'value': 'POST'}]
        state = _state(plan, question='Count POST requests by host.')
        state['field_strategy_output'] = {'roles': {}}
        with patch.object(mm, '_call_ollama_json', return_value={}) as model:
            candidate, first = mm._preferred_analytical_candidate(state)
            self.assertIsNone(candidate)
            state['planner_output']['analytical_plan_execution'] = first
            candidate, repeated = mm._preferred_analytical_candidate(state)
        self.assertIsNone(candidate)
        model.assert_called_once()
        self.assertTrue(repeated['repair_reused'])

    def test_quoted_source_identity_is_not_a_host_filter(self):
        from minimal_question_to_answer import _extract_explicit_hosts
        self.assertEqual(_extract_explicit_hosts('Use sourcetype="XmlWinEventLog" in index=telemetry.'), [])
        self.assertEqual(_extract_explicit_hosts('Count events on host "prod-web-01".'), ['prod-web-01'])

    def test_word_limits_and_buckets_remain_authoritative(self):
        hints = infer_analytical_shape_hints('Return the five most frequent operations in six-hour buckets.')
        self.assertEqual(hints['ranking']['limit'], 5)
        self.assertEqual(hints['time_bin'], '6h')

    def test_never_mode_does_not_emit_failed_login_template(self):
        from test_analytical_plan_authority import _state, _plan
        state = _state(_plan(), question='Did I have any failed logins on any of my systems in the last month?')
        state['planner_output']['intent'] = 'failed_login_activity'
        state['field_strategy_output'] = {'roles': {}}
        state['planner_output']['analytical_plan']['datasets'][0]['filters'].append(
            {'semantic_role': 'authentication_outcome', 'operator': 'eq', 'value': 'failure'})
        with patch.dict(os.environ, {'AGTSMITH_TEMPLATE_OVERRIDE': 'never'}), patch.object(mm, '_call_ollama_json', return_value={}):
            output = mm.writer_node(state)
        self.assertNotEqual(output['writer_output'].get('source'), 'writer_template_fallback')

if __name__ == '__main__': unittest.main()
