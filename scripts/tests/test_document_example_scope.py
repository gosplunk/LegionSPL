"""Optional documentation relevance must not manufacture population authority."""
from copy import deepcopy
import unittest

from analyst_requirements import build_analyst_requirement_contract
from document_example_scope import assess_document_example_scope, document_example_scope_compatible as compatible


class DocumentExampleScopeTests(unittest.TestCase):
    cloud = 'Using only index=cloud sourcetype="aws:cloudtrail", count events by awsRegion.'
    network = 'Using only index=windows sourcetype="XmlWinEventLog", EventCode=3 and SourceIp is present, count events by Protocol.'
    valid = 'search index=windows sourcetype="XmlWinEventLog" EventCode=3 SourceIp=*'

    def test_full_examples_preserve_population_without_answer_shape_obligation(self):
        for suffix in ['', ' | stats dc(eventName) by eventSource', ' | table awsRegion eventName', ' | eval operation=eventName | stats values(operation) by awsRegion']:
            query = 'search index=cloud sourcetype="aws:cloudtrail"' + suffix
            original = query
            self.assertTrue(compatible(self.cloud, query), query)
            self.assertEqual(query, original)
        self.assertTrue(compatible(self.network, self.valid + ' | stats dc(DestinationIp) by SourceIp'))
        self.assertTrue(compatible(self.network, self.valid.replace('SourceIp=*', '') + ' | where isnotnull(SourceIp) | stats count'))

    def test_wrong_dataset_case_missing_scope_and_added_narrowing_are_omitted(self):
        for query in ['index=linux sourcetype=auditd | stats count', 'index=cloud sourcetype="AWS:CloudTrail" | stats count',
                      'index=cloud | stats count', 'index=* sourcetype="aws:cloudtrail" | stats count',
                      'index=cloud sourcetype="aws:*" | stats count',
                      'index=cloud sourcetype="aws:cloudtrail" eventSource=ec2.amazonaws.com | stats count']:
            self.assertFalse(compatible(self.cloud, query), query)
        wildcard = 'Using only index=logs_* sourcetype=access, count events.'
        self.assertTrue(compatible(wildcard, 'index=logs_* sourcetype=access | stats count'))
        self.assertFalse(compatible(wildcard, 'index=logs_prod sourcetype=access | stats count'))

    def test_every_or_branch_preserves_explicit_event_population(self):
        for query in [self.valid.replace('EventCode=3', '(EventID=3 OR EventCode=3 OR DestinationIp=*)'),
                      self.valid.replace('EventCode=3', '(EventCode=3 OR EventCode=1)'),
                      self.valid.replace('EventCode=3', 'EventID=3'),
                      self.valid.replace('SourceIp=*', 'SourceIp=present')]:
            self.assertFalse(compatible(self.network, query), query)
        self.assertTrue(compatible(self.network, '(' + self.valid.removeprefix('search ') + ') OR (' + self.valid.removeprefix('search ') + ') | stats count'))

    def test_same_field_alternatives_are_sets_not_conjunctive_filters(self):
        question = 'Using only index=windows sourcetype="XmlWinEventLog", EventCode=3, DestinationPort is 80 or 443. Count events.'
        prefix = 'index=windows sourcetype="XmlWinEventLog" EventCode=3 '
        self.assertTrue(compatible(question, prefix + '(DestinationPort=80 OR DestinationPort=443) | stats count'))
        self.assertTrue(compatible(question, prefix + 'DestinationPort IN (80,443) | stats count'))
        self.assertFalse(compatible(question, prefix + 'DestinationPort=80 | stats count'))
        self.assertFalse(compatible(question, prefix + 'DestinationPort=80 DestinationPort=443 | stats count'))

    def test_not_null_field_lineage_and_unknown_generators_remain_unproven(self):
        question = 'Using only index=cloud sourcetype="aws:cloudtrail", eventSource is not kms.amazonaws.com. Count events.'
        self.assertTrue(compatible(question, 'index=cloud sourcetype="aws:cloudtrail" eventSource!=kms.amazonaws.com | stats count'))
        self.assertFalse(compatible(question, 'index=cloud sourcetype="aws:cloudtrail" NOT eventSource=kms.amazonaws.com | stats count'))
        for query in [self.valid + ' | eval EventCode=1 | search EventCode=3 | stats count',
                      self.valid + ' | head 10 | stats count', self.valid + ' | append [search index=other]',
                      '| tstats count where index=cloud sourcetype="aws:cloudtrail"']:
            self.assertFalse(compatible(self.network, query), query)

    def test_only_nonselecting_command_fragments_bypass_dataset_obligations(self):
        for query in ['| eval identity_kind=\'userIdentity.type\'', '| spath path=userIdentity.type output=identity_kind',
                      '| stats dc(user) AS users by host | sort -users']:
            self.assertTrue(compatible(self.cloud, query), query)
        for query in ['| search EventCode=1', '| where EventCode=1', '| eval code=EventCode | search code=1', '| inputlookup data.csv']:
            self.assertFalse(compatible(self.cloud, query), query)

    def test_explicit_count_qualifier_is_known_but_unknown_concept_is_not(self):
        for qualifier in ['EventCode=42', 'EventCode 42', 'Status is 500', 'SourceIp is present']:
            question = f'Count {qualifier} events in index=alpha sourcetype=CaseType'
            authority = build_analyst_requirement_contract(question).population_authority
            self.assertEqual(authority.unresolved_population_terms, (), qualifier)
        for qualifier in ['suspicious', 'unusual EventCode=42', 'NOT EventCode=42', 'EventCode=42 OR host=server']:
            question = f'Count {qualifier} events in index=alpha sourcetype=CaseType'
            self.assertTrue(build_analyst_requirement_contract(question).population_authority.unresolved_population_terms, qualifier)
            self.assertFalse(compatible(question, 'index=alpha sourcetype=CaseType EventCode=42 | stats count'))
        question = 'Count EventCode=42 events in index=alpha sourcetype=CaseType'
        self.assertTrue(compatible(question, 'index=alpha sourcetype=CaseType EventCode=42 | stats count by host'))
        self.assertFalse(compatible(question, 'index=alpha sourcetype=CaseType eventcode=42 | stats count by host'))

    def test_corrected_literal_authority_reaches_native_candidate_consumer(self):
        from intent_scope import evaluate_candidate_intent
        question = 'Count EventCode=42 events in index=alpha sourcetype=CaseType'
        contract = build_analyst_requirement_contract(question)
        args = {'query': 'search index=alpha sourcetype=CaseType EventCode=42 | stats count',
                'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}
        report = evaluate_candidate_intent(contract, args)
        self.assertTrue(report['passed'], report['failures'])
        for query in [args['query'].replace('EventCode=42', 'EventCode=41'),
                      args['query'].replace('EventCode=42', 'EventCode=*'),
                      args['query'].replace('index=alpha', 'index=other')]:
            report = evaluate_candidate_intent(contract, dict(args, query=query))
            self.assertFalse(report['passed'], query)
        unknown_question = 'Count suspicious EventCode=42 events in index=alpha sourcetype=CaseType'
        unknown = evaluate_candidate_intent(build_analyst_requirement_contract(unknown_question), args)
        self.assertFalse(unknown['passed'])
        self.assertIn('INTENT_SCOPE_UNPROVEN:population_concept', unknown['failures'])

    def test_question_authority_cache_is_bounded_and_stores_only_immutable_projection(self):
        from document_example_scope import _request_population
        from unittest.mock import patch
        _request_population.cache_clear()
        original = build_analyst_requirement_contract
        with patch('analyst_requirements.build_analyst_requirement_contract', wraps=original) as build:
            for _ in range(10):
                self.assertTrue(compatible(self.cloud, 'index=cloud sourcetype="aws:cloudtrail" | stats count'))
            self.assertEqual(build.call_count, 1)
        authority, branches, reason = _request_population(self.cloud)
        self.assertIsInstance(branches, frozenset)
        self.assertTrue(all(isinstance(branch, frozenset) for branch in branches))
        self.assertEqual(_request_population.cache_info().maxsize, 64)

    def test_generic_questions_allow_examples_and_contract_cannot_replace_question(self):
        self.assertTrue(compatible('Explain the stats command.', 'index=linux sourcetype=auditd | stats count'))
        contract = build_analyst_requirement_contract(self.cloud).to_dict()
        original = deepcopy(contract)
        self.assertTrue(compatible(self.cloud, 'index=cloud sourcetype="aws:cloudtrail" | stats count', requirement_contract=contract))
        self.assertEqual(contract, original)
        self.assertFalse(compatible(self.network, 'index=cloud sourcetype="aws:cloudtrail" | stats count', requirement_contract=contract))
        self.assertFalse(assess_document_example_scope(self.cloud, '')['eligible'])
        self.assertFalse(compatible('  ', 'index=cloud | stats count'))
        self.assertFalse(compatible(self.cloud, 'index=cloud sourcetype="aws:cloudtrail" | eval x=[search index=other]'))
        self.assertTrue(compatible(self.cloud, '| rex field=_raw "(?<value>[a-z]+)"'))


if __name__ == '__main__':
    unittest.main()
