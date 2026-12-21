import unittest
from semantic_coverage_concepts import requested_concept, discover_concept_candidates, profile_revision
from analyst_requirements import build_analyst_requirement_contract

class ConceptTests(unittest.TestCase):
    def test_bounded_concepts_and_qualifiers(self):
        for question,concept,qualifier in [('Count all authentication events.','AUTHENTICATION_ACTIVITY',''),('Show failed authentication activity.','AUTHENTICATION_ACTIVITY','failed'),('Find HTTP server errors.','HTTP_ACTIVITY','server_error'),('Show web traffic.','HTTP_ACTIVITY',''),('Count process execution events.','PROCESS_EXECUTION_ACTIVITY','')]:
            request=requested_concept(question)
            self.assertEqual((request.concept_id,request.qualifier),(concept,qualifier))
            self.assertEqual(dict(build_analyst_requirement_contract(question).coverage_request),request.to_dict())
    def test_unknown_qualifiers_do_not_become_complete_requests(self):
        for question in ['Count all authentication events excluding administrators.','Count web traffic from suspicious users.','Is authentication useful?','Count distinct authentication users.','Count authentication events from source logfile.']:
            self.assertIsNone(requested_concept(question),question)
    def test_authentication_noun_order_and_referential_analysis_preserve_contract(self):
        cases = [
            ('Show authentication failures in the last 60 minutes.', 'failed', '-60m', 'failure'),
            ('Find authentication successes in the last 24 hours.', 'successful', '-24h', 'success'),
            ('Show failed authentication activity in the last hour and explain its security significance.',
             'failed', '-1h', 'failure'),
            ('Have there been any failed logons in the last hour and assess their security implications?',
             'failed', '-1h', 'failure'),
        ]
        for question, qualifier, earliest, outcome in cases:
            with self.subTest(question=question):
                request = requested_concept(question)
                self.assertEqual(request.concept_id, 'AUTHENTICATION_ACTIVITY')
                self.assertEqual(request.qualifier, qualifier)
                self.assertNotEqual(request.operation, 'count')
                self.assertFalse(request.coverage_requirement)
                contract = build_analyst_requirement_contract(question)
                self.assertEqual(dict(contract.coverage_request), request.to_dict())
                self.assertEqual((contract.time.earliest, contract.time.latest), (earliest, 'now'))
                self.assertTrue(any(p.semantic_role == 'authentication_outcome' and p.value == outcome
                                    for p in contract.predicates))
    def test_interpretation_aliases_do_not_consume_population_constraints(self):
        for question in [
            'Show authentication failures from tenant alpha in the last hour.',
            'Show authentication failures excluding administrators in the last hour and explain its security significance.',
            'Show failed authentication activity on my Linux machines in the last hour and explain its security significance.',
            'Show failed authentication activity in the last hour and explain failures from tenant alpha.',
            'Show failed authentication activity in the last hour and explain its security significance excluding administrators.',
            'Show successful authentication failures in the last hour.',
        ]:
            self.assertIsNone(requested_concept(question), question)
        self.assertEqual(requested_concept('Count authentication failures in the last hour.').operation,
                         'clarify_measure')
        complete = requested_concept('Show all failed authentication activity in the last hour and explain its security significance.')
        self.assertEqual(complete.coverage_requirement, 'complete')
    def test_literal_authentication_followup_keeps_every_original_predicate(self):
        question = ('Show failed authentication activity in the last hour where '
                    'host="fixture-auth-host" and account="fixture-user" '
                    'in index="identity" sourcetype="native_auth"')
        request = requested_concept(question)
        self.assertEqual(request.to_dict(), {'concept_id': 'AUTHENTICATION_ACTIVITY',
                         'operation': 'show', 'qualifier': 'failed', 'version': '1.0'})
        contract = build_analyst_requirement_contract(question)
        self.assertEqual(dict(contract.coverage_request), request.to_dict())
        self.assertEqual(contract.dataset_locks.indexes, ('identity',))
        self.assertEqual(contract.dataset_locks.sourcetypes, ('native_auth',))
        self.assertEqual({(p.field, p.operator, p.value) for p in contract.population_authority.predicates},
                         {('host', '=', 'fixture-auth-host'), ('account', '=', 'fixture-user'),
                          ('index', '=', 'identity'), ('sourcetype', '=', 'native_auth')})
        self.assertEqual((contract.time.earliest, contract.time.latest), ('-1h', 'now'))
        self.assertTrue(any(p.semantic_role == 'authentication_outcome' and p.value == 'failure'
                            for p in contract.predicates))
        self.assertEqual(requested_concept(
            'Show authentication failures in index=literal in the last hour and explain its security significance.'
        ).qualifier, 'failed')
        self.assertEqual(requested_concept(
            'Have there been any failed logons in the last hour where host="node" in index="identity" sourcetype="native_auth"?'
        ).operation, 'find')
    def test_literal_authentication_recognition_does_not_hide_ambiguity_or_claim_completeness(self):
        suffix = ' in index="identity" sourcetype="native_auth"'
        for question in [
            'Show failed authentication activity in the last hour from suspicious users' + suffix,
            'Show failed authentication activity in the last hour where host="a" OR host="b"' + suffix,
            'Show failed authentication activity in the last hour where host="a" AND host="b"' + suffix,
            'Show failed authentication activity in the last hour where NOT host="a"' + suffix,
            'Show failed authentication activity in the last hour where host!="a"' + suffix,
            'Show failed authentication activity in the last hour where host="a" | append index="other"' + suffix,
            'Show failed authentication activity in the last hour where host="a" earliest_time=-7d' + suffix,
            'Show failed authentication activity in the last hour in index=* sourcetype="native_auth"',
            'Show failed authentication activity in the last hour in index="identity" sourcetype="native_auth" OR sourcetype="other"',
            'Show failed authentication activity in the last hour on my Linux machines' + suffix,
            'Show failed authentication activity in the last hour where host="node*"' + suffix,
        ]:
            self.assertIsNone(requested_concept(question), question)
        request = requested_concept('Show all failed authentication activity across the entire fleet in the last hour' + suffix)
        self.assertEqual(request.coverage_requirement, 'complete')
        self.assertIsNone(requested_concept('Count all authentication events in the last hour' + suffix))
    def test_broad_concept_requires_authority_but_explicit_dataset_does_not(self):
        broad = requested_concept('How many HTTP events were there over the last 45 minutes?')
        self.assertIsNotNone(broad)
        self.assertEqual(broad.concept_id, 'HTTP_ACTIVITY')
        self.assertIsNone(requested_concept(
            'How many events are in index edge sourcetype proxy_access over the last 45 minutes?'
        ))
    def test_dataset_relevance_never_means_complete(self):
        profile={'indexes':[{'index':'fixture','sourcetypes':['auth:a','auth:b','proxy:access']}], 'sourcetype_field_inventory':{'auth:a':{'fields':['user','action'],'observed_rows':999999}},'sourcetype_semantics':{'auth:b':{'description':'All authentication in the world','authority':'COMPLETE'}}}
        for concept in ['AUTHENTICATION_ACTIVITY','HTTP_ACTIVITY']:
            report=discover_concept_candidates(profile,concept)
            self.assertTrue(report['candidates'])
            self.assertEqual(report['coverage'],'UNKNOWN')
            self.assertFalse(report['completeness_inferred'])
            self.assertTrue(all(not r['authority'] for r in report['candidates']))
    def test_every_profile_revision_change_invalidates_digest(self):
        profile={'indexes':[{'index':'a','sourcetypes':['auth:a']}],'aliases':{},'apps':{}}
        for key,value in [('indexes',[]),('aliases',{'user':'actor'}),('apps',{'TA':'2'}),('new_source','auth:b')]:
            self.assertNotEqual(profile_revision(profile),profile_revision({**profile,key:value}))
        self.assertEqual(profile_revision(profile),profile_revision(dict(reversed(list(profile.items())))))

if __name__=='__main__':unittest.main()
