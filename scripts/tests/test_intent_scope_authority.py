"""Fresh population-authority diagnostics, independent of evaluation corpora."""
import unittest
from dataclasses import FrozenInstanceError
from analyst_requirements import build_analyst_requirement_contract, AnalystRequirementContract
from intent_scope import evaluate_intent_scope, selection_atoms, UnprovenScope

class ScopeAuthorityTests(unittest.TestCase):
    def check_scope(self, question, query):
        contract = build_analyst_requirement_contract(question)
        return evaluate_intent_scope(contract, {'query':query,'earliest_time':contract.time.earliest,
            'latest_time':contract.time.latest,'row_limit':100}, field_strategy={
                'roles': {'status': {'semantic_role':'http_status','binding_status':'verified',
                    'trusted_fields':['status'],'evidence_level':'synthetic_fixture',
                    'scope':{'indexes':['fixture']}},
                    'host': {'semantic_role':'host','binding_status':'verified',
                    'trusted_fields':['host','hostname'],'evidence_level':'synthetic_fixture',
                    'scope':{'indexes':['fixture']}}}})

    def test_population_pair(self):
        query = 'search index=fixture sourcetype=web_events | stats count AS events'
        self.assertFalse(self.check_scope('Count events in index=fixture',query)['passed'])
        self.assertTrue(self.check_scope('Count events in index=fixture sourcetype=web_events',query)['passed'])

    def test_arbitrary_restriction_pairs(self):
        for field,value in [('source','access_log'),('host','node7'),('tenant','tenant8'),('status','503'),('src_ip','10.20.0.0/16')]:
            query=f'search index=fixture {field}="{value}" | stats count AS events'
            with self.subTest(field=field):
                self.assertFalse(self.check_scope('Count events in index=fixture',query)['passed'])
                self.assertTrue(self.check_scope(f'Count events in index=fixture where {field}={value}',query)['passed'])

    def test_index_grouping_does_not_authorize_internal_population_exclusion(self):
        from intent_scope import evaluate_candidate_intent
        queries = (
            '| tstats count where index=* NOT index=_* by index',
            'search index=* NOT index=_* | stats count by index',
        )
        for query in queries:
            for question, authorized in (
                ('Show event counts by index in the last hour', False),
                ('Show event counts by index for all non-internal indexes in the last hour', True),
            ):
                with self.subTest(query=query, question=question):
                    contract = build_analyst_requirement_contract(question)
                    args = {'query': query, 'earliest_time': contract.time.earliest,
                            'latest_time': contract.time.latest, 'row_limit': 100}
                    report = evaluate_candidate_intent(contract, args)
                    self.assertEqual(report['passed'], authorized, report['failures'])
                    if not authorized:
                        self.assertFalse(report['semantic_disposition']['candidate_execution_allowed'])

    def test_internal_is_not_a_special_validation_path(self):
        for name in ('_internal','fixture','other_population'):
            question=f'Count all events in index {name}'
            contract=build_analyst_requirement_contract(question)
            self.assertEqual(contract.dataset_locks.indexes,(name,))
            self.assertTrue(self.check_scope(question,f'search index={name} | stats count AS events')['passed'])
            self.assertFalse(self.check_scope(question,f'search index={name} source=access sourcetype=one | stats count AS events')['passed'])

    def test_unproven_population_transforms_fail_closed(self):
        for transform in ('head 1','dedup user','regex host="node"','where cidrmatch("10.0.0.0/8",src_ip)', 'eval host="node"', 'search NOT host=node'):
            self.assertFalse(self.check_scope('Count events in index=fixture',f'search index=fixture | {transform} | stats count AS events')['passed'],transform)

    def test_grouping_dimension_coalesce_preserves_population(self):
        result = self.check_scope(
            'Show event counts by host in index=fixture',
            'search index=fixture | eval host=coalesce(host,hostname) | stats count AS events by host',
        )
        self.assertTrue(result['passed'], result['failures'])
        self.assertTrue(any(
            item.get('kind') == 'pre_aggregate_dimension_coalesce'
            for item in result['transformations']
        ))

    def test_quoted_fake_predicates_are_literal(self):
        self.assertEqual(selection_atoms('source="host=evil | where user=bad"'), [('source','=','host=evil | where user=bad')])
        with self.assertRaises(UnprovenScope):
            selection_atoms('index=fixture [search index=other]')

    def test_contract_roundtrip_retains_authority(self):
        c=build_analyst_requirement_contract('Count events in index=fixture host=node7')
        self.assertEqual(c.population_authority,AnalystRequirementContract.from_dict(c.to_dict()).population_authority)
        with self.assertRaises(FrozenInstanceError):
            c.population_authority.policy='planner_authorized'

    def test_quoted_raw_process_words_do_not_mint_activity_requirements(self):
        from investigation_discovery import discovery_enabled
        from intent_scope import scalar_native_field_strategy
        question='Show first 20 records containing "PowerShell process creation" in index="fixture" sourcetype="native" and explain their security significance.'
        contract=build_analyst_requirement_contract(question).to_dict()
        self.assertFalse(any(item['kind']=='event_activity' for item in contract['required_literals']))
        self.assertEqual([item['value'] for item in contract['required_literals'] if item['kind']=='raw_search_term'], ['PowerShell process creation'])
        self.assertFalse(discovery_enabled({'question':question, 'analyst_requirement_contract':contract}))
        self.assertEqual(scalar_native_field_strategy(contract,{})['trusted_fields'],['_raw'])

    def test_planner_cannot_self_authorize(self):
        c=build_analyst_requirement_contract('Count events in index=fixture')
        result=evaluate_intent_scope(c,{'query':'search index=fixture host=node7 | stats count'},analytical_plan={'datasets':[{'index':'fixture','filters':[{'field':'host','value':'node7','authority':'USER_EXPLICIT'}]}]})
        self.assertFalse(result['passed'])
        self.assertEqual(next(row for row in result['restrictions'] if row['field']=='host')['authority'],'UNAUTHORIZED')

    def test_scalar_authority_survives_adversarial_binding(self):
        from intent_scope import authoritative_scalar_plan, evaluate_candidate_intent
        from spl_plan_migration import compile_bound_analytical_plan
        for index in ('fresh_population', '_internal'):
            for measure, expression in [('events','count as events'), ('non-null host values','count(host)')]:
                question=f'Count {measure} in index {index} in the last 20 minutes'
                contract=build_analyst_requirement_contract(question)
                raw=authoritative_scalar_plan(contract)
                raw['datasets'][0]['sourcetype']='preferred_subset'
                raw['datasets'][0]['filters']=[{'field':'source','operator':'eq','value':'plausible_subset'}]
                candidate=compile_bound_analytical_plan(question,raw,field_bind={
                    'index_expr':f'index={index}', 'sourcetype':'preferred_subset',
                    'profile_native_fields':['host','hostname']})
                self.assertNotIn('sourcetype=',candidate['tool_args']['query'])
                self.assertNotIn('source=',candidate['tool_args']['query'])
                self.assertIn(expression,candidate['tool_args']['query'])
                self.assertTrue(evaluate_candidate_intent(contract,candidate['tool_args'],analytical_plan=candidate['analytical_plan'])['passed'])

    def test_boolean_topology_and_final_measure_are_protected(self):
        question='Count events in index=fixture where host=alpha AND tenant=beta'
        for query in ('search index=fixture host=alpha OR tenant=beta | stats count',
                      'search index=fixture host=alpha tenant=beta | stats count | eval count=17',
                      'search index=fixture host=alpha tenant=beta | stats count | lookup x user OUTPUT count',
                      'search index=fixture host=alpha | stats count'):
            self.assertFalse(self.check_scope(question,query)['passed'],query)
        self.assertTrue(self.check_scope(question,'search index=fixture host=alpha tenant=beta | stats count')['passed'])

    def test_quoted_punctuation_is_not_normalized_away(self):
        q='Count events in index=fixture host="node.prod."'
        self.assertFalse(self.check_scope(q,'search index=fixture host="node.prod" | stats count')['passed'])
        self.assertTrue(self.check_scope(q,'search index=fixture host="node.prod." | stats count')['passed'])

    def test_known_scalar_fields_do_not_require_dataset_narrowing(self):
        from intent_scope import scalar_native_field_strategy
        for field in ('host','other_raw_field'):
            c=build_analyst_requirement_contract(f'Count non-null {field} values in index=fixture')
            self.assertIsNone(scalar_native_field_strategy(c, {'profile_native_fields':[]}))
            strategy=scalar_native_field_strategy(c, {'profile_native_fields':[field],
                'candidate_domains':[{'index':'fixture','sourcetype':'only_one_subset'}]})
            self.assertEqual(strategy['trusted_fields'],[field])
            self.assertNotIn('sourcetype',strategy)
        c=build_analyst_requirement_contract('Count events in index=fixture')
        self.assertEqual(scalar_native_field_strategy(c,{})['trusted_fields'],[])

    def test_unrepresented_concepts_never_become_whole_population_counts(self):
        from intent_scope import authoritative_scalar_plan
        for qualifier in ('authentication', 'malicious', 'critical', 'application'):
            question=f'Count all {qualifier} events in index=fixture'
            contract=build_analyst_requirement_contract(question)
            self.assertIsNone(authoritative_scalar_plan(contract),question)
            self.assertFalse(self.check_scope(question,'search index=fixture | stats count')['passed'])

    def test_explicit_dataset_subset_does_not_claim_environment_coverage(self):
        from intent_scope import authoritative_scalar_plan
        explicit = build_analyst_requirement_contract(
            'Count authentication events from sourcetype=auth:a in index=identity'
        )
        self.assertTrue(explicit.population_authority.scalar_population_complete)
        self.assertEqual(explicit.population_authority.unresolved_population_terms, ())
        self.assertIsNotNone(authoritative_scalar_plan(explicit))
        proof = self.check_scope(
            'Count authentication events from sourcetype=auth:a in index=identity',
            'search index=identity sourcetype=auth:a | stats count AS events',
        )['coverage_authority']
        self.assertTrue(proof['authorized'])
        self.assertFalse(proof['completeness_claimed'])
        unknown = build_analyst_requirement_contract(
            'Count malicious events from sourcetype=auth:a in index=identity'
        )
        self.assertFalse(unknown.population_authority.scalar_population_complete)
        self.assertIsNone(authoritative_scalar_plan(unknown))

    def test_metadata_is_authorized_by_original_question_not_model_tool_choice(self):
        import langgraph_multi_model_soc as graph
        plan={'selected_tool':'splunk_get_indexes','tool_args':{}}
        report=graph._analyst_requirement_report({'question':'Which indexes do I have access to?'},plan)
        self.assertTrue(report['passed'],report.get('failures'))
        self.assertEqual(report['intent_scope']['operation'],'metadata_inventory')
        report=graph._analyst_requirement_report({'question':'Count events in index=fixture'},plan)
        self.assertFalse(report['passed'])

    def test_semantic_predicate_cannot_be_optional_in_one_boolean_branch(self):
        from intent_scope import evaluate_candidate_intent
        c=build_analyst_requirement_contract('Count HTTP failures in index=fixture over the last hour')
        strategy={'roles':{'status':{'semantic_role':'http_status','binding_status':'verified',
            'trusted_fields':['status'],'scope':{'indexes':['fixture']}}}}
        def check(query):
            return evaluate_candidate_intent(c,{'query':query,'earliest_time':c.time.earliest,
                'latest_time':c.time.latest,'row_limit':20},field_strategy=strategy)['passed']
        self.assertTrue(check('search index=fixture status>=400 | stats count as events'))
        self.assertFalse(check('search index=fixture (status>=400 OR index=fixture) | stats count as events'))

if __name__=='__main__': unittest.main()
def test_scalar_datetime_clause_does_not_hide_other_population_restrictions():
    from intent_scope import build_population_authority
    interval = 'from 2026-10-23T12:00:00Z inclusive to 2026-10-23T13:00:00Z exclusive'
    plain = build_population_authority('Count all events in index=fixture ' + interval, ('fixture',))
    assert plain.scalar_population_complete and not plain.unresolved_population_terms
    qualified = build_population_authority('Count all events in index=fixture that are suspicious ' + interval, ('fixture',))
    assert not qualified.scalar_population_complete
    assert any('suspicious' in value for value in qualified.unresolved_population_terms)
    host = build_population_authority('Count all events in index=fixture where host="alpha" ' + interval, ('fixture',))
    assert host.scalar_population_complete
    assert any(p.field == 'host' and p.value == 'alpha' for p in host.predicates)
    invalid = build_population_authority('Count all events in index=fixture ' + interval.replace('13:00:00Z exclusive', '13:00:00Z inclusive'), ('fixture',))
    assert not invalid.scalar_population_complete
