"""Keep conceptual requirements, literal fields and output aliases distinct."""
from copy import deepcopy
from unittest.mock import patch

from analyst_requirements import build_analyst_requirement_contract, compact_contract
from spl_requirement_identifiers import requirement_identifier_guide
from spl_writer_prompt import build_writer_user_payload, build_writer_system_prompt, build_repair_system_prompt
from scripts.tests.test_literal_field_inventory_delivery import native_payload

QUESTION = ('Using only index=windows_sysmon sourcetype=XmlWinEventLog, extract nested.kind from raw JSON into Kind '
            'and count events grouped by Kind and AWS region. Return exactly these columns: Kind awsRegion total.')


def test_native_writer_types_identifiers_without_mutating_requirement_authority():
    state, payload, _ = native_payload(['awsRegion', 'aws_region', 'UnusedField'], question=QUESTION)
    contract = state['analyst_requirement_contract']
    before = deepcopy(contract)
    guide = payload['requirement_identifier_guide']
    assert payload['analyst_requirement_contract'] == compact_contract(contract)
    assert guide['required_output_columns'] == ['Kind', 'awsRegion', 'total']
    assert guide['grouping_requirements'] == [
        {'kind': 'derived_output', 'output_field': 'Kind', 'derivation': contract['derivations'][0]},
        {'kind': 'semantic_role', 'semantic_role': 'aws_region'},
    ]
    assert payload['authoritative_requirements']['grouping_requirements'] == guide['grouping_requirements']
    assert 'grouping_dimensions' not in payload['authoritative_requirements']
    assert contract == before
    inventory = payload['field_strategy']['source_field_inventory']
    assert inventory['observed_fields'] == ['UnusedField', 'awsRegion', 'aws_region']
    assert inventory['domains'] == [{'index': 'windows_sysmon', 'sourcetype': 'XmlWinEventLog'}]
    assert inventory['transport_complete'] is True
    assert inventory['population_inventory_complete'] is False
    assert inventory['sample_event_limit'] > 0
    # Naming resemblance and source existence do not establish semantic binding.
    assert payload['field_strategy']['semantic_bindings'] == {}
    assert payload['field_strategy']['trusted_role_mappings'] == {}
    assert payload['field_strategy']['raw_parse_required'] is True


def test_literal_grouping_case_and_derived_output_namespace_are_preserved():
    contract = build_analyst_requirement_contract('Count events in index=alpha grouped by CustomField. Return only CustomField count.').to_dict()
    guide = requirement_identifier_guide(contract)
    assert guide['grouping_requirements'] == [{'kind': 'literal_source_fields', 'source_fields': ['CustomField']}]
    state, payload, _ = native_payload(['Kind', 'awsRegion'], question=QUESTION)
    assert 'Kind' in payload['field_strategy']['source_field_inventory']['observed_fields']
    assert 'Kind' not in payload['field_strategy']['literal_source_evidence']['observed_fields']
    assert payload['requirement_identifier_guide']['grouping_requirements'][0]['kind'] == 'derived_output'


def test_prompt_guide_does_not_require_canonical_measure_names_as_output_aliases():
    contract = build_analyst_requirement_contract(QUESTION)
    for compact in [True, False]:
        payload = build_writer_user_payload(question=QUESTION, planner_output={}, analyst_requirement_contract=contract.to_dict(), compact=compact, allow_template_fallback=False)
        assert payload['requirement_identifier_guide']['required_output_columns'] == ['Kind', 'awsRegion', 'total']
        assert 'do not override explicit required output' in payload['requirement_identifier_guide']['measure_identifiers']
    for prompt in [build_writer_system_prompt(compact=True), build_repair_system_prompt(intent='analyze', compact=True)]:
        assert 'Contract measure names are logical identifiers' in prompt
        assert 'requirement_identifier_guide.grouping_requirements' in prompt


def test_actual_repair_model_boundary_receives_same_identifier_guide_and_source_inventory():
    from spl_query_repair import attempt_query_repair_once
    state, writer, _ = native_payload(['awsRegion', 'UnusedField'], question=QUESTION)
    seen = {}
    def model(**kwargs):
        seen.update(kwargs['user_payload'])
        raise RuntimeError('controlled stop after capture; no generated repair')
    with patch('spl_query_repair.call_ollama_json', side_effect=model), patch('spl_query_repair.build_role_rag_context', return_value=''):
        attempt_query_repair_once(question=QUESTION, failed_query_args={'query':'search index=windows_sysmon | stats count'}, failure_reason='EXACT_OUTPUT_SCHEMA_MISMATCH', model='test', intent='analyze', requirement_contract=state['analyst_requirement_contract'], field_strategy=state['field_strategy_output'], allow_template_fallback=False)
    assert seen['requirement_identifier_guide'] == writer['requirement_identifier_guide']
    assert seen['analyst_requirement_contract'] == writer['analyst_requirement_contract']
    assert seen['field_strategy']['source_field_inventory'] == writer['field_strategy']['source_field_inventory']


def test_partial_observed_inventory_is_positive_existence_only():
    # Exercise the native field strategy consumer with an incomplete upstream
    # verification receipt; observed names survive, full-inventory claims do not.
    with patch('spl_field_strategy._verify_domain_fields', return_value=({'awsRegion'}, 'mcp_truncated', False)):
        _, payload, _ = native_payload([], question=QUESTION)
    inventory = payload['field_strategy']['source_field_inventory']
    assert inventory['observed_fields'] == ['awsRegion']
    assert inventory['transport_complete'] is False
    assert inventory['population_inventory_complete'] is False
    assert payload['field_strategy']['semantic_bindings'] == {}
    with patch('spl_field_strategy._verify_domain_fields', return_value=(set(), 'timeout', False)):
        _, payload, _ = native_payload([], question=QUESTION)
    assert payload['field_strategy']['source_field_inventory']['observed_fields'] == []
    assert payload['field_strategy']['source_field_inventory']['transport_complete'] is False


def test_ambiguous_derived_case_aliases_are_not_guessed():
    contract = build_analyst_requirement_contract(QUESTION).to_dict()
    extra = deepcopy(contract['derivations'][0]); extra['output'] = 'kind'; extra['source'] = 'other.kind'
    contract['derivations'].append(extra)
    group = requirement_identifier_guide(contract)['grouping_requirements'][0]
    assert group['kind'] == 'ambiguous_derived_identifier'
    assert group['binding_status'] == 'unresolved'
    assert group['candidate_outputs'] == ['Kind', 'kind']


def test_live_discovery_completeness_label_does_not_promote_profile_hints():
    from spl_prompt_packets import compact_field_bind
    source = {'field_discovery': {'source': 'live_mcp', 'inventory_complete': True, 'field_count': 173}}
    before = deepcopy(source)
    context = compact_field_bind(source)
    assert 'not every field or every event' in context['field_discovery']['inventory_scope']
    assert source == before
    source['field_discovery']['source'] = 'profile'
    assert 'inventory_scope' not in compact_field_bind(source)['field_discovery']


def literal_measure_strategy(*, conceptual_group=False):
    import spl_field_strategy as fields
    question = 'Count distinct userIdentity.arn values in index=audit sourcetype=aws:cloudtrail grouped by eventName.'
    contract = build_analyst_requirement_contract(question).to_dict()
    if conceptual_group:
        contract['dimensions'].append('user')
    bound = {'intent': 'aws_cloudtrail_activity', 'index_expr': 'index=audit', 'sourcetype': 'aws:cloudtrail',
             'role_mappings': {'user': ['userIdentity.arn', 'userIdentity.principalId']},
             'coalesce_hints': {'user': "coalesce('userIdentity.arn','userIdentity.principalId')"}}
    fields.clear_field_verification_cache()
    with patch.object(fields, '_resolve_semantic_binding', return_value=fields.SemanticFieldBinding(semantic_role='user')):
        strategy = fields.resolve_field_strategy(question, {'intent': 'aws_cloudtrail_activity'},
            field_bind_output=bound, analyst_requirement_contract=contract, profile={},
            verifier=lambda *_: {'eventName', 'userIdentity.arn', 'userIdentity.principalId'})
    return question, contract, bound, strategy


def test_literal_measure_does_not_inherit_intent_default_coalesce_authority():
    question, contract, bound, strategy = literal_measure_strategy()
    assert strategy['suppressed_normalization_roles']['user']['literal_measure_inputs'] == ['userIdentity.arn']
    assert 'user' not in strategy['trusted_coalesce_hints']
    assert 'user' not in strategy['trusted_role_mappings']
    assert 'userIdentity.arn' in strategy['literal_source_evidence']['observed_fields']
    original = deepcopy(bound)
    bound['field_discovery'] = {'coalesce_hints': deepcopy(bound['coalesce_hints']), 'fields': ['userIdentity.arn']}
    for compact in (True, False):
        payload = build_writer_user_payload(question=question, planner_output={'intent':'aws_cloudtrail_activity'},
            field_bind_output=bound, field_strategy_output=strategy, analyst_requirement_contract=contract,
            compact=compact, allow_template_fallback=False)
        assert payload['requirement_identifier_guide']['literal_measure_inputs'] == ['userIdentity.arn']
        assert 'coalesce_hints' not in payload['field_binding_context']
        assert 'coalesce_hints' not in payload['field_binding_context']['field_discovery']
        assert payload['field_binding_context']['field_discovery']['fields'] == ['userIdentity.arn']
        assert not payload['field_strategy']['trusted_coalesce_hints']
        if not compact:
            assert 'coalesce_hints' not in payload['field_bind_output']
            assert 'coalesce_hints' not in payload
    assert bound['coalesce_hints'] == original['coalesce_hints']


def test_independently_required_concept_is_not_erased_by_literal_measure():
    _, _, _, strategy = literal_measure_strategy(conceptual_group=True)
    assert 'user' not in strategy['suppressed_normalization_roles']
    assert strategy['roles']['user']['binding_status'] == 'unresolved'
    assert 'userIdentity.arn' in strategy['literal_source_evidence']['observed_fields']


def test_hint_projection_does_not_remove_conceptual_only_or_optional_measure_context():
    from spl_requirement_identifiers import requirement_scoped_field_hints
    hints = {'coalesce_hints': {'user': 'coalesce(A,B)'}, 'role_mappings': {'user': ['A','B']}}
    for measure in ({'field':'user','function':'dc','field_is_literal':False},
                    {'field':'A','function':'dc','field_is_literal':True,'required':False}):
        assert requirement_scoped_field_hints(hints, {'measures':[measure]}) == hints


def test_repair_receives_same_literal_input_policy_without_spurious_role_binding():
    from spl_query_repair import attempt_query_repair_once
    question, contract, _, strategy = literal_measure_strategy()
    seen = {}
    def model(**kwargs):
        seen.update(kwargs['user_payload']); raise RuntimeError('controlled stop')
    with patch('spl_query_repair.call_ollama_json',side_effect=model), patch('spl_query_repair.build_role_rag_context',return_value=''):
        attempt_query_repair_once(question=question,failed_query_args={'query':'search index=audit | stats count'},
            failure_reason='REQUIRED_MEASURE_MISSING',model='test',intent='analyze',requirement_contract=contract,
            field_strategy=strategy,allow_template_fallback=False)
    assert seen['requirement_identifier_guide']['literal_measure_inputs'] == ['userIdentity.arn']
    assert 'user' not in seen['field_strategy']['trusted_coalesce_hints']
    assert 'never replace a literal measure input' in seen['field_strategy']['literal_input_policy']


def test_original_boolean_clauses_reach_native_writer_and_repair_without_flat_list_guessing():
    from spl_query_repair import attempt_query_repair_once
    question=('Using only index=windows_sysmon sourcetype=XmlWinEventLog, count EventCode 3 records '
              'whose DestinationPort is 80 or 443 and whose SourceIp is present and nonempty, '
              'grouped by DestinationPort. Return exactly these columns: DestinationPort count.')
    state,payload,_=native_payload(['EventCode','DestinationPort','SourceIp'],question=question)
    original=deepcopy(state['analyst_requirement_contract'])
    context=payload['requirement_identifier_guide']['population_boolean_context']
    assert context['question_binding_verified']
    assert context['flat_predicate_connective']=='not_inferred'
    clauses=context['source_proven_clauses']
    alternative=next(c for c in clauses if c['capture']=='native_explicit_alternative_span')
    assert alternative['expression']=={'any_of':[
        {'field':'DestinationPort','operator':'=','value':'80'},
        {'field':'DestinationPort','operator':'=','value':'443'}]}
    for c in clauses:
        a,b=c['source_span'];assert question[a:b]==c['source_text']
    assert next(c for c in clauses if c['capture']=='native_explicit_presence_span')['expression']=={'all_of':[
        {'field':'SourceIp','operator':'=','value':'*'}, {'field':'SourceIp','operator':'!=','value':''}]}
    assert payload['authoritative_requirements']['population_boolean_context_ref']=='requirement_identifier_guide.population_boolean_context'
    assert 'population_boolean_context' not in payload['authoritative_requirements']
    seen={}
    def model(**kwargs):seen.update(kwargs['user_payload']);raise RuntimeError('controlled stop')
    with patch('spl_query_repair.call_ollama_json',side_effect=model),patch('spl_query_repair.build_role_rag_context',return_value=''):
        attempt_query_repair_once(question=question,failed_query_args={'query':'search index=windows_sysmon | stats count'},
            failure_reason='INTENT_SCOPE_REQUIRED_MISSING_IN_BRANCH',model='test',intent='analyze',
            requirement_contract=original,field_strategy=state['field_strategy_output'],allow_template_fallback=False)
    assert seen['requirement_identifier_guide']['population_boolean_context']==context
    assert state['analyst_requirement_contract']==original
    stale=requirement_identifier_guide(original,question='A different original question')['population_boolean_context']
    assert not stale['question_binding_verified'] and stale['source_proven_clauses']==[]


def test_original_boolean_ast_preserves_and_or_branches_case_and_presence():
    from population_boolean_context import original_population_boolean_clauses as capture
    clauses,unknown=capture('Label=A AND Label=B')
    assert 'all_of' in clauses[0]['expression'] and unknown
    clauses,unknown=capture('Label=A OR Label=B')
    assert 'any_of' in clauses[0]['expression'] and not unknown
    clauses,unknown=capture('(Label=A OR Label=B) AND Other=X')
    assert clauses[0]['expression']=={'all_of':[{'any_of':[
        {'field':'Label','operator':'=','value':'A'},{'field':'Label','operator':'=','value':'B'}]},
        {'field':'Other','operator':'=','value':'X'}]}
    assert not unknown
    clauses,unknown=capture('(Label=A AND Other=X) OR (Label=B AND Other=Y)')
    assert 'any_of' in clauses[0]['expression'] and unknown
    clauses,unknown=capture('Label=A AND label=B')
    assert [x['field'] for x in clauses[0]['expression']['all_of']]==['Label','label']
    assert not unknown  # Distinct exact field names are not collapsed here.
    clauses,unknown=capture('F is present and nonempty')
    assert clauses[0]['expression']['all_of'][1]['operator']=='!='
    clauses,unknown=capture('F is 80 or 443 and G is not blocked')
    assert clauses[0]['source_text']=='F is 80 or 443'
    assert all(c['source_text']!='G is not blocked' for c in clauses)  # No guessed connective.


def test_original_same_field_conjunction_cannot_be_broadened_to_alternatives():
    from intent_scope import evaluate_candidate_intent
    prefix='Using only index=alpha, sourcetype="CaseType", count events with '
    suffix=('. Return exactly this column: count. Use the absolute time window '
            'from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.')
    args={'earliest_time':'2026-09-28T14:00:00Z','latest_time':'2026-09-29T14:00:00Z','row_limit':100}
    for expression in ['Label=A AND Label=B','Label is A and whose Label is B','Label is A and Other is X and Label is B']:
        contract=build_analyst_requirement_contract(prefix+expression+suffix)
        assert contract.population_authority.unresolved_population_terms
        candidate='search index=alpha sourcetype="CaseType" (Label=A OR Label=B) | stats count'
        report=evaluate_candidate_intent(contract,dict(args,query=candidate))
        assert not report['passed'] and any('UNPROVEN' in f for f in report['failures'])
    contract=build_analyst_requirement_contract(prefix+'Label=A OR Label=B'+suffix)
    for expression in ['(Label=A OR Label=B)','Label IN ("A","B")']:
        report=evaluate_candidate_intent(contract,dict(args,query='search index=alpha sourcetype="CaseType" '+expression+' | stats count'))
        assert report['passed'],report
    wrong=evaluate_candidate_intent(contract,dict(args,query='search index=alpha sourcetype="CaseType" Label=A Label=B | stats count'))
    assert not wrong['passed']


def test_boolean_source_capture_budget_is_explicitly_unproven():
    from population_boolean_context import original_population_boolean_clauses
    clauses,unknown=original_population_boolean_clauses(' AND '.join(f'Field{i}=1' for i in range(200)))
    assert clauses==[] and unknown==['original_boolean_context_budget']


def test_supported_cross_role_or_keeps_existing_contract_group_authority():
    from analyst_requirements import evaluate_candidate_requirements
    from scripts.tests.test_boolean_v1 import _concrete_group_plan
    from spl_plan_compiler import compile_analytical_plan
    contract,plan=_concrete_group_plan('user=alice OR src_ip=10.0.0.5')
    assert not contract.population_authority.unresolved_population_terms
    compiled=compile_analytical_plan(plan)
    assert evaluate_candidate_requirements(contract,{'query':compiled},analytical_plan=plan,allow_unverified_semantic_aliases=True)['passed']
    assert not evaluate_candidate_requirements(contract,{'query':compiled.replace(' OR ',' AND ')},analytical_plan=plan,allow_unverified_semantic_aliases=True)['passed']
    view=requirement_identifier_guide(contract,question='user=alice OR src_ip=10.0.0.5')['population_boolean_context']
    assert view['required_predicate_groups']
    assert 'any_of' in view['source_proven_clauses'][0]['expression']


def test_natural_full_clause_or_has_original_connective_not_flat_inference():
    from population_boolean_context import original_population_boolean_clauses
    clauses,unknown=original_population_boolean_clauses('Label is A or whose Label is B')
    assert not unknown
    assert clauses[0]['capture']=='native_explicit_clause_connectors'
    assert clauses[0]['source_text']=='Label is A or whose Label is B'
    assert clauses[0]['expression']=={'any_of':[{'field':'Label','operator':'=','value':'A'},{'field':'Label','operator':'=','value':'B'}]}
