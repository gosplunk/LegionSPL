"""Recorded metadata-planner continuation through actual bounded graph decisions."""
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

import pytest

import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract
from investigation_clarification import prepare_clarification_request
from request_time_contract import request_time_bounds
from scripts.tests.test_investigation_system_graph_integration import CorpusGraph


ORIGINAL = 'Show failed authentication activity in the last hour.'
RESPONSE = 'Use the available Linux audit authentication logs for the original one-hour window.'


@pytest.mark.parametrize('earliest,latest', [
    ('2026-10-23T12:00:00Z','2026-10-23T13:00:00Z'),
    ('2026-10-23T08:00:00-04:00','2026-10-23T13:00:00Z'),
    ('1792756800','1792760400'), ('-1h','now'),
])
def test_exact_source_and_outcome_reply_preserves_equivalent_original_window(earliest,latest):
    from semantic_coverage_concepts import clarified_concept, clarification_source_descriptors
    reply='Use sourcetype="custom:security" index=renamed and define failed authentication as decision=failure for the original one-hour window.'
    question=ORIGINAL+'\n\nAnalyst clarification: '+reply
    request=clarified_concept(question, {'original_question':ORIGINAL,'response':reply,
        'interpretation':'combined_analyst_reply','identity_verification':'request_and_investigation'})
    assert clarification_source_descriptors(request.source_context,earliest=earliest,latest=latest,
        qualifier='failed')==('renamed/custom:security',)
    assert clarification_source_descriptors(request.source_context,earliest='-2h',latest='now',
        qualifier='failed') is None
# The service boundary returned this metadata selection with no dataset hints
# in req_774fa020. Source guesses in narrative are deliberately not authority.
PLANNER = {
    'intent': 'discover_linux_authentication_failure_logs',
    'intent_summary': 'Identify failed authentication events in Linux audit logs within the last hour.',
    'selected_tool': 'splunk_get_metadata',
    'likely_indexes': [], 'likely_sourcetypes': [], 'likely_fields': [],
    'constraints': {'time': {'earliest': '-1h', 'latest': 'now'},
                    'semantic_roles': {'authentication_outcome': 'failure'}},
    'tool_args': {'metadata_type': 'sourcetypes'}, 'confidence': .8,
    'analytical_plan': {'version': '1.3', 'datasets': [], 'normalizations': [],
        'semantics': {'domains': ['authentication'], 'activities': ['authentication_attempt'],
                      'qualifiers': ['failure'], 'relationships': [], 'assumptions': [], 'confidence': .8},
        'analysis': {'dimensions': [], 'measures': [], 'pre_aggregation_predicates': [],
                    'post_aggregation_predicates': [], 'time_bin': None, 'ratios': [],
                    'intersections': [], 'ranking': [], 'output_fields': [], 'unresolved_requirements': []},
        'execution': {'earliest': '-1h', 'latest': 'now', 'row_limit': 200, 'materialization': 'bounded'}},
}


@pytest.fixture(autouse=True)
def isolated_semantic_receipts(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path/'semantic-cache.json'))


def pending_parent():
    return {'question': ORIGINAL, 'request_id': 'pending-request', 'investigation_id': 'pending-investigation',
        'graph_checkpoint': {'version': '1.0', 'persistent': True, 'request_anchor_epoch': 1792756800},
        'case_context': {'case_id': 'case-one', 'node_id': 'node-one'},
        'semantic_clarification': {'required': True}, 'execution_status': 'not_executed',
        'request_context': {'mode': 'live', 'pipeline': 'multi_model',
            'request_time_bounds': {'earliest_time': '-1h', 'latest_time': 'now'}}}


def prepared(response=RESPONSE):
    parent=pending_parent()
    request={'question': ORIGINAL, 'clarification_response': response,
        'clarification_request_id': 'pending-request', 'clarification_investigation_id': 'pending-investigation',
        'case_id': 'case-one', 'parent_node_id': 'node-one'}
    return prepare_clarification_request(request, load_node=lambda *args: deepcopy(parent))


def scenario():
    value=CorpusGraph()
    profile=deepcopy(value.inputs.profile)
    # Arbitrary source identity: descriptor matching must not infer an index
    # from the words Linux/audit or silently choose a similarly named source.
    profile['sourcetype_semantics']['native_auth'].update(
        description='Linux auditd event records', use_cases=['linux_audit_activity', 'authentication'],
        sources=['fixture:documented-audit-format'])
    profile['indexes'] += [{'index':'botsv3', 'sourcetypes':['linux_secure']},
                          {'index':'other', 'sourcetypes':['linux_audit_name_only']}]
    profile['sourcetype_to_indexes'].update(linux_secure=['botsv3'], linux_audit_name_only=['other'])
    profile['sourcetype_semantics']['linux_secure']={'description':'Linux authentication secure logs',
        'use_cases':['authentication'], 'sources':['fixture:secure-format']}
    profile['sourcetype_semantics']['linux_audit_name_only']={'description':'Windows security records',
        'use_cases':['authentication'], 'sources':['fixture:windows-format']}
    value.inputs=replace(value.inputs, profile=profile)
    model=value.model
    value.model=lambda **kwargs: deepcopy(PLANNER) if kwargs['call_role'].startswith('planner') else model(**kwargs)
    return value


def invoke(value, data):
    question=data['_clarification_effective_question']
    bounds=data['request_time_bounds']
    with value.patched_services(), request_time_bounds(bounds):
        return graph.build_graph().invoke({'question':question,
            'clarification_context':data['clarification_context'], 'request_time_bounds':bounds},
            {'recursion_limit':75})


def test_real_metadata_planner_continuation_uses_exact_scoped_discovery_then_validated_search():
    data=prepared(); value=scenario()
    state=invoke(value,data)
    assert state['analyst_requirement_contract']['coverage_request']['source_context']==RESPONSE
    assert state['field_bind_output']['source']=='request_verified_source_evidence'
    assert value.probes and 1<=len(value.searches)<=2, state.get('output')
    assert sum(args['row_limit']==100 for args in value.searches)==1
    assert len(value.probes)+len(value.searches)<=5
    assert all('index="identity"' in args['query'] and 'sourcetype="native_auth"' in args['query']
               and 'botsv3' not in args['query'] for args in value.probes+value.searches)
    assert all(args['earliest_time']=='-1h' and args['latest_time']=='now' for args in value.probes+value.searches)
    assert any(row['kind']=='result_shape' and row['value']=='records'
               for row in state['analyst_requirement_contract']['required_literals'])
    assert all('stats' not in args['query'].casefold() for args in value.searches)
    assert state['output']['rows_returned']==len(value.returned_ids)>0
    assert state['planner_output']['event_tool_recovery']['status']=='grounded_writer'
    assert state['output']['execution_status']=='complete'
    proof=state['output']['coverage_authority']
    assert proof['authorized'] and not proof['completeness_proven']


@pytest.mark.parametrize('response',[
    'Use the available Linux audit authentication logs excluding contractor accounts for the original one-hour window.',
    'Use the available Windows audit authentication logs for the original one-hour window.',
    'Use the available Linux audit successful logs for the original one-hour window.',
    'Use the available Linux audit logs for the original seven-day window.',
    'Use the available Linux audit logs for the original 24-hour window.',
])
def test_unsupported_or_contradictory_reply_never_falls_back_to_advisory_source_probe(response):
    value=scenario();state=invoke(value,prepared(response))
    assert not value.probes and not value.searches
    assert not any(call['call_role'] in {'writer','query_repair'} for call in value.calls)
    assert state['output']['semantic_clarification']['required']
    assert 'system or log source' in state['output']['summary']
    assert 'Linux auditd event records' in state['output']['summary']
    assert state['output']['execution_status']=='not_executed'


def test_text_marker_alone_cannot_impersonate_validated_continuation():
    data=prepared();question=data['_clarification_effective_question']
    assert not build_analyst_requirement_contract(question).coverage_request
    assert not build_analyst_requirement_contract(question, clarification_context={
        'original_question':ORIGINAL,'response':RESPONSE}).coverage_request
    # HTTP normalization strips client-supplied internal context on ordinary asks.
    clean=prepare_clarification_request({'question':question,'clarification_context':data['clarification_context']},
        load_node=lambda *args: pytest.fail('An ordinary request loaded a case'))
    assert 'clarification_context' not in clean


def test_repeated_clarification_keeps_every_earlier_source_restriction():
    data=prepared()
    previous=data['_clarification_effective_question']
    # Same shape emitted by prepare_clarification_request for a second pending
    # child: root question stays stable and the effective text retains replies.
    response='Inspect the available audit authentication logs for the original window.'
    data['_clarification_effective_question']=previous+'\n\nAnalyst clarification: '+response
    data['clarification_context']={**data['clarification_context'],'response':response}
    value=scenario();state=invoke(value,data)
    assert value.searches and state['output']['execution_status']=='complete'
    assert state['analyst_requirement_contract']['coverage_request']['source_context']==RESPONSE+'\n'+response
    assert all('index="identity"' in args['query'] for args in value.probes+value.searches)
    response='Use the available Windows authentication logs for the original window.'
    data['_clarification_effective_question']=previous+'\n\nAnalyst clarification: '+response
    data['clarification_context']['response']=response
    value=scenario();state=invoke(value,data)
    assert not value.probes and not value.searches
    assert state['output']['semantic_clarification']['required']


@pytest.mark.parametrize('response', ['Linux audit logs','Linux audit',
    'Inspect available Linux audit authentication records for the original 60-minute window.',
    'Use available failed Linux audit authentication logs for the original window.'])
def test_equivalent_source_descriptors_do_not_require_a_magic_reply_sentence(response):
    value=scenario();state=invoke(value,prepared(response))
    assert state['output']['execution_status']=='complete'
    assert value.searches and all('index="identity"' in args['query'] for args in value.probes+value.searches)


def test_different_source_vocabulary_uses_the_same_documented_card_contract():
    value=scenario()
    value.inputs.profile['sourcetype_semantics']['native_auth'].update(
        description='Cedar broker authentication records',use_cases=['broker_authentication'])
    state=invoke(value,prepared('Cedar broker logs'))
    assert state['output']['execution_status']=='complete' and value.searches


def test_current_source_card_change_invalidates_retained_discovery_before_final_authority():
    from coverage_runtime import resolve_coverage
    value=scenario();state=invoke(value,prepared())
    profile=deepcopy(value.inputs.profile)
    profile['sourcetype_semantics']['native_auth']['description']='Windows security events'
    profile['sourcetype_semantics']['native_auth']['use_cases']=['authentication']
    from analyst_requirements import parse_analyst_requirement_contract
    contract=parse_analyst_requirement_contract(state['analyst_requirement_contract'])
    with patch('coverage_runtime._runtime_inputs', return_value=replace(value.inputs,profile=profile)):
        proof=resolve_coverage(contract,field_strategy=state['field_strategy_output'],query_args=value.args)['proof']
    assert not proof['authorized'] and not proof['final_allowed']


def test_complete_marker_and_explicit_record_restatement_are_not_reinterpreted():
    original='Show all failed authentication activity across the entire fleet in the last hour.'
    context={'original_question':original,'response':RESPONSE,'interpretation':'combined_analyst_reply'}
    contract=build_analyst_requirement_contract(original+'\n\nAnalyst clarification: '+RESPONSE,
        clarification_context=context)
    assert dict(contract.coverage_request)['coverage_requirement']=='complete'
    restatement='Count records in index=fixture sourcetype=native where outcome=failed in the last hour.'
    context.update(interpretation='explicit_record_restatement',response=restatement)
    assert build_analyst_requirement_contract(restatement,clarification_context=context)==build_analyst_requirement_contract(restatement)


def test_web_dispatch_carries_only_prepared_context_and_original_time():
    from scripts.tests.test_web_ui_pivots import wus
    data=prepared()
    parsed={'effective_question':data['_clarification_effective_question'],
        'clarification_context':data['clarification_context'], 'request_time_bounds':data['request_time_bounds'],
        'case_id':data['case_id'], 'parent_node_id':data['parent_node_id'],
        'pipeline':'multi_model','write_artifact':False}
    with patch.object(wus,'_require_grounded_environment_if_configured'), \
         patch.object(wus,'load_case_node', return_value=pending_parent()) as load, \
         patch.object(wus,'run_multi_model_soc', return_value={}) as run:
        wus._run_parsed_ask_investigation(parsed)
    assert load.call_args.args == ('case-one', 'node-one')
    assert run.call_args.kwargs['clarification_context']==data['clarification_context']
    assert run.call_args.kwargs['request_time_bounds']=={'earliest_time':'-1h','latest_time':'now'}
    assert run.call_args.kwargs['execution_time_context']==data['clarification_context']['execution_time']


def without_source_cards(value, *, source='native_auth', index='identity'):
    """Independent inventory labels, no registered mapping or prose card."""
    profile=deepcopy(value.inputs.profile)
    inventory=deepcopy(profile['index_sourcetype_field_inventory']['identity']['native_auth'])
    inventory['indexes']=[index]
    profile.update(indexes=[{'index':index,'sourcetypes':[source]}],
        sourcetype_to_indexes={source:[index]}, sourcetype_semantics={},
        sourcetype_field_inventory={source:deepcopy(inventory)},
        index_sourcetype_field_inventory={index:{source:deepcopy(inventory)}})
    value.inputs=replace(value.inputs,profile=profile)
    value.index=index;value.sources=[source]
    value.args['query']=f'search index="{index}" sourcetype="{source}" type=USER_AUTH res=failed'
    for row in value.records:row.update(index=index,sourcetype=source)
    return value


@pytest.mark.parametrize('response', ['native_records', 'Use available native_records logs for the original window.',
                                       'identity/native_records'])
def test_exact_existing_inventory_identity_needs_no_card_but_still_verifies_native_meaning(response):
    value=without_source_cards(scenario(),source='native_records')
    state=invoke(value,prepared(response))
    assert value.probes and value.searches and state['output']['execution_status']=='complete'
    assert state['field_strategy_output']['source_bindings'][0]['binding']['evidence_level']=='live_verified'
    candidate=state['field_bind_output']['coverage_discovery']['candidates'][0]
    assert candidate['source_context_match']=={'bases':['explicit_inventory_identity'],'semantic_authority':False}
    assert candidate['dataset_provenance']['kind']=='unknown'
    assert all('sourcetype="native_records"' in args['query'] for args in value.probes+value.searches)


def test_exact_inventory_identity_does_not_establish_event_meaning():
    value=without_source_cards(scenario(),source='native_records')
    value.sample=[{'_raw':'unidentified producer format','type':'USER_AUTH','res':'success'}]
    state=invoke(value,prepared('native_records'))
    assert value.probes and not value.searches
    assert not any(call['call_role'] in {'writer','query_repair'} for call in value.calls)
    assert state['output']['semantic_clarification']['required'] is False
    assert state['validation_reason'].startswith('discovery_incomplete:')
    assert state['output']['execution_status']=='not_executed'


@pytest.mark.parametrize('response', ['native','records','native_record',
    'native_records excluding contractors','native_records res=success',
    'native_records for the original 24-hour window','Windows instead of native_records'])
def test_inventory_match_never_extracts_a_label_from_an_unsupported_full_reply(response):
    value=without_source_cards(scenario(),source='native_records')
    state=invoke(value,prepared(response))
    assert not value.probes and not value.searches
    assert state['output']['semantic_clarification']['required']
    assert 'native_records (inventory source; meaning unverified)' in state['output']['summary']


def test_unconsumed_boolean_reply_is_blocked_before_source_name_matching():
    value=without_source_cards(scenario(),source='native_records')
    state=invoke(value,prepared('native_records OR another_source'))
    assert not value.calls and not value.probes and not value.searches
    assert state['validation_reason']=='BOOLEAN_EXPRESSION_UNSUPPORTED'
    assert state['output']['execution_status']=='not_executed'
    assert state['output']['semantic_disposition']['disposition']=='hard_block'
    assert 'BOOLEAN_EXPRESSION_UNSUPPORTED' in state['output']['summary']


def test_exact_inventory_identity_does_not_override_internal_index_policy():
    value=without_source_cards(scenario(),source='native_records',index='_restricted')
    state=invoke(value,prepared('native_records'))
    assert not value.probes and not value.searches
    excluded=state['coverage_authority']['discovery']['excluded_candidates']
    assert any(row['reason']=='internal_index_requires_explicit_question_context' for row in excluded)


def test_exact_inventory_identity_does_not_override_trusted_synthetic_scope(tmp_path,monkeypatch):
    import hashlib,json
    from coverage_runtime import environment_identity
    value=without_source_cards(scenario(),source='native_records')
    env=environment_identity('https://fixture.invalid:8089/services/mcp')
    value.inputs=replace(value.inputs,environment_id=env)
    manifest=tmp_path/'manifest.json';manifest.write_text('{"fixture":"synthetic producer"}')
    config={'version':'1.0','environment_id':env,
        'manifests':[{'id':'fixture-v1','path':manifest.name,'sha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),
                      'source':'fixture:trusted-generator-manifest'}],
        'records':[{'index':'identity','sourcetype':'native_records','kind':'synthetic','manifest_id':'fixture-v1'}]}
    registry=tmp_path/'dataset_provenance.json';registry.write_text(json.dumps(config))
    monkeypatch.setenv('AGTSMITH_DATASET_PROVENANCE_PATH',str(registry))
    state=invoke(value,prepared('native_records'))
    assert not value.probes and not value.searches
    assert any(row['reason']=='synthetic_dataset_not_explicitly_selected'
        for row in state['coverage_authority']['discovery']['excluded_candidates'])


def test_same_exact_source_label_across_indexes_retains_all_pairs_and_independent_proofs():
    value=without_source_cards(scenario())
    profile=value.inputs.profile
    profile['indexes'].append({'index':'other_identity','sourcetypes':['native_auth']})
    profile['sourcetype_to_indexes']['native_auth'].append('other_identity')
    inventory=deepcopy(profile['index_sourcetype_field_inventory']['identity']['native_auth'])
    inventory['indexes']=['other_identity']
    profile['index_sourcetype_field_inventory']['other_identity']={'native_auth':inventory}
    for number,row in enumerate(value.records):
        if number%2:row['index']='other_identity'
    value.args['query']=('search (index="identity" sourcetype="native_auth" type=USER_AUTH res=failed) OR '
                         '(index="other_identity" sourcetype="native_auth" type=USER_AUTH res=failed)')
    state=invoke(value,prepared('native_auth'))
    assert value.searches and state['output']['execution_status']=='complete',state['output']
    assert {(row['index'],row['sourcetype']) for row in state['field_bind_output']['candidate_domains']}=={
        ('identity','native_auth'),('other_identity','native_auth')}
    assert len(state['field_strategy_output']['source_bindings'])==2
    proof=state['output']['coverage_authority']
    assert len(proof['datasets'])==2 and not proof['unsearched_datasets']
    assert not proof['completeness_proven']
    assert len(value.probes)+len(value.searches)<=5


def test_clarified_source_does_not_probe_incidental_audit_vocabulary_or_repeat_scope_notes():
    from public_result_projection import project_public_result
    value=scenario();value.records=[]
    profile=value.inputs.profile
    profile['indexes'][0]['sourcetypes'].append('maintenance:packages')
    profile['sourcetype_to_indexes']['maintenance:packages']=['identity']
    profile['sourcetype_semantics']['maintenance:packages']={
        'description':'Linux package-management lifecycle events',
        'use_cases':['patching_audit','change_timeline_validation'],
        'sources':['fixture:package-management-format']}
    state=invoke(value,prepared())
    assert state['review_profile']=='metadata'  # The captured lifecycle boundary.
    assert state['output']['summary_quality_reason']!='metadata_profile_deterministic_summary'
    assert value.searches and state['output']['execution_status']=='complete'
    assert state['output']['rows_returned']==state['output']['total_rows']==0
    assert not any('maintenance:packages' in args['query'] for args in value.probes+value.searches)
    assert state['field_strategy_output']['coverage_discovery']['stop_reason']!='discovery_budget_exhausted'
    assert len(state['field_bind_output']['candidate_domains'])==1
    assert state['query_budget_output']['used']<state['query_budget_output']['limit']
    native=state['output'];first=project_public_result(native);second=project_public_result(first)
    for result in (native,first,second):
        assert result['summary'].count('Scope: identity/native_auth.')==1
        assert ('No matching records were returned' in result['summary']
                or 'no result rows' in result['summary'])
        assert result['rows_returned']==result['total_rows']==0
    assert native['summary']==first['summary']
    # Public output intentionally omits the private original contract. Another
    # projection may use the weaker generic row wording, with the same facts.
    assert project_public_result(second)['summary']==second['summary']
    legacy=deepcopy(native)
    from public_result_projection import scoped_coverage_note
    note=scoped_coverage_note(legacy)
    legacy.update(summary_quality_reason='metadata_profile_deterministic_summary',
        summary='Invented cross-platform coverage.'+3*('\n\n'+note))
    projected=project_public_result(legacy)
    assert 'Invented cross-platform coverage' not in projected['summary']
    assert projected['summary'].count('Scope: identity/native_auth.')==1


def test_scope_footer_attachment_is_idempotent_for_already_repeated_legacy_notes():
    from public_result_projection import scoped_coverage_note,with_scoped_coverage_note
    result={'coverage_authority':{'status':'REQUEST_SCOPED','authorized':True,
        'datasets':[{'index':'fixture','sourcetype':'native'}]}}
    note=scoped_coverage_note(result)
    summary='Verified result.'+'\n\n'+note+'\n\n'+note+'\n\n'+note
    normalized=with_scoped_coverage_note(summary,result)
    assert normalized=='Verified result.\n\n'+note
    assert with_scoped_coverage_note(normalized,result)==normalized


def test_legitimate_inventory_via_event_query_keeps_its_deterministic_summary():
    from public_result_projection import project_public_result
    from scripts.tests.test_public_result_projection import executed
    result=executed()
    result.update(question='Which indexes have data in the last hour?',
        summary='Index alpha contains data in the recorded time window.',
        summary_quality_reason='metadata_profile_deterministic_summary')
    first=project_public_result(result)
    assert first['summary']==result['summary']
    assert project_public_result(first)['summary']==first['summary']
