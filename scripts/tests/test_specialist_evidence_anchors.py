"""Per-record capability boundary: issued field IDs are traceability, not truth."""
from copy import deepcopy

import pytest

from investigation_evidence import (build_evidence_packet, build_specialist_prompts,
    specialist_record_units, specialist_response_schema, specialist_unit_receipt,
    validate_specialist_unit, combine_specialist_units, validate_saved_specialist_analysis)
from scripts.tests.test_investigation_native_analysis_context import process_record, encoded_command
from scripts.tests.specialist_provider_fixture import unit_interpretation


def corpus():
    short = "Write-Output 'first complete current command'"
    long = "Write-Output 'second complete current command';" + '# independently bounded fixture\n' * 55
    rows = [process_record(encoded_command(short), parent='cmd.exe /c echo PARENT_ONLY_MARKER'),
            process_record(encoded_command(long))]
    packet = build_evidence_packet('Explain the security significance of these process records.', {
        'selected_tool': 'splunk_run_query', 'execution_status': 'complete', 'supported': True,
        'query_args': {'query': 'search index=fixture sourcetype=native',
                       'earliest_time': '1792756800', 'latest_time': '1792760400'},
        'results_complete': True, 'requested_answer_complete': True,
        'rows_returned': 2, 'total_rows': 2, 'spl_results_preview': rows})
    return packet, short, long


def accepted(packet, prepared):
    unit, _, prompt = prepared
    checked = validate_specialist_unit(unit_interpretation(prompt.payload,
        'This supplied record alone does not establish purpose or outcome.'), packet, unit)
    checked['supplied_unit_receipt'] = specialist_unit_receipt(unit, prompt.manifest['packet_hash'])
    assert checked['status'] == 'complete'
    return unit, checked


def public_result(packet, analysis):
    from public_result_projection import project_public_result
    rows = [r['fields'] for r in packet['records']]
    return project_public_result({'question': packet['question'], 'supported': True,
        'selected_tool': 'splunk_run_query', 'execution_status': 'complete',
        'results_complete': True, 'requested_answer_complete': True,
        'rows_returned': len(rows), 'total_rows': len(rows), 'spl_results_preview': rows,
        'query_args': {'query': packet['query']['spl'], **packet['query']['time']},
        'investigation': {'version': '2.0', 'evidence': packet, 'analysis': analysis, 'pivots': []}})


def test_two_diverse_complete_commands_are_isolated_under_unchanged_budget():
    packet, short, long = corpus()
    original = deepcopy(packet)
    prompts = build_specialist_prompts(packet, packet['question'])
    assert len(prompts) == 2
    seen = []
    for unit, _, prompt in prompts:
        assert prompt.manifest['within_budget']
        command = next(a for a in prompt.payload['anchors'] if a['field_path'] == 'derived.current_command')
        seen.append(command['text'])
        assert 'complete' not in command and command['source_field'] == 'native.EventData.CommandLine'
        assert all(anchor['complete'] for anchor in unit['anchors'])
        assert sum(a['field_path'] == 'derived.current_command' for a in prompt.payload['anchors']) == 1
        assert not any(a['field_path'] in {'record._raw','native.EventData.ParentCommandLine'} for a in prompt.payload['anchors'])
        ids = specialist_response_schema(unit)['properties']['significance_ids']['items']['enum']
        assert set(ids) == {a['id'] for a in unit['choice_catalog']['significance']}
    assert seen == [short, long] and len(long) > 1200
    assert packet == original


@pytest.mark.parametrize('mutation', ['other_record_id', 'unknown_id', 'supplied_fact_id', 'missing_ids', 'client_record_identity'])
def test_provider_cannot_select_other_record_or_invent_field_identity(mutation):
    packet, _, _ = corpus()
    first, second = build_specialist_prompts(packet, packet['question'])
    unit, _, prompt = first
    proposal = unit_interpretation(prompt.payload, 'A bounded interpretation of this record.')
    if mutation == 'other_record_id':proposal['significance_ids'] = [second[0]['choice_catalog']['significance'][0]['id']]
    elif mutation == 'unknown_id':proposal['significance_ids'] = ['choice:invented']
    elif mutation == 'supplied_fact_id':proposal['significance_ids'] = [unit['id']]
    elif mutation == 'missing_ids':proposal.pop('significance_ids')
    else:proposal['record_id'] = second[0]['record_id']
    checked = validate_specialist_unit(proposal, packet, unit)
    assert checked['status'] == 'invalid' and checked['interpretations'] == []


def test_server_attaches_identity_and_retains_all_actually_supplied_fields():
    packet, _, _ = corpus()
    prepared = build_specialist_prompts(packet, packet['question'])
    combined = combine_specialist_units([accepted(packet, p) for p in prepared], packet)
    projected = public_result(packet, combined)['investigation']['analysis']
    assert projected['status'] == 'complete'
    assert projected['interpretation_is_fact'] is False
    assert projected['content_origin']['wording'] == 'versioned_server_choice_catalog'
    assert projected['supplied_evidence_units'] == combined['supplied_evidence_units']
    for supplied, (_, _, prompt) in zip(projected['supplied_evidence_units'], prepared):
        assert supplied['fields'] == prompt.payload['anchors']
        assert supplied['context'] == prompt.payload['record_context']
    assert {r['evidence_refs'][0] for r in projected['interpretations']} == {u['id'] for u,_,_ in prepared}


@pytest.mark.parametrize('mutation', ['field_text', 'field_identity', 'record_identity', 'selected_anchor', 'missing_receipt'])
def test_public_revalidation_rejects_tampered_unit_receipts(mutation):
    packet, _, _ = corpus()
    combined = combine_specialist_units([accepted(packet, p) for p in build_specialist_prompts(packet, packet['question'])], packet)
    changed = deepcopy(combined)
    if mutation == 'field_text':changed['supplied_evidence_units'][0]['fields'][0]['text'] = 'different'
    elif mutation == 'field_identity':changed['supplied_evidence_units'][0]['fields'][0]['field_path'] = 'native.EventData.ParentCommandLine'
    elif mutation == 'record_identity':changed['supplied_evidence_units'][0]['record_id'] = packet['records'][1]['id']
    elif mutation == 'selected_anchor':changed['interpretations'][0]['evidence_anchors'] = deepcopy(changed['interpretations'][1]['evidence_anchors'])
    else:changed['supplied_evidence_units'] = []
    projected = public_result(packet, changed)
    assert projected['execution_status'] == 'complete' and projected['supported'] is True
    assert projected['investigation']['analysis']['status'] == 'invalid'
    assert projected['investigation']['analysis']['interpretations'] == []
    assert projected['investigation']['evidence']['records'] == packet['records']


def test_partial_valid_unit_keeps_interpretation_and_discloses_unreviewed_record():
    packet, _, _ = corpus()
    first, second = build_specialist_prompts(packet, packet['question'])
    combined = combine_specialist_units([accepted(packet, first), (second[0], {'status':'unavailable','reason':'record_review_TimeoutError'})], packet)
    analysis = public_result(packet, combined)['investigation']['analysis']
    assert analysis['status'] == 'partial' and len(analysis['interpretations']) == 1
    assert analysis['review_coverage']['accepted_record_reviews'] == 1
    assert analysis['review_coverage']['unreviewed_records'] == 1
    assert any('1 of 2 retained' in text for text in analysis['limitations'])
    assert len(analysis['supplied_evidence_units']) == 1


def test_legacy_unanchored_prose_is_not_upgraded_and_raw_case_is_unchanged():
    packet, _, _ = corpus()
    ref = next(f['id'] for f in packet['facts'] if f['kind']=='record')
    old = {'status':'complete','interpretations':[{'text':'Historical interpretation.',
        'rationale':'Historical context.', 'confidence':'low', 'evidence_refs':[ref]}],
        'hypotheses':[], 'gaps':[], 'limitations':[], 'attack_candidates':[], 'pivot_requests':[]}
    before = deepcopy(old)
    projected = public_result(packet, old)
    assert projected['execution_status'] == 'complete'
    assert projected['investigation']['analysis']['status'] == 'unverified'
    assert projected['investigation']['analysis']['interpretations'] == []
    assert old == before and old['interpretations']


def test_oversized_native_command_is_omitted_as_a_whole_not_misrepresented_as_complete():
    row = process_record('powershell.exe -Command ' + 'x' * 3000)
    packet = build_evidence_packet('Assess this process record.', {'selected_tool':'splunk_run_query',
        'execution_status':'complete','supported':True,'query_args':{'query':'search index=fixture'},
        'rows_returned':1,'total_rows':1,'results_complete':True,'spl_results_preview':[row]})
    assert specialist_record_units(packet) == []
    assert build_specialist_prompts(packet, packet['question']) == []
    assert packet['records'][0]['fields']['_raw'] == row['_raw']


@pytest.mark.parametrize('failure', ['timeout', 'malformed', 'legacy_global_assertions'])
def test_real_graph_optional_specialist_failure_preserves_search_and_incoming_confidence(failure, monkeypatch):
    import langgraph_multi_model_soc as graph
    from scripts.tests.test_generic_investigation_discovery import GenericNativeOracle
    from request_time_contract import request_time_bounds
    class FailingProvider(GenericNativeOracle):
        def model(self, **kwargs):
            if (kwargs.get('context_manifest') or {}).get('purpose') == 'security_evidence_analysis':
                self.calls.append(deepcopy(kwargs))
                if failure == 'timeout':raise TimeoutError('Independent optional provider failure')
                if failure == 'legacy_global_assertions':
                    proposal=unit_interpretation(kwargs['user_payload'], 'The returned process record is available.')
                    proposal['limitations']=["The command's execution status is marked as 'complete'.",
                        'The user does not have a known history of activity on this host.']
                    return proposal
                return {'malformed':True}
            return super().model(**kwargs)
    incoming = []
    real_review = graph._typed_evidence_review_node
    def observed_review(state, **kwargs):
        incoming.append(state.get('confidence_cap'))
        return real_review(state, **kwargs)
    monkeypatch.setattr(graph, '_typed_evidence_review_node', observed_review)
    scenario = FailingProvider()
    with scenario.patched_services(), request_time_bounds(scenario.bounds):
        state = graph.build_graph().invoke({'question':scenario.question,
            'request_time_bounds':scenario.bounds,'confidence_cap':0.73}, {'recursion_limit':75})
    output = state['output']
    assert scenario.returned_ids == ['process-powershell-observed']
    assert output['supported'] is True and output['execution_status'] == 'complete'
    assert output['rows_returned'] == 1 and output['investigation']['evidence']['records']
    assert len(incoming) == 1 and incoming[0] > 0.5
    assert state['confidence_cap'] == incoming[0]
    assert output['investigation']['analysis']['status'] == ('unavailable' if failure=='timeout' else 'invalid')
    assert output['investigation']['analysis']['interpretations'] == []


def test_public_coverage_is_rederived_from_unique_validated_units():
    packet, _, _ = corpus()
    combined = combine_specialist_units([accepted(packet, p) for p in build_specialist_prompts(packet, packet['question'])], packet)
    combined['review_coverage'] = {'selected_records':15,'accepted_record_reviews':15,'retained_records':15,'unreviewed_records':0}
    combined['limitations'] = ['The specialist reviewed 15 selected record(s) from 15 retained result record(s).']
    analysis = public_result(packet, combined)['investigation']['analysis']
    assert analysis['status'] == 'complete'
    assert analysis['review_coverage']['accepted_record_reviews'] == 2
    assert analysis['review_coverage']['retained_records'] == 2
    assert 'Accepted specialist selections cover 2 of 2 retained result record(s).' in analysis['limitations']
    assert not any('15 selected' in text for text in analysis['limitations'])


@pytest.mark.parametrize('mutation', ['duplicate_accepted', 'duplicate_supplied', 'duplicate_review',
    'wrong_review_fact', 'false_unit_status', 'false_overall_status', 'unhashable_record_identity'])
def test_public_review_metadata_cannot_claim_inconsistent_or_duplicate_coverage(mutation):
    packet, _, _ = corpus()
    combined = combine_specialist_units([accepted(packet, p) for p in build_specialist_prompts(packet, packet['question'])], packet)
    if mutation == 'duplicate_accepted':combined['evidence_grounding']['record_ids'][1] = combined['evidence_grounding']['record_ids'][0]
    elif mutation == 'duplicate_supplied':combined['supplied_evidence_units'][1] = deepcopy(combined['supplied_evidence_units'][0])
    elif mutation == 'duplicate_review':combined['review_units'][1] = deepcopy(combined['review_units'][0])
    elif mutation == 'wrong_review_fact':combined['review_units'][0]['fact_id'] = combined['review_units'][1]['fact_id']
    elif mutation == 'false_unit_status':combined['review_units'][1]['status'] = 'unavailable'
    elif mutation == 'false_overall_status':combined['status'] = 'partial'
    else:combined['supplied_evidence_units'][0]['record_id'] = []
    projected = public_result(packet, combined)
    assert projected['execution_status'] == 'complete'
    assert projected['investigation']['analysis']['status'] == 'invalid'
    assert projected['investigation']['analysis']['interpretations'] == []


def test_decoded_preview_is_not_eligible_as_complete_current_command():
    row = process_record(encoded_command("Write-Output 'large current command';" + '#' * 4200))
    packet = build_evidence_packet('Assess this process record.', {'selected_tool':'splunk_run_query',
        'execution_status':'complete','supported':True,'query_args':{'query':'search index=fixture'},
        'rows_returned':1,'total_rows':1,'results_complete':True,'spl_results_preview':[row]})
    assert specialist_record_units(packet) == []
    assert build_specialist_prompts(packet, packet['question']) == []


@pytest.mark.parametrize('mutation', ['too_long_claim', 'too_many_gaps', 'wrong_container'])
def test_direct_unit_validator_enforces_the_actual_provider_schema(mutation):
    packet, _, _ = corpus()
    unit, _, prompt = build_specialist_prompts(packet, packet['question'])[0]
    proposal = unit_interpretation(prompt.payload, 'A bounded interpretation.')
    if mutation == 'too_long_claim':proposal['interpretations'] = [{'text': 'x' * 1001}]
    elif mutation == 'too_many_gaps':proposal['gaps'] = ['Unknown'] * 4
    else:proposal['limitations'] = {}
    assert validate_specialist_unit(proposal, packet, unit)['status'] == 'invalid'


def test_real_review_node_resumes_two_distinct_durable_units_without_duplicate_provider_dispatch(tmp_path, monkeypatch):
    from langgraph.graph import StateGraph, START, END
    import langgraph_multi_model_soc as graph
    from scripts import investigation_checkpoint as cp
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    monkeypatch.setattr(cp, '_compatibility_digest', lambda: 'two-unit-review-contract')
    packet, _, _ = corpus()
    initial = {'question':packet['question'], 'validation_ok':True, 'investigation_evidence':packet,
        'confidence_cap':0.73, 'stage_logs':[]}
    calls = []
    @cp.checkpoint_generation
    def provider(**kwargs):
        calls.append(deepcopy(kwargs))
        return unit_interpretation(kwargs['user_payload'], 'This record does not establish purpose or effects.')
    monkeypatch.setattr(graph, 'call_ollama_json', provider)
    def application(saver, crash=False):
        def review(state):
            result = graph.security_evidence_review_node(state)
            if crash:raise RuntimeError('crash_after_both_durable_unit_responses')
            return result
        app = StateGraph(dict)
        app.add_node('security_evidence_review', review)
        app.add_edge(START, 'security_evidence_review'); app.add_edge('security_evidence_review', END)
        return app.compile(checkpointer=saver)
    with cp.request_scope('analyst', 'two-unit-replay', {'question':packet['question']}), cp.graph_run() as run:
        app = application(run.saver, crash=True)
        with pytest.raises(RuntimeError, match='crash_after_both'):
            app.invoke(initial, run.config, durability='sync')
        assert app.get_state(run.config).next == ('security_evidence_review',)
    with cp.request_scope('analyst', 'two-unit-replay', {'question':packet['question']}), cp.graph_run() as run:
        state = application(run.saver).invoke(None, run.config, durability='sync')
        assert state['investigation_analysis']['status'] == 'complete'
        assert state['investigation_analysis']['review_coverage']['accepted_record_reviews'] == 2
        assert state['confidence_cap'] == 0.73
        assert len(run.replayed) == 2 and all(row['kind']=='model' for row in run.replayed)
    assert len(calls) == 2
    assert len({c['context_manifest']['evidence_unit_id'] for c in calls}) == 2
    assert len({c['context_manifest']['evidence_record_id'] for c in calls}) == 2
    assert all(c['call_role']=='security_reviewer' and c['strict_response'] for c in calls)


def hypothetical_review(packet, prepared):
    unit, _, prompt = prepared
    proposal = unit_interpretation(prompt.payload, 'The supplied command warrants contextual review.')
    proposal['hypothesis_ids'] = [prompt.payload['choices']['hypotheses'][0]['id']]
    proposal['alternative_ids'] = [row['id'] for row in prompt.payload['choices']['alternatives'][:2]]
    proposal['evidence_topics'] = ['preceding_activity','execution_outcome','comparison_baseline']
    return proposal


def test_model_input_is_record_data_only_and_invariant_to_transport_metadata():
    packet, _, _ = corpus()
    original = deepcopy(packet)
    changed = deepcopy(packet)
    changed['query'].update(execution_status='TRANSPORT_SENTINEL',executed=False,
        completeness={'results_complete':'COMPLETENESS_SENTINEL'},scope={'source':'SCOPE_SENTINEL'},
        time={'earliest_time':'TIME_SENTINEL'},effective_time={'latest_time':'EFFECTIVE_SENTINEL'})
    first = build_specialist_prompts(packet, packet['question'])
    second = build_specialist_prompts(changed, packet['question'])
    assert [p.payload for _,_,p in first] == [p.payload for _,_,p in second]
    for unit, _, prompt in first:
        assert set(prompt.payload)=={'evidence_contract','question','record_context','anchors','choices','evidence_topics'}
        assert prompt.payload['evidence_contract']=='record_review_choices_v4'
        assert all(set(anchor)<={'id','field_path','text','source_field'} for anchor in prompt.payload['anchors'])
        receipt=specialist_unit_receipt(unit,prompt.manifest['packet_hash'])
        assert receipt['contract']==prompt.payload['evidence_contract']
        assert receipt['fields']==prompt.payload['anchors']
        assert receipt['context']==prompt.payload['record_context']
    assert packet==original


def test_event_status_remains_record_data_even_when_transport_status_is_excluded():
    packet=build_evidence_packet('Assess this record.',{'selected_tool':'splunk_run_query',
        'execution_status':'complete','supported':True,'query_args':{'query':'search index=fixture'},
        'rows_returned':1,'total_rows':1,'results_complete':True,
        'spl_results_preview':[{'status':'failed','action':'authentication','_time':'1792699201'}]})
    _,_,prompt=build_specialist_prompts(packet,packet['question'])[0]
    assert next(a['text'] for a in prompt.payload['anchors'] if a['field_path']=='record.status')=='failed'
    assert 'query' not in prompt.payload


def test_actual_bad_child_response_cannot_assign_global_limits_or_missing_evidence_facts():
    packet,_,_=corpus(); prepared=build_specialist_prompts(packet,packet['question'])[0]
    unit,_,prompt=prepared
    # Same output shape and offending statements observed in deployed child
    # req_728d92d7. Issued IDs are valid so this tests authority, not bad IDs.
    old=unit_interpretation(prompt.payload,'PowerShell process creation was recorded.')
    old['hypotheses']=[{'text':'The command may be attempting to change logging settings.',
        'anchor_ids':[prompt.payload['anchors'][-1]['id']],
        'missing_evidence':['No prior behavior or context for the user on this host.'],
        'alternatives':['An authorized task.','An unauthorized task.']}]
    old['gaps']=[]
    old['limitations']=["The command's execution status is marked as 'complete', but there is no evidence of its success or failure.",
        'The user does not have a known history of activity on this host.']
    before=deepcopy(old)
    result=validate_specialist_unit(old,packet,unit)
    assert result['status']=='invalid' and result['reason']=='specialist_choice_schema_invalid'
    assert result['interpretations']==[] and result['hypotheses']==[] and old==before


@pytest.mark.parametrize('channel',['gaps','limitations','missing_evidence'])
def test_unowned_global_assertion_channels_are_rejected_without_word_filters(channel):
    packet,_,_=corpus(); prepared=build_specialist_prompts(packet,packet['question'])[0]
    proposal=hypothetical_review(packet,prepared)
    proposal[channel]=['Arbitrary unseen assertion with no forbidden keywords.']
    assert validate_specialist_unit(proposal,packet,prepared[0])['status']=='invalid'


def test_valid_topic_selection_becomes_server_owned_record_bound_questions():
    from investigation_evidence import SPECIALIST_EVIDENCE_TOPICS
    packet,_,_=corpus(); prepared=build_specialist_prompts(packet,packet['question'])[0]
    unit,_,prompt=prepared; proposal=hypothetical_review(packet,prepared)
    result=validate_specialist_unit(proposal,packet,unit)
    result['supplied_unit_receipt']=specialist_unit_receipt(unit,prompt.manifest['packet_hash'])
    assert result['status']=='complete'
    hypothesis=result['hypotheses'][0]
    topics=proposal['evidence_topics']
    assert hypothesis['text']==unit['choice_catalog']['hypotheses'][0]['text']
    assert hypothesis['alternatives']==[row['text'] for row in unit['choice_catalog']['alternatives'][:2]]
    assert hypothesis['missing_evidence']==[SPECIALIST_EVIDENCE_TOPICS[t] for t in topics]
    assert all(q['record_id']==unit['record_id'] and q['fact_id']==unit['id'] and q['question'].endswith('?') for q in hypothesis['evidence_questions'])
    combined=combine_specialist_units([(unit,result)],packet)
    projected=public_result(packet,combined)['investigation']['analysis']
    assert projected['status']=='complete' and projected['hypotheses'][0]['evidence_questions']==hypothesis['evidence_questions']
    assert projected['gaps']==[]
    assert any('remain unverified' in text for text in projected['limitations'])


@pytest.mark.parametrize('topics',[['unknown_future_topic'],['authorization_context','authorization_context'],[],['No known history exists']])
def test_topic_selection_is_bounded_not_an_arbitrary_assertion(topics):
    packet,_,_=corpus(); prepared=build_specialist_prompts(packet,packet['question'])[0]
    proposal=hypothetical_review(packet,prepared);proposal['evidence_topics']=topics
    assert validate_specialist_unit(proposal,packet,prepared[0])['status']=='invalid'


@pytest.mark.parametrize('mutation',['question_text','question_record','unknown_topic','unowned_missing_evidence'])
def test_saved_followup_questions_are_rederived_from_topic_and_exact_record(mutation):
    packet,_,_=corpus(); prepared=build_specialist_prompts(packet,packet['question'])[0]
    unit,_,prompt=prepared; result=validate_specialist_unit(hypothetical_review(packet,prepared),packet,unit)
    result['supplied_unit_receipt']=specialist_unit_receipt(unit,prompt.manifest['packet_hash'])
    combined=combine_specialist_units([(unit,result)],packet); row=combined['hypotheses'][0]
    if mutation=='question_text':row['evidence_questions'][0]['question']='No legitimate baseline exists.'
    elif mutation=='question_record':row['evidence_questions'][0]['record_id']=packet['records'][1]['id']
    elif mutation=='unknown_topic':row['evidence_questions'][0]['topic']='unknown'
    else:row['missing_evidence']=['No previous activity exists.']
    projected=public_result(packet,combined)
    assert projected['execution_status']=='complete' and projected['supported'] is True
    assert projected['investigation']['analysis']['status']=='invalid'


def test_saved_global_claims_cannot_replace_server_owned_scope_and_availability():
    packet,_,_=corpus()
    combined=combine_specialist_units([accepted(packet,p) for p in build_specialist_prompts(packet,packet['question'])],packet)
    expected=deepcopy(combined['limitations'])
    combined['gaps']=['No known legitimate scripts exist.']
    combined['limitations']=['An arbitrary user history claim.']
    before=deepcopy(combined)
    projected=public_result(packet,combined)['investigation']['analysis']
    assert projected['status']=='complete' and projected['gaps']==[] and projected['limitations']==expected
    assert combined==before


@pytest.mark.parametrize('contract',['record_field_anchor_ids_v2','record_field_anchor_ids_v3'])
def test_historical_receipt_is_not_silently_upgraded_or_reexecuted(monkeypatch,contract):
    import langgraph_multi_model_soc as graph
    packet,_,_=corpus()
    historical=combine_specialist_units([accepted(packet,p) for p in build_specialist_prompts(packet,packet['question'])],packet)
    historical['evidence_grounding']['contract']=contract
    historical['limitations']=["The command's execution status is marked as 'complete'."]
    before=deepcopy(historical)
    def forbidden(**kwargs):raise AssertionError('Projection must not reexecute models or searches')
    monkeypatch.setattr(graph,'_call_ollama_json',forbidden)
    monkeypatch.setattr(graph,'run_splunk_query_args',forbidden)
    projected=public_result(packet,historical)
    assert projected['execution_status']=='complete' and projected['supported'] is True
    assert projected['investigation']['evidence']['records']==packet['records']
    assert projected['investigation']['analysis']['status']=='unverified'
    assert projected['investigation']['analysis']['interpretations']==[]
    assert historical==before and historical['interpretations']


def marker_packet(command, *, parent='', **extracted):
    return build_evidence_packet('Explain these process records.', {'selected_tool':'splunk_run_query',
        'execution_status':'complete','supported':True,'query_args':{'query':'search index=renamed sourcetype=unfamiliar'},
        'rows_returned':1,'total_rows':1,'results_complete':True,
        'spl_results_preview':[process_record(encoded_command(command),parent=parent,**extracted)]})


@pytest.mark.parametrize('mutation',['wrong_section','free_significance','free_hypothesis','free_alternative',
    'unknown_candidate','extra_prose','duplicate_choice','too_many_topics'])
def test_choice_contract_does_not_admit_model_authored_claims_in_any_channel(mutation):
    packet=marker_packet("'DownloadString amsiInitFailed'")
    unit,_,prompt=build_specialist_prompts(packet,packet['question'])[0]
    proposal=unit_interpretation(prompt.payload)
    if mutation=='wrong_section':proposal['significance_ids']=[unit['choice_catalog']['observations'][0]['id']]
    elif mutation=='free_significance':proposal['significance_ids']=['The binary is legitimate.']
    elif mutation=='free_hypothesis':proposal['hypothesis_ids']=['The process successfully changed logging.']
    elif mutation=='free_alternative':proposal['alternative_ids']=['The timestamp proves administration.']
    elif mutation=='unknown_candidate':proposal['attack_candidate_ids']=['T9999']
    elif mutation=='extra_prose':proposal['rationale']='This command completed successfully.'
    elif mutation=='duplicate_choice':proposal['significance_ids']*=2
    else:proposal['evidence_topics']=['authorization_context','preceding_activity','subsequent_activity','execution_outcome']
    assert validate_specialist_unit(proposal,packet,unit)['status']=='invalid'


@pytest.mark.parametrize('command',["Write-Output 'DownloadString amsiInitFailed'", "# DownloadString amsiInitFailed", "if ($false) { DownloadString('file:///fixture'); $amsiInitFailed=$true }"])
def test_quoted_commented_conditional_references_are_only_text_observations(command):
    packet=marker_packet(command)
    unit,_,prompt=build_specialist_prompts(packet,packet['question'])[0]
    catalog=unit['choice_catalog']
    from attack_catalog import load_attack_catalog
    expected={'T1105','T1562.001'} & set(load_attack_catalog()['techniques'])
    assert {c['technique_id'] for c in catalog['attack_candidates']}==expected
    assert all(c['support_level']=='candidate' for c in catalog['attack_candidates'])
    literal=[o for o in catalog['observations'] if o['source_kind']=='literal_command_text_markers']
    assert len(literal)==2 and all('text' in o['text'] for o in literal)
    assert all('effect' in h['text'] or 'transfer' in h['text'] for h in catalog['hypotheses'])
    proposal=unit_interpretation(prompt.payload)
    proposal.update(hypothesis_ids=[catalog['hypotheses'][0]['id']],
        alternative_ids=[a['id'] for a in catalog['alternatives']],
        attack_candidate_ids=[catalog['attack_candidates'][0]['id']],evidence_topics=['execution_outcome'])
    checked=validate_specialist_unit(proposal,packet,unit)
    assert checked['status']=='complete'
    assert any('quoted, commented, conditional' in text for text in checked['hypotheses'][0]['alternatives'])
    from investigation_behaviors import build_attack_context
    attack=build_attack_context(packet,checked)
    assert [r['technique_id'] for r in attack['supported']]==['T1059.001']
    assert all(r['support_level']=='candidate' for r in attack['candidates'])


def test_parent_only_markers_do_not_create_current_process_choices():
    packet=marker_packet('Get-Date',parent='powershell.exe DownloadString amsiInitFailed')
    unit=specialist_record_units(packet)[0]
    assert not unit['choice_catalog']['attack_candidates']
    assert not any(o['source_kind']=='literal_command_text_markers' for o in unit['choice_catalog']['observations'])
    assert 'ParentCommandLine' not in str([a['field_path'] for a in unit['anchors']])


@pytest.mark.parametrize('failure',['unknown_schema','wrong_event','contradictory_extraction','unavailable_source'])
def test_unverified_source_remains_limited_generic_context(failure,monkeypatch):
    if failure=='unknown_schema':
        packet=build_evidence_packet('Review records.',{'selected_tool':'splunk_run_query','execution_status':'complete',
            'query_args':{'query':'search index=unknown'},'spl_results_preview':[{'opaque':'DownloadString amsiInitFailed','value':10}]})
    else:
        packet=marker_packet('DownloadString amsiInitFailed',**({'Image':'unrelated.exe'} if failure=='contradictory_extraction' else {}))
        if failure=='wrong_event':
            row=packet['records'][0]['fields']
            row['_raw']=row['_raw'].replace('<EventID>1</EventID>','<EventID>3</EventID>')
        if failure=='unavailable_source':
            monkeypatch.setattr('investigation_behaviors._source_definition',lambda: (_ for _ in ()).throw(ValueError('source_definition_unavailable')))
    unit=specialist_record_units(packet)[0]
    catalog=unit['choice_catalog']
    assert catalog['applicability']=='literal_fields_only'
    assert catalog['attack_candidates']==[]
    assert not any(o['source_kind'] in {'documented_native_event','literal_command_text_markers'} for o in catalog['observations'])
    assert catalog['significance'] and catalog['hypotheses']


def test_missing_attack_catalog_preserves_native_text_review_without_empty_enum(monkeypatch):
    monkeypatch.setattr('investigation_behaviors.load_attack_catalog',lambda:{'status':'unavailable','reason':'fixture_missing'})
    packet=marker_packet('DownloadString amsiInitFailed')
    unit,_,prompt=build_specialist_prompts(packet,packet['question'])[0]
    schema=specialist_response_schema(unit)
    assert unit['choice_catalog']['attack_candidates']==[]
    assert schema['properties']['attack_candidate_ids']=={'type':'array','maxItems':0,'uniqueItems':True,'items':{'type':'string'}}
    assert '"enum": []' not in __import__('json').dumps(schema)
    assert validate_specialist_unit(unit_interpretation(prompt.payload),packet,unit)['status']=='complete'


def test_explicit_aggregate_unit_has_no_event_hypotheses_or_empty_enums():
    packet=build_evidence_packet('Review count.',{'selected_tool':'splunk_run_query','execution_status':'complete',
        'query_args':{'query':'search index=fixture | stats count as events'},'spl_results_preview':[{'events':'3'}]})
    # This pure catalog test supplies a server typed aggregate annotation; full
    # graph/result-meaning derivation is independently covered by scalar tests.
    packet['query']['result_meaning']={'kind':'scalar_event_count','value':'3','zero':False}
    unit,_,prompt=build_specialist_prompts(packet,packet['question'])[0]
    assert unit['choice_catalog']['applicability']=='typed_query_aggregate'
    schema=specialist_response_schema(unit)
    assert all(schema['properties'][key]['maxItems']==0 for key in ('hypothesis_ids','alternative_ids','attack_candidate_ids'))
    assert '"enum": []' not in __import__('json').dumps(schema)
    assert 'not an individual event or a list of events' in unit['choice_catalog']['observations'][0]['text']


@pytest.mark.parametrize('mutation',['catalog_wording','catalog_hash','choice_response','prompt_hash','rendered_observation','rendered_origin'])
def test_saved_choice_receipt_and_rendered_authority_are_revalidated(mutation):
    packet,_,_=corpus()
    combined=combine_specialist_units([accepted(packet,p) for p in build_specialist_prompts(packet,packet['question'])],packet)
    if mutation=='catalog_wording':combined['supplied_evidence_units'][0]['choices']['significance'][0]['text']='Authenticated legitimate binary.'
    elif mutation=='catalog_hash':combined['supplied_evidence_units'][0]['choice_catalog_sha256']='f'*64
    elif mutation=='choice_response':combined['unit_selections'][0]['response']['significance_ids']=['choice:forged']
    elif mutation=='prompt_hash':combined['supplied_evidence_units'][0]['prompt_packet_hash']='0'*16
    elif mutation=='rendered_observation':combined['observations'][0]['text']='The activity completed successfully.'
    else:combined['observations'][0]['origin']='model'
    analysis=public_result(packet,combined)['investigation']['analysis']
    assert analysis['status']=='invalid' and analysis['observations']==[]


def test_reviewer_can_abstain_with_independent_observations():
    packet,_,_=corpus();unit,_,prompt=build_specialist_prompts(packet,packet['question'])[0]
    checked=validate_specialist_unit({key:[] for key in specialist_response_schema(unit)['properties']},packet,unit)
    checked['supplied_unit_receipt']=specialist_unit_receipt(unit,prompt.manifest['packet_hash'])
    analysis=combine_specialist_units([(unit,checked)],packet)
    assert analysis['status']=='complete' and analysis['observations']
    assert analysis['review_units'][0]['reason']=='reviewer_abstained'
    public=public_result(packet,analysis)['investigation']['analysis']
    assert public['status']=='complete' and public['observations']==analysis['observations']
    assert public['content_origin']['observations']=='server_derived_from_retained_evidence'


def test_accepted_partial_unit_keeps_candidate_separate_from_observed_behavior():
    from investigation_behaviors import build_attack_context
    packet=marker_packet('DownloadString amsiInitFailed')
    unit,_,prompt=build_specialist_prompts(packet,packet['question'])[0]
    catalog=unit['choice_catalog'];proposal=unit_interpretation(prompt.payload)
    proposal.update(attack_candidate_ids=[catalog['attack_candidates'][0]['id']],
        alternative_ids=[row['id'] for row in catalog['alternatives'][:2]],evidence_topics=['execution_outcome'])
    analysis=validate_specialist_unit(proposal,packet,unit);analysis['status']='partial'
    context=build_attack_context(packet,analysis)
    assert [row['technique_id'] for row in context['supported']]==['T1059.001']
    assert not context['candidates']
    assert any(row['reason']=='cited_records_do_not_establish_technique' for row in context['rejected'])
