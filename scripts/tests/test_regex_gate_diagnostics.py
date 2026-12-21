"""Actual Regex safety gates and public/controller diagnostics; offline fixtures."""
import hashlib
import json
from pathlib import Path
from copy import deepcopy
from unittest.mock import patch
import pytest
import langgraph_multi_model_soc as graph
from public_result_projection import project_public_result
from scripts.tests.test_investigation_system_graph_integration import CorpusGraph
from scripts.tests.test_regex_sme_graph import initial_state, resolution
from scripts.tests.test_web_ui_pivots import wus
from scripts.tests.test_writer_response_recovery import boundary, complete


def test_malformed_writer_rex_blocks_before_specialist_and_retains_actual_successful_writer_candidate(tmp_path,monkeypatch):
    scenario=CorpusGraph()
    scenario.args['query']='search index="identity" sourcetype="native_auth" | rex field=_raw m="failed" | head - 20'
    with patch('regex_role.resolve_regex_role') as resolve, patch('regex_role.call_regex_json') as regex:
        state=scenario.run()
    resolve.assert_not_called();regex.assert_not_called()
    assert not scenario.searches
    assert [call['call_role'] for call in scenario.calls]==['planner','writer']
    assert state['writer_output']['tool_args']['query']==scenario.args['query']
    assert state['validation_reason']=='REGEX_REX_FORM_UNSUPPORTED'
    output=state['output']
    assert output['execution_status']=='not_executed'
    assert output['failed_stage']=='detect_regex_slots'
    assert output['failure_code']=='REGEX_REX_FORM_UNSUPPORTED'
    assert output['regex_validation']['origin']=='writer_candidate_contract'
    assert 'configured' not in output['guardrail_reason'].lower()
    assert 'configuration' not in output['summary'].lower()
    assert output['summary'] == output['guardrail_reason']
    assert 'final answer search was not executed' in output['summary']
    disposition=output['semantic_disposition']
    assert disposition['final_query_allowed'] is False
    assert disposition['candidate_execution_allowed'] is False
    assert disposition['disposition']=='hard_block'
    assert isinstance(output['regex_telemetry']['prior_semantic_disposition'],dict)
    view=project_public_result(output)
    assert view['outcome']['code']=='validation_failed'
    assert wus._investigation_result_outcome(view)=={'code':'validation_failed','label':'Query validation blocked','success':False}
    assert view['failed_stage']=='detect_regex_slots'
    assert view['regex_model_resolution']=={}
    assert view['regex_validation']['origin']=='writer_candidate_contract'
    assert 'prior_semantic_disposition' not in view['regex_telemetry']
    assert view['rows_returned'] is None and view['total_rows'] is None
    # The normal finalizer and real store agree with public candidate blocking.
    import case_store
    from scripts.langgraph_case_state import snapshot_graph_case_state
    monkeypatch.setattr(case_store,'case_store_backend',lambda:'sqlite')
    monkeypatch.setattr(case_store,'CASE_ROOT',tmp_path)
    monkeypatch.setattr(case_store,'SQLITE_CASE_DB_PATH',tmp_path/'cases.sqlite')
    monkeypatch.setattr(wus,'persist_case_result',case_store.persist_case_result)
    monkeypatch.setattr(wus,'snapshot_graph_case_state',snapshot_graph_case_state)
    monkeypatch.setattr(wus,'_append_query_audit',lambda *args:None)
    monkeypatch.setattr(wus,'_active_model_profile',lambda:'fixture-profile')
    finalized=wus._finalize_ask_response({'result':deepcopy(output)},
        {'question':scenario.case_id,'effective_question':scenario.case_id,'request_id':'fixture-regex-blocked',
         'mode_payload':{},'case_id':'','parent_node_id':''},{'username':'fixture-analyst'})
    saved=finalized['result'];context=saved['case_context']
    assert saved['outcome']['code']=='validation_failed'
    assert saved['semantic_disposition']['final_query_allowed'] is False
    timeline=case_store.build_case_timeline(context['case_id'])
    assert len(timeline)==1 and timeline[0]['status']=='blocked'
    assert timeline[0]['execution_status']=='not_executed' and timeline[0]['row_count'] is None
    assert project_public_result(case_store.load_case_node(context['case_id'],context['node_id']))['failed_stage']=='detect_regex_slots'


def test_projection_keeps_successful_writer_transport_distinct_from_blocked_deterministic_gate():
    state=initial_state('search index=foo | rex field=_raw m="value"',[])
    state.update(graph.detect_regex_slots_node(state))
    output={'question':state['question'],'supported':False,'execution_status':'not_executed',
        'outcome':{'code':'validation_failed','label':'Query validation blocked','success':False},
        'regex_needed':True,'regex_validation':state['regex_validation'],'regex_telemetry':state['regex_telemetry'],
        'semantic_disposition':state['semantic_disposition_output'],
        'actual_model_calls':[{'role':'writer','model':'fixture-writer','success':True,
            'metrics':{'completion_status':'complete','done_reason':'stop','response_content_character_count':300}}]}
    view=project_public_result(output)
    assert view['actual_model_calls'][0]['success'] is True
    assert view['actual_model_calls'][0]['metrics']['done_reason']=='stop'
    assert [row['stage'] for row in view['model_workflow']]==['writer','public_summary']
    assert view['regex_validation']['passed'] is False
    assert view['semantic_disposition']['final_query_allowed'] is False


@pytest.mark.parametrize('stage,origin',[('detect_regex_slots','writer_candidate_contract'),
    ('resolve_regex_sme','regex_configuration'),('generate_regex','regex_generation'),
    ('validate_regex','regex_qualification'),('assemble_regex_slots','regex_assembly')])
def test_gate_reason_and_configuration_guidance_are_stage_specific_without_invented_model_calls(stage,origin):
    state={**initial_state(),'regex_model_resolution':resolution('explicit'),
        'semantic_disposition_output':{'disposition':'execute','final_query_allowed':True}}
    before=deepcopy(state)
    result=graph._regex_failure(state,'REGEX_FIXTURE_REJECTION',stage=stage)
    assert state==before
    assert result['regex_validation']['stage']==stage
    assert result['regex_validation']['origin']==origin
    assert ('configured connection' in result['guardrail_reason']) is (stage=='resolve_regex_sme')
    assert result['stage_logs'][-1]['model']==''
    assert result['semantic_disposition_output']['final_query_allowed'] is False
    assert result['regex_telemetry']['retries']==0
    assert result['regex_telemetry']['prior_semantic_disposition']==before['semantic_disposition_output']


def test_structured_ollama_literal_at_regex_gate(boundary, monkeypatch):
    # Controlled /api/chat responses: JSON escaped once for message.content.
    good = r'search index=foo | rex field=_raw "\b(?<xml_event_id>[0-9]+)[[:space:]]"'
    bad = good.replace(r'\b', '\\' + chr(8)) + '"'
    for query in (good, bad):
        content = json.dumps({'selected_tool': 'splunk_run_query', 'tool_args': {'query': query}})
        boundary.replies.append(complete(content))
        parsed = boundary.call()
        assert parsed['_raw_text_preview'] == content
        assert parsed['_model_id'] == 'fixture-writer'
        assert parsed['tool_args']['query'] == query
        state = initial_state(query, [])
        normalized = graph._normalize_native_model_candidate(
            parsed, state, producer='writer', fallback_reason='test')
        state['writer_output'] = normalized
        assert normalized['tool_args']['query'] == query
        monkeypatch.setenv('LANGGRAPH_ENABLE_QUERY_REPAIR', '0')
        state.update(graph.detect_regex_slots_node(state))
        if query == good:
            assert graph.route_after_regex_detection(state) == 'resolve_regex_sme'
        else:
            assert state['validation_reason'] == 'REGEX_REX_LITERAL_MALFORMED'
            assert graph.route_after_regex_detection(state) == 'summarize'



def test_retained_writer_response_replays_through_ollama_decoding(boundary, monkeypatch):
    journal = json.loads((Path(__file__).parent / 'fixtures' / 'req_e29193e0_writer.json').read_text())
    raw = journal['raw_ollama_content']
    assert hashlib.sha256(raw.encode()).hexdigest() == journal['raw_response_sha256']
    boundary.replies.append(complete(raw))
    parsed = boundary.call()
    question = ('In the windows index over the last hour, look at XmlWinEventLog events. '
                'Extract the numeric event ID directly from the raw XML into a new field named xml_event_id. '
                'Show the five most frequent extracted IDs and their event counts, highest count first. '
                'Exclude events where the extraction found no ID.')
    state = {'question': question, 'stage_logs': []}
    candidate = graph._normalize_native_model_candidate(parsed, state, producer='writer', fallback_reason='test')
    assert parsed['_raw_text_preview'] == raw
    assert candidate['tool_args']['query'] == parsed['tool_args']['query'] == journal['decoded_writer_query']
    assert '\\' + chr(8) in candidate['tool_args']['query']
    monkeypatch.setenv('LANGGRAPH_ENABLE_QUERY_REPAIR', '1')
    with patch.object(graph, 'attempt_query_repair_once', return_value={'ok': False, 'attempted': True}) as repair:
        result = graph.detect_regex_slots_node({**state, 'writer_output': candidate})
    repair.assert_called_once()
    assert result['validation_reason'] == 'REGEX_REX_LITERAL_MALFORMED'
    assert result['regex_telemetry']['retries'] == 1


@pytest.mark.parametrize('repair_query', [
    'search index=foo | rex field=_raw "(?<latency>[0-9]+)"',
    'search index=foo | rex field=_raw "(?<latency>[0-9]+)""',
    'search index=foo | stats count',
])
def test_damaged_writer_literal_spends_one_repair_and_rechecks_extraction(repair_query):
    from scripts.inference_tasks import tracked_investigation
    original = 'search index=foo | rex field=_raw "(?<latency>[0-9]+)""'
    state = initial_state(original, [])
    state['raw_writer_output'] = deepcopy(state['writer_output'])
    args = {**state['writer_output']['tool_args'], 'query': repair_query}
    with tracked_investigation('fixture-rex-repair'), patch.object(graph, 'attempt_query_repair_once',
            return_value={'ok': True, 'args': args, 'attempted': True, 'model': 'fixture-repair'}) as repair:
        state.update(graph.detect_regex_slots_node(state))
    repair.assert_called_once()
    assert repair.call_args.kwargs['allow_template_fallback'] is False
    assert repair.call_args.kwargs['failed_query_args']['query'] == original
    assert state['raw_writer_output']['tool_args']['query'] == original
    assert state['regex_telemetry']['retries'] == 1
    assert graph.route_after_regex_detection(state) == (
        'resolve_regex_sme' if repair_query.endswith(')"') else 'summarize')


def test_analyst_fixed_pattern_uses_qualification_and_exact_assembly():
    pattern = '<EventID(?:[[:space:]]+[^>]*)?>(?<xml_event_id>[0-9]+)</EventID>'
    query = 'search index=foo | rex field=_raw "' + pattern + '" | stats count by xml_event_id'
    state = initial_state(query, [])
    state['question'] = ('Extract xml_event_id from _raw using rex with this exact pattern: '
                         + pattern + '. Return counts by xml_event_id.')
    state.update(graph.detect_regex_slots_node(state))
    assert graph.route_after_regex_detection(state) == 'validate_regex'
    with patch.object(graph, 'run_splunk_query_args',
                      return_value={'structured': {'results': [{'events': 1, 'valid': 1, 'matched': 0}]}}) as native:
        state.update(graph.validate_regex_node(state))
    assert 'rex field=_legion_source ' + json.dumps(pattern) + ' |' in native.call_args.args[0]['query']
    assert state['regex_validation']['passed']
    state.update(graph.assemble_regex_slots_node(state))
    assert state['final_plan']['tool_args']['query'] == query
    assert state['regex_telemetry']['pattern_source'] == 'analyst'


def test_exact_rex_with_misplaced_source_gets_syntax_only_repair(monkeypatch):
    from analyst_requirements import build_analyst_requirement_contract
    from scripts.tests.test_extraction_ranking_contract import FIXED, NATURAL, PATTERN, NATIVE_ARGS
    from scripts.inference_tasks import tracked_investigation, query_repair_budget_available

    question = FIXED.format(scope=NATURAL)
    correct = NATIVE_ARGS['query']
    raw = correct.replace('rex field=_raw "' + PATTERN + '"', 'rex "' + PATTERN + '" _raw')
    state = initial_state(raw, [])
    state.update(question=question, analyst_requirement_contract=build_analyst_requirement_contract(question).to_dict())
    state['writer_output']['tool_args'] = {**NATIVE_ARGS, 'query': raw}
    state['raw_writer_output'] = deepcopy(state['writer_output'])
    with tracked_investigation('fixture-exact-operands'), patch('spl_query_repair.call_ollama_json') as model:
        state.update(graph.detect_regex_slots_node(state))
        model.assert_not_called()
        assert not query_repair_budget_available()
    assert state['writer_output']['source'] == state['regex_telemetry']['repair_source'] == 'analyst_rex_operand_syntax'
    assert graph._actual_spl_generator_model(state['writer_output']['source'],
            [{'role': 'writer', 'model': 'fixture-writer', 'success': True}]) == 'fixture-writer'
    assert state['query_repair']['source'] == 'analyst_rex_operand_syntax'
    assert state['query_repair']['failure_reason'] == 'REGEX_REX_LITERAL_MALFORMED'
    assert state['query_repair']['args']['query'] == correct
    assert state['raw_writer_output']['tool_args']['query'] == raw
    assert graph.route_after_regex_detection(state) == 'validate_regex'


@pytest.mark.parametrize('change', ['source', 'case', 'quote', 'control', 'second_rex'])
def test_operand_rebinding_requires_both_original_analyst_operands(change):
    from regex_sme import correct_misplaced_rex_source
    from request_output_contract import requested_rex
    from scripts.tests.test_extraction_ranking_contract import FIXED, NATURAL, PATTERN

    declared = requested_rex(FIXED.format(scope=NATURAL))
    stage = 'rex "' + PATTERN + '" _raw'
    damage = {
        'source': stage.replace('_raw', 'message'),
        'case': stage.replace('EventID', 'eventid'),
        'quote': stage.replace('" _raw', '"" _raw'),
        'control': stage.replace('EventID', 'Event' + chr(8) + 'ID'),
        'second_rex': stage + ' | ' + stage,
    }
    assert correct_misplaced_rex_source('search index=windows | ' + damage[change], declared) is None


def test_rex_repair_obeys_shared_request_budget():
    from scripts.inference_tasks import tracked_investigation, claim_query_repair
    state = initial_state('search index=foo | rex field=_raw "(?<latency>[0-9]+)""', [])
    with tracked_investigation('fixture-rex-exhausted'), patch.object(graph, 'attempt_query_repair_once') as model:
        claim_query_repair()
        state.update(graph.detect_regex_slots_node(state))
    model.assert_not_called()
    assert graph.route_after_regex_detection(state) == 'summarize'
    assert state['regex_telemetry']['retries'] == 0
    assert state['validation_reason'] == 'REGEX_REX_LITERAL_MALFORMED'


def test_fixed_literal_does_not_consume_a_raw_sample_for_generation():
    from scripts.tests.test_extraction_ranking_contract import FIXED, NATURAL, NATIVE_ARGS
    from scripts.investigation_search_budget import (
        investigation_search_budget, claim_search_dispatch, authorized_answer_dispatch)
    state = initial_state(NATIVE_ARGS['query'], [])
    state.update(question=FIXED.format(scope=NATURAL), field_discovery_output={},
                 field_bind_output={'index_expr': 'index=windows', 'sourcetype': 'XmlWinEventLog'})

    def qualify(*args, **kwargs):
        claim_search_dispatch('splunk_run_query')
        return {'structured': {'results': [{'events': 1, 'valid': 1, 'matched': 0}]}}

    with patch('scripts.investigation_search_budget.configured_search_limit', return_value=5), \
            investigation_search_budget([{'tool': 'splunk_run_query'}] * 3) as budget, \
            patch('spl_field_discovery._sample_raw_snippet', side_effect=lambda *a, **kw: claim_search_dispatch('splunk_run_query')) as sampler, \
            patch.object(graph, 'run_splunk_query_args', side_effect=qualify):
        state.update(graph.detect_regex_slots_node(state))
        state.update(graph.validate_regex_node(state))
        assert state['regex_validation']['passed'], (state['regex_validation'], budget)
        sampler.assert_not_called()
        with authorized_answer_dispatch():
            claim_search_dispatch('splunk_run_query')
        assert budget['used'] == 5 and budget['blocked_attempts'] == 0
