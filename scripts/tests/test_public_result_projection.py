"""Actual public producer/consumer boundaries retain facts, quarantine proposals."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from public_result_projection import project_public_result, project_public_case_timeline
from scripts.tests.test_web_ui_pivots import wus


def executed():
    return {'question': 'Count events by kind', 'supported': True, 'execution_status': 'complete',
            'results_complete': True, 'rows_returned': 2, 'total_rows': 2,
            'selected_tool': 'splunk_run_query',
            'query_args': {'query': 'search index=alpha | stats count by kind', 'earliest_time': '1', 'latest_time': '2'},
            'spl_results_preview': [{'kind': 'A', 'count': 3}, {'kind': 'B', 'count': 0}],
            'summary': 'Unsupported model narrative', 'summary_attempt': 'Unsupported model narrative',
            'evidence_reviewer_output': {'recommendation': 'Escalate a fictional breach'},
            'tdir_case': {'recommended_next_pivots': ['Investigate fictional breach']},
            'mitre_attack': {'mappings': ['T9999']},
            'actual_model_calls': [{'role': 'evidence_reviewer', 'model': 'assigned', 'success': True}],
            'effective_model_assignments': {'summary': 'configured-but-unused'},
            'case_context': {'case_id': 'c', 'node_id': 'n'}}


def completion_with_private_discovery():
    authority = {'version': '1.0', 'status': 'REQUEST_SCOPED', 'reason': 'source_verified',
        'authorized': True, 'final_allowed': True, 'completeness_proven': False,
        'authority': 'REQUEST_LOCAL_VERIFIED', 'environment_id': 'fixture-environment',
        'profile_revision': 'fixture-revision',
        'datasets': [{'index': 'alpha', 'sourcetype': 'native', 'private_profile': 'PRIVATE_CATALOG'}],
        'limitations': ['Only the selected source was searched.'],
        'discovery': {'candidates': [{'dataset': {'index': 'candidate-' + str(i)},
            'profile': {'raw_values': ['PRIVATE_CATALOG'] * 80}} for i in range(64)]},
        'source_predicates': {'private_context': 'PRIVATE_CATALOG'}}
    return {'version': '1.0', 'passed': True, 'failures': [], 'hard_blocks': [],
        'recoverable_gaps': [], 'unresolved': [], 'captured': {'time': {'earliest': '1', 'latest': '2'}},
        'query_output_projection': None, 'public_output_projection': ['kind', 'count'],
        'coverage_authority': authority,
        'intent_scope': {'passed': True, 'selection_proof_complete': True,
            'authority_sha256': 'fixture-question-identity',
            'restrictions': [{'field': 'index', 'operator': '=', 'value': 'alpha'}],
            'transformations': [{'kind': 'stats', 'effect': 'requested_aggregation'}],
            'coverage_authority': copy.deepcopy(authority),
            'profile': {'raw_values': ['PRIVATE_CATALOG']}}}


class PublicResultProjectionTests(unittest.TestCase):
    def test_blocked_model_search_attributes_only_recorded_attempts(self):
        result = executed()
        result["model_first_writer"] = {
            "status": "blocked", "attempts": [
                {"role": "writer", "model": "local-writer", "status": "blocked", "query": "private draft"},
                {"role": "repair", "model": "unavailable-model", "status": "blocked"}]}
        result["actual_model_calls"] = [{"role": "writer", "model": "local-writer", "success": True}]
        public = project_public_result(result)
        self.assertEqual(public["spl_authorship"], "Draft by local-writer · blocked before execution")
        self.assertNotIn("private draft", json.dumps(public["model_first_writer"]))
        self.assertEqual(project_public_result(public)["spl_authorship"], public["spl_authorship"])

    def test_security_decision_is_request_bound_and_survives_chat_projection(self):
        raw = executed()
        question_hash = hashlib.sha256(raw['question'].encode()).hexdigest()
        peer = {'role': 'security_relevance_peer', 'model': 'general:3b', 'status': 'uncertain',
                'verdict': 'uncertain', 'reason': 'peer_uncertain'}
        decision = {'profile': 'security', 'question_sha256': question_hash,
                    'reason': 'uncertainty_requires_security', 'peer': dict(peer, prompt='PRIVATE_PROMPT')}
        evidence = {'role': 'security', 'reason_code': 'security_relevant_returned_evidence'}
        raw.update(security_relevance=decision,
                   runtime_routing={'decisions': {'evidence_review': dict(evidence, details='PRIVATE_OUTPUT')}})
        public = project_public_result(raw)
        expected = {**decision, 'peer': peer, 'evidence': evidence}
        self.assertEqual(expected, public['security_relevance'])
        self.assertEqual(expected, project_public_result(public)['security_relevance'])
        self.assertNotIn('PRIVATE_', json.dumps(public))
        self.assertNotIn('security_relevance', project_public_result(dict(raw, question='A different request')))
        # Reproduce the normal MCP response boundary for a resolved choice.
        reply = dict(raw, question='All readings together', effective_question=raw['question'])
        response = wus._build_mcp_chat_response(reply['question'], {'result': reply}, lightweight=True)
        self.assertEqual(expected, response['result']['security_relevance'])
        self.assertEqual(expected, project_public_result(response['result'])['security_relevance'])
        stale = dict(raw, effective_question='A new investigation')
        self.assertNotIn('security_relevance', project_public_result(stale))

    def test_early_relevance_decision_does_not_imply_evidence_review_or_peer_dispatch(self):
        question = 'What was the average voltage?'
        decision = {'profile': 'operational', 'reason': 'request_bound_measure',
                    'question_sha256': hashlib.sha256(question.encode()).hexdigest()}
        for raw_decision in (None, 'legacy-value', decision):
            raw = {'question': question, 'execution_status': 'not_executed', 'security_relevance': raw_decision}
            result = project_public_result(raw)
            self.assertEqual(result.get('security_relevance'), decision if raw_decision == decision else None)

    def test_recorded_connection_display_names_survive_without_configuration_or_secrets(self):
        raw = executed()
        raw['actual_model_calls'][0]['metrics'] = {
            'connection_display_name': 'Recorded runner', 'connection_name': 'Saved name',
            'connection_id': 'connection-1', 'api_key': 'PRIVATE_SECRET',
            'raw_prompt': 'PRIVATE_PROMPT', 'private_configuration': {'token': 'PRIVATE_SECRET'}}
        view = project_public_result(raw)
        metrics = view['actual_model_calls'][0]['metrics']
        self.assertEqual(metrics['connection_display_name'], 'Recorded runner')
        self.assertEqual(metrics['connection_name'], 'Saved name')
        self.assertNotIn('PRIVATE_SECRET', json.dumps(view))
        self.assertNotIn('PRIVATE_PROMPT', json.dumps(view))
        del raw['actual_model_calls'][0]['metrics']['connection_display_name']
        del raw['actual_model_calls'][0]['metrics']['connection_name']
        self.assertNotIn('connection_display_name', project_public_result(raw)['actual_model_calls'][0]['metrics'])

    def test_discovery_queries_remain_separate_from_executed_answer_and_survive_projection(self):
        raw = executed()
        raw['discovery'] = {'stop_condition': 'answer_search_reserved', 'probes': [
            {'purpose': 'authentication_semantic_sample', 'status': 'completed',
             'query_args': {'query': 'search index=alpha | head 50 | table *', 'private': 'DO_NOT_COPY'},
             'dataset': {'index': 'alpha', 'sourcetype': 'native'}}]}
        public = project_public_result(raw)
        probe = public['discovery']['probes'][0]
        self.assertEqual(probe['discovery_spl'], 'search index=alpha | head 50 | table *')
        self.assertNotIn('query_args', probe)
        self.assertNotIn('DO_NOT_COPY', json.dumps(public))
        self.assertNotEqual(public['query_args']['query'], probe['discovery_spl'])
        self.assertEqual(project_public_result(public)['discovery'], public['discovery'])

    def test_nested_completion_authority_retains_scope_facts_without_private_catalog_copies(self):
        raw = executed()
        raw['analytical_completion'] = completion_with_private_discovery()
        raw['coverage_authority'] = {'status': 'REQUEST_SCOPED', 'authorized': True,
            'datasets': [{'index': 'alpha', 'sourcetype': 'native'}],
            'unsearched_datasets': [{'index': 'other', 'sourcetype': 'unreviewed'}],
            'limitations': ['Complete environment coverage is unknown.']}
        # Distinct checks remain distinct; projection must not replace their
        # actual status with a newer top-level authorization result.
        raw['analytical_completion']['intent_scope']['coverage_authority']['phase'] = 'candidate_check'
        before = copy.deepcopy(raw)
        public = project_public_result(raw)
        self.assertEqual(raw, before)
        self.assertEqual(public['coverage_authority'], raw['coverage_authority'])
        completion = public['analytical_completion']
        self.assertLess(len(json.dumps(completion)), 4096)
        self.assertNotIn('PRIVATE_CATALOG', json.dumps(public))
        for authority in (completion['coverage_authority'], completion['intent_scope']['coverage_authority']):
            self.assertEqual(authority['datasets'], [{'index': 'alpha', 'sourcetype': 'native'}])
            self.assertEqual(authority['status'], 'REQUEST_SCOPED')
            self.assertEqual(authority['environment_id'], 'fixture-environment')
            self.assertEqual(authority['profile_revision'], 'fixture-revision')
            self.assertEqual(authority['limitations'], ['Only the selected source was searched.'])
            self.assertFalse(authority['completeness_proven'])
            for private in ('discovery', 'candidates', 'profile', 'source_predicates'):
                self.assertNotIn(private, authority)
        self.assertEqual(completion['intent_scope']['coverage_authority']['phase'], 'candidate_check')
        for field in ('passed', 'failures', 'hard_blocks', 'recoverable_gaps', 'unresolved',
                      'captured', 'query_output_projection', 'public_output_projection'):
            self.assertEqual(completion[field], raw['analytical_completion'][field])
        self.assertEqual(completion['intent_scope']['authority_sha256'], 'fixture-question-identity')
        self.assertEqual(completion['intent_scope']['restrictions'], raw['analytical_completion']['intent_scope']['restrictions'])
        self.assertEqual(project_public_result(public)['analytical_completion'], completion)

    def test_completion_authority_lists_are_explicitly_bounded_and_idempotent(self):
        raw = executed()
        raw['analytical_completion'] = completion_with_private_discovery()
        authority = raw['analytical_completion']['coverage_authority']
        authority['datasets'] = [{'index': str(i), 'sourcetype': 'native'} for i in range(75)]
        authority['limitations'] = ['Limitation ' + str(i) for i in range(30)]
        authority['reason'] = 'x' * 2000
        public = project_public_result(raw)
        receipt = public['analytical_completion']['coverage_authority']
        self.assertEqual(len(receipt['datasets']), 64)
        self.assertEqual(receipt['datasets_omitted'], 11)
        self.assertEqual(len(receipt['limitations']), 16)
        self.assertEqual(receipt['limitations_omitted'], 14)
        self.assertTrue(receipt['reason'].endswith('… [truncated]'))
        self.assertLess(len(receipt['reason']), 530)
        self.assertEqual(project_public_result(public)['analytical_completion'], public['analytical_completion'])

    def test_complete_facts_unchanged_proposals_absent_original_untouched(self):
        raw = executed(); before = copy.deepcopy(raw)
        public = project_public_result(raw)
        self.assertEqual(raw, before)
        for field in ('query_args', 'spl_results_preview', 'rows_returned', 'total_rows', 'results_complete'):
            self.assertEqual(public[field], raw[field])
        text = json.dumps(public)
        for proposal in ('fictional breach', 'T9999', 'Unsupported model narrative'):
            self.assertNotIn(proposal, text)
        self.assertIn('event counts grouped by `kind`', public['summary'])
        self.assertNotIn('Returned values', public['summary'])
        self.assertEqual(public['spl_results_preview'][0]['count'], 3)
        self.assertEqual(public['spl_results_preview'][1]['count'], 0)
        self.assertEqual(public['summary_presentation']['model_call_count'], 0)
        self.assertEqual(public['configured_model_assignments']['summary'], 'configured-but-unused')
        self.assertEqual(project_public_result(public)['summary'], public['summary'])

    def test_call_ledger_arguments_and_raw_outputs_are_diagnostic_only(self):
        raw = executed()
        raw['actual_model_calls'][0].update(error='DRAFT_QUERY', raw_response='MODEL_ADVICE', metrics={'raw_text': 'MODEL_ADVICE', 'eval_count': 7})
        raw['actual_mcp_dispatches'] = {'total_dispatched': 1, 'calls': [{'tool': 'splunk_run_query', 'query': 'DRAFT_QUERY', 'args': {'query': 'DRAFT_QUERY'}, 'query_sha256': 'abc', 'status': 'completed'}]}
        public = project_public_result(raw)
        self.assertNotIn('DRAFT_QUERY', json.dumps(public))
        self.assertNotIn('MODEL_ADVICE', json.dumps(public))
        self.assertEqual(public['actual_model_calls'][0]['metrics']['eval_count'], 7)
        self.assertEqual(public['actual_mcp_dispatches']['calls'][0]['query_sha256'], 'abc')

    def test_nested_query_reason_and_disposition_prose_stay_diagnostic(self):
        raw = executed()
        raw['selected_spl_details'] = [{'query': raw['query_args']['query'], 'reason': 'Unsupported analytic advice', 'rows_returned': 2}]
        raw['semantic_disposition'] = {'disposition': 'executable', 'hard_blocks': [], 'role_recovery': {'rationale': 'Unsupported analytic advice'}}
        raw['evidence'] = {'top_entities': [{'kind': 'invented'}, raw['spl_results_preview'][0]]}
        public = project_public_result(raw)
        self.assertNotIn('Unsupported analytic advice', json.dumps(public))
        self.assertEqual(public['selected_spl_details'][0]['query'], raw['query_args']['query'])
        self.assertEqual(public['evidence']['top_entities'], [raw['spl_results_preview'][0]])

    def test_summary_proposal_call_is_counted_but_text_is_not_finding(self):
        raw = executed(); raw['actual_model_calls'].append({'role': 'final_summary', 'model': 'foundation'})
        public = project_public_result(raw)
        self.assertEqual(public['summary_presentation']['model_call_count'], 1)
        self.assertNotIn('Unsupported', public['summary'])
        del raw['actual_model_calls']
        self.assertIsNone(project_public_result(raw)['summary_presentation']['model_call_count'])

    def test_clarification_is_queryless_in_nested_public_and_mcp_stream_forms(self):
        raw = executed()
        raw.update(supported=False, execution_status='not_executed', results_complete=False,
                   semantic_clarification={'required': True, 'prompt': 'Verify access to the requested source.'},
                   generated_spl='search index=alpha | head 5', selected_spl_details=[{'query': 'DRAFT_SPL'}],
                   graph_case_state={'query_args': {'query': 'DRAFT_SPL'}, 'summary': 'DRAFT_SPL'},
                   pivot_context={'pivot_candidates': [{'query_args': {'query': 'DRAFT_SPL'}}]})
        public = project_public_result(raw)
        self.assertEqual(public['query_args'], {})
        self.assertEqual(public['generated_spl'], '')
        self.assertEqual(public['selected_tool'], '')
        self.assertNotIn('DRAFT_SPL', json.dumps(public))
        self.assertEqual(public['summary'], raw['semantic_clarification']['prompt'])
        preview = wus._mcp_spl_preview_from_payload({'result': raw})
        self.assertEqual(preview['query_args'], {})
        self.assertEqual(preview['generated_spl'], '')
        with mock.patch.object(wus, '_fast_mcp_domain_hints', return_value=[]):
            response = wus._build_mcp_chat_response(raw['question'], {'result': raw}, lightweight=True)
        self.assertEqual(response['query_args'], {})
        self.assertNotIn('DRAFT_SPL', json.dumps(response))

    def test_chat_diagnostics_identify_the_actual_responding_image(self):
        revision = 'a' * 40
        build = revision + '-dirty-' + 'b' * 12
        with mock.patch.dict(wus.os.environ, {'AGTSMITH_IMAGE_SOURCE_REVISION': revision,
                                              'AGTSMITH_IMAGE_BUILD_ID': build}), \
                mock.patch.object(wus, '_fast_mcp_domain_hints', return_value=[]):
            raw = dict(executed(), served_build={'source_revision': 'untrusted'})
            response = wus._build_mcp_chat_response(raw['question'], {'result': raw}, lightweight=True)
        self.assertEqual(response['served_build'], {
            'source_revision': revision, 'build_id': build, 'version': wus.APP_VERSION})
        with mock.patch.dict(wus.os.environ, {'AGTSMITH_IMAGE_SOURCE_REVISION': 'unknown',
                                              'AGTSMITH_IMAGE_BUILD_ID': 'not-a-release-id'}):
            self.assertEqual(wus._mcp_served_build()['build_id'], 'unknown')

    def test_historical_timeline_uses_result_facts_not_saved_advice(self):
        raw = executed()
        timeline = [{'node_id': 'n', 'summary': 'fictional breach', 'mitre_preview': 'T9999'}]
        projected = project_public_case_timeline(timeline, lambda _: raw)
        self.assertNotIn('fictional', json.dumps(projected))
        self.assertNotIn('T9999', json.dumps(projected))
        self.assertEqual(projected[0]['query'], raw['query_args']['query'])

    def test_pivot_requires_field_bound_returned_target_not_aggregate_number(self):
        raw = executed()
        raw['graph_case_state'] = {'pivot_candidates': [
            {'target_type': 'source_ip', 'target_values': [3], 'provenance': {'source': 'returned_evidence'}},
            {'target_type': 'kind', 'target_field': 'kind', 'target_values': ['A'],
             'title': 'fictional breach', 'provenance': {'source': 'returned_evidence'}}]}
        pivots = project_public_result(raw)['graph_case_state']['pivot_candidates']
        self.assertEqual(len(pivots), 1)
        self.assertEqual(pivots[0]['target_values'], ['A'])
        self.assertNotIn('fictional', str(pivots))

    def test_native_finalize_persists_raw_but_returns_public_result(self):
        raw = executed(); saved = {}
        raw['analytical_completion'] = completion_with_private_discovery()
        def persist(**kwargs):
            saved.update(copy.deepcopy(kwargs['result_body']))
            return {'case_id': 'c', 'node_id': 'n'}
        with mock.patch.object(wus, '_append_query_audit'), mock.patch.object(wus, '_mitre_attack_bundle', return_value={}), mock.patch.object(wus, '_mitre_attack_validate', return_value={}), mock.patch.object(wus, '_active_spl_asset_matches_for_intent', return_value=[]), mock.patch.object(wus, '_build_structured_pivot_context', return_value={}), mock.patch.object(wus, '_build_graph_case_state_payload', return_value={}), mock.patch.object(wus, 'persist_case_result', side_effect=persist):
            response = wus._finalize_ask_response({'result': raw}, {'question': raw['question']}, {})
        self.assertEqual(saved['evidence_reviewer_output'], raw['evidence_reviewer_output'])
        self.assertEqual(saved['analytical_completion'], raw['analytical_completion'])
        self.assertNotIn('PRIVATE_CATALOG', json.dumps(response))
        self.assertEqual(response['result']['analytical_completion']['coverage_authority']['environment_id'], 'fixture-environment')
        self.assertNotIn('fictional breach', json.dumps(response))
        self.assertTrue(response['result']['diagnostic_evidence']['available'])

    def test_complete_bounded_rows_survive_saved_api_and_mcp_exports(self):
        raw = executed()
        rows = [{'kind': f'group-{i:03d}', 'count': i} for i in range(52)]
        raw.update(spl_results_preview=rows, rows_returned=52, total_rows=52)
        raw['query_args']['row_limit'] = 100
        import hashlib
        raw['actual_mcp_dispatches'] = {'calls': [{
            'tool': 'splunk_run_query', 'purpose': 'candidate_answer_search', 'status': 'completed',
            'response_received': True, 'earliest_time': '1', 'latest_time': '2',
            'query_sha256': hashlib.sha256(raw['query_args']['query'].encode()).hexdigest(),
        }]}
        saved = {}
        def persist(**kwargs):
            saved.update(copy.deepcopy(kwargs['result_body']))
            return {'case_id': 'c', 'node_id': 'n'}
        with mock.patch.object(wus, '_append_query_audit'), mock.patch.object(wus, '_mitre_attack_bundle', return_value={}), mock.patch.object(wus, '_mitre_attack_validate', return_value={}), mock.patch.object(wus, '_active_spl_asset_matches_for_intent', return_value=[]), mock.patch.object(wus, '_build_structured_pivot_context', return_value={}), mock.patch.object(wus, '_build_graph_case_state_payload', return_value={}), mock.patch.object(wus, 'persist_case_result', side_effect=persist):
            response = wus._finalize_ask_response({'result': raw}, {'question': raw['question']}, {})
        self.assertEqual(saved['spl_results_preview'], rows)
        self.assertEqual(response['result']['spl_results_preview'], rows)
        handler = object.__new__(wus.Handler)
        parsed = type('Parsed', (), {'query': 'case_id=c&node_id=n'})()
        with mock.patch.object(handler, '_json') as call, mock.patch.object(wus, 'load_case_node', return_value=saved):
            handler._api_case_node(parsed)
            self.assertEqual(call.call_args.args[1]['result']['spl_results_preview'], rows)
        with mock.patch.object(wus, '_fast_mcp_domain_hints', return_value=[]):
            chat = wus._build_mcp_chat_response(raw['question'], {'result': saved}, lightweight=True)
        self.assertEqual(chat['result_rows'], rows)
        self.assertEqual(len(chat['sample_rows']), 25)
        import subprocess
        html = wus._mcp_page_body()
        start = html.index('  function renderMcpResultsTable(')
        end = html.index('\n  splFormat.addEventListener', start)
        export_start = html.index("  downloadCsv.addEventListener('click'")
        export_end = html.index('\n  });', export_start) + len('\n  });')
        script = '''
let lastMcpRows=[],lastMcpColumns=[],handler,exported='';
const resultsCount={};const results={querySelectorAll:()=>[],innerHTML:''};
const escHtml=String;const buildMcpRowUrl=()=> '#';const statusEl={};
const downloadCsv={addEventListener:(event,fn)=>{handler=fn;}};
const URL={createObjectURL:()=> 'download',revokeObjectURL:()=>{}};
const document={createElement:()=>({click:()=>{}})};
class Blob{constructor(parts){exported=parts.join('');}}
''' + html[start:end] + '\n' + html[export_start:export_end]
        script += '\nrenderMcpResultsTable(' + json.dumps(chat) + '); handler();'
        script += "\nconsole.log(JSON.stringify({rows:lastMcpRows.length,columns:lastMcpColumns,exported,label:resultsCount.textContent}));"
        actual = json.loads(subprocess.check_output(['node', '-e', script], text=True))
        self.assertEqual(actual['rows'], 52)
        self.assertEqual(actual['exported'].count('\n'), 52)
        self.assertIn('group-051,51', actual['exported'])
        # The unified viewer owns the preview caption; this helper retains the
        # complete rows for exports, while sample_rows remains the bounded preview.
        self.assertEqual((len(chat['sample_rows']), len(chat['result_rows'])), (25, 52))
        clarification = {**saved, 'execution_status': 'not_executed',
                         'semantic_clarification': {'required': True, 'prompt': 'Confirm scope.'}}
        with mock.patch.object(wus, '_fast_mcp_domain_hints', return_value=[]):
            blocked = wus._build_mcp_chat_response(raw['question'], {'result': clarification}, lightweight=True)
        self.assertEqual(blocked['result_rows'], [])
        self.assertEqual(blocked['sample_rows'], [])
        reset_script = script[:script.index('\nrenderMcpResultsTable(')]
        reset_script += '\nrenderMcpResultsTable(' + json.dumps(chat) + '); renderMcpResultsTable(' + json.dumps(blocked) + ');'
        reset_script += '\nconsole.log(JSON.stringify({rows:lastMcpRows,columns:lastMcpColumns}));'
        reset = json.loads(subprocess.check_output(['node', '-e', reset_script], text=True))
        self.assertEqual(reset, {'rows': [], 'columns': []})

    def test_public_runtime_facts_render_for_clarification_and_reset_without_model_card(self):
        import subprocess
        from scripts.tests.test_web_ui_layout import _investigation_function
        html = wus._investigation_page_html({'role': 'analyst'})
        raw = executed()
        raw['semantic_clarification'] = {'required': True, 'prompt': 'Confirm the source.'}
        public = project_public_result(raw)
        script = _investigation_function('renderPublicRuntimeFacts') + '\nconst result=' + json.dumps(public) + ';\n' + """
const nodes={};function $(key){return nodes[key]||(nodes[key]={textContent:'',innerHTML:''});}
function esc(value){return String(value);}
renderPublicRuntimeFacts(result);
const before=JSON.parse(JSON.stringify(nodes));renderPublicRuntimeFacts(null);
console.log(JSON.stringify({before,after:nodes}));
"""
        result = json.loads(subprocess.check_output(['node', '-e', script], text=True))
        self.assertIn('0 summary model call', result['before']['summary-provenance']['textContent'])
        self.assertIn('/api/case-node/diagnostics?', result['before']['model-decisions']['innerHTML'])
        self.assertEqual(result['after']['summary-provenance']['textContent'], '')
        consumer = _investigation_function('renderTrailResult')
        self.assertIn('renderPublicRuntimeFacts(r);', consumer)
        self.assertIn('renderTrailResult(result,', html)

    def test_rendered_public_helpers_use_exact_facts_not_topic_or_reviewer_inference(self):
        import subprocess
        from scripts.tests.test_web_ui_layout import _TRAIL_DOM_HARNESS, _investigation_function
        public = project_public_result(executed())
        helper = (Path(__file__).resolve().parents[2] / 'assets/legion/mcp-response.js').read_text()
        script = _TRAIL_DOM_HARNESS
        script += "new Function('window','document','location'," + json.dumps(helper) + ")(window,document,{href:'http://fixture/investigation',origin:'http://fixture'});\n"
        for name in ('extractExecutedSPL', 'renderPublicRuntimeFacts', 'renderContinuationControls', 'renderTrailResult'):
            script += _investigation_function(name) + '\n'
        script += '\nconst result=' + json.dumps(public) + '; renderTrailResult(result);\n'
        script += """
const rendered=JSON.parse($('output').textContent);
console.log(JSON.stringify({summary:lastAskResult.summary,rows:rendered.spl_results_preview,
  provenance:$('summary-provenance').textContent,rendered,
  modelFacts:$('model-personas').innerHTML+ $('model-decisions').innerHTML}));
"""
        output = json.loads(subprocess.check_output(['node', '-'], input=script, text=True))
        self.assertEqual(output['summary'], public['summary'])
        self.assertEqual(output['rows'], public['spl_results_preview'])
        self.assertIn('0 summary model call', output['provenance'])
        self.assertNotIn('confidence_components', output['rendered'])
        self.assertNotIn('fictional', json.dumps(output))
        self.assertNotIn('evidence_reviewer.recommendation', wus.APP_HTML)
        self.assertIn('Configured assignments (not proof of calls)', output['modelFacts'])

    def test_mcp_and_saved_case_summary_surfaces_show_recorded_call_provenance(self):
        import subprocess
        public = project_public_result(executed())
        with mock.patch.object(wus, '_fast_mcp_domain_hints', return_value=[]):
            response = wus._build_mcp_chat_response('Count', {'result': executed()}, lightweight=True)
        self.assertEqual(response['summary_presentation']['model_call_count'], 0)
        self.assertEqual(response['diagnostic_evidence'], public['diagnostic_evidence'])
        mcp = wus._mcp_page_body()
        start = mcp.index('  function renderMcpSummaryProvenance(')
        function = mcp[start:mcp.index('\n  function ', start + 10)]
        script = function + '\nconst data=' + json.dumps(response) + ';\n' + """
const node={innerHTML:''};const document={getElementById:()=>node};function escHtml(v){return String(v);}
renderMcpSummaryProvenance(data);const before=node.innerHTML;renderMcpSummaryProvenance(null);
console.log(JSON.stringify({before,after:node.innerHTML}));
"""
        observed = json.loads(subprocess.check_output(['node', '-e', script], text=True))
        self.assertIn('0 summary model call', observed['before'])
        self.assertIn('Open raw diagnostic evidence', observed['before'])
        self.assertEqual(observed['after'], '')
        handler = object.__new__(wus.Handler)
        page = handler._cases_workspace_page_body()
        start = page.index('function renderNode(')
        function = page[start:page.index('async function selectCase(', start)]
        script = function + '\nconst result=' + json.dumps(public) + ';\n' + """
const nodes={};const document={getElementById:(key)=>nodes[key]||(nodes[key]={innerHTML:'',textContent:'',attributes:{},setAttribute(k,v){this.attributes[k]=v;},removeAttribute(k){delete this.attributes[k];}})};
const selectedCaseId='c',selectedNodeId='n';function esc(v){return String(v);}
renderNode(result);console.log(JSON.stringify(nodes));
"""
        observed = json.loads(subprocess.check_output(['node', '-e', script], text=True))
        self.assertIn('0 summary model call', observed['case-node-summary']['innerHTML'])
        self.assertIn('Open raw diagnostic evidence', observed['case-node-summary']['innerHTML'])
        self.assertIn(public['query_args']['query'], observed['case-node-spl']['innerHTML'])

    def test_raw_diagnostic_endpoint_requires_ops_and_keeps_original(self):
        handler = object.__new__(wus.Handler)
        parsed = type('Parsed', (), {'query': 'case_id=c&node_id=n'})()
        raw = executed()
        with mock.patch.object(handler, '_require_ops_role', return_value=False), mock.patch.object(handler, '_json') as output, mock.patch.object(wus, 'load_case_node') as load:
            handler._api_case_node_diagnostics(parsed)
            load.assert_not_called(); output.assert_not_called()
        with mock.patch.object(handler, '_require_ops_role', return_value=True), mock.patch.object(handler, '_json') as output, mock.patch.object(wus, 'load_case_node', return_value=raw):
            handler._api_case_node_diagnostics(parsed)
            self.assertTrue(output.call_args.args[1]['diagnostic_only'])
            self.assertEqual(output.call_args.args[1]['raw_result'], raw)


if __name__ == '__main__':
    unittest.main()


class InventoryChatResponseTests(unittest.TestCase):
    def response(self, question, structured):
        with mock.patch.object(wus, 'run_splunk_get_indexes', return_value={'structured': structured}):
            payload = wus._run_mcp_chat_query_deterministic(question, mode_payload={})
        return wus._build_mcp_chat_response(question, payload, lightweight=True)

    def test_catalog_rows_survive_projection_without_an_executed_search(self):
        rows = [{'title': 'alpha'}, {'title': 'beta'}]
        response = self.response('List indexes', {'results': rows, 'total_rows': 2})
        self.assertEqual(response['result_rows'], rows)
        self.assertEqual(response['sample_rows'], rows)
        self.assertTrue(response['outcome']['success'])
        self.assertEqual(response['generated_spl'], '')
        self.assertIn('inventory', response['summary'].lower())

    def test_catalog_answers_for_index_names_preserve_peer_row_provenance(self):
        rows = [{'title': 'alpha', 'splunk_server': 'peer-1'}, {'title': 'beta', 'splunk_server': 'peer-1'},
                {'title': 'alpha', 'splunk_server': 'peer-2'}]
        for question in ('List indexes', 'How many indexes can I access?'):
            with self.subTest(question=question):
                response = self.response(question, {'results': rows, 'total_rows': 3})
                self.assertEqual(response['result_rows'], [{'title': 'alpha'}, {'title': 'beta'}])
                self.assertEqual(response['total_rows'], 2)
                self.assertEqual(response['result']['catalog_rows_returned'], 3)
                self.assertIn('2 distinct', response['summary'])
                self.assertIn('3 catalog rows', response['summary'])
                self.assertTrue(response['outcome']['success'])
                self.assertEqual(response['generated_spl'], '')

    def test_count_only_inventory_distinguishes_count_and_list_requests(self):
        for question, complete in [('How many indexes can I access?', True), ('List indexes', False)]:
            with self.subTest(question=question):
                response = self.response(question, {'results': [], 'total_rows': 99})
                self.assertEqual(response['outcome']['success'], complete)
                self.assertEqual(response['rows_returned'], 0)
                self.assertIn('99', response['summary'])
                self.assertNotIn('supporting results table', response['summary'])
                self.assertEqual(response['generated_spl'], '')
