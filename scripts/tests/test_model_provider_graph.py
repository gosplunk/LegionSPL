"""Provider fixtures exercise native graph contracts/assembly, not live servers."""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

import httpx
import langgraph_multi_model_soc as graph
from scripts import model_provider_transport as transport
from scripts.tests.test_model_provider_transport import CONNECTION, completion
from scripts.tests.test_regex_sme import response
from scripts.tests.test_regex_sme_graph import initial_state


class ProviderGraphTests(unittest.TestCase):
    def test_identical_planner_ids_keep_separate_configured_fallback_connection(self):
        def resolver(role):
            return {'connection_id': 'primary' if role == 'planner' else 'fallback', 'assignment_explicit': True}
        with patch('scripts.model_provider_config.resolve_role_assignment', side_effect=resolver), \
             patch.object(graph, '_runtime_model', return_value='org/same'):
            self.assertEqual(graph._planner_role_candidates(), [('org/same', 'planner'), ('org/same', 'planner_fallback')])

    def test_migrated_legacy_fallback_list_splits_on_its_assigned_connection(self):
        def resolver(role):
            return {'connection_id': 'primary' if role == 'planner' else 'migrated-local',
                    'assignment_explicit': True, 'legacy_fallback_list': role == 'planner_fallback'}
        with patch('scripts.model_provider_config.resolve_role_assignment', side_effect=resolver), \
             patch.object(graph, '_runtime_model', side_effect=['primary', 'fallback-a, fallback-b']):
            self.assertEqual(graph._planner_role_candidates(), [('primary', 'planner'),
                ('fallback-a', 'planner_fallback'), ('fallback-b', 'planner_fallback')])

    def test_native_comma_model_id_is_not_split(self):
        def resolver(role): return {'connection_id': role, 'assignment_explicit': True}
        with patch('scripts.model_provider_config.resolve_role_assignment', side_effect=resolver), \
             patch.object(graph, '_runtime_model', return_value='native,exact'):
            self.assertEqual(graph._planner_role_candidates(), [('native,exact', 'planner'), ('native,exact', 'planner_fallback')])

    def test_bad_primary_configuration_reaches_configured_fallback_loop(self):
        with patch('scripts.model_provider_config.resolve_role_assignment', side_effect=ValueError('model_connection_missing')), \
             patch.object(graph, '_runtime_model', side_effect=['primary', 'fallback']), \
             patch('scripts.runtime_config.get_runtime_setting', return_value=''):
            self.assertEqual(graph._planner_role_candidates(), [('primary', 'planner'), ('fallback', 'planner_fallback')])

    def test_nonregex_writer_transport_keeps_native_validation_and_execution_gate(self):
        from analyst_requirements import build_analyst_requirement_contract
        from result_collection_budget import build_result_collection_budget
        from semantic_candidate_select import new_query_budget
        question = 'Count events in index=foo over the last hour.'
        for query, expected in [('search index=foo | stats count', True),
                                ('search index=foo | outputlookup forbidden.csv', False)]:
            with self.subTest(query=query):
                contract = build_analyst_requirement_contract(question).to_dict()
                state = {'question': question, 'supported': True, 'stage_logs': [],
                         'planner_output': {'selected_tool': 'splunk_run_query', 'intent': 'custom_query'},
                         'analyst_requirement_contract': contract,
                         'result_collection_budget': build_result_collection_budget(contract),
                         'query_budget_output': new_query_budget()}
                candidate = {'selected_tool': 'splunk_run_query', 'intent': 'custom_query',
                             'tool_args': {'query': query, 'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10}}
                requests = []
                def handler(request):
                    requests.append(request)
                    return httpx.Response(200, json=completion(json.dumps(candidate)))
                with patch('scripts.model_provider_config.resolve_role_assignment', return_value=CONNECTION), \
                     patch('ollama_client.resolve_thinking_control', return_value=('default', 'fixture')), \
                     patch.object(transport, 'bounded_http_client', side_effect=lambda **kwargs: httpx.Client(transport=httpx.MockTransport(handler))), \
                     patch('regex_role.call_regex_json') as regex, \
                     patch.object(graph, 'run_splunk_query_args', return_value={'structured': {'results': [{'count': 3}]}}) as splunk:
                    state.update(graph.writer_node(state))
                    state.update(graph.detect_regex_slots_node(state))
                    self.assertFalse(state['regex_needed'])
                    state['final_plan'] = state['writer_output']
                    state.update(graph.validate_final_plan_node(state))
                    self.assertEqual(state['validation_ok'], expected)
                    state.update(graph.run_tool_node(state))
                regex.assert_not_called()
                self.assertGreaterEqual(len(requests), 1)
                self.assertTrue(all(r.url.path == '/proxy/v1/chat/completions' for r in requests))
                self.assertEqual(splunk.call_count, 1 if expected else 0)
                self.assertEqual(bool(state.get('splunk_data')), expected)

    def run_regex(self, mode, *, valid=True, pattern_response=None):
        requests = []
        role = {**CONNECTION, 'role': 'regex_sme', 'mode': mode}
        def handler(request):
            requests.append(request)
            if request.method == 'GET': return httpx.Response(200, json={'data': [{'id': role['model']}]})
            return httpx.Response(200, json=completion(json.dumps(pattern_response or response())))
        state = initial_state()
        state.update(graph.detect_regex_slots_node(state))
        with patch('regex_role.regex_sme_configuration', return_value=role), \
             patch('scripts.model_provider_config.resolve_role_assignment', return_value=role), \
             patch('ollama_client.resolve_thinking_control', return_value=('default', 'fixture')), \
             patch.object(transport, 'bounded_http_client', side_effect=lambda **kwargs: httpx.Client(transport=httpx.MockTransport(handler))):
            state.update(graph.resolve_regex_sme_node(state))
            state.update(graph.generate_regex_node(state))
        if state.get('supported'):
            with patch.object(graph, 'run_splunk_query_args', return_value={'structured': {'results': [
                    {'events': 1, 'valid': 1 if valid else 0, 'matched': 1}]}}) as native:
                state.update(graph.validate_regex_node(state))
            if valid:
                state.update(graph.assemble_regex_slots_node(state))
            self.assertEqual(native.call_count, 1)
        return state, requests

    def test_inherited_and_explicit_compatible_regex_follow_native_contract_and_assembly(self):
        for mode in ('inherit', 'explicit'):
            with self.subTest(mode=mode):
                state, requests = self.run_regex(mode)
                self.assertTrue(state['supported'])
                self.assertEqual(state['regex_model_resolution']['provider'], 'openai_compatible')
                self.assertEqual(state['regex_model_resolution']['connection_id'], 'vllm-lab')
                self.assertEqual(state['regex_model_resolution']['mode'], mode)
                self.assertEqual(state['regex_telemetry']['final_assembly_result'], 'passed')
                self.assertNotIn('__LEGION_REX_SLOT', state['assembled_spl'])
                self.assertEqual([r.url.path for r in requests], ['/proxy/v1/models', '/proxy/v1/chat/completions'])
                payload = json.loads(requests[-1].content)
                self.assertIn('Do not write SPL', payload['messages'][0]['content'])
                self.assertEqual(payload['model'], CONNECTION['model'])

    def test_valid_provider_json_does_not_bypass_native_regex_failure(self):
        state, _ = self.run_regex('explicit', valid=False)
        self.assertFalse(state['regex_validation']['passed'])
        self.assertEqual(graph.route_after_regex_validation(state), 'summarize')
        self.assertFalse(state.get('assembled_spl'))

    def test_wrong_capture_blocks_before_native_execution(self):
        invalid = response(); invalid['captures'][0]['field'] = 'unexpected'
        with patch.object(graph, 'run_splunk_query_args') as native:
            state, requests = self.run_regex('explicit', pattern_response=invalid)
        native.assert_not_called()
        self.assertFalse(state['supported'])
        self.assertFalse(state.get('assembled_spl'))
        self.assertEqual(len([r for r in requests if r.method == 'POST']), 1)

    def test_explicit_provider_error_never_falls_back(self):
        role = {**CONNECTION, 'role': 'regex_sme', 'mode': 'explicit', 'healthy': True, 'runtime_settings': {}}
        state = initial_state(); state.update(graph.detect_regex_slots_node(state)); state['regex_model_resolution'] = role
        with patch('scripts.model_provider_config.resolve_role_assignment', return_value=role), \
             patch('ollama_client.resolve_thinking_control', return_value=('default', 'fixture')), \
             patch.object(transport, '_request', side_effect=transport.ProviderError('provider_authentication_failed')) as request, \
             patch.object(graph, '_call_ollama_json') as writer:
            state.update(graph.generate_regex_node(state))
        self.assertEqual(state['validation_reason'], 'REGEX_PROVIDER_AUTHENTICATION_FAILED')
        self.assertEqual(request.call_count, 1)
        writer.assert_not_called()
        self.assertFalse(state['supported'])


if __name__ == '__main__': unittest.main()
