"""Deterministic provider wire fixtures; these are not live vLLM qualification."""
from __future__ import annotations

import json
import threading
import unittest
from unittest.mock import patch

import httpx

import ollama_client
from scripts import model_provider_transport as transport
from scripts.inference_capabilities import CapabilityError, invalidate_capabilities
from scripts.investigation_context import CANCEL, InvestigationCancelled

CONNECTION = {'provider': 'openai_compatible', 'connection_id': 'vllm-lab',
              'endpoint': 'http://fixture/proxy/v1', 'api_key': 'fixture-secret',
              'verify_tls': True, 'model': 'organization/Exact.Model-v1', 'assignment_explicit': True,
              'capability_overrides': {'json_schema': True}}
SCHEMA = {'type': 'object', 'properties': {'ok': {'type': 'boolean'}},
          'required': ['ok'], 'additionalProperties': False}


def completion(content='{"ok":true}', *, reason='stop', reasoning='private draft'):
    return {'model': 'organization/Exact.Model-v1', 'choices': [{'finish_reason': reason,
            'message': {'role': 'assistant', 'content': content, 'reasoning_content': reasoning}}],
            'usage': {'prompt_tokens': 8, 'completion_tokens': 4}}


class ProviderTransportTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        invalidate_capabilities()
        from scripts.inference_capabilities import resolve_capabilities
        def fixture_capabilities(connection, model, **kwargs):
            # Metadata is deterministic and never contacts an inference host.
            def metadata(connection, path, **kwargs):
                return {'version': 'fixture-runner'} if path == '/api/version' else {
                    'capabilities': ['completion'], 'model_info': {}}
            return resolve_capabilities(connection, model, fetch=metadata, **kwargs)
        patcher = patch('scripts.inference_capabilities.resolve_capabilities', side_effect=fixture_capabilities)
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self, handler):
        def record(request):
            self.requests.append(request)
            return handler(request)
        return patch.object(transport, 'bounded_http_client', side_effect=lambda **kwargs:
                            httpx.Client(transport=httpx.MockTransport(record)))

    def call(self, **kwargs):
        args = dict(connection=CONNECTION, model=CONNECTION['model'], system_prompt='Preserved system',
                    user_payload={'test': 'synthetic'}, timeout=2, call_role='writer',
                    response_schema=SCHEMA, generation_options={'num_predict': 128, 'num_ctx': 16384,
                                                                 'temperature': 0, 'seed': 17})
        args.update(kwargs)
        return transport.call_compatible_json(**args)

    def test_fenced_writer_checks_schema_and_preserves_content(self):
        from scripts.tests.test_writer_json import RAW, TOOL, fenced
        with self.client(lambda request: httpx.Response(200, json=completion(fenced(RAW)))):
            result = self.call(response_schema={'type': 'object'})
            self.assertEqual(result['tool_args'], TOOL['tool_args'])
            self.assertEqual(result['_raw_text_preview'], fenced(RAW))
            with self.assertRaisesRegex(transport.ProviderError, 'provider_response_contract_invalid'):
                self.call()
        self.assertEqual(len(self.requests), 2)

    def test_exact_native_id_prefix_auth_schema_options_and_reasoning(self):
        with self.client(lambda request: httpx.Response(200, json=completion())):
            result = self.call()
        req = self.requests[0]
        payload = json.loads(req.content)
        self.assertEqual(str(req.url), 'http://fixture/proxy/v1/chat/completions')
        self.assertEqual(req.headers['Authorization'], 'Bearer fixture-secret')
        self.assertEqual(payload['model'], CONNECTION['model'])
        self.assertEqual(payload['messages'][0]['content'], 'Preserved system')
        self.assertEqual(payload['response_format']['json_schema']['schema'], SCHEMA)
        self.assertEqual(payload['max_tokens'], 128)
        for key in ('keep_alive', 'num_ctx', 'options', 'think'):
            self.assertNotIn(key, payload)
        self.assertEqual(result['ok'], True)
        self.assertNotIn('private draft', json.dumps(result))
        self.assertEqual(result['_model_connection_id'], 'vllm-lab')
        self.assertEqual(result['_model_usage']['prompt_eval_count'], 8)
        self.assertIsNone(result['_model_usage']['load_duration_ms'])

    def test_prefix_normalization(self):
        for url, expected in [('https://host', 'https://host/v1'), ('https://host/v1/', 'https://host/v1'),
                              ('https://host/proxy', 'https://host/proxy/v1'),
                              ('https://host/proxy/v1', 'https://host/proxy/v1')]:
            self.assertEqual(transport.compatible_api_root(url), expected)
        for url in ('file:///etc/passwd', 'http://user:secret@host', 'http://host?v=1',
                    'http://host/v1/chat/completions', 'http://host/v1/models'):
            with self.assertRaises(transport.ProviderError):
                transport.compatible_api_root(url)

    def test_strict_schema_validation_is_not_http_or_json_success(self):
        for content, code in [('not json', 'malformed_structured'), ('[]', 'expected_json_object'),
                              ('{}', 'contract_invalid'), ('{"ok":"true"}', 'contract_invalid'),
                              ('{"ok":true,"extra":1}', 'contract_invalid')]:
            with self.subTest(content=content), self.client(lambda request: httpx.Response(200, json=completion(content))):
                with self.assertRaisesRegex(transport.ProviderError, code):
                    self.call()

    def test_strict_response_contains_only_specialist_fields(self):
        with self.client(lambda request: httpx.Response(200, json=completion())):
            self.assertEqual(self.call(strict_response=True), {'ok': True})

    def test_reasoning_only_never_becomes_final_answer(self):
        with self.client(lambda request: httpx.Response(200, json=completion(None, reasoning='{"ok":true}'))):
            with self.assertRaisesRegex(transport.ProviderError, 'missing_final_answer'):
                self.call()

    def test_truncation_refusal_and_tool_calls_reject(self):
        rows = [completion(reason='length'), completion(reason=None), completion(reason='tool_calls')]
        refused = completion(); refused['choices'][0]['message']['refusal'] = 'private'
        tool = completion(); tool['choices'][0]['message']['tool_calls'] = [{'name': 'unsafe'}]
        for body in rows + [refused, tool]:
            with self.client(lambda request: httpx.Response(200, json=body)), self.assertRaises(transport.ProviderError):
                self.call()

    def test_errors_are_sanitized_and_requests_never_retry(self):
        for status, code in ((401, 'authentication_failed'), (403, 'authentication_failed'),
                             (404, 'model_or_endpoint_missing'), (429, 'rate_limited'),
                             (400, 'structured_output_unsupported'), (503, 'unavailable')):
            self.requests.clear()
            with self.subTest(status=status), self.client(lambda request: httpx.Response(status, text='fixture-secret raw event')):
                with self.assertRaisesRegex(transport.ProviderError, code) as raised:
                    self.call()
                self.assertNotIn('fixture-secret', str(raised.exception))
            self.assertEqual(len(self.requests), 1)

    def test_timeout_and_disconnect_no_retry(self):
        for error, code in ((httpx.ReadTimeout('secret'), 'timeout'), (httpx.ConnectError('secret'), 'connection_failed')):
            self.requests.clear()
            def fail(request): raise error
            with self.client(fail), self.assertRaisesRegex(transport.ProviderError, code):
                self.call()
            self.assertEqual(len(self.requests), 1)

    def test_cancellation_before_call_sends_nothing(self):
        event = threading.Event(); event.set(); token = CANCEL.set(event)
        try:
            with self.client(lambda request: httpx.Response(200, json=completion())), self.assertRaises(InvestigationCancelled):
                self.call()
            self.assertEqual(self.requests, [])
        finally:
            CANCEL.reset(token)

    def test_same_socket_deadline_and_cancellation_without_retries(self):
        import time
        from scripts.tests import test_bounded_http_lifecycle as lifecycle
        server = lifecycle._Server(('127.0.0.1', 0), lifecycle._Handler)
        server.requests = []
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
        thread.start()
        connection = {**CONNECTION, 'endpoint': f'http://127.0.0.1:{server.server_port}/v1'}
        try:
            started = time.monotonic()
            with self.assertRaisesRegex(transport.ProviderError, 'timeout'):
                transport._request(connection, '/chat/completions', payload={}, timeout=.2, trust_env=False)
            self.assertLess(time.monotonic() - started, .8)
            self.assertEqual(len(server.requests), 1)
            event = threading.Event(); token = CANCEL.set(event); timer = threading.Timer(.1, event.set)
            try:
                timer.start(); started = time.monotonic()
                with self.assertRaises(InvestigationCancelled):
                    transport._request(connection, '/chat/completions', payload={}, timeout=2, trust_env=False)
                self.assertLess(time.monotonic() - started, .8)
                self.assertEqual(len(server.requests), 2)
            finally:
                timer.cancel(); CANCEL.reset(token)
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=1)

    def test_required_unsupported_thinking_control_has_clear_error(self):
        with self.client(lambda request: httpx.Response(200, json=completion())), self.assertRaisesRegex((transport.ProviderError, CapabilityError), 'control_unsupported'):
            self.call(thinking_control='disabled')
        self.assertEqual(self.requests, [])

    def test_no_ollama_calls_via_shared_entry(self):
        with patch('scripts.model_provider_config.resolve_role_assignment', return_value=CONNECTION), \
             self.client(lambda request: httpx.Response(200, json=completion())), \
             patch.object(ollama_client, 'bounded_http_client') as ollama_http:
            result = ollama_client.call_ollama_json(model='stale-ollama-tag', system_prompt='system',
                user_payload={}, call_role='writer', response_schema=SCHEMA, thinking_control='default')
        ollama_http.assert_not_called()
        self.assertEqual(result['_model_id'], CONNECTION['model'])
        self.assertTrue(all('/api/' not in str(r.url) for r in self.requests))

    def test_migrated_ollama_fallback_uses_selected_candidate_and_named_endpoint(self):
        role = {**CONNECTION, 'provider': 'ollama', 'connection_id': 'migrated-local',
                'endpoint': 'http://edited-ollama', 'model': 'fallback-a, fallback-b', 'legacy_fallback_list': True}
        requests = []
        def handler(request):
            requests.append(request)
            return httpx.Response(200, json={'done': True, 'done_reason': 'stop', 'message': {'content': '{"ok":true}'}})
        with patch('scripts.model_provider_config.resolve_role_assignment', return_value=role), \
             patch.object(ollama_client, 'bounded_http_client', side_effect=lambda **kwargs: httpx.Client(transport=httpx.MockTransport(handler))):
            for call_role in ('planner_fallback', 'planner_fallback_repair'):
                result = ollama_client.call_ollama_json(model='fallback-b', system_prompt='test', user_payload={},
                                                       call_role=call_role, thinking_control='default')
                self.assertTrue(result['ok'])
                self.assertEqual(result['_model_connection_id'], 'migrated-local')
            with self.assertRaisesRegex(ValueError, 'configured_planner_fallback_candidate_required'):
                ollama_client.call_ollama_json(model='unassigned', system_prompt='test', user_payload={}, call_role='planner_fallback')
        self.assertEqual(len(requests), 2)
        for request in requests:
            self.assertEqual(str(request.url), 'http://edited-ollama/api/chat')
            self.assertEqual(json.loads(request.content)['model'], 'fallback-b')

    def test_ollama_credentials_and_tls_are_bound_to_actual_endpoint(self):
        import os
        from types import SimpleNamespace
        origin = 'https://original-ollama'
        other = 'http://override-ollama'
        role = {**CONNECTION, 'provider': 'ollama', 'connection_id': 'original',
                'endpoint': origin, 'model': 'fixture-model', 'assignment_explicit': False, 'verify_tls': False}
        nodes = [SimpleNamespace(id='original', ollama_url=origin), SimpleNamespace(id='override', ollama_url=other)]
        requests, settings = [], []
        def handler(request):
            requests.append(request)
            body = {'models': [{'name': 'fixture-model'}]} if request.method == 'GET' else {
                'done': True, 'done_reason': 'stop', 'message': {'content': '{"ok":true}'}}
            return httpx.Response(200, json=body)
        def client(**kwargs):
            settings.append(kwargs)
            return httpx.Client(transport=httpx.MockTransport(handler))
        with patch('scripts.model_provider_config.resolve_role_assignment', return_value=role), \
             patch.object(ollama_client, 'NodeRegistry') as registry, \
             patch.object(ollama_client, 'bounded_http_client', side_effect=client), \
             patch.dict(os.environ, {'AGTSMITH_VERIFY_INSTALLED_MODELS': '1'}):
            registry.return_value.primary.return_value = nodes[0]
            registry.return_value.list.return_value = nodes
            for host, expected_id in ((origin, 'original'), (other, 'override')):
                result = ollama_client.call_ollama_json(model='fixture-model', host=host, system_prompt='test',
                    user_payload={}, call_role='writer', thinking_control='default')
                self.assertEqual(result['_model_connection_id'], expected_id)
                self.assertEqual(result['_inference_node_id'], expected_id)
        self.assertEqual(len(requests), 4)
        for request in requests[:2]:
            self.assertEqual(request.headers['Authorization'], 'Bearer fixture-secret')
        for request in requests[2:]:
            self.assertNotIn('Authorization', request.headers)
        self.assertEqual([row['verify'] for row in settings], [False, False, True, True])
        self.assertEqual([r.url.path for r in requests], ['/api/tags', '/api/chat', '/api/tags', '/api/chat'])

    def test_named_ollama_regex_health_uses_bound_auth_and_tls(self):
        from scripts import regex_role
        role = {**CONNECTION, 'provider': 'ollama', 'mode': 'explicit', 'endpoint': 'https://ollama',
                'model': 'regex-model', 'verify_tls': False}
        client_settings = []
        def handler(request):
            self.requests.append(request)
            return httpx.Response(200, json={'models': [{'name': 'regex-model'}]})
        def client(**kwargs):
            client_settings.append(kwargs)
            return httpx.Client(transport=httpx.MockTransport(handler))
        with patch.object(regex_role, 'regex_sme_configuration', return_value=role), \
             patch('scripts.model_provider_config.resolve_role_assignment', return_value=role), \
             patch.object(transport, 'bounded_http_client', side_effect=client):
            result = regex_role.resolve_regex_role()
        self.assertTrue(result['healthy'])
        self.assertNotIn('fixture-secret', json.dumps(result))
        self.assertEqual(self.requests[0].headers['Authorization'], 'Bearer fixture-secret')
        self.assertFalse(client_settings[0]['verify'])
        self.assertFalse(client_settings[0]['trust_env'])

    def test_discovery_exact_ids_and_no_key_return(self):
        with self.client(lambda request: httpx.Response(200, json={'data': [{'id': 'org/model'}, {'id': 'org/model:raw'}]})):
            result = transport.discover_connection(CONNECTION)
        self.assertEqual(result['models'], ['org/model', 'org/model:raw'])
        self.assertNotIn('fixture-secret', json.dumps(result))

    def test_discovery_failure_manual_generation_and_schema_are_separate(self):
        def handler(request):
            if request.method == 'GET': return httpx.Response(404)
            return httpx.Response(200, json=completion('{"qualified":true}'))
        with self.client(handler):
            result = transport.qualify_connection(CONNECTION, 'manual/exact')
        self.assertEqual(result['discovery']['status'], 'fail')
        self.assertEqual(result['generation']['status'], 'pass')
        self.assertEqual(result['structured_output']['status'], 'pass')
        posts = [json.loads(r.content) for r in self.requests if r.method == 'POST']
        self.assertNotIn('response_format', posts[0])
        self.assertEqual(posts[1]['response_format']['type'], 'json_schema')
        self.assertIn('false', posts[1]['messages'][1]['content'])
        self.assertEqual(posts[0]['model'], 'manual/exact')

    def test_generation_success_does_not_imply_structured_qualification(self):
        def handler(request):
            if request.method == 'GET': return httpx.Response(200, json={'data': []})
            if 'response_format' in json.loads(request.content): return httpx.Response(400)
            return httpx.Response(200, json=completion('{"qualified":true}'))
        with self.client(handler):
            result = transport.qualify_connection(CONNECTION, 'manual/exact')
        self.assertEqual(result['generation']['status'], 'pass')
        self.assertEqual(result['structured_output']['status'], 'fail')
        self.assertEqual(result['status'], 'fail')

    def test_plain_text_legacy_summary_uses_assigned_connection(self):
        with patch('scripts.model_provider_config.resolve_role_assignment', return_value=CONNECTION), \
             self.client(lambda request: httpx.Response(200, json=completion('Synthetic summary'))):
            result = transport.call_model_text(model='legacy', prompt='Original prompt', call_role='final_summary')
        self.assertEqual(result, 'Synthetic summary')
        payload = json.loads(self.requests[0].content)
        self.assertEqual(payload['messages'][1]['content'], 'Original prompt')
        self.assertEqual(payload['model'], CONNECTION['model'])

    def test_compatible_connections_never_receive_ollama_management_calls(self):
        from types import SimpleNamespace
        node = SimpleNamespace(provider_type='openai_compatible', endpoint=CONNECTION['endpoint'])
        with patch.object(ollama_client, 'NodeRegistry') as registry, patch.object(ollama_client.httpx, 'Client') as client:
            registry.return_value.list.return_value = [node]
            self.assertEqual(ollama_client.list_loaded_ollama_models(host=node.endpoint), [])
            self.assertEqual(ollama_client.warm_ollama_models(['model'], host=node.endpoint)['errors'], ['provider_lifecycle_endpoint_managed'])
            ollama_client.release_ollama_vram(['model'], host=node.endpoint)
        client.assert_not_called()

    def test_warm_defaults_only_include_roles_on_selected_ollama_endpoint(self):
        assignments = {'planner': {**CONNECTION}, 'writer': {**CONNECTION, 'provider': 'ollama',
                       'endpoint': 'http://ollama', 'model': 'writer-local'}}
        with patch('scripts.model_provider_config.resolve_role_assignment', side_effect=lambda role: assignments[role]), \
             patch.object(ollama_client, '_ollama_management_supported', return_value=True), \
             patch.object(ollama_client.httpx, 'Client') as client:
            result = ollama_client.warm_ollama_models(host='http://ollama')
            posts = client.return_value.__enter__.return_value.post.call_args_list
            self.assertEqual([call.kwargs['json']['model'] for call in posts], ['writer-local'])
            self.assertEqual(result['warmed'], ['writer-local'])
            client.reset_mock()
            result = ollama_client.warm_ollama_models(host='http://unassigned')
            self.assertEqual(result['errors'], ['no_warm_models_configured'])
            client.assert_not_called()

    def test_public_trace_preserves_identity_but_not_secret(self):
        from scripts.public_result_projection import _public_call_ledgers
        view = {}
        _public_call_ledgers({'actual_model_calls': [{'role': 'writer', 'model': 'same', 'node_id': 'a',
          'metrics': {'provider': 'openai_compatible', 'connection_id': 'a', 'resolved_model': 'same',
                      'api_key': 'fixture-secret', 'retries': 0, 'lifecycle': 'endpoint_managed'}}]}, view)
        self.assertEqual(view['actual_model_calls'][0]['metrics']['connection_id'], 'a')
        self.assertNotIn('fixture-secret', json.dumps(view))


if __name__ == '__main__': unittest.main()
