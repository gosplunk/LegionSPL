"""Optional model resolution, persistence and final execution boundaries."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.runtime_config as config
from scripts import regex_role
from scripts.query_policy import assert_no_unresolved_regex_slots, validate_query_args


class RegexRoleTests(unittest.TestCase):
    def test_old_saved_configuration_inherits_and_same_model_satisfies_both_roles(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {}, clear=True):
            path = Path(directory) / 'ui.env'
            path.write_text('OLLAMA_HOST=http://fixture\nOLLAMA_MODEL_QUERY_WRITER=writer\n')
            with mock.patch.object(config, 'UI_ENV_PATH', path):
                role = config.regex_sme_configuration()
                self.assertEqual(role['mode'], 'inherit')
                self.assertEqual(role['model'], 'writer')
                self.assertEqual(role['endpoint'], 'http://fixture')
                self.assertEqual(config.get_model_assignment('regex_sme'), config.get_model_assignment('OLLAMA_MODEL_QUERY_WRITER'))

    def test_explicit_persists_then_switches_back_to_inherit(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {}, clear=True):
            path = Path(directory) / 'ui.env'
            path.write_text('OLLAMA_MODEL_QUERY_WRITER=writer\n')
            with mock.patch.object(config, 'UI_ENV_PATH', path):
                config.write_env_file({'REGEX_SME_MODE': 'explicit', 'REGEX_SME_MODEL': 'specialist', 'REGEX_SME_HOST': 'http://remote'}, path)
                self.assertEqual(config.regex_sme_configuration()['model'], 'specialist')
                self.assertEqual(config.regex_sme_configuration()['endpoint'], 'http://remote')
                config.write_env_file({'REGEX_SME_MODE': 'inherit', 'REGEX_SME_MODEL': ''}, path)
                self.assertEqual(config.regex_sme_configuration()['model'], 'writer')
                self.assertNotIn('remote', config.regex_sme_configuration()['endpoint'])

    def test_missing_dedicated_model_and_invalid_modes_rejected(self):
        for values in ({'REGEX_SME_MODE': 'explicit'}, {'REGEX_SME_MODE': 'fallback'},
                       {'REGEX_SME_MODE': 'explicit', 'REGEX_SME_MODEL': 'tiny', 'REGEX_SME_HOST': 'http://user:secret@fixture'}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                config.validate_regex_sme_configuration(values)

    def test_recommended_stack_satisfies_optional_inherited_role(self):
        values = dict(config.DEFAULT_MODEL_ASSIGNMENTS)
        installed = list(set(values.values()))
        ready = config.model_assignment_readiness(values, installed)
        self.assertTrue(ready['complete'])
        self.assertTrue(ready['regex_sme']['ready'])
        self.assertEqual(ready['regex_sme']['mode'], 'inherit')
        self.assertEqual(len(config.expected_ollama_models(values)), len(set(values.values())))
        values.update(REGEX_SME_MODE='explicit', REGEX_SME_MODEL='tiny')
        self.assertIn('tiny', config.expected_ollama_models(values))
        self.assertFalse(config.model_assignment_readiness(values, installed)['complete'])
        self.assertTrue(config.model_assignment_readiness(values, installed + ['tiny'])['complete'])

    def resolve(self, mode='inherit', model='writer', installed=None):
        role = dict(role='regex_sme', mode=mode, provider='ollama', model=model, endpoint='http://fixture')
        with mock.patch.object(regex_role, 'regex_sme_configuration', return_value=role), mock.patch('scripts.config_health.probe_host', return_value={'status': 'pass', 'models': installed if installed is not None else [model]}), mock.patch('ollama_client.bounded_generation_options', return_value={'num_ctx': 8192, 'num_predict': 500, 'temperature': 0, 'seed': 17}) as budget, mock.patch('ollama_client.resolve_thinking_control', return_value=('disabled', 'fixture')):
            resolved = regex_role.resolve_regex_role(writer_model='writer')
        return resolved, budget

    def test_inherit_has_separate_call_role_and_writer_runtime(self):
        resolved, budget = self.resolve()
        self.assertTrue(resolved['healthy'])
        budget.assert_called_once_with('writer')
        with mock.patch('ollama_client.call_ollama_json', return_value={'slot_id': 'rx0'}) as call:
            regex_role.call_regex_json(resolved, 'regex prompt', {'slot_id': 'rx0'})
        self.assertEqual(call.call_args.kwargs['model'], 'writer')
        self.assertEqual(call.call_args.kwargs['call_role'], 'regex_sme')
        self.assertEqual(call.call_args.kwargs['system_prompt'], 'regex prompt')
        self.assertTrue(call.call_args.kwargs['strict_response'])
        self.assertEqual(call.call_args.kwargs['generation_options']['num_ctx'], 8192)
        self.assertEqual(call.call_args.kwargs['thinking_control'], 'disabled')

    def test_explicit_healthy_routes_only_dedicated_and_unhealthy_never_falls_back(self):
        resolved, budget = self.resolve('explicit', 'tiny')
        budget.assert_called_once_with('regex_sme')
        with mock.patch('ollama_client.call_ollama_json', return_value={}) as call:
            regex_role.call_regex_json(resolved, 'prompt', {})
        self.assertEqual(call.call_args.kwargs['model'], 'tiny')
        unavailable, _ = self.resolve('explicit', 'tiny', ['writer'])
        self.assertEqual(unavailable['model'], 'tiny')
        self.assertEqual(unavailable['health_result'], 'model_missing')
        with mock.patch('ollama_client.call_ollama_json') as call, self.assertRaisesRegex(RuntimeError, 'regex_sme_unavailable'):
            regex_role.call_regex_json(unavailable, 'prompt', {})
        call.assert_not_called()

    def test_provider_failures_expose_fixed_codes_without_fallback_or_response_prose(self):
        import httpx
        resolution, _ = self.resolve('explicit', 'tiny')
        for status, code in ((400, 'REGEX_PROVIDER_REQUEST_REJECTED'), (401, 'REGEX_PROVIDER_AUTHENTICATION_FAILED'), (503, 'REGEX_PROVIDER_UNAVAILABLE')):
            request = httpx.Request('POST', 'http://fixture/api/chat')
            failure = httpx.HTTPStatusError('private-provider-response', request=request, response=httpx.Response(status, request=request))
            with self.subTest(status=status), mock.patch('ollama_client.call_ollama_json', side_effect=failure) as call:
                with self.assertRaises(regex_role.RegexRoleError) as raised:
                    regex_role.call_regex_json(resolution, 'prompt', {})
                self.assertEqual(str(raised.exception), code)
                self.assertEqual(call.call_count, 1)
                self.assertEqual(call.call_args.kwargs['model'], 'tiny')
        for failure, code in ((httpx.ReadTimeout('private-timeout'), 'REGEX_GENERATION_TIMEOUT'), (ValueError('private-response'), 'REGEX_RESPONSE_MALFORMED')):
            with mock.patch('ollama_client.call_ollama_json', side_effect=failure):
                with self.assertRaisesRegex(regex_role.RegexRoleError, code):
                    regex_role.call_regex_json(resolution, 'prompt', {})

    def test_misconfigured_explicit_resolution_retains_mode_without_private_url(self):
        role = {'role': 'regex_sme', 'mode': 'explicit', 'provider': 'ollama',
                'model': 'tiny', 'endpoint': 'http://user:private-secret@fixture'}
        with mock.patch.object(regex_role, 'regex_sme_configuration', return_value=role):
            resolution = regex_role.resolve_regex_role()
        self.assertEqual(resolution['mode'], 'explicit')
        self.assertEqual(resolution['role'], 'regex_sme')
        self.assertFalse(resolution['healthy'])
        self.assertEqual(resolution['health_result'], 'misconfigured')
        self.assertNotIn('private-secret', json.dumps(resolution))

    def test_run_freezes_role_assignment_and_endpoint(self):
        values = {'REGEX_SME_MODE': 'explicit', 'REGEX_SME_MODEL': 'first', 'REGEX_SME_HOST': 'http://first', 'OLLAMA_HOST': 'http://primary'}
        with mock.patch.dict(os.environ, values), config.investigation_model_assignments():
            with mock.patch.dict(os.environ, {'REGEX_SME_MODEL': 'second', 'REGEX_SME_HOST': 'http://second'}):
                self.assertEqual(config.regex_sme_configuration()['model'], 'first')
                self.assertEqual(config.regex_sme_configuration()['endpoint'], 'http://first')

    def test_inherited_runtime_stays_identical_when_configuration_changes_between_calls(self):
        import ollama_client
        values = {'REGEX_SME_MODE': 'inherit', 'OLLAMA_HOST': 'http://first',
                  'OLLAMA_WRITER_NUM_PREDICT': '4096', 'OLLAMA_WRITER_THINKING_CONTROL': 'disabled',
                  'OLLAMA_STRUCTURED_SEED': '29', 'OLLAMA_KEEP_ALIVE': '5m'}
        with mock.patch.dict(os.environ, values), config.investigation_model_assignments():
            writer_options = ollama_client.bounded_generation_options('writer')
            with mock.patch.dict(os.environ, {'OLLAMA_HOST': 'http://second', 'OLLAMA_WRITER_NUM_PREDICT': '8192', 'OLLAMA_STRUCTURED_SEED': '42', 'OLLAMA_WRITER_THINKING_CONTROL': 'enabled', 'OLLAMA_KEEP_ALIVE': '0'}):
                resolution = regex_role.resolve_regex_role(writer_model='writer', check_health=False)
                self.assertEqual(resolution['runtime_settings']['generation_options'], writer_options)
                self.assertEqual(resolution['runtime_settings']['thinking_control'], 'disabled')
                self.assertEqual(resolution['runtime_settings']['keep_alive'], '5m')
                self.assertEqual(resolution['endpoint'], 'http://first')
                self.assertEqual(config.get_ollama_host(), 'http://first')

    def test_regex_evidence_uses_existing_trace_redaction(self):
        from scripts.intent_fidelity_trace import _bounded
        trace = _bounded({'request': {'slot_id': 'rx0', 'representative_events': ['private-event']},
                          'field_samples_exact': {'user': ['private-field-value']},
                          'raw_events': ['private-raw-event']})
        self.assertEqual(trace, {'request': {'slot_id': 'rx0'}})

    def test_unresolved_sentinel_blocked_before_any_mcp_work(self):
        from scripts import minimal_question_to_answer as runner
        query = 'search index=fixture | rex "__LEGION_REX_SLOT_rx0__"'
        with self.assertRaisesRegex(ValueError, 'unresolved_regex_slot'):
            assert_no_unresolved_regex_slots(query)
        self.assertEqual(validate_query_args({'query': query})[1], 'unresolved_regex_slot')
        with mock.patch.object(runner, '_run_mcp_tool') as dispatch, self.assertRaises(ValueError):
            runner.run_splunk_query_args({'query': query})
        dispatch.assert_not_called()
        with mock.patch.object(runner, '_mcp_headers') as headers, self.assertRaises(ValueError):
            runner._run_mcp_tool('splunk_run_query', {'query': query})
        headers.assert_not_called()


if __name__ == '__main__':
    unittest.main()
