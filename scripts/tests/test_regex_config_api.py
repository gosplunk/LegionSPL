"""Regex role API updates preserve existing configuration and secret handling."""
import io
import json
import os
import sys
import unittest
from unittest import mock

with mock.patch.dict(sys.modules):
    from scripts.tests.test_config_health_api import wus


class RegexConfigApiTests(unittest.TestCase):
    def save(self, values, current=None):
        body = json.dumps({'values': values}).encode()
        handler = object.__new__(wus.Handler)
        handler.headers = {'Content-Length': str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler._require_ops_role = mock.Mock(return_value=True)
        handler._json = mock.Mock()
        snapshot = {'values': {'OLLAMA_HOST': 'http://fixture', 'OLLAMA_MODEL_QUERY_WRITER': 'writer', 'OLLAMA_MODEL_QUERY_REPAIR': 'special-repair', **(current or {})}}
        with mock.patch.object(wus, '_config_snapshot', return_value=snapshot), mock.patch.object(wus, '_auto_detect_splunk_web_url', return_value=''), mock.patch.object(wus, '_CONFIG_HEALTH') as health, mock.patch.object(wus, 'write_env_file') as write, mock.patch.dict(wus.get_model_assignment.__globals__, {'parse_env_file': lambda *args, **kwargs: ([], {})}), mock.patch.object(wus, 'get_ollama_host', side_effect=lambda:os.environ.get('OLLAMA_HOST', 'http://fixture')), mock.patch.object(wus, 'get_runtime_setting', side_effect=lambda key,default='':os.environ.get(key,default)), mock.patch.dict(os.environ, {}, clear=True):
            health.get.return_value = {'checks': [], 'hosts': []}
            handler._api_config_runtime_post()
        return handler._json.call_args.args, write

    def test_dedicated_assignment_persists_with_other_assignments_intact(self):
        result, write = self.save({'REGEX_SME_MODE': 'explicit', 'REGEX_SME_MODEL': 'tiny', 'REGEX_SME_HOST': 'http://remote'})
        self.assertEqual(result[0], 200)
        saved = write.call_args.args[0]
        self.assertEqual(saved['REGEX_SME_MODEL'], 'tiny')
        self.assertEqual(saved['REGEX_SME_HOST'], 'http://remote')
        self.assertEqual(saved['OLLAMA_MODEL_QUERY_WRITER'], 'writer')
        self.assertEqual(saved['OLLAMA_MODEL_QUERY_REPAIR'], 'special-repair')
        self.assertNotIn('SPLUNK_LAB_BEARER_TOKEN', saved)

    def test_switch_to_inherit_clears_dedicated_tag(self):
        result, write = self.save({'REGEX_SME_MODE': 'inherit'}, {'REGEX_SME_MODE': 'explicit', 'REGEX_SME_MODEL': 'tiny'})
        self.assertEqual(result[0], 200)
        self.assertEqual(write.call_args.args[0]['REGEX_SME_MODEL'], '')
        self.assertEqual(write.call_args.args[0]['REGEX_SME_MODE'], 'inherit')

    def test_invalid_or_missing_explicit_assignment_rejected_before_writing(self):
        for values in ({'REGEX_SME_MODE': 'explicit'}, {'REGEX_SME_MODE': 'invalid'}, {'REGEX_SME_MODE': 'explicit', 'REGEX_SME_MODEL': 'tiny', 'REGEX_SME_HOST': 'https://user:secret@fixture'}):
            with self.subTest(values=values):
                result, write = self.save(values)
                self.assertEqual(result[0], 400)
                write.assert_not_called()
                self.assertNotIn('secret', json.dumps(result))

    def test_old_config_snapshot_returns_inherit_default_without_network_discovery(self):
        with mock.patch.object(wus, 'parse_env_file', return_value=([], {})), mock.patch.object(wus, '_CONFIG_HEALTH') as health:
            health.get.return_value = {'checks': [], 'hosts': [], 'checking': True}
            response = wus._config_snapshot()
        self.assertEqual(response['values']['REGEX_SME_MODE'], 'inherit')
        self.assertEqual(response['regex_sme']['mode'], 'inherit')
        self.assertEqual(response['regex_sme']['role'], 'regex_sme')


if __name__ == '__main__':
    unittest.main()
