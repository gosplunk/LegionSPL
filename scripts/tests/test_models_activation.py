"""Saved Models settings and actual next-investigation routing stay distinct."""
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import scripts.runtime_config as runtime
with mock.patch.dict(sys.modules):
    from scripts.tests.test_config_health_api import wus

WRITER = 'OLLAMA_MODEL_QUERY_WRITER'


class ModelsActivationTests(unittest.TestCase):
    @contextmanager
    def fixture(self, *, environment=None):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, environment or {}, clear=True):
            path = Path(directory)/'ui.env'
            saved = {'OLLAMA_HOST':'http://fixture:11434', WRITER:'saved-model',
                     'REGEX_SME_MODE':'inherit', 'SOC_UI_SESSION_TIMEOUT_MIN':'121'}
            runtime.write_env_file(saved, path)
            with mock.patch.object(runtime, 'UI_ENV_PATH', path), mock.patch.object(wus, 'UI_ENV_PATH', path), mock.patch.object(wus, 'get_model_assignment', side_effect=runtime.get_model_assignment), mock.patch.object(wus, 'get_runtime_setting', side_effect=runtime.get_runtime_setting), mock.patch.object(wus, 'get_ollama_host', side_effect=runtime.get_ollama_host), mock.patch.object(wus, '_auto_detect_splunk_web_url', return_value=''), mock.patch.object(wus, '_CONFIG_HEALTH') as health, mock.patch.object(wus, '_config_snapshot', side_effect=lambda:{'values': runtime.parse_env_file(path)[1]}), mock.patch.object(wus, 'write_env_file', side_effect=runtime.write_env_file) as write:
                health.get.return_value={'hosts':[], 'checks':[], 'checking':True}
                yield path, saved, write

    def post(self, values):
        body=json.dumps({'values':values}).encode()
        handler=object.__new__(wus.Handler)
        handler.headers={'Content-Length':str(len(body))}
        handler.rfile=io.BytesIO(body)
        handler._require_ops_role=mock.Mock(return_value=True)
        handler._json=mock.Mock()
        handler._api_config_runtime_post()
        return handler._json.call_args.args

    def test_initial_and_reload_report_actual_runtime_not_just_persisted_selection(self):
        with self.fixture(environment={WRITER:'environment-override'}) as (path,saved,_):
            state=wus._model_activation_snapshot(saved)
            self.assertEqual(state['active_model_assignments'][WRITER],'environment-override')
            self.assertEqual(state['active_model_assignments']['REGEX_SME_MODEL'],'environment-override')
            self.assertEqual(state['model_activation']['status'],'mismatch')
            self.assertEqual(wus._model_activation_snapshot(runtime.parse_env_file(path)[1]),state)
            self.assertEqual(saved[WRITER],'saved-model')

    def test_success_requires_runtime_confirmation_and_preserves_unrelated_settings(self):
        with self.fixture() as (path,_,write):
            status,result=self.post({WRITER:'new-model'})
            self.assertEqual(status,200)
            self.assertEqual(result['model_activation']['status'],'active')
            self.assertEqual(result['active_model_assignments'][WRITER],'new-model')
            self.assertEqual(result['active_model_assignments']['REGEX_SME_MODEL'],'new-model')
            self.assertEqual(result['model_activation']['scope'],'new_investigations_in_this_process')
            reloaded=runtime.parse_env_file(path)[1]
            self.assertEqual(reloaded['SOC_UI_SESSION_TIMEOUT_MIN'],'121')
            self.assertEqual(wus._model_activation_snapshot(reloaded)['model_activation']['status'],'active')
            write.assert_called_once()

    def test_save_failure_preserves_active_configuration_without_exception_prose(self):
        with self.fixture() as (path,_,write):
            write.side_effect=OSError('private filesystem diagnostic')
            status,result=self.post({WRITER:'new-model'})
            self.assertEqual(status,500)
            self.assertEqual(result['active_model_assignments'][WRITER],'saved-model')
            self.assertEqual(runtime.parse_env_file(path)[1][WRITER],'saved-model')
            self.assertNotIn('private filesystem',json.dumps(result))

    def test_activation_failure_keeps_runtime_assignment_visible_and_saved_mismatch_on_reload(self):
        with self.fixture(environment={WRITER:'saved-model'}) as (path,_,_):
            with mock.patch.object(os.environ,'update',side_effect=RuntimeError('private activation diagnostic')):
                status,result=self.post({WRITER:'new-model'})
            self.assertEqual(status,500)
            self.assertEqual(result['model_activation']['status'],'failed')
            self.assertEqual(result['active_model_assignments'][WRITER],'saved-model')
            self.assertEqual(runtime.parse_env_file(path)[1][WRITER],'new-model')
            self.assertEqual(wus._model_activation_snapshot(runtime.parse_env_file(path)[1])['model_activation']['status'],'mismatch')
            self.assertNotIn('private activation',json.dumps(result))

    def test_runtime_mismatch_is_an_error_even_after_persistence(self):
        with self.fixture():
            with mock.patch.object(wus,'get_model_assignment',return_value='still-active-old'):
                status,result=self.post({WRITER:'new-model'})
            self.assertEqual(status,409)
            self.assertEqual(result['active_model_assignments'][WRITER],'still-active-old')
            self.assertEqual(result['model_activation']['status'],'mismatch')

    def test_active_descriptor_excludes_url_credentials(self):
        with self.fixture(environment={'OLLAMA_HOST':'http://user:fixture-secret@fixture:11434'}):
            state=wus._model_activation_snapshot({'OLLAMA_HOST':'http://user:fixture-secret@fixture:11434',WRITER:'saved-model'})
            self.assertEqual(state['model_activation']['roles'][WRITER]['endpoint'],'http://fixture:11434')
            self.assertNotIn('fixture-secret',json.dumps(state))


if __name__=='__main__':
    unittest.main()
