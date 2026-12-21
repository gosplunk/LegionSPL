"""Configuration persistence and secret boundaries, using isolated fixtures."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS_ROOT))
spec = importlib.util.spec_from_file_location('test_web_ui_layout', SCRIPTS_ROOT/'tests'/'test_web_ui_layout.py')
layout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(layout)
with mock.patch.dict(sys.modules):
    layout._install_stub_modules()
    sys.modules.pop('web_ui_server', None)
    import web_ui_server as wus


class HealthApiTests(unittest.TestCase):
    def handler(self, values):
        body = json.dumps({'values': values}).encode()
        handler = object.__new__(wus.Handler)
        handler.headers = {'Content-Length':str(len(body))}
        handler.rfile = io.BytesIO(body)
        handler._require_ops_role = mock.Mock(return_value=True)
        handler._json = mock.Mock()
        return handler

    def test_secret_retention_replacement_and_explicit_clear(self):
        current = {'values': {'SPLUNK_LAB_BEARER_TOKEN':wus.TOKEN_MASK_SENTINEL,
                              'OLLAMA_HOST':'http://fixture', 'OLLAMA_MODEL_QUERY_WRITER':'existing-writer',
                              'OLLAMA_MODEL_QUERY_REPAIR':'specialized-repair',
                              'SOC_UI_SESSION_TIMEOUT_MIN':'121'}}
        for supplied, expected in ((None, None), (wus.TOKEN_MASK_SENTINEL,'retained-secret'),
                                   ('••••••••','retained-secret'), ('********','retained-secret'),
                                   ('replacement-secret','replacement-secret'), ('','')):
            with self.subTest(supplied=supplied):
                values = {'OLLAMA_HOST':'http://new-fixture'}
                if supplied is not None:
                    values['SPLUNK_LAB_BEARER_TOKEN']=supplied
                handler=self.handler(values)
                with mock.patch.object(wus,'_config_snapshot',return_value=current), mock.patch.object(wus,'get_runtime_secret',return_value='retained-secret'), mock.patch.object(wus,'_auto_detect_splunk_web_url',return_value=''), mock.patch.object(wus,'_CONFIG_HEALTH') as coordinator, mock.patch.object(wus,'write_env_file') as write, mock.patch.object(wus,'_maybe_trigger_environment_profile_bootstrap') as bootstrap, mock.patch.dict(wus.get_model_assignment.__globals__, {'parse_env_file': lambda *args, **kwargs: ([], {})}), mock.patch.object(wus,'get_ollama_host',side_effect=lambda:os.environ.get('OLLAMA_HOST','http://fixture')), mock.patch.object(wus,'get_runtime_setting',side_effect=lambda key,default='':os.environ.get(key,default)), mock.patch.dict(os.environ,{},clear=True):
                    coordinator.get.return_value={'checks':[],'hosts':[],'checking':True}
                    handler._api_config_runtime_post()
                    updates=write.call_args.args[0]
                    self.assertEqual(updates.get('SPLUNK_LAB_BEARER_TOKEN'),expected)
                    self.assertEqual(updates['OLLAMA_MODEL_QUERY_REPAIR'],'specialized-repair')
                    self.assertNotIn('SOC_UI_SESSION_TIMEOUT_MIN',updates)
                    self.assertEqual(handler._json.call_args.args[0],200)
                    bootstrap.assert_not_called()
                    coordinator.get.assert_any_call(force=True)

    def test_snapshot_never_returns_saved_token_or_password_and_does_no_discovery(self):
        private={'SPLUNK_LAB_BEARER_TOKEN':'fixture-saved-token-01234', 'SOC_UI_AUTH_PASSWORD':'fixture-saved-hash-98765'}
        with mock.patch.object(wus,'parse_env_file',return_value=([],private)), mock.patch.object(wus,'_CONFIG_HEALTH') as coordinator, mock.patch.object(wus,'_discover_ollama_models') as discover, mock.patch.object(wus,'_auto_detect_splunk_web_url') as detect, mock.patch.object(wus,'_environment_profile_refresh_status',return_value={}), mock.patch.object(wus,'_personalization_status',return_value={}), mock.patch.object(wus,'_local_learning_status',return_value={}):
            coordinator.get.return_value={'checks':[],'hosts':[],'checking':True}
            response=wus._config_snapshot()
        encoded=json.dumps(response)
        self.assertFalse(any(secret in encoded for secret in private.values()))
        self.assertEqual(response['values']['SPLUNK_LAB_BEARER_TOKEN'],wus.TOKEN_MASK_SENTINEL)
        self.assertEqual(response['values']['SOC_UI_AUTH_PASSWORD'],wus.TOKEN_MASK_SENTINEL)
        self.assertFalse(response['model_assignment_readiness']['complete'])
        self.assertFalse(response['model_assignment_readiness']['availability_known'])
        # Recommendation artwork is presentation-only even when absent from an endpoint.
        for native_id in wus.DEFAULT_MODEL_ASSIGNMENTS.values():
            metadata = response['model_library_metadata'][native_id]
            self.assertEqual(metadata['model_id'], native_id)
            self.assertTrue(metadata['logo_path'].startswith(('/brand/models/', '/assets/legion/identities/models/')))
        self.assertFalse(response['health'].get('hosts'))
        discover.assert_not_called(); detect.assert_not_called()

    def test_validation_does_not_trigger_environment_build_and_unknown_is_not_ready(self):
        handler=self.handler({'OLLAMA_HOST':'http://fixture'})
        with mock.patch.object(wus,'_config_snapshot',return_value={'values':{}}), mock.patch.object(wus,'_validate_runtime_config',return_value={'checks':[]}) as validate, mock.patch.object(wus,'_maybe_trigger_environment_profile_bootstrap') as bootstrap:
            handler._api_config_validate_post()
            bootstrap.assert_not_called()
            validate.assert_called_once()
        with mock.patch.object(wus,'_http_json',side_effect=TimeoutError('private diagnostic')):
            validation=wus._validate_runtime_config({'OLLAMA_HOST':'http://fixture'},scope='ollama')
        self.assertFalse(validation['model_assignment_readiness']['complete'])
        self.assertEqual(validation['model_assignment_readiness']['ready_family_count'],0)
        self.assertNotIn('private diagnostic',json.dumps(validation))

    def test_authenticated_health_route_reports_sanitized_coordinator_snapshot(self):
        handler=object.__new__(wus.Handler)
        handler._json=mock.Mock()
        with mock.patch.object(wus,'_CONFIG_HEALTH') as coordinator:
            coordinator.get.return_value={'status':'healthy','issue_count':0}
            handler._api_config_health_get(force=True)
            coordinator.get.assert_called_once_with(force=True)
        self.assertEqual(handler._json.call_args.args,(200,{'status':'healthy','issue_count':0}))


if __name__=='__main__':
    unittest.main()
