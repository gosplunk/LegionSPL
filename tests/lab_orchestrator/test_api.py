"""Actual Handler routing and authority boundaries with isolated controller stubs."""
import json
from unittest import mock
import unittest
from urllib.parse import urlparse
from scripts.tests.test_config_health_api import wus


class Authorization(unittest.TestCase):
    def handler(self,path='/api/lab/status'):
        h=object.__new__(wus.Handler);h.path=path
        h.headers={'Host':'localhost:8787','Content-Type':'application/json','Origin':'http://localhost:8787'}
        h._require_auth=mock.Mock(return_value=True)
        h._require_admin_role=mock.Mock(return_value=True)
        h._require_admin_page=mock.Mock(return_value=True)
        h._authenticated_user=mock.Mock(return_value={'username':'fixture-admin','role':'admin'})
        h._read_json_body=mock.Mock(return_value={});h._json=mock.Mock();h._html=mock.Mock()
        return h

    def test_api_get_and_post_require_normal_session_before_controller(self):
        for method in ('GET','POST'):
            h=self.handler();h._require_auth.return_value=False
            with mock.patch.object(wus,'_first_run_setup_required',return_value=False),mock.patch('services.lab_orchestrator.controller.Controller') as controller:
                (h.do_GET if method=='GET' else h.do_POST)()
            h._require_auth.assert_called_once_with(api_mode=True);controller.assert_not_called()

    def test_admin_gate_and_real_user_are_both_required(self):
        for user in ({'username':'auth_disabled','role':'admin'},{'username':'fixture-analyst','role':'analyst'},None):
            h=self.handler();h._authenticated_user.return_value=user
            with mock.patch('services.lab_orchestrator.controller.Controller') as controller:
                h._api_lab(urlparse(h.path))
            controller.assert_not_called();self.assertEqual(h._json.call_args.args[0],403)
        h=self.handler();h._require_admin_role.return_value=False
        with mock.patch('services.lab_orchestrator.controller.Controller') as controller:h._api_lab(urlparse(h.path))
        controller.assert_not_called()

    def test_cross_origin_and_non_json_changes_never_reach_queue(self):
        for headers in ({'Origin':'https://outside.example'},{'Content-Type':'application/x-www-form-urlencoded'},{'Sec-Fetch-Site':'same-site'}):
            h=self.handler('/api/lab/queue');h.headers.update(headers)
            with mock.patch('services.lab_orchestrator.controller.Controller') as controller:h._api_lab(urlparse(h.path),method='POST')
            controller.assert_not_called();self.assertEqual(h._json.call_args.args[0],403)

    def test_payload_cannot_impersonate_an_actor_or_pass_shell_commands(self):
        h=self.handler('/api/lab/queue');h._read_json_body.return_value={'operation':'inventory','arguments':{},'request_id':'fixture-0001','actor':'forged-admin'}
        with mock.patch('services.lab_orchestrator.controller.Controller') as controller:h._api_lab(urlparse(h.path),method='POST')
        controller.return_value.queue.assert_not_called();self.assertEqual(h._json.call_args.args[0],404)
        h._read_json_body.return_value={'operation':'inventory','arguments':{},'request_id':'fixture-0001'}
        with mock.patch('services.lab_orchestrator.controller.Controller') as controller:
            controller.return_value.queue.return_value={'id':'fixture-job','state':'queued'}
            h._api_lab(urlparse(h.path),method='POST')
        controller.return_value.queue.assert_called_once_with('inventory',{},'fixture-admin','fixture-0001')
        h._read_json_body.assert_called_with(max_bytes=8192)

    def test_storage_error_is_sanitized_and_cannot_claim_dispatch(self):
        h=self.handler()
        with mock.patch('services.lab_orchestrator.controller.Controller') as controller:
            controller.return_value.status.side_effect=OSError('SENTINEL_PRIVATE_SECRET')
            h._api_lab(urlparse(h.path))
        self.assertEqual(h._json.call_args.args[0],503)
        self.assertNotIn('SENTINEL_PRIVATE_SECRET',json.dumps(h._json.call_args.args[1]))

    def test_direct_page_requires_admin(self):
        h=self.handler('/lab');h._require_admin_page.return_value=False
        with mock.patch.object(wus,'_first_run_setup_required',return_value=False):h.do_GET()
        h._html.assert_not_called();h._require_admin_page.assert_called_once()
