"""Isolated saved-configuration health checks: no network or live config writes."""
from __future__ import annotations

import copy
import io
import json
import sys
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config_health as health


def snapshot():
    return dict(values=dict(OLLAMA_HOST='http://fixture-model:11434', SPLUNK_MCP_URL='https://fixture-splunk/services/mcp',
                            SPLUNK_LAB_BEARER_TOKEN='fixture-secret-do-not-echo', ENV_PROFILE_AUTO_REFRESH_ENABLED='0'),
                assignments=dict(OLLAMA_MODEL_QUERY_WRITER='fixture-writer', OLLAMA_MODEL_QUERY_REPAIR='fixture-writer'),
                nodes=[], environment=dict(ready=True, index_count=2, sourcetype_count=3, field_count=17,
                                          refreshed_at=datetime.now(timezone.utc).isoformat()))


def mcp_pass(values):
    return dict(status='pass', message='Authenticated MCP initialization and Splunk tool discovery succeeded.', control='cfg-splunk-mcp')


class ConfigHealthTests(unittest.TestCase):
    def service(self, source=None, **kwargs):
        data = source or snapshot()
        service = health.ConfigHealthService(lambda: copy.deepcopy(data), host_probe=lambda host: dict(status='pass', models=['fixture-writer']), mcp_probe=mcp_pass, **kwargs)
        self.addCleanup(service._pool.shutdown, wait=False, cancel_futures=True)
        return data, service

    def finish(self, service):
        deadline = time.monotonic()+2
        result = service.get()
        while result['checking'] and time.monotonic() < deadline:
            time.sleep(.005)
            result = service.get()
        self.assertFalse(result['checking'])
        return result

    def test_initial_setup_is_not_an_outage_or_a_pass(self):
        data, service = self.service()
        data.update(initial_setup=True, environment={})
        service.mcp_probe = mock.Mock(return_value=dict(status='error', message='Invalid token', control='cfg-splunk-token'))
        first = self.finish(service)
        self.assertEqual((first['status'], first['issue_count']), ('unknown', 0))
        self.assertEqual(first['checks'][0]['id'], 'setup')
        service.mcp_probe.assert_not_called()
        data['environment']['refresh_state'] = 'error'
        self.assertEqual(self.finish(service)['status'], 'error')
        data['environment'].clear()
        data['initial_setup'] = False
        saved = self.finish(service)
        self.assertEqual(saved['status'], 'error')
        self.assertTrue(any(c['id'] == 'splunk-mcp' and c['status'] == 'error' for c in saved['checks']))

    def test_checking_then_healthy_no_badge_and_cache_deduplicates(self):
        data, service = self.service()
        first = service.get()
        self.assertEqual(first['status'], 'checking')
        result = self.finish(service)
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['issue_count'], 0)
        self.assertTrue(result['checked_at'])
        self.assertNotIn(data['values']['SPLUNK_LAB_BEARER_TOKEN'], json.dumps(result))
        self.assertEqual(result['models'][0]['status'], 'available')
        with mock.patch.object(service, '_assess', wraps=service._assess) as assess:
            for _ in range(12):
                service.get()
            assess.assert_not_called()

    def test_missing_assigned_models_are_errors_optional_recommendations_do_not_count(self):
        _, service = self.service()
        service.host_probe = lambda host: dict(status='pass', models=['unassigned-recommendation'])
        result = self.finish(service)
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['issue_count'], 2)
        self.assertEqual({row['status'] for row in result['models']}, {'missing'})
        actions = [row['action']['href'] for row in result['checks'] if row['id'].startswith('model-')]
        self.assertIn('/configure?section=models#cfg-model-query-writer', actions)
        self.assertIn('/configure?section=models#cfg-model-repair', actions)
        _, healthy = self.service()
        self.assertEqual(self.finish(healthy)['issue_count'], 0)

    def test_host_root_cause_does_not_claim_models_missing(self):
        _, service = self.service()
        service.host_probe = lambda host: dict(status='error', reason='timeout', models=[])
        result = self.finish(service)
        self.assertEqual(result['issue_count'], 1)
        self.assertEqual({row['status'] for row in result['models']}, {'unknown'})
        self.assertFalse(any(row['id'].startswith('model-') for row in result['checks']))
        self.assertEqual(result['checks'][0]['action']['href'], '/configure?section=connections#cfg-ollama-host')
        self.assertTrue(any(row['id']=='splunk-mcp' and row['status']=='pass' for row in result['checks']))

    def test_environment_warning_policy_and_automatic_clearing(self):
        data, service = self.service()
        data['environment']['refreshed_at'] = (datetime.now(timezone.utc)-timedelta(days=60)).isoformat()
        self.assertEqual(self.finish(service)['status'], 'warning')
        data['values']['ENV_PROFILE_AUTO_REFRESH_ENABLED'] = '1'
        data['values']['ENV_PROFILE_REFRESH_INTERVAL_MINUTES'] = '1440'
        result = self.finish(service)
        self.assertEqual(result['status'], 'warning')
        self.assertEqual(result['issue_count'], 1)
        self.assertTrue(result['environment']['overdue'])
        data['environment']['refreshed_at'] = datetime.now(timezone.utc).isoformat()
        result = self.finish(service)
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['issue_count'], 0)
        data['environment']['ready'] = False
        result = self.finish(service)
        self.assertEqual(result['status'], 'warning')
        self.assertEqual(result['checks'][0]['action']['href'], '/configure?section=environment#cfg-env-refresh')

    def test_environment_boundary_and_new_publication_do_not_repeat_provider_probes(self):
        data, service = self.service()
        published = datetime(2026, 1, 1, tzinfo=timezone.utc)
        data['environment'].update(refreshed_at=published.isoformat(), profile_fresh_max_minutes=1440)
        data['values'].update(ENV_PROFILE_AUTO_REFRESH_ENABLED='1', ENV_PROFILE_REFRESH_INTERVAL_MINUTES='240')
        with mock.patch.object(health, 'datetime', wraps=datetime) as clock:
            clock.now.return_value = published + timedelta(days=1)
            original = self.finish(service)
            self.assertEqual(original['environment']['profile_freshness'], 'fresh')
            with mock.patch.object(service, '_assess', side_effect=AssertionError('unexpected network probe')):
                clock.now.return_value += timedelta(seconds=1)
                expired = service.get()
                self.assertTrue(expired['environment']['overdue'])
                self.assertEqual(expired['status'], 'warning')
                data['environment']['refreshed_at'] = clock.now.return_value.isoformat()
                data['environment']['discovery_coverage'] = {'status': 'partial'}
                data['values']['ENV_PROFILE_REFRESH_INTERVAL_MINUTES'] = '60'
                partial = service.get()
                self.assertEqual(partial['environment']['profile_freshness'], 'fresh')
                self.assertEqual(partial['status'], 'warning')
                self.assertEqual(partial['config_version'], original['config_version'])
                self.assertEqual(partial['checked_at'], original['checked_at'])
                data['environment']['refresh_state'] = 'error'
                self.assertEqual(service.get()['status'], 'error')
                data['environment'].update(refresh_state='ready', refreshed_at='', discovery_coverage={})
                self.assertEqual(service.get()['environment']['profile_freshness'], 'unknown')
                data['environment']['ready'] = False
                self.assertEqual(service.get()['environment']['profile_freshness'], 'not_built')

    def test_timeout_publishes_partial_results_and_late_result_does_not_overwrite(self):
        entered, release = threading.Event(), threading.Event()
        _, service = self.service(budget=.03)
        def stalled(host):
            entered.set(); release.wait(1)
            return dict(status='pass', models=['fixture-writer'])
        service.host_probe = stalled
        service.get(); self.assertTrue(entered.wait(.5))
        result = self.finish(service)
        self.assertEqual(result['status'], 'unknown')
        self.assertEqual(result['models'][0]['status'], 'unknown')
        release.set(); time.sleep(.02)
        self.assertEqual(service.get()['status'], 'unknown')
        self.assertTrue(any(row['id']=='splunk-mcp' and row['status']=='pass' for row in result['checks']))

    def test_superseded_versions_ignore_late_results_and_concurrent_refreshes_coalesce(self):
        entered, release = threading.Event(), threading.Event()
        data, service = self.service()
        count = 0
        def probe(host):
            nonlocal count
            count += 1
            if count == 1:
                entered.set(); release.wait(1)
            return dict(status='pass', models=['fixture-writer'])
        service.host_probe = probe
        first = service.get(); self.assertTrue(entered.wait(.5))
        for _ in range(10):
            service.get(force=True)
        self.assertEqual(count, 1)
        data['assignments']['OLLAMA_MODEL_QUERY_WRITER'] = 'new-writer'
        second = service.get()
        self.assertNotEqual(first['config_version'], second['config_version'])
        release.set()
        result = self.finish(service)
        self.assertEqual(result['config_version'], second['config_version'])
        self.assertEqual(result['status'], 'error')
        self.assertEqual(count, 2)

    def test_correct_host_for_enabled_edge_and_registered_node(self):
        data, service = self.service()
        data['values'].update(EDGE_LLM_ENABLED='1', EDGE_LLM_HOST='http://fixture-edge', EDGE_LLM_MODEL='fixture-edge-model')
        data['nodes'] = [dict(enabled=True, display_name='Extra node', ollama=dict(url='http://extra'))]
        service.host_probe = lambda host: dict(status='pass', models=['fixture-edge-model'] if host=='http://fixture-edge' else ['fixture-writer'])
        result = self.finish(service)
        self.assertEqual(result['status'], 'healthy')
        edge = next(row for row in result['models'] if row['key']=='EDGE_LLM_MODEL')
        self.assertEqual(edge['status'], 'available')
        self.assertEqual(edge['host'], 'http://fixture-edge')
        self.assertEqual(len(result['hosts']), 3)

    def test_large_registry_does_not_starve_required_checks_and_pool_is_bounded(self):
        data, service = self.service(budget=.03)
        data['nodes'] = [dict(enabled=True, display_name='Optional node', ollama=dict(url=f'http://node-{index}')) for index in range(63)]
        release, guard = threading.Event(), threading.Lock()
        active, maximum = 0, 0
        def probe(host):
            nonlocal active, maximum
            with guard:
                active += 1
                maximum = max(maximum, active)
            try:
                if host != 'http://fixture-model:11434':
                    release.wait(1)
                return dict(status='pass', models=['fixture-writer'])
            finally:
                with guard:
                    active -= 1
        service.host_probe = probe
        result = self.finish(service)
        release.set()
        self.assertLessEqual(maximum, 4)
        self.assertEqual(result['models'][0]['status'], 'available')
        self.assertEqual(next(row for row in result['checks'] if row['id']=='splunk-mcp')['status'], 'pass')
        self.assertEqual(next(row for row in result['hosts'] if row['required'])['status'], 'pass')
        self.assertEqual(result['status'], 'unknown')

    def test_automatic_transport_disables_proxies_and_redirects(self):
        opener = mock.Mock()
        with mock.patch.object(health.urllib.request, 'build_opener', return_value=opener) as build:
            request = health.urllib.request.Request('https://fixture-splunk/services/mcp', headers={'Authorization':'Bearer fixture-secret'})
            health._open(request, timeout=2)
        handlers = build.call_args.args
        self.assertTrue(any(isinstance(item, health.urllib.request.ProxyHandler) and item.proxies == {} for item in handlers))
        redirect = next(item for item in handlers if isinstance(item, health._NoRedirect))
        self.assertIsNone(redirect.redirect_request(request, None, 302, 'Moved', {}, 'https://outside.invalid'))
        opener.open.assert_called_once_with(request, timeout=2)

    def test_health_host_identities_remove_url_credentials_and_queries(self):
        data, service = self.service()
        data['values']['OLLAMA_HOST'] = 'http://user:private-password@fixture-model:11434/models?token=private-query#private-fragment'
        result = self.finish(service)
        encoded = json.dumps(result)
        self.assertNotIn('private-password', encoded)
        self.assertNotIn('private-query', encoded)
        self.assertNotIn('private-fragment', encoded)
        self.assertEqual(result['hosts'][0]['host'], 'http://fixture-model:11434/models')

    def test_fallback_candidates_match_runtime_comma_separated_routing(self):
        data, service = self.service()
        data['assignments']['OLLAMA_MODEL_QUERY_PLANNER_FALLBACK'] = 'uninstalled-candidate, fixture-writer'
        result = self.finish(service)
        fallback = next(row for row in result['models'] if row['key']=='OLLAMA_MODEL_QUERY_PLANNER_FALLBACK')
        self.assertEqual(fallback['status'], 'available')
        self.assertEqual(fallback['candidates'], ['uninstalled-candidate','fixture-writer'])
        self.assertEqual(result['issue_count'], 0)

    def test_protocol_probe_rejects_get_405_and_auth_failures_without_diagnostics(self):
        values = snapshot()['values']
        for code, control in ((405, 'cfg-splunk-mcp'), (401, 'cfg-splunk-token'), (403, 'cfg-splunk-token')):
            with self.subTest(code=code), mock.patch.object(health, '_open', side_effect=urllib.error.HTTPError('https://secret-in-url', code, 'sensitive body', {}, None)):
                result = health.probe_mcp(values)
                self.assertEqual(result['status'], 'error')
                self.assertEqual(result['control'], control)
                self.assertNotIn('sensitive', json.dumps(result))
                self.assertNotIn('secret-in-url', json.dumps(result))

    def test_protocol_probe_uses_authenticated_initialize_notification_and_tool_discovery(self):
        requests = []
        def urlopen(request, **kwargs):
            requests.append(request)
            method = json.loads(request.data)['method']
            if method == 'initialize':
                body = {'jsonrpc':'2.0', 'id':1, 'result': {'protocolVersion':'2024-11-05','capabilities':{'tools':{}}}}
            elif method == 'tools/list':
                body = {'jsonrpc':'2.0','id':2,'result':{'tools':[{'name':'splunk_get_indexes'}]}}
            else:
                body = {}
            response = mock.MagicMock()
            response.read.return_value = json.dumps(body).encode()
            response.headers = {'Mcp-Session-Id':'fixture-session'}
            response.__enter__.return_value = response
            return response
        with mock.patch.object(health, '_open', side_effect=urlopen):
            result = health.probe_mcp(snapshot()['values'])
        self.assertEqual(result['status'], 'pass')
        self.assertEqual([json.loads(row.data)['method'] for row in requests], ['initialize','notifications/initialized','tools/list'])
        self.assertEqual(requests[-1].get_header('Mcp-session-id'), 'fixture-session')
        self.assertTrue(all(row.get_header('Authorization').startswith('Bearer ') for row in requests))
        self.assertNotIn('fixture-secret', json.dumps(result))

    def test_protocol_probe_rejects_malformed_or_empty_tools(self):
        init = ({'result':{'protocolVersion':'2024-11-05','capabilities':{}}}, {})
        notification = mock.MagicMock(); notification.__enter__.return_value=notification
        with mock.patch.object(health, '_request_json', side_effect=[init, ({'result':{'tools':[]}}, {})]), mock.patch.object(health, '_open', return_value=notification):
            self.assertEqual(health.probe_mcp(snapshot()['values'])['status'], 'error')


if __name__ == '__main__':
    unittest.main()
