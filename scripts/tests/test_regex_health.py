"""Optional-role health reuses inventories without changing configured routing."""
from __future__ import annotations

import copy
import json
import unittest
from datetime import datetime, timezone

from scripts.config_health import ConfigHealthService

PRIMARY = 'http://fixture-writer:11434'
DEDICATED = 'http://fixture-regex:11434'


def snapshot():
    return {
        'values': {'OLLAMA_HOST': PRIMARY, 'ENV_PROFILE_AUTO_REFRESH_ENABLED': '0'},
        'assignments': {'OLLAMA_MODEL_QUERY_WRITER': 'writer-model'},
        'nodes': [],
        'environment': {'ready': True, 'refreshed_at': datetime.now(timezone.utc).isoformat()},
    }


class RegexHealthTests(unittest.TestCase):
    def assess(self, data, inventory):
        hosts = []
        def probe(host):
            hosts.append(host)
            return copy.deepcopy(inventory[host])
        service = ConfigHealthService(lambda: data, host_probe=probe, mcp_probe=lambda values: {
            'status': 'pass', 'message': 'MCP available', 'control': 'cfg-splunk-mcp',
        })
        try:
            return service._assess(data), hosts
        finally:
            service._pool.shutdown(wait=True)

    def test_old_config_inherits_available_writer_without_optional_warning(self):
        data = snapshot()
        result, hosts = self.assess(data, {PRIMARY: {'status': 'pass', 'models': ['writer-model']}})
        self.assertEqual(result['status'], 'healthy')
        self.assertEqual(result['issue_count'], 0)
        self.assertEqual(result['regex_sme']['mode'], 'inherit')
        self.assertEqual(result['regex_sme']['model'], 'writer-model')
        self.assertTrue(result['regex_sme']['healthy'])
        self.assertEqual(hosts, [PRIMARY])

    def test_inherited_missing_writer_has_one_root_cause_alert(self):
        result, _ = self.assess(snapshot(), {PRIMARY: {'status': 'pass', 'models': []}})
        self.assertEqual(result['regex_sme']['status'], 'missing')
        self.assertEqual(result['issue_count'], 1)
        self.assertEqual([row['id'] for row in result['checks'] if row['status'] == 'error'],
                         ['model-OLLAMA_MODEL_QUERY_WRITER'])

    def test_dedicated_model_is_checked_on_its_own_endpoint(self):
        data = snapshot()
        data['values'].update(REGEX_SME_MODE='explicit', REGEX_SME_MODEL='tiny-regex', REGEX_SME_HOST=DEDICATED)
        result, hosts = self.assess(data, {
            PRIMARY: {'status': 'pass', 'models': ['writer-model']},
            DEDICATED: {'status': 'pass', 'models': ['tiny-regex']},
        })
        self.assertEqual(result['issue_count'], 0)
        self.assertEqual(set(hosts), {PRIMARY, DEDICATED})
        self.assertEqual(result['regex_sme']['model'], 'tiny-regex')
        self.assertEqual(result['regex_sme']['endpoint'], DEDICATED)
        self.assertTrue(result['regex_sme']['healthy'])

    def test_missing_dedicated_model_never_claims_writer_inheritance(self):
        data = snapshot()
        data['values'].update(REGEX_SME_MODE='explicit', REGEX_SME_MODEL='tiny-regex', REGEX_SME_HOST=DEDICATED)
        result, _ = self.assess(data, {
            PRIMARY: {'status': 'pass', 'models': ['writer-model', 'tiny-regex']},
            DEDICATED: {'status': 'pass', 'models': ['writer-model']},
        })
        self.assertEqual(result['regex_sme']['mode'], 'explicit')
        self.assertEqual(result['regex_sme']['model'], 'tiny-regex')
        self.assertFalse(result['regex_sme']['healthy'])
        alert = next(row for row in result['checks'] if row['id'] == 'model-REGEX_SME_MODEL')
        self.assertEqual(alert['status'], 'error')
        self.assertIn('#cfg-model-regex-sme', alert['action']['href'])
        self.assertNotIn('fixture-secret', json.dumps(result))

    def test_unavailable_dedicated_endpoint_remains_explicit_and_unhealthy(self):
        data = snapshot()
        data['values'].update(REGEX_SME_MODE='explicit', REGEX_SME_MODEL='tiny-regex', REGEX_SME_HOST=DEDICATED)
        result, _ = self.assess(data, {
            PRIMARY: {'status': 'pass', 'models': ['writer-model']},
            DEDICATED: {'status': 'error', 'reason': 'unreachable', 'models': []},
        })
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['regex_sme']['mode'], 'explicit')
        self.assertEqual(result['regex_sme']['model'], 'tiny-regex')
        self.assertEqual(result['regex_sme']['status'], 'unknown')
        self.assertFalse(result['regex_sme']['healthy'])
        self.assertEqual(result['issue_count'], 1)
        alert = next(row for row in result['checks'] if row['status'] == 'error')
        self.assertEqual(alert['action']['href'], '/configure?section=models#cfg-model-regex-sme')


if __name__ == '__main__':
    unittest.main()
