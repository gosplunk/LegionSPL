"""Exercise the real provider's strict structured response mode without HTTP."""
import json
import unittest
from types import SimpleNamespace
from unittest import mock

import ollama_client
from scripts.tests.test_ollama_prompt_telemetry import _Client, _Response


class RegexClientTests(unittest.TestCase):
    def call(self, content):
        node = SimpleNamespace(id='fixture', ollama_url='http://fixture')
        registry = mock.Mock()
        registry.primary.return_value = node
        registry.list.return_value = [node]
        body = _Response().json()
        body['message']['content'] = content
        with mock.patch.object(ollama_client, 'NodeRegistry', return_value=registry), mock.patch.object(ollama_client.httpx, 'Client', _Client), mock.patch.object(_Response, 'json', return_value=body):
            return ollama_client.call_ollama_json(model='same-model', host=node.ollama_url,
                system_prompt='regex-only', user_payload={}, call_role='regex_sme',
                strict_response=True, raw_text_preview_limit=0)

    def test_strict_role_receives_original_object_without_transport_metadata(self):
        payload = {'slot_id': 'rx0', 'pattern': '(?<user>alice)'}
        self.assertEqual(self.call(json.dumps(payload)), payload)
        # A model-supplied metadata-like key must remain visible to the closed
        # contract validator rather than be hidden by transport annotations.
        payload['_ollama_model'] = 'untrusted-extra-field'
        self.assertEqual(self.call(json.dumps(payload)), payload)

    def test_prose_fences_arrays_and_trailing_query_are_not_salvaged(self):
        for malformed in ('Here is your regex: {"pattern":"x"}', '```json\n{"pattern":"x"}\n```', '[{"pattern":"x"}]', '{"pattern":"x"} | stats count'):
            with self.subTest(malformed=malformed), self.assertRaises((ValueError, ollama_client.OllamaResponseError)):
                self.call(malformed)


if __name__ == '__main__':
    unittest.main()
