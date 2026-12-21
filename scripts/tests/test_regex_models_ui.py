#!/usr/bin/env python3
"""Optional Regex SME rendering and runtime assignment visibility."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
_spec = importlib.util.spec_from_file_location("_regex_ui_layout", SCRIPTS / "tests/test_web_ui_layout.py")
_layout = importlib.util.module_from_spec(_spec)
assert _spec.loader
# The layout fixture installs lightweight imports while loading the real UI.
# Keep its UI reference local; restore existing modules and remove new stubs so
# later execution-path tests continue to import the real runtime configuration.
with mock.patch.dict(sys.modules):
    _spec.loader.exec_module(_layout)
    wus = _layout.wus


class RegexModelsUITests(unittest.TestCase):
    def test_optional_assignment_uses_existing_models_picker_and_details(self):
        page = wus._configure_page_body_rendered()
        self.assertIn('Regex / REX Specialist', page)
        self.assertIn('Use SPL Writer model', page)
        self.assertIn('Inherited from SPL Writer', page)
        self.assertIn('Dedicated model · no fallback', page)
        self.assertIn('Optional · regex patterns for rex', page)
        self.assertIn('id="cfg-regex-host"', page)
        self.assertIn("REGEX_SME_HOST: cfgReadValue('cfg-regex-host')", page)
        self.assertIn("REGEX_SME_MODE: cfgReadValue('cfg-regex-mode') || 'inherit'", page)

    def test_old_config_runtime_assignment_inherits_writer(self):
        with mock.patch.object(wus, '_config_snapshot', return_value={'values': {'OLLAMA_MODEL_QUERY_WRITER': 'one-model'}}):
            role = next(row for row in wus._analyst_runtime_models_payload() if row['role'] == 'regex_sme')
        self.assertEqual(role['model'], 'one-model')
        self.assertIn('Inherited', role['label'])

    def test_inherited_runtime_assignment_uses_effective_profile_writer(self):
        with mock.patch.object(wus, '_config_snapshot', return_value={
            'values': {'OLLAMA_MODEL_QUERY_WRITER': 'stale-model', 'AGTSMITH_MODEL_PROFILE': 'QUALITY'},
            'effective_model_assignments': {'OLLAMA_MODEL_QUERY_WRITER': 'profile-writer'},
        }):
            rows = wus._analyst_runtime_models_payload()
        self.assertEqual(next(row['model'] for row in rows if row['role'] == 'regex_sme'), 'profile-writer')
        self.assertEqual(next(row['model'] for row in rows if row['role'] == 'writer'), 'profile-writer')

    def test_dedicated_runtime_assignment_is_separate_and_never_inherits(self):
        for model in ('tiny-regex-model', ''):
            with self.subTest(model=model), mock.patch.object(wus, '_config_snapshot', return_value={'values': {
                'OLLAMA_MODEL_QUERY_WRITER': 'writer-model', 'REGEX_SME_MODE': 'explicit', 'REGEX_SME_MODEL': model,
            }}):
                rows = wus._analyst_runtime_models_payload()
            regex = next(row for row in rows if row['role'] == 'regex_sme')
            writer = next(row for row in rows if row['role'] == 'writer')
            self.assertEqual(regex['model'], model)
            self.assertEqual(writer['model'], 'writer-model')
            self.assertIn('Dedicated', regex['label'])


if __name__ == '__main__':
    unittest.main()
