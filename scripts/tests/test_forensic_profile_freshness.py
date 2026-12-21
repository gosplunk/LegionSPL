"""Independent synthetic environment-grounding cache lifecycle regressions."""
from __future__ import annotations

import json
import math
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import environment_profile as profile


class EnvironmentProfileFreshnessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'profile.json'
        profile._load_environment_profile_cached.cache_clear()
        self.alias_patch = patch.object(profile, 'load_index_alias_overrides', return_value={})
        self.aliases = self.alias_patch.start()
        self.addCleanup(self.alias_patch.stop)
        self.addCleanup(profile._load_environment_profile_cached.cache_clear)

    def write(self, value):
        self.path.write_text(json.dumps(value), encoding='utf-8')

    def test_missing_profile_becomes_available_without_restart(self):
        self.assertEqual(profile.load_environment_profile(self.path), {})
        expected = {'indexes': [{'name': 'new_index'}]}
        self.write(expected)
        self.assertEqual(profile.load_environment_profile(self.path), expected)

    def test_atomic_replacement_same_size_and_timestamp_refreshes_indexes(self):
        self.write({'indexes': [{'name': 'old_index'}]})
        old = profile.load_environment_profile(self.path)
        prior = self.path.stat()
        replacement = self.path.with_suffix('.new')
        replacement.write_text(json.dumps({'indexes': [{'name': 'new_index'}]}))
        os.utime(replacement, ns=(prior.st_atime_ns, prior.st_mtime_ns))
        replacement.replace(self.path)
        self.assertEqual(old['indexes'][0]['name'], 'old_index')
        self.assertEqual(profile.load_environment_profile(self.path)['indexes'][0]['name'], 'new_index')

    def test_deleted_profile_does_not_keep_grounding_old_indexes(self):
        self.write({'indexes': [{'name': 'removed_index'}]})
        self.assertTrue(profile.load_environment_profile(self.path))
        self.path.unlink()
        self.assertEqual(profile.load_environment_profile(self.path), {})

    def test_corrected_partial_profile_is_not_cached_empty_forever(self):
        self.path.write_text('{')
        self.assertEqual(profile.load_environment_profile(self.path), {})
        expected = {'indexes': [{'name': 'recovered_index'}]}
        self.write(expected)
        self.assertEqual(profile.load_environment_profile(self.path), expected)

    def test_alias_update_changes_subsequent_query_grounding(self):
        self.write({'index_aliases': {'web': 'default_index'}})
        self.aliases.return_value = {'web': 'old_index'}
        initial = profile.load_environment_profile(self.path)
        self.aliases.return_value = {'web': 'new_index'}
        refreshed = profile.load_environment_profile(self.path)
        self.assertEqual(profile.normalize_query_index_aliases('index=web | stats count', initial), 'index=old_index | stats count')
        self.assertEqual(profile.normalize_query_index_aliases('index=web | stats count', refreshed), 'index=new_index | stats count')

    def test_caller_mutation_cannot_poison_later_grounding(self):
        self.write({'indexes': [{'name': 'observed_index'}]})
        first = profile.load_environment_profile(self.path)
        first['indexes'][0]['name'] = 'invented_index'
        self.assertEqual(profile.load_environment_profile(self.path)['indexes'][0]['name'], 'observed_index')

    def test_json_source_values_types_and_nested_isolation_are_preserved(self):
        self.write({'indexes': [{'name': 'observed_index', 'sourcetypes': ['source']}],
            'schema': {'\u03ba\u03bb\u03b5\u03b9\u03b4\u03af': ['\u4f8b', '\U0001f512', '\ud800', None, True, False,
                2 ** 80, -0.0, 0.125, float('inf'), -float('inf'), float('nan'),
                {'fields': [{'field': 'status', 'values': [200, 500]}]}]}})
        source = json.loads(self.path.read_text())
        first = profile.load_environment_profile(self.path)
        # Canonical JSON also compares nonfinite values supported by the
        # existing loader, without NaN's deliberately nonreflexive equality.
        self.assertEqual(json.dumps(first), json.dumps(source))
        values = first['schema']['\u03ba\u03bb\u03b5\u03b9\u03b4\u03af']
        self.assertIs(type(values[6]), int)
        self.assertIs(type(values[7]), float)
        self.assertEqual(math.copysign(1, values[7]), -1)
        self.assertTrue(math.isnan(values[11]))
        values[-1]['fields'][0]['values'].append(599)
        first['indexes'][0]['sourcetypes'].append('invented')
        refreshed = profile.load_environment_profile(self.path)
        self.assertEqual(json.dumps(refreshed), json.dumps(source))
        self.assertEqual(profile._environment_profile_snapshot(self.path), source)

    def test_replacement_between_snapshot_read_and_clone_is_coherent_then_refreshes(self):
        old = {'indexes': [{'name': 'old_index'}], 'schema': {'version': 'old', 'fields': ['a']}}
        new = {'indexes': [{'name': 'new_index'}], 'schema': {'version': 'new', 'fields': ['b']}}
        self.write(old)
        original = profile._environment_profile_snapshot
        def replace_after_snapshot(path):
            snapshot = original(path)
            replacement = self.path.with_suffix('.new')
            replacement.write_text(json.dumps(new))
            replacement.replace(self.path)
            return snapshot
        with patch.object(profile, '_environment_profile_snapshot', side_effect=replace_after_snapshot):
            self.assertEqual(profile.load_environment_profile(self.path), old)
        self.assertEqual(profile.load_environment_profile(self.path), new)

    def test_unchanged_profile_reuses_parsed_cache(self):
        self.write({'indexes': [{'name': 'stable_index'}]})
        with patch.object(Path, 'read_text', wraps=self.path.read_text) as reader:
            self.assertEqual(profile.load_environment_profile(self.path), profile.load_environment_profile(self.path))
            self.assertEqual(reader.call_count, 1)

    def test_primary_profile_supersedes_updated_legacy_without_restart(self):
        legacy = self.path.with_name('legacy.json')
        legacy.write_text('{"source": "legacy"}')
        with patch.object(profile, 'PROFILE_PATH_DEFAULT', self.path), patch.object(profile, 'PROFILE_PATH_LEGACY', legacy):
            self.assertEqual(profile.load_environment_profile(self.path)['source'], 'legacy')
            legacy.write_text('{"source": "refreshed_legacy"}')
            self.assertEqual(profile.load_environment_profile(self.path)['source'], 'refreshed_legacy')
            self.write({'source': 'primary'})
            self.assertEqual(profile.load_environment_profile(self.path)['source'], 'primary')

    def test_removed_alias_override_restores_profile_binding(self):
        self.write({'index_aliases': {'web': 'observed_index'}})
        self.aliases.return_value = {'web': 'override_index'}
        self.assertEqual(profile.load_environment_profile(self.path)['index_aliases']['web'], 'override_index')
        self.aliases.return_value = {}
        self.assertEqual(profile.load_environment_profile(self.path)['index_aliases']['web'], 'observed_index')

    def test_index_name_projection_is_immutable_and_never_copies_unrelated_schema(self):
        self.write({'indexes': [{'index': 'Observed_Index', 'sourcetypes': ['source']}],
                    'index_aliases': {'friendly': 'Observed_Index'},
                    'wide_schema': [{'field': 'value', 'examples': ['fixture'] * 100}] * 100})
        with patch.object(profile, 'deepcopy', side_effect=AssertionError('Index spelling must not copy the full profile')):
            names = profile.load_environment_index_names(self.path)
        self.assertEqual(names, ('Observed_Index',))
        self.assertIsInstance(names, tuple)
        self.assertEqual(profile.load_environment_index_names(self.path), ('Observed_Index',))
        self.aliases.assert_not_called()  # Explicit inventory spelling is not an alias grant.

    def test_index_projection_tracks_replacement_deletion_and_malformed_recovery(self):
        self.assertEqual(profile.load_environment_index_names(self.path), ())
        self.write({'indexes': [{'index': 'old_index'}]})
        self.assertEqual(profile.load_environment_index_names(self.path), ('old_index',))
        prior = self.path.stat()
        replacement = self.path.with_suffix('.new')
        replacement.write_text(json.dumps({'indexes': [{'index': 'new_index'}]}))
        os.utime(replacement, ns=(prior.st_atime_ns, prior.st_mtime_ns))
        replacement.replace(self.path)
        self.assertEqual(profile.load_environment_index_names(self.path), ('new_index',))
        self.path.unlink()
        self.assertEqual(profile.load_environment_index_names(self.path), ())
        self.path.write_text('{')
        self.assertEqual(profile.load_environment_index_names(self.path), ())
        self.write({'indexes': [{'index': 'restored'}]})
        self.assertEqual(profile.load_environment_index_names(self.path), ('restored',))

    def test_missing_profile_still_does_not_promote_alias_overrides_to_inventory(self):
        self.aliases.return_value = {'friendly': 'unobserved'}
        self.assertEqual(profile.load_environment_profile(self.path), {})
        self.assertEqual(profile.load_environment_index_names(self.path), ())

    def test_preface_spelling_uses_only_fresh_unambiguous_inventory_names(self):
        from question_intelligence import extract_explicit_indexes
        original = profile.load_environment_index_names
        self.write({'indexes': [{'index': 'Sales'}]})
        with patch.object(profile, 'load_environment_index_names', side_effect=lambda: original(self.path)), patch.object(
                profile, 'load_environment_profile', side_effect=AssertionError('Preface lookup must use names only')):
            self.assertEqual(extract_explicit_indexes('In the SALES dataset, show records.'), ['Sales'])
            self.assertEqual(extract_explicit_indexes('In the "SALES" dataset, show records.'), ['SALES'])
            self.assertEqual(extract_explicit_indexes('In the Unknown dataset, show records.'), ['Unknown'])
            self.write({'indexes': [{'index': 'Sales'}, {'index': 'sales'}]})
            self.assertEqual(extract_explicit_indexes('In the SALES dataset, show records.'), ['SALES'])

    def test_real_field_bind_does_not_copy_profile_once_per_candidate(self):
        import langgraph_multi_model_soc as graph
        from analyst_requirements import build_analyst_requirement_contract
        # Representative inventory breadth plus irrelevant schema payload. The
        # oracle counts full snapshot copies, avoiding a machine-speed assertion.
        self.write({'indexes': [
            {'index': 'FixtureArchive', 'sourcetypes': ['fixture:'+str(n) for n in range(101)]},
            {'index': 'Unrequested', 'sourcetypes': ['other:'+str(n) for n in range(101)]}],
            'wide_schema': [{'field': 'value', 'examples': ['fixture'] * 100}] * 100})
        original_full, original_names = profile.load_environment_profile, profile.load_environment_index_names
        question = 'In the FIXTUREARCHIVE dataset, show up to 20 PowerShell process creation records in the last hour.'
        with patch.object(profile, 'load_environment_profile', side_effect=lambda: original_full(self.path)) as full, patch.object(
                profile, 'load_environment_index_names', side_effect=lambda: original_names(self.path)) as names, patch(
                'socket.socket.connect', side_effect=AssertionError('No network in deterministic field binding')), patch.object(
                graph, '_call_ollama_json', side_effect=AssertionError('No model in deterministic field binding')):
            contract = build_analyst_requirement_contract(question).to_dict()
            full.reset_mock(); names.reset_mock()
            result = graph.field_bind_node({'question': question, 'analyst_requirement_contract': contract,
                'planner_output': {'selected_tool': 'splunk_run_query', 'intent': 'process_activity'}})
        self.assertEqual(full.call_count, 1)
        self.assertGreater(names.call_count, 100)
        discovery = result['field_bind_output']['coverage_discovery']
        self.assertEqual(discovery['total_candidates'], 202)
        self.assertEqual(discovery['permitted_candidate_count'], 101)
        self.assertEqual(discovery['retained_candidate_count'], 64)
        self.assertEqual({row['dataset']['index'] for row in discovery['candidates']}, {'FixtureArchive'})
        self.assertTrue(all(row['authority'] is False for row in discovery['candidates']))
