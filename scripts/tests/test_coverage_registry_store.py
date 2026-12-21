"""Synthetic administrative trust tests; no production registry is installed."""
import copy
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from coverage_registry_store import (
    _check_owner_mode, _load_reviewed_registry, _open_trusted_parent,
    load_reviewed_registry, parse_reviewed_registry, proposal_digest,
)
from review_coverage_authority import install_record, reviewed_record

NOW = datetime(2026, 9, 13, tzinfo=timezone.utc)


def proposal():
    return {'certificate': {
        'claim_id': 'fixture-auth-v1', 'concept': 'authentication_activity',
        'environment_id': 'synthetic', 'profile_revision': 'rev1',
        'datasets': [{'index': 'fixture', 'sourcetype': 'auth_a'}, {'index': 'fixture', 'sourcetype': 'auth_b'}],
        'completeness': 'complete', 'origin': 'operator_reviewed',
        'issuer': 'synthetic root reviewer', 'evidence_reference': 'fixture:independent-admin-declaration',
        'version': '1.0',
    }, 'evidence': [{'kind': 'administrator_declaration', 'reference': 'fixture-only'}],
        'population_semantics': 'exact_dataset_union'}


def payload():
    value = proposal()
    with patch('review_coverage_authority.os.geteuid', return_value=0):
        record = reviewed_record(value, expected_digest=proposal_digest(value), confirm_complete=True,
                                 expires_at='2026-10-01T00:00:00Z', now=NOW)
    return {'version': '1.0', 'records': [record.to_dict()]}


class CoverageRegistryStoreTests(unittest.TestCase):
    def test_complete_requires_os_admin_and_separate_confirmation(self):
        value = proposal()
        kwargs = dict(expected_digest=proposal_digest(value), confirm_complete=True,
                      expires_at='2026-10-01T00:00:00Z', now=NOW)
        with patch('review_coverage_authority.os.geteuid', return_value=1000):
            with self.assertRaises(PermissionError):
                reviewed_record(value, **kwargs)
        with patch('review_coverage_authority.os.geteuid', return_value=0):
            kwargs['confirm_complete'] = False
            with self.assertRaisesRegex(ValueError, 'explicit_confirmation'):
                reviewed_record(value, **kwargs)

    def test_exact_population_attestation_cannot_be_omitted(self):
        for invalid in (None, 'relevant_datasets', 'all_events_somewhere'):
            value = payload()
            value['records'][0]['population_semantics'] = invalid
            with self.assertRaisesRegex(ValueError, 'exact_population'):
                parse_reviewed_registry(value, now=NOW)

    def test_review_digest_prevents_proposal_replacement(self):
        value = proposal()
        digest = proposal_digest(value)
        value['certificate']['datasets'].pop()
        with patch('review_coverage_authority.os.geteuid', return_value=0):
            with self.assertRaisesRegex(ValueError, 'digest_mismatch'):
                reviewed_record(value, expected_digest=digest, confirm_complete=True,
                                expires_at='2026-10-01T00:00:00Z', now=NOW)

    def test_complete_partial_unknown_are_distinct(self):
        for status in ('complete', 'partial', 'unknown'):
            value = payload()
            value['records'][0]['certificate']['completeness'] = status
            result = parse_reviewed_registry(value, now=NOW)
            certificate = result.records[0].certificate
            decision = result.registry.prove_exact_coverage(certificate, concept=certificate.concept,
                environment_id='synthetic', profile_revision='rev1', datasets=certificate.datasets)
            self.assertEqual(decision.proven, status == 'complete')

    def test_invalid_status_unreviewed_origin_duplicate_and_stale_rejected(self):
        for field, invalid in [('completeness', 'probably_complete'), ('origin', 'planner_inference'),
                               ('version', '99')]:
            value = payload()
            value['records'][0]['certificate'][field] = invalid
            with self.assertRaises(ValueError):
                parse_reviewed_registry(value, now=NOW)
        value = payload()
        value['records'].append(copy.deepcopy(value['records'][0]))
        with self.assertRaisesRegex(ValueError, 'duplicate_claim_id'):
            parse_reviewed_registry(value, now=NOW)
        for field, invalid in [('expires_at', '2026-09-12T00:00:00Z'), ('reviewed_at', '2026-09-14T00:00:00Z')]:
            value = payload()
            value['records'][0][field] = invalid
            with self.assertRaisesRegex(ValueError, 'expired_or_future'):
                parse_reviewed_registry(value, now=NOW)

    def test_expired_record_is_inspectable_but_has_no_authority(self):
        value = payload()
        result = parse_reviewed_registry(value, now=datetime(2026, 10, 2, tzinfo=timezone.utc))
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.registry.reviewed_claims, ())
        self.assertIn('expired_records_inactive', result.reason)

    def test_dataset_order_is_canonical_duplicates_are_not_accepted(self):
        value = payload()
        value['records'][0]['certificate']['datasets'].reverse()
        result = parse_reviewed_registry(value, now=NOW)
        self.assertEqual([d.sourcetype for d in result.records[0].certificate.datasets], ['auth_a', 'auth_b'])
        value['records'][0]['certificate']['datasets'].append(value['records'][0]['certificate']['datasets'][0])
        with self.assertRaisesRegex(ValueError, 'duplicate_dataset'):
            parse_reviewed_registry(value, now=NOW)

    def test_owner_permissions_and_file_type(self):
        for directory in (False, True):
            mode = (stat.S_IFDIR if directory else stat.S_IFREG) | 0o755
            _check_owner_mode(SimpleNamespace(st_uid=0, st_mode=mode, st_nlink=1), directory=directory)
            for uid, badmode, links in [(1000, mode, 1), (0, mode | 0o020, 1), (0, mode | 0o002, 1)]:
                with self.assertRaises(PermissionError):
                    _check_owner_mode(SimpleNamespace(st_uid=uid, st_mode=badmode, st_nlink=links), directory=directory)
        with self.assertRaises(PermissionError):
            _check_owner_mode(SimpleNamespace(st_uid=0, st_mode=stat.S_IFIFO | 0o600, st_nlink=1), directory=False)
        with self.assertRaises(PermissionError):
            _check_owner_mode(SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600, st_nlink=2), directory=False)

    def test_real_world_writable_tmp_parent_cannot_be_trust_root(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'registry.json'
            path.write_text(json.dumps(payload()))
            self.assertEqual(_load_reviewed_registry(path, now=NOW).status, 'rejected')

    def test_no_follow_file_and_parent_symlinks(self):
        # Bypass owner checks only to exercise actual kernel no-follow behavior
        # in a user-owned temporary directory; production never bypasses them.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'actual').mkdir()
            file = root / 'actual' / 'registry.json'
            file.write_text(json.dumps(payload()))
            (root / 'link').symlink_to(root / 'actual', target_is_directory=True)
            (root / 'filelink').symlink_to(file)
            with patch('coverage_registry_store._check_owner_mode'):
                self.assertEqual(_load_reviewed_registry(root / 'link' / 'registry.json', now=NOW).status, 'rejected')
                self.assertEqual(_load_reviewed_registry(root / 'filelink', now=NOW).status, 'rejected')
                self.assertEqual(_load_reviewed_registry(file, now=NOW).status, 'available')

    def test_changed_during_read_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'registry.json'
            file.write_text(json.dumps(payload()))
            real_read = os.read
            def modified_read(fd, length):
                data = real_read(fd, length)
                os.utime(file, ns=(1, 1))
                return data
            with patch('coverage_registry_store._check_owner_mode'), patch('coverage_registry_store.os.read', side_effect=modified_read):
                self.assertEqual(_load_reviewed_registry(file, now=NOW).status, 'rejected')

    def test_runtime_path_cannot_be_configured_by_environment(self):
        with patch.dict(os.environ, {'AGTSMITH_COVERAGE_REGISTRY': '/tmp/forged.json'}):
            with patch('coverage_registry_store._load_reviewed_registry') as loader:
                load_reviewed_registry()
            self.assertEqual(str(loader.call_args.args[0]), '/etc/agtsmith/coverage-authority.json')

    def test_atomic_admin_install_preserves_history_and_claim_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            registry_path = Path(directory) / 'registry.json'
            value = proposal()
            with patch('review_coverage_authority.os.geteuid', return_value=0):
                first = reviewed_record(value, expected_digest=proposal_digest(value), confirm_complete=True,
                                        expires_at='2999-10-01T00:00:00Z', now=NOW)
                value['certificate']['claim_id'] = 'fixture-auth-v2'
                second = reviewed_record(value, expected_digest=proposal_digest(value), confirm_complete=True,
                                         expires_at='2999-10-01T00:00:00Z', now=NOW)
                with patch('review_coverage_authority.REGISTRY_PATH', registry_path), \
                     patch('coverage_registry_store.REGISTRY_PATH', registry_path), \
                     patch('coverage_registry_store._check_owner_mode'), \
                     patch('review_coverage_authority._check_owner_mode'):
                    install_record(first)
                    install_record(second)
                    result = load_reviewed_registry()
                    self.assertEqual(len(result.registry.reviewed_claims), 2)
                    history = list(Path(directory).glob('.coverage-history-*.json'))
                    self.assertEqual(len(history), 1)
                    self.assertEqual(len(json.loads(history[0].read_text())['records']), 1)
                    with self.assertRaisesRegex(ValueError, 'claim_id_immutable'):
                        install_record(first)
                    self.assertEqual(registry_path.stat().st_nlink, 1)

    def test_traversal_rejected(self):
        with self.assertRaises(PermissionError):
            _open_trusted_parent(Path('/etc/agtsmith/../forged.json'))


if __name__ == '__main__':
    unittest.main()
