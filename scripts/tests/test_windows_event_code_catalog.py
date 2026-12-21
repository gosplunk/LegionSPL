#!/usr/bin/env python3
"""Tests for Windows/Sysmon event code catalog."""

from __future__ import annotations

import unittest
import hashlib
import json

import pytest
import yaml
import windows_event_code_catalog as catalog

from windows_event_code_catalog import (
    benchmark_cases_from_catalog,
    build_event_code_rag_context,
    build_event_code_reviewer_context,
    intents_for_question,
    lookup_by_event_code,
    lookup_by_intent,
    rag_tokens_for_intent,
)


class WindowsEventCodeCatalogTests(unittest.TestCase):
    def test_lookup_by_intent_4625(self) -> None:
        entry = lookup_by_intent("windows_auth_failures")
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertIn("4625", entry.get("event_codes", []))

    def test_lookup_by_event_code_sysmon_22(self) -> None:
        entry = lookup_by_event_code("22")
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.get("intent"), "windows_sysmon_dns_activity")

    def test_intents_for_sysmon_dns_question(self) -> None:
        intents = intents_for_question("Show Windows Sysmon DNS queries in the last 24 hours")
        self.assertIn("windows_sysmon_dns_activity", intents)

    def test_rag_tokens_include_event_code(self) -> None:
        tokens = rag_tokens_for_intent("windows_process_audit_activity")
        self.assertIn("4688", tokens)

    def test_build_event_code_rag_context(self) -> None:
        ctx = build_event_code_rag_context(
            "Show Windows failed logon events",
            intent="windows_auth_failures",
        )
        self.assertIn("4625", ctx)
        self.assertIn("WINDOWS_EVENT_CODE_CATALOG", ctx)

    def test_build_event_code_reviewer_context(self) -> None:
        ctx = build_event_code_reviewer_context(
            question="Show Sysmon network connections",
            intent="windows_sysmon_network_activity",
        )
        self.assertEqual(ctx.get("event_code"), "3")
        self.assertIn("DestinationIp", ctx.get("expected_key_fields", []))

    def test_benchmark_cases_from_catalog(self) -> None:
        cases = benchmark_cases_from_catalog()
        self.assertIn("windows_sysmon_dns_22_24h", cases)
        self.assertGreaterEqual(len(cases), 8)


if __name__ == "__main__":
    unittest.main()


@pytest.fixture
def mounted_catalog(tmp_path, monkeypatch):
    """Model the Docker config mount separately from the immutable package."""
    path = tmp_path / 'config' / 'windows_event_code_catalog.yaml'
    path.parent.mkdir()
    monkeypatch.setattr(catalog, 'CATALOG_PATH', path)
    monkeypatch.delenv(catalog.OVERRIDE_ENV, raising=False)
    return path


def legacy_bytes(annotated):
    payload = catalog.PACKAGED_CATALOG_PATH.read_bytes().replace(b'version: "1.1"', b'version: "1.0"', 1)
    if not annotated:
        payload = payload.replace(b'    authentication_outcome: failure\n', b'').replace(b'    authentication_outcome: success\n', b'')
    return payload


@pytest.mark.parametrize('annotated,commit', [(False, 'ded0c4f'), (True, 'cc36ee1')])
def test_historical_volume_uses_versioned_package_without_writing(mounted_catalog, annotated, commit):
    original = legacy_bytes(annotated)
    mounted_catalog.write_bytes(original)
    before = mounted_catalog.stat()
    loaded = catalog.load_catalog()
    assert loaded['version'] == '1.1'
    assert {tuple(entry['event_codes']) for entry in catalog.authentication_outcome_entries()} == {('4625',), ('4624',)}
    identity = loaded['provenance']
    assert identity == catalog.catalog_provenance()
    assert identity['source_kind'] == 'packaged' and identity['legacy']['git_commit'] == commit
    assert identity['legacy']['sha256'] == hashlib.sha256(original).hexdigest()
    assert identity['selected_sha256'] == hashlib.sha256(catalog.PACKAGED_CATALOG_PATH.read_bytes()).hexdigest()
    assert mounted_catalog.read_bytes() == original and mounted_catalog.stat().st_mtime_ns == before.st_mtime_ns


def test_fresh_install_needs_no_persistent_catalog(mounted_catalog):
    assert not mounted_catalog.exists()
    assert catalog.catalog_provenance()['source_kind'] == 'packaged'
    assert catalog.lookup_by_event_code('1')['intent'] == 'windows_process_activity'
    assert not mounted_catalog.exists()


def test_customized_catalog_is_entire_override_including_removed_definitions(mounted_catalog):
    custom = yaml.safe_load(legacy_bytes(True))
    custom['version'] = 'operator-7'
    custom['entries'] = [entry for entry in custom['entries'] if entry['event_codes'] == ['4625']]
    custom['entries'][0]['name'] = 'Operator-specific logon interpretation'
    original = yaml.safe_dump(custom).encode()
    mounted_catalog.write_bytes(original)
    loaded = catalog.load_catalog()
    assert loaded['version'] == 'operator-7' and loaded['entries'] == custom['entries']
    assert catalog.lookup_by_event_code('1') is None
    assert loaded['provenance']['source_kind'] == 'legacy_operator_override'
    assert loaded['provenance']['selected_sha256'] == hashlib.sha256(original).hexdigest()
    assert mounted_catalog.read_bytes() == original


def test_explicit_override_can_pin_historical_version(mounted_catalog, monkeypatch, tmp_path):
    pinned = tmp_path / 'pinned.yaml'
    pinned.write_bytes(legacy_bytes(False))
    monkeypatch.setenv(catalog.OVERRIDE_ENV, str(pinned))
    loaded = catalog.load_catalog()
    assert loaded['version'] == '1.0' and not catalog.authentication_outcome_entries()
    assert loaded['provenance']['source_kind'] == 'explicit_operator_override'
    assert loaded['provenance']['selected_path'] == str(pinned)


@pytest.mark.parametrize('payload', [b'entries: [', b'version: 1\nentries: wrong\n',
    b'version: 1\nentries: []\nentries: []\n'])
def test_malformed_customization_is_unavailable_without_package_fallback(mounted_catalog, payload):
    mounted_catalog.write_bytes(payload)
    loaded = catalog.load_catalog()
    assert not loaded['entries'] and catalog.lookup_by_event_code('1') is None
    identity = catalog.catalog_provenance()
    assert identity['status'] == 'unavailable' and identity['error'].startswith('catalog_unavailable:')
    assert identity['source_kind'] == 'legacy_operator_override'
    assert identity['selected_sha256'] == hashlib.sha256(payload).hexdigest()
    assert mounted_catalog.read_bytes() == payload


def test_missing_explicit_override_reports_its_identity_and_does_not_fall_back(mounted_catalog, monkeypatch, tmp_path):
    path = tmp_path / 'missing.yaml'
    monkeypatch.setenv(catalog.OVERRIDE_ENV, str(path))
    identity = catalog.catalog_provenance()
    assert identity['status'] == 'unavailable'
    assert identity['source_kind'] == 'explicit_operator_override' and identity['selected_path'] == str(path)
    assert identity['error'] == 'catalog_unavailable:FileNotFoundError'
    assert not catalog.load_catalog()['entries'] and not path.exists()


def test_same_process_override_change_updates_content_and_identity(mounted_catalog):
    custom = yaml.safe_load(legacy_bytes(True))
    custom['version'] = 'operator-1'
    mounted_catalog.write_text(yaml.safe_dump(custom))
    first = catalog.load_catalog()
    custom['entries'][0]['name'] = 'Changed definition with the same declared version'
    mounted_catalog.write_text(yaml.safe_dump(custom))
    second = catalog.load_catalog()
    assert first['entries'][0]['name'] != second['entries'][0]['name']
    assert first['provenance']['selected_sha256'] != second['provenance']['selected_sha256']
    assert second['provenance'] == catalog.catalog_provenance()
    second['entries'].clear()
    assert catalog.load_catalog()['entries']  # Callers cannot mutate cached authority.
    catalog.load_catalog.cache_clear()


def test_packaged_manifest_mismatch_is_explicit(mounted_catalog, monkeypatch, tmp_path):
    packaged = tmp_path / 'catalog.yaml'
    packaged.write_bytes(catalog.PACKAGED_CATALOG_PATH.read_bytes() + b'\n# changed\n')
    monkeypatch.setattr(catalog, 'PACKAGED_CATALOG_PATH', packaged)
    identity = catalog.catalog_provenance()
    assert identity['status'] == 'unavailable'
    assert identity['packaged']['sha256'] == hashlib.sha256(packaged.read_bytes()).hexdigest()
    assert not catalog.load_catalog()['entries']


def test_provenance_is_metadata_only(mounted_catalog):
    identity = json.dumps(catalog.catalog_provenance())
    assert 'PowerShell' not in identity and 'spl_filter' not in identity
    assert 'entries' not in identity and 'authentication_outcome' not in identity
