"""Durable source meaning is separate from current-window occurrence evidence."""
from copy import deepcopy
import json
import os
from unittest.mock import patch

import pytest

import spl_field_strategy as strategy
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from run_coverage_authority_cohort import fixture_inputs
from scripts.tests.test_recent_authentication_binding import (
    DATASET, QUESTION, documented_source, remember, reuse, empty_strategy,
)


@pytest.fixture
def durable(tmp_path, monkeypatch):
    path = tmp_path / 'semantic-observations.json'
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_TTL_SECONDS', '3600')  # Explicit finite-policy regression.
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(path))
    inputs = fixture_inputs({'certified_datasets': [DATASET], 'environment_id': 'durable-test',
                            'status': 'complete', 'registry_empty': True})
    inputs.profile['indexes'][0]['sourcetypes'] = ['auth:a']
    clock = [1700000000.0]
    with patch.object(strategy, '_verification_connection_identity', return_value='fixture-principal'), \
            patch.object(strategy, 'load_environment_profile', return_value=inputs.profile), \
            patch.object(strategy.time, 'time', side_effect=lambda: clock[0]), \
            patch('coverage_runtime._runtime_inputs', return_value=inputs):
        strategy.clear_field_verification_cache()
        yield inputs, path, clock
        strategy.clear_field_verification_cache()


def restart():
    # Simulate a new worker: explicit operator cache-clear intentionally also
    # deletes durable evidence; process restart does not.
    strategy._RECENT_AUTHENTICATION_CACHE.clear()


def test_restart_empty_window_uses_actual_producer_receipt_and_real_final_scope_gate(durable):
    inputs, path, clock = durable
    source = documented_source()
    assert remember(source, inputs.profile)
    assert path.stat().st_mode & 0o777 == 0o600
    before = json.loads(path.read_text())
    clock[0] += 301  # Field probes expired; semantic meaning has independent age.
    assert strategy.LIVE_CACHE_TTL_SECONDS == 300
    restart()
    recent = reuse(inputs.profile)
    assert recent and strategy.validate_recent_authentication_source(recent, profile=inputs.profile)
    assert recent['binding']['semantic_support']['reuse']['ttl_seconds'] == 3600
    assert recent['binding']['occurrence_evidence']['current_window_empty']
    assert recent['binding']['occurrence_evidence']['failure_observed'] is False
    assert recent['binding']['semantic_support']['reuse']['prior_verified_scope']['earliest'] == '-24h'
    contract = build_analyst_requirement_contract(QUESTION)
    report = evaluate_candidate_intent(contract.to_dict(), {
        'query': 'search index=identity sourcetype="auth:a" type=USER_AUTH res=failed',
        'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 100},
        field_strategy=empty_strategy(contract, inputs, recent))
    assert report['passed'], report
    assert report['coverage_authority']['status'] == 'REQUEST_SCOPED'
    assert not report['coverage_authority']['completeness_proven']
    assert json.loads(path.read_text()) == before  # Reuse never renews age.


def test_observation_expiration_is_original_and_not_extended_by_restart(durable):
    inputs, path, clock = durable
    assert remember(documented_source(), inputs.profile)
    clock[0] += 3599
    restart(); assert reuse(inputs.profile)
    clock[0] += 1
    restart(); assert reuse(inputs.profile) is None


def test_old_live_receipt_cannot_be_resurrected_by_remembering_it_later(durable):
    inputs, path, clock = durable
    source = documented_source()
    clock[0] += 3601
    assert not remember(source, inputs.profile)
    assert not path.exists()


def test_counts_timestamps_and_other_sources_do_not_change_observed_source_meaning(durable):
    inputs, path, clock = durable
    assert remember(documented_source(), inputs.profile)
    profile = deepcopy(inputs.profile)
    profile['timestamp_utc'] = 'new profile observation'
    profile['sourcetype_field_inventory']['auth:a'].update(sample_size=999, timestamp_utc='new')
    profile['sourcetype_field_inventory']['auth:b']['fields'].append('unrelated_field')
    assert reuse(profile)


@pytest.mark.parametrize('change', ['fields', 'aliases', 'mapping', 'definition', 'producer', 'principal', 'dataset'])
def test_changed_identity_schema_or_definition_cannot_borrow_old_meaning(durable, change):
    inputs, path, clock = durable
    assert remember(documented_source(), inputs.profile)
    profile = deepcopy(inputs.profile)
    if change == 'fields':profile['sourcetype_field_inventory']['auth:a']['fields'].append('new_field')
    elif change == 'aliases':profile['aliases']['actor'] = 'another_field'
    elif change == 'mapping':profile['sourcetype_semantics'] = {'auth:a': {'semantic_mappings': {'new': {}}}}
    elif change in {'producer', 'principal'}:
        target = '_semantic_producer_identity' if change == 'producer' else '_verification_connection_identity'
        with patch.object(strategy, target, return_value='changed'):
            assert reuse(profile) is None
        return
    elif change == 'definition':
        assert strategy.reuse_verified_authentication_source(DATASET, earliest='-1h', latest='now',
            profile=profile, definition_fingerprint='changed', current_window_empty=True) is None
        return
    else:
        profile['indexes'][0]['sourcetypes'] = []
    restart(); assert reuse(profile) is None


@pytest.mark.parametrize('change', ['receipt', 'version', 'predicate', 'source', 'future', 'oversize', 'invalid_json', 'permissions'])
def test_malformed_or_inapplicable_durable_receipts_fail_closed(durable, change):
    inputs, path, clock = durable
    assert remember(documented_source(), inputs.profile)
    payload = json.loads(path.read_text())
    entry = payload['entries'][0]['entry']
    if change == 'receipt':entry['receipt'] = '0' * 64
    elif change == 'version':payload['version'] = 'unknown'
    elif change == 'predicate':
        entry['source']['binding']['predicate_projection']['failure']['value'] = 'success'
        entry['receipt'] = strategy._semantic_receipt(payload['entries'][0]['key'], entry)
    elif change == 'source':entry['source']['dataset']['sourcetype'] = 'other'
    elif change == 'future':clock[0] -= 1
    if change == 'oversize':path.write_text('x' * (2 * 1024 * 1024 + 1))
    elif change == 'invalid_json':path.write_text('{broken')
    else:path.write_text(json.dumps(payload))
    if change == 'permissions':os.chmod(path, 0o644)
    restart(); assert reuse(inputs.profile) is None


def test_contradiction_removes_receipt_for_other_workers_too(durable):
    inputs, path, clock = durable
    assert remember(documented_source(), inputs.profile)
    assert reuse(inputs.profile, contradiction=True) is None
    restart(); assert reuse(inputs.profile) is None
    assert json.loads(path.read_text())['entries'] == []


def test_contradiction_after_schema_change_cannot_resurrect_an_older_schema_receipt(durable):
    inputs, path, clock = durable
    assert remember(documented_source(), inputs.profile)
    changed = deepcopy(inputs.profile)
    changed['sourcetype_field_inventory']['auth:a']['fields'].append('changed_schema')
    assert reuse(changed, contradiction=True) is None
    restart(); assert reuse(inputs.profile) is None


def test_durable_receipt_keeps_provenance_without_persisting_event_rows(durable):
    inputs, path, clock = durable
    source = documented_source()
    source['binding']['raw_rows'] = [{'sensitive': 'do-not-store-event'}]
    source['binding']['evidence'][0]['raw_rows'] = [{'sensitive': 'do-not-store-event'}]
    assert remember(source, inputs.profile)
    wire = path.read_text()
    assert 'do-not-store-event' not in wire and 'raw_rows' not in wire
    assert 'documented_event_format' in wire and 'definition_fingerprint' in wire
    assert 'fixture-principal' in wire  # Fixture identity; production stores a SHA256 only.
    assert reuse(inputs.profile)


@pytest.mark.parametrize('value,expected', [('3600', 3600), ('300', 300), ('0', 0), ('86401', 0), ('bad', 0)])
def test_semantic_freshness_configuration_is_explicit_and_bounded(value, expected):
    with patch('runtime_config.get_runtime_setting', return_value=value):
        assert strategy._semantic_ttl() == expected
    assert strategy.LIVE_CACHE_TTL_SECONDS == 300
