"""Versioned format knowledge survives silence; occurrence still needs search."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest
import spl_field_strategy as strategy
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from run_coverage_authority_cohort import fixture_inputs
from scripts.tests.test_recent_authentication_binding import DATASET, QUESTION, documented_source, remember, reuse, empty_strategy


@pytest.fixture
def lifecycle(tmp_path, monkeypatch):
    path = tmp_path/'semantics.json'
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(path))
    inputs = fixture_inputs({'certified_datasets': [DATASET], 'registry_empty': True,
        'environment_id': 'format-lifecycle-fixture', 'status': 'complete'})
    inputs.profile['indexes'][0]['sourcetypes'] = ['auth:a']
    clock, operator = [1700000000.0], [None]
    from runtime_config import get_runtime_setting
    def setting(name, default=''):
        if name == 'AGTSMITH_AUTHENTICATION_SEMANTIC_TTL_SECONDS':
            return default if operator[0] is None else operator[0]
        return get_runtime_setting(name, default)
    with patch('runtime_config.get_runtime_setting', side_effect=setting), patch.object(
            strategy, '_verification_connection_identity', return_value='fixture-identity'), patch.object(
            strategy, 'load_environment_profile', return_value=inputs.profile), patch.object(
            strategy.time, 'time', side_effect=lambda: clock[0]), patch('coverage_runtime._runtime_inputs', return_value=inputs):
        strategy.clear_field_verification_cache()
        yield inputs, path, clock, operator
        strategy.clear_field_verification_cache()


def restart():
    strategy._RECENT_AUTHENTICATION_CACHE.clear()


def test_strong_default_survives_hour_day_and_restart_without_reaging_or_failure_witness(lifecycle):
    inputs, path, clock, _ = lifecycle
    source = documented_source()
    assert not source['binding']['occurrence_evidence']['failure_observed']
    assert remember(source, inputs.profile)
    before = path.read_text()
    for elapsed in (3599, 3600, 86401):
        clock[0] = 1700000000 + elapsed
        restart()
        recent = reuse(inputs.profile)
        assert recent and strategy.validate_recent_authentication_source(recent, profile=inputs.profile)
        metadata = recent['binding']['semantic_support']['reuse']
        assert metadata['freshness_policy'] == 'documented_identity_bound_v2'
        assert metadata['observation_age_seconds'] == elapsed and metadata['ttl_seconds'] is None
        assert recent['binding']['verified_at'] == source['binding']['verified_at']
        assert not remember(recent, inputs.profile)
        contract = build_analyst_requirement_contract(QUESTION)
        report = evaluate_candidate_intent(contract.to_dict(), {
            'query': 'search index=identity sourcetype="auth:a" type=USER_AUTH res=failed',
            'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 100},
            field_strategy=empty_strategy(contract, inputs, recent))
        assert report['passed'], report
        assert not report['coverage_authority']['completeness_proven']
    assert path.read_text() == before


@pytest.mark.parametrize('change', ['schema', 'principal', 'definition', 'producer', 'context', 'outcome'])
def test_strong_policy_never_bypasses_identity_or_definition(lifecycle, change):
    inputs, _, clock, _ = lifecycle
    assert remember(documented_source(), inputs.profile)
    clock[0] += 7200
    profile = deepcopy(inputs.profile)
    if change == 'schema':profile['sourcetype_field_inventory']['auth:a']['fields'].append('changed')
    elif change in {'principal', 'producer'}:
        with patch.object(strategy, '_verification_connection_identity' if change == 'principal' else '_semantic_producer_identity', return_value='changed'):
            assert reuse(profile) is None
        return
    elif change == 'definition':
        from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
        assert strategy.reuse_verified_authentication_source(DATASET, earliest='-1h', latest='now',
            profile=profile, definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT+'changed', current_window_empty=True) is None
        return
    else:
        source = documented_source()
        if change == 'context':source['context_predicates'][0]['value'] = 'USER_ACCT'
        else:source['binding']['predicate_projection']['failure']['value'] = 'success'
        assert not remember(source, profile)
        return
    assert reuse(profile) is None


def test_explicit_finite_policy_and_zero_remain_authoritative_and_cannot_resurrect(lifecycle):
    inputs, path, clock, operator = lifecycle
    assert remember(documented_source(), inputs.profile)
    clock[0] += 301
    operator[0] = '300'
    assert reuse(inputs.profile) is None
    operator[0] = None
    restart()
    assert reuse(inputs.profile) is None
    operator[0] = '0'
    assert not remember(documented_source(), inputs.profile)
    assert not json.loads(path.read_text())['entries']


@pytest.mark.parametrize('age,expected', [(3599, True), (3600, False)])
def test_legacy_v1_is_only_finite_original_observation_never_promoted(lifecycle, age, expected):
    inputs, path, clock, operator = lifecycle
    operator[0] = '3600'
    assert remember(documented_source(), inputs.profile)
    payload = json.loads(path.read_text())
    payload['version'] = '1.0'
    row = payload['entries'][0];row['entry'].pop('policy')
    row['entry']['receipt'] = strategy._semantic_receipt(row['key'], row['entry'], version='1.0')
    path.write_text(json.dumps(payload))
    operator[0] = None; clock[0] += age; restart()
    recent = reuse(inputs.profile)
    assert bool(recent) is expected
    if recent:assert recent['binding']['semantic_support']['reuse']['freshness_policy'] == 'finite_observation_v2'
    clock[0] += 3600;restart()
    assert reuse(inputs.profile) is None


def test_compatible_native_probe_required_and_discriminator_contradiction_revokes(lifecycle):
    inputs, _, clock, _ = lifecycle
    assert remember(documented_source(), inputs.profile)
    clock[0] += 7200
    from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
    kwargs = dict(earliest='-1h', latest='now', profile=inputs.profile,
        definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT, current_window_empty=False)
    assert strategy.reuse_verified_authentication_source(DATASET, **kwargs) is None
    row = {'type': 'SYSCALL', 'res': 'success',
        '_raw': "type=SYSCALL msg=audit(1729000000.123:1234): pid=42 uid=0 auid=1000 msg='op=open res=success'"}
    sample = {'structured': {'results': [row], 'total_rows': 1, 'truncated': False}}
    recent = strategy.reuse_verified_authentication_source(DATASET, current_sample=sample, **kwargs)
    assert recent and strategy.validate_recent_authentication_source(recent, profile=inputs.profile)
    row['res'] = 'failed'
    unrelated = strategy.reuse_verified_authentication_source(DATASET, current_sample=sample, **kwargs)
    assert unrelated and strategy.validate_recent_authentication_source(unrelated, profile=inputs.profile)
    assert unrelated['binding']['occurrence_evidence']['unrelated_outcome_extraction_mismatches'] == 1
    row['type'] = 'USER_AUTH'  # A false context can leak unrelated records into the final search.
    assert strategy.reuse_verified_authentication_source(DATASET, current_sample=sample, **kwargs) is None
    restart();assert reuse(inputs.profile) is None


def test_weak_observation_stays_finite_even_without_operator_limit(lifecycle):
    inputs, path, clock, _ = lifecycle
    source = documented_source()
    binding = source['binding']
    binding.update(binding_kind='request_local_value_map', semantic_support={}, mapping_fingerprint='a'*64,
        evidence=[{'kind': 'live_structured_label_conjunction', 'receipt_sha256': 'a'*64}])
    assert remember(source, inputs.profile)
    assert json.loads(path.read_text())['entries'][0]['entry']['policy'] == 'finite_observation_v2'
    clock[0] += 3600;restart();assert reuse(inputs.profile) is None


@pytest.mark.parametrize('sample', [{}, {'structured': {'results': [], 'total_rows': 0, 'truncated': False}},
    {'structured': {'results': [{'_raw': 'opaque unrelated current record'}], 'total_rows': 1, 'truncated': False}},
    {'structured': {'results': [{'_raw': 'opaque current record'}], 'total_rows': 2, 'truncated': True}}])
def test_inconclusive_current_sample_blocks_current_reuse_without_revoking_meaning(lifecycle, sample):
    inputs, _, clock, _ = lifecycle
    assert remember(documented_source(), inputs.profile)
    clock[0] += 7200
    from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
    assert strategy.reuse_verified_authentication_source(DATASET, earliest='-1h', latest='now',
        profile=inputs.profile, definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
        current_window_empty=False, current_sample=sample) is None
    restart();assert reuse(inputs.profile)


def test_delayed_counterevidence_only_revokes_snapshotted_receipt_not_newer_producer(lifecycle):
    inputs, _, clock, _ = lifecycle
    from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
    assert remember(documented_source(), inputs.profile)
    token = strategy.capture_authentication_observation_token(DATASET, profile=inputs.profile,
        definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT)
    clock[0] += 1
    newer = documented_source();assert remember(newer, inputs.profile)
    assert strategy.reuse_verified_authentication_source(DATASET, earliest='-1h', latest='now',
        profile=inputs.profile, definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
        current_window_empty=False, contradiction=True, revocation_token=token) is None
    restart();recent = reuse(inputs.profile)
    assert recent and recent['binding']['verified_at'] == newer['binding']['verified_at']


def test_operator_policy_tightening_is_not_a_new_producer_that_can_escape_counterevidence(lifecycle):
    inputs, _, clock, operator = lifecycle
    from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
    assert remember(documented_source(), inputs.profile)
    token = strategy.capture_authentication_observation_token(DATASET, profile=inputs.profile,
        definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT)
    clock[0] += 100;operator[0] = '3600'
    assert strategy.reuse_verified_authentication_source(DATASET, earliest='-1h', latest='now',
        profile=inputs.profile, definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
        current_window_empty=False, contradiction=True, revocation_token=token) is None
    operator[0] = None;restart();assert reuse(inputs.profile) is None


def test_counterevidence_revokes_exact_source_and_does_not_resurrect_after_restart(lifecycle):
    inputs, _, clock, _ = lifecycle
    from authentication_sample_evidence import AUTHENTICATION_DEFINITION_FINGERPRINT
    assert remember(documented_source(), inputs.profile)
    other = documented_source();other['dataset']['sourcetype'] = 'auth:b'
    other['binding']['scope']['domains'] = [deepcopy(other['dataset'])]
    inputs.profile['indexes'][0]['sourcetypes'].append('auth:b')
    assert remember(other, inputs.profile)
    token = strategy.capture_authentication_observation_token(DATASET, profile=inputs.profile,
        definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT)
    clock[0] += 7200
    assert strategy.reuse_verified_authentication_source(DATASET, earliest='-1h', latest='now',
        profile=inputs.profile, definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
        current_window_empty=False, contradiction=True, revocation_token=token) is None
    restart();assert reuse(inputs.profile) is None
    assert strategy.reuse_verified_authentication_source(other['dataset'], earliest='-1h', latest='now',
        profile=inputs.profile, definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT,
        current_window_empty=True)


def test_real_graph_still_executes_requested_window_after_meaning_observation_exceeds_one_hour(lifecycle):
    _, _, clock, _ = lifecycle
    from datetime import datetime, timezone
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario
    import langgraph_multi_model_soc as graph
    clock[0] = datetime.now(timezone.utc).timestamp()+10
    scenario = IndependentScenario(documented=True)
    with scenario.patched():
        first = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 75})
        assert first['output']['execution_status'] == 'complete'
        original = first['field_strategy_output']['source_bindings'][0]['binding']['verified_at']
        clock[0] += 7200;restart();scenario.empty_window = True
        scenario.probes.clear();scenario.searches.clear();scenario.model_roles.clear()
        current = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 75})
    assert len(scenario.searches) == 1
    assert scenario.searches[0]['earliest_time'] == '-1h' and scenario.searches[0]['latest_time'] == 'now'
    assert current['output']['execution_status'] == 'complete' and current['output']['rows_returned'] == 0
    binding = current['field_strategy_output']['source_bindings'][0]['binding']
    assert binding['verified_at'] == original and not binding['occurrence_evidence']['failure_observed']
    assert binding['semantic_support']['reuse']['observation_age_seconds'] >= 7200
    assert len(scenario.probes)+len(scenario.searches) <= 5


def test_preprobe_token_preserves_newer_worker_proof_through_actual_contradictory_graph_probe(lifecycle):
    _, _, clock, _ = lifecycle
    from datetime import datetime, timezone
    from authentication_sample_evidence import interpret_authentication_sample, AUTHENTICATION_DEFINITION_FINGERPRINT
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario
    import langgraph_multi_model_soc as graph
    clock[0] = datetime.now(timezone.utc).timestamp()+10
    class Overlap(IndependentScenario):
        phase = 'initial'
        newer_verified_at = None
        def probe(self, args, **kwargs):
            data = super().probe(args, **kwargs)
            if self.phase == 'contradictory' and 'table *' in args['query']:
                # A second producer finishes after this request's probe token
                # was captured, before its contradictory response arrives.
                source, error = interpret_authentication_sample(deepcopy(data), dataset={
                    'index': self.index, 'sourcetype': self.sources[0]}, earliest='-1h', latest='now', required_outcome='failure')
                assert not error and source
                assert strategy.remember_verified_authentication_source(source, profile=self.inputs.profile,
                    definition_fingerprint=AUTHENTICATION_DEFINITION_FINGERPRINT)
                self.newer_verified_at = source['binding']['verified_at']
                data['structured']['results'][0]['res'] = 'failed'  # Native raw still says success.
            return data
    scenario = Overlap(documented=True)
    with scenario.patched():
        graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 75})
        scenario.phase = 'contradictory';scenario.searches.clear()
        blocked = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 75})
        assert not scenario.searches and blocked['output']['execution_status'] == 'not_executed'
        scenario.phase = 'empty';scenario.empty_window = True
        current = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 75})
    assert scenario.searches and current['output']['execution_status'] == 'complete', {
        'newer': scenario.newer_verified_at, 'reason': current.get('validation_reason'),
        'decisions': current.get('field_strategy_output', {}).get('semantic_discovery_decisions')}
    assert current['field_strategy_output']['source_bindings'][0]['binding']['verified_at'] == scenario.newer_verified_at
