"""Recent source meaning survives nonmatching compatible current event types."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from authentication_sample_evidence import interpret_authentication_sample
from analyst_requirements import build_analyst_requirement_contract
from coverage_runtime import verified_source_authentication_bindings
from intent_scope import evaluate_candidate_intent
from scripts.tests.test_durable_authentication_semantics import durable
from scripts.tests.test_recent_authentication_binding import (
    DATASET, QUESTION, documented_source, remember, reuse, empty_strategy,
)
import spl_field_strategy as strategy


@pytest.fixture
def current_semantics(durable, monkeypatch):
    monkeypatch.setattr('environment_profile.load_environment_profile', lambda *args: durable[0].profile)
    return durable


def neutral_rows():
    # Kernel sub-schemas do not prove the shared user-message extraction. These
    # fixtures specifically exercise reuse of prior target evidence. Complete
    # user-message schemas exercise cold discovery in the fresh-schema suite.
    return [{'type':'LOGIN','res':'1', '_raw':f'type=LOGIN msg=audit(1729000000.123:{serial}): pid=42 uid=0 auid=1000 old-auid=4294967295 res=1'}
            for serial in (1233,1234)] + [
                {'type':'SYSCALL', '_raw':f'type=SYSCALL msg=audit(1729000000.123:{serial}): arch=c000003e syscall=1 success=yes exit=0 pid=42 uid=0 auid=1000'}
                for serial in (1235,1236)]


def authentication_row():
    return {'type': 'USER_AUTH', 'res': 'success',
            '_raw': 'type=USER_AUTH msg=audit(1729000000.123:1234): pid=42 uid=0 auid=1000 msg=\'op=PAM:authentication exe="/usr/sbin/sshd" res=success\''}


def response(rows=None):
    rows = neutral_rows() if rows is None else rows
    return {'structured': {'results': deepcopy(rows), 'total_rows': len(rows), 'truncated': False}}


def test_complete_nonmatching_native_sample_reuses_meaning_without_fabricating_empty_window(current_semantics):
    inputs, path, clock = current_semantics
    assert remember(documented_source(), inputs.profile)
    before = path.read_bytes()
    current, reason = interpret_authentication_sample(response(), dataset=DATASET,
        earliest='-1h', latest='now', required_outcome='failure')
    assert current and not reason
    binding = current['binding']
    assert binding['evidence_level'] == 'recent_verified'
    assert binding['occurrence_evidence']['sampled_records'] == 4
    assert binding['occurrence_evidence']['authentication_records_observed'] == 0
    assert binding['occurrence_evidence']['current_window_empty'] is False
    assert binding['occurrence_evidence']['failure_observed'] is False
    assert binding['semantic_support']['reuse']['prior_verified_scope']['earliest'] == '-24h'
    assert verified_source_authentication_bindings({'source_bindings': [current]})
    contract = build_analyst_requirement_contract(QUESTION)
    field_strategy = empty_strategy(contract, inputs, current)
    field_strategy['source_field_inventory']['observed_fields'] = ['type', 'res', '_raw']
    field_strategy['domain_verifications'][0].update(live_field_count=3, current_window_empty=False)
    args = {'query': 'search index=identity sourcetype="auth:a" type=USER_AUTH res=failed',
            'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 100}
    report = evaluate_candidate_intent(contract.to_dict(), args, field_strategy=field_strategy)
    assert report['passed'], report
    assert path.read_bytes() == before  # Current compatibility never renews prior meaning.


def test_cached_definition_cannot_replace_an_explicit_different_outcome_selection(current_semantics):
    inputs, path, clock = current_semantics
    assert remember(documented_source(), inputs.profile)
    before=path.read_bytes()
    current, reason=interpret_authentication_sample(response(), dataset=DATASET,
        earliest='-1h', latest='now', required_outcome='failure',
        outcome_selection={'dataset':DATASET, 'field':'action', 'value':'failure', 'required_outcome':'failure'})
    assert not current and reason=='authentication_selected_outcome_mapping_mismatch'
    assert path.read_bytes()==before


@pytest.mark.parametrize('mutation', ['type', 'outcome', 'format', 'missing_raw', 'mixed', 'incomplete'])
def test_unverified_or_contradictory_current_structure_never_borrows_meaning(current_semantics, mutation):
    inputs, path, clock = current_semantics
    assert remember(documented_source(), inputs.profile)
    sample = response()
    row = sample['structured']['results'][0]
    if mutation == 'type':row['type'] = 'SERVICE_START'
    elif mutation == 'outcome':row.update(authentication_row());row['res'] = 'failed'
    elif mutation == 'format':row['_raw'] = 'opaque format'
    elif mutation == 'missing_raw':row.pop('_raw')
    elif mutation == 'mixed':sample['structured']['results'].append({'type': 'SERVICE_START', 'res': 'success', '_raw': 'unknown'});sample['structured']['total_rows'] += 1
    else:sample['structured']['truncated'] = True
    current, reason = interpret_authentication_sample(sample, dataset=DATASET,
        earliest='-1h', latest='now', required_outcome='failure')
    assert not current and reason


def test_partial_family_schema_without_prior_identified_meaning_is_insufficient(current_semantics):
    inputs, path, clock = current_semantics
    source, reason = interpret_authentication_sample(response(), dataset=DATASET,
        earliest='-1h', latest='now', required_outcome='failure')
    assert not source and reason


@pytest.mark.parametrize('field', ['type', 'res'])
def test_missing_extraction_is_unverified_rather_than_a_contradictory_value(current_semantics, field):
    inputs, path, clock = current_semantics
    assert remember(documented_source(), inputs.profile)
    sample = response([authentication_row()]); sample['structured']['results'][0].pop(field)
    source, reason = interpret_authentication_sample(sample, dataset=DATASET,
        earliest='-1h', latest='now', required_outcome='failure')
    assert not source and reason == 'authentication_format_extractions_unverified'


@pytest.mark.parametrize('missing', [False, True], ids=['different-outcome', 'missing-outcome'])
def test_unrelated_outcome_extraction_retains_limitation_without_revoking_authentication_meaning(current_semantics, missing):
    inputs, path, clock = current_semantics
    assert remember(documented_source(), inputs.profile)
    before = path.read_bytes()
    sample = response()
    row = sample['structured']['results'][0]
    if missing:
        row.pop('res')
    else:
        row['res'] = 'failed'
    current, reason = interpret_authentication_sample(sample, dataset=DATASET,
        earliest='-1h', latest='now', required_outcome='failure')
    assert current and not reason
    assert current['context_predicates'] == [{'field': 'type', 'operator': 'eq', 'value': 'USER_AUTH'}]
    assert current['binding']['evidence_level'] == 'recent_verified'
    occurrence = current['binding']['occurrence_evidence']
    assert occurrence['unrelated_outcome_extraction_mismatches'] == 1
    assert occurrence['authentication_records_observed'] == 0
    assert occurrence['failure_observed'] is False
    assert verified_source_authentication_bindings({'source_bindings': [current]})
    assert path.read_bytes() == before


def test_current_probe_receipt_cannot_be_forged_or_replayed_after_probe_expiration(current_semantics):
    inputs, path, clock = current_semantics
    assert remember(documented_source(), inputs.profile)
    current, reason = interpret_authentication_sample(response(), dataset=DATASET,
        earliest='-1h', latest='now', required_outcome='failure')
    assert current
    forged = deepcopy(current)
    forged['binding']['occurrence_evidence']['current_window_empty'] = True
    assert not strategy.validate_recent_authentication_source(forged, profile=inputs.profile)
    assert strategy.validate_recent_authentication_source(current, profile=inputs.profile)
    with patch.object(strategy.time, 'monotonic', return_value=strategy.time.monotonic() + 301):
        assert not strategy.validate_recent_authentication_source(current, profile=inputs.profile)
    # Semantic freshness is independent: the original meaning still exists.
    assert reuse(inputs.profile)


def test_current_compatibility_receipt_is_not_authority_in_another_request(current_semantics):
    from scripts.inference_tasks import tracked_investigation
    inputs, path, clock = current_semantics
    assert remember(documented_source(), inputs.profile)
    with tracked_investigation('actual-current-request'):
        current, reason = interpret_authentication_sample(response(), dataset=DATASET,
            earliest='-1h', latest='now', required_outcome='failure')
        assert current and strategy.validate_recent_authentication_source(current, profile=inputs.profile)
    with tracked_investigation('different-request'):
        assert not strategy.validate_recent_authentication_source(current, profile=inputs.profile)


@pytest.mark.parametrize('final_failure', [False, True])
def test_real_graph_searches_authentication_after_only_neutral_current_sample(tmp_path, monkeypatch, final_failure):
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario, event, assert_executed
    import langgraph_multi_model_soc as graph
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'semantics.json'))
    scenario = IndependentScenario(documented=True)
    strategy.clear_field_verification_cache()
    with scenario.patched():
        prior = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 60})
        assert prior['output']['execution_status'] == 'complete'
        assert prior['field_strategy_output']['source_bindings'][0]['binding']['evidence_level'] == 'live_verified'
        scenario.sample_rows = neutral_rows()
        scenario.probes.clear(); scenario.searches.clear(); scenario.model_roles.clear()
        scenario.records = [event('independently-returned-failure', type='USER_AUTH', res='failed')] if final_failure else []
        current = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 60})
    assert_executed(scenario, current, {'independently-returned-failure'} if final_failure else set())
    binding = current['field_strategy_output']['source_bindings'][0]['binding']
    assert binding['evidence_level'] == 'recent_verified'
    assert binding['occurrence_evidence']['sampled_records'] == 4
    assert binding['occurrence_evidence']['current_window_empty'] is False
    assert binding['occurrence_evidence']['failure_observed'] is False
    assert all(call['args']['earliest_time'] == '-1h' for call in scenario.probes)
    assert len(scenario.searches) == 1
    strategy.clear_field_verification_cache()
