"""Evidence decisions, one-action graph steps and independent scoped outcomes.

The transport/model boundaries are fixtures. Native semantic interpretation,
discovery decisions, budget accounting and graph execution remain real.
"""
from copy import deepcopy
import json

import pytest

import langgraph_multi_model_soc as graph
from authentication_sample_evidence import (
    _documented_authentication_sample, documented_authentication_context_probe,
)
from investigation_discovery import discovery_step, initialize_discovery
from scripts.tests.test_authentication_evidence_independence import IndependentScenario
from scripts.tests.test_investigation_discovery_gate import QUESTION, Scenario


AUTH = {'type': 'USER_AUTH', 'res': 'success',
    '_raw': 'type=USER_AUTH msg=audit(1729000000.123:1234): pid=42 uid=0 auid=1000 msg=\'op=PAM:authentication exe="/usr/sbin/sshd" res=success\''}
LOGIN = {'type': 'LOGIN', 'res': '1\x1dUID="root"',
    '_raw': 'type=LOGIN msg=audit(1729000000.123:1235): pid=42 uid=0 old-auid=4294967295 auid=1000 tty=(none) old-ses=4294967295 ses=12 res=1\x1dUID="root"'}
SERVICE = {'type': 'SERVICE_START', 'res': 'success',
    '_raw': 'type=SERVICE_START msg=audit(1729000000.123:1236): pid=1 uid=0 auid=4294967295 msg=\'unit=example comm="systemd" exe="/usr/lib/systemd/systemd" res=success\''}


def source(rows):
    return _documented_authentication_sample(rows,
        dataset={'index': 'renamed_records', 'sourcetype': 'unfamiliar:producer'}, earliest='-48h', latest='now')


def sample(rows):
    return {'structured': {'results': deepcopy(rows), 'total_rows': len(rows), 'truncated': False}}


def test_unrelated_outcome_extraction_is_a_scoped_limitation_not_authentication_counterevidence():
    binding, reason = source([SERVICE, LOGIN, AUTH])
    assert reason == ''
    assert binding['context_predicates'] == [{'field': 'type', 'operator': 'eq', 'value': 'USER_AUTH'}]
    assert binding['binding']['predicate_projection']['failure']['value'] == 'failed'
    assert binding['binding']['occurrence_evidence']['failure_observed'] is False
    assert binding['binding']['sample_stats']['unrelated_outcome_extraction_mismatches'] == 1
    assert binding['binding']['semantic_support']['limitations']


@pytest.mark.parametrize('rows', [
    [{**AUTH, 'res': 'failed'}, LOGIN],
    [AUTH, {**LOGIN, 'type': 'USER_AUTH'}],
    [AUTH, {**SERVICE, 'type': 'LOGIN'}],
])
def test_target_outcome_or_any_discriminator_contradiction_still_blocks(rows):
    binding, reason = source(rows)
    assert not binding and reason == 'authentication_format_contradictory_extraction'


def test_unrecognized_raw_record_matching_the_target_discriminator_cannot_borrow_other_witnesses():
    binding, reason = source([AUTH, {'type': 'USER_AUTH', 'res': 'failed', '_raw': 'unrecognized format'}])
    assert not binding and reason == 'authentication_format_structure_unverified'


def test_documented_context_discovery_requires_observed_native_family_and_discriminator():
    candidate = documented_authentication_context_probe(sample([SERVICE, LOGIN]))
    assert candidate['field'] == 'type' and candidate['value'] == 'USER_AUTH'
    assert candidate['recognized_native_records'] == 2
    assert documented_authentication_context_probe(sample([{'type': 'SERVICE_START'}])) is None
    assert documented_authentication_context_probe(sample([{**SERVICE, 'type': 'USER_AUTH'}])) is None


class ColdContextScenario(IndependentScenario):
    def __init__(self):
        super().__init__(documented=True)

    def probe(self, args, **kwargs):
        self.probes.append({'args': deepcopy(args), 'intent': kwargs.get('intent')})
        assert args['earliest_time'] == '-1h' and args['latest_time'] == 'now'
        if kwargs.get('intent') == 'authentication_documented_context_sample':
            assert 'type="USER_AUTH"' in args['query']
            assert 'res=' not in args['query']
            return sample([AUTH])
        # A kernel LOGIN envelope identifies the native family but does not
        # establish the shared user-message outcome schema. This scenario must
        # still need a useful second action so checkpoint/timing assertions
        # exercise real adaptive work. Full user-message schemas now take the
        # separately tested one-probe path.
        return sample([LOGIN])


def initial_state(scenario):
    state = {'question': QUESTION}
    for node in (graph.ingest_question, graph.guardrail_check, graph.planner_node,
                 graph.field_bind_node, graph.field_discovery_node):
        state.update(node(state))
    return state


def test_each_discovery_visit_dispatches_one_action_and_serialized_cursor_preserves_prior_evidence(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    scenario = ColdContextScenario()
    with scenario.patched():
        state = initial_state(scenario)
        cursor = initialize_discovery(state)
        assert scenario.probes == []
        cursor, strategy, budget = discovery_step(state, cursor)
        assert len(scenario.probes) == 1
        assert cursor['pending_action']['purpose'] == 'authentication_documented_context_sample'
        assert not cursor['done'] and budget['used'] == 1
        # Ordinary JSON persistence is sufficient for the request cursor;
        # no Python closure or live service handle is required to continue.
        resumed = json.loads(json.dumps(cursor))
        resumed, strategy, budget = discovery_step(state, resumed)
        assert len(scenario.probes) == 2 and budget['used'] == 2
        assert resumed['done']
        assert strategy['source_bindings'][0]['binding']['occurrence_evidence']['failure_observed'] is False
        again, _, _ = discovery_step(state, json.loads(json.dumps(resumed)))
        assert again['done'] and len(scenario.probes) == 2


def test_cold_native_context_then_supported_zero_uses_real_graph_without_a_failure_sample(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    scenario = ColdContextScenario()
    state = scenario.run()
    assert len(scenario.probes) == 2
    assert len(scenario.searches) == 1
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['rows_returned'] == 0
    assert state['field_strategy_output']['coverage_discovery']['iterations'] == 2
    assert all(row['results_complete'] for row in state['field_strategy_output']['coverage_discovery']['probes'])


def test_mixed_context_extraction_reproduction_executes_scoped_zero_in_real_graph(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    scenario = IndependentScenario(documented=True)
    scenario.sample_rows = [SERVICE, LOGIN, AUTH]
    state = scenario.run()
    assert len(scenario.probes) == 1 and len(scenario.searches) == 1
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['rows_returned'] == 0
    decision = state['field_strategy_output']['coverage_discovery']['decisions'][0]
    assert decision['reason'] == 'live_semantics_verified' and decision['limitations']


@pytest.mark.parametrize('failure,reason', [
    ('timeout', 'discovery_timeout'),
    ('unavailable', 'discovery_probe_unavailable'),
    ('missing', 'field_inventory_results_missing'),
    ('truncated', 'field_inventory_truncated'),
    ('malformed', 'discovery_response_malformed'),
    ('empty', 'authentication_sample_empty'),
])
def test_incomplete_discovery_preserves_reason_without_question_or_zero_claim(tmp_path, monkeypatch, failure, reason):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))

    class FailedEvidence(IndependentScenario):
        def probe(self, args, **kwargs):
            self.probes.append({'args': deepcopy(args), 'intent': kwargs.get('intent')})
            if failure == 'timeout':
                raise TimeoutError('bounded fixture search timed out')
            if failure == 'unavailable':
                raise RuntimeError('fixture connection unavailable')
            if failure == 'missing':
                return {'structured': {}}
            if failure == 'truncated':
                return {'structured': {'results': [AUTH], 'total_rows': 2, 'truncated': True}}
            if failure == 'malformed':
                return sample(['not an event object'])
            return sample([])

    scenario = FailedEvidence(documented=True)
    state = scenario.run()
    assert not scenario.searches and scenario.model_roles == ['planner']
    assert state['validation_reason'] == 'discovery_incomplete:' + reason
    assert state['semantic_clarification']['required'] is False
    assert not state['semantic_clarification']['question']
    assert '?' not in state['guardrail_reason']
    assert 'No final answer search ran' in state['guardrail_reason']
    assert state['output']['execution_status'] == 'not_executed'
    discovery = state['field_strategy_output']['coverage_discovery']
    assert discovery['decisions'][0]['reason'] == reason
    assert discovery['probes'][0]['dataset'] == {'index': 'identity', 'sourcetype': 'auth:fixture'}
    assert discovery['probes'][0]['time_bounds'] == {'earliest_time': '-1h', 'latest_time': 'now'}


def test_truncated_native_sample_cannot_authorize_a_registered_source_search():
    class TruncatedNativeSample(Scenario):
        def probe(self, args, **kwargs):
            data = super().probe(args, **kwargs)
            if '| head 50 | table *' in args['query']:
                # The observed numeric counts look acceptable to the semantic
                # evaluator, but its transport did not deliver a complete result.
                data['structured']['truncated'] = True
            return data

    scenario = TruncatedNativeSample()
    state = scenario.run()
    assert len(scenario.probes) == 1
    assert not scenario.searches and scenario.model_roles == ['planner']
    assert state['validation_reason'] == 'discovery_incomplete:field_inventory_truncated'
    assert state['semantic_clarification']['required'] is False
    probe = state['field_strategy_output']['coverage_discovery']['probes'][-1]
    assert probe['status'] == 'failed' and probe['results_complete'] is False
    assert probe['reason'] == 'field_inventory_truncated'

# Kernel audit records share a native header, not the USER_AUTH body grammar.
BPF = {'type': 'BPF', '_raw': 'type=BPF msg=audit(1729000000.123:900): prog-id=7 op=UNLOAD'}
AVC = {'type': 'AVC', '_raw': 'type=AVC msg=audit(1729000000.123:901): avc: denied { read } for pid=42 comm="fixture" name="fixture" tclass=file permissive=0'}


def test_native_discriminator_proposes_context_without_claiming_outcome_schema():
    candidate = documented_authentication_context_probe(sample([BPF, AVC]))
    assert candidate['field'] == 'type' and candidate['value'] == 'USER_AUTH'
    assert candidate['recognized_native_records'] == 2
    binding, _ = source([BPF, AVC])
    assert not binding  # A family header is not authentication meaning.
    assert documented_authentication_context_probe(sample([{**AVC, 'type': 'USER_AUTH'}])) is None
    assert documented_authentication_context_probe(sample([{**AVC, '_raw': 'message="' + AVC['_raw'] + '"'}])) is None


def test_unparsed_other_bodies_require_fresh_target_schema_not_cached_authority():
    from authentication_sample_evidence import assess_nonmatching_authentication_sample
    binding, _ = source([AUTH])
    compatible, reason = assess_nonmatching_authentication_sample(sample([BPF, AVC]), binding)
    assert not compatible and reason == 'authentication_format_structure_unverified'
    compatible, reason = assess_nonmatching_authentication_sample(sample([BPF, AVC]), binding, fresh_target_schema=True)
    assert compatible and not reason
    assert compatible['uninterpreted_nonmatching_bodies'] == 1
    for row in [{**AVC, 'type': 'USER_AUTH'},
                {'type': 'USER_AUTH', '_raw': AVC['_raw'].replace('type=AVC', 'type=USER_AUTH')}]:
        compatible, reason = assess_nonmatching_authentication_sample(sample([row]), binding, fresh_target_schema=True)
        assert not compatible and reason


class MixedNativeContextScenario(ColdContextScenario):
    def __init__(self, *, records=(), empty_context=False, shared_schema=False):
        super().__init__()
        self.records = deepcopy(list(records))
        self.empty_context = empty_context
        self.shared_schema = shared_schema

    def probe(self, args, **kwargs):
        self.probes.append({'args': deepcopy(args), 'intent': kwargs.get('intent')})
        assert args['earliest_time'] == '-1h' and args['latest_time'] == 'now'
        if kwargs.get('intent') == 'authentication_documented_context_sample':
            assert 'type="USER_AUTH"' in args['query'] and 'res=' not in args['query']
            return sample([] if self.empty_context else [AUTH])
        return sample([BPF, AVC] + ([SERVICE] if self.shared_schema else []))


@pytest.mark.parametrize('shared_schema', [False, True])
@pytest.mark.parametrize('has_failures', [False, True])
def test_cold_mixed_native_context_reaches_independent_final_occurrence(tmp_path, monkeypatch, has_failures, shared_schema):
    from scripts.tests.test_authentication_evidence_independence import event, assert_executed
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    records = [event('unrelated-record', type='AVC', res='failed'),
               event('success-record', type='USER_AUTH', res='success'),
               event('outside-window', minutes_ago=120, type='USER_AUTH', res='failed')]
    if has_failures:
        records += [event('failure-one', type='USER_AUTH', res='failed'),
                    event('failure-two', type='USER_AUTH', res='failed')]
    scenario = MixedNativeContextScenario(records=records, shared_schema=shared_schema)
    state = scenario.run()
    assert_executed(scenario, state, {'failure-one', 'failure-two'} if has_failures else set())
    assert len(scenario.probes) == (1 if shared_schema else 2) and len(scenario.searches) == 1
    binding = state['field_strategy_output']['source_bindings'][0]['binding']
    support = binding['semantic_support']
    assert support['applicability_basis'] == ('shared_native_schema' if shared_schema else 'target_record_schema')
    coverage = binding['sample_stats'] if shared_schema else support['current_discriminator_compatibility']
    assert coverage['uninterpreted_nonmatching_bodies'] == 1


def test_empty_target_after_native_header_is_still_unknown_without_schema(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    scenario = MixedNativeContextScenario(empty_context=True)
    state = scenario.run()
    assert not scenario.searches
    assert state['output']['execution_status'] == 'not_executed'
    assert not state.get('intent_scope_validation', {}).get('coverage_authority', {}).get('final_allowed')
    assert any(p['intent'] == 'authentication_documented_context_sample' for p in scenario.probes)
