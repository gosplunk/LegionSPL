"""Real graph tests: semantic discovery and final occurrence are independent.

Only model/MCP/parser-service transports use fixtures. Final records are a
separate corpus, not copied from discovery samples or from the proposed query.
All HTTP is fenced by the shared Scenario; these are not live-search results.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

import langgraph_multi_model_soc as graph
from intent_scope import selection_atoms
from scripts.tests.test_investigation_discovery_gate import Scenario, QUESTION

WINDOW_END = datetime(2026, 10, 22, 21, 0, tzinfo=timezone.utc)


def event(record_id, *, source='auth:fixture', minutes_ago=30, **native):
    return {'record_id': record_id, 'index': 'identity', 'sourcetype': source,
            '_time': (WINDOW_END - timedelta(minutes=minutes_ago)).isoformat(), 'host': 'fixture-host',
            'user': 'fixture-user', 'src': '192.0.2.9', 'event_kind': 'authentication',
            '_raw': 'final-corpus-record', **native}


class IndependentScenario(Scenario):
    def __init__(self, *, records=(), multiple=False, documented=False):
        super().__init__(multiple=multiple)
        self.records = deepcopy(list(records))
        self.returned_records = []
        self.documented, self.empty_window = documented, False
        self.sample_rows = []
        if documented:
            for semantics in self.inputs.profile['sourcetype_semantics'].values():
                semantics.pop('semantic_mappings', None)
            self.field = 'res'
            self.inputs.profile['sourcetype_field_inventory'][self.sources[0]] = {
                'fields': [{'field': f} for f in ('type', 'res', 'host', 'user', 'src', '_time', '_raw')]}
            self.args['query'] = 'search index=identity sourcetype="auth:fixture" type=USER_AUTH res=failed'
            self.sample_rows = [{
                'type': 'USER_AUTH', 'res': 'success', 'host': 'fixture-host',
                '_raw': 'type=USER_AUTH msg=audit(1729000000.123:1234): pid=42 uid=0 auid=1000 msg=\'op=PAM:authentication exe="/usr/sbin/sshd" res=success\''}]

    def probe(self, args, **kwargs):
        data = super().probe(args, **kwargs)
        if 'sampled_events' in args['query']:
            # The mapping is independently defined; no requested failure is
            # present in this bounded discovery sample.
            success = 'allowed' if 'auth:independent' in args['query'] else 'success'
            data['structured']['results'][0].update(
                recognized_distinct=1, required_literal_hits=0, observed_values=[success])
        elif self.documented and 'table *' in args['query']:
            data['structured']['results'] = [] if self.empty_window else deepcopy(self.sample_rows)
            data['structured']['total_rows'] = len(data['structured']['results'])
        return data

    def search(self, args, **kwargs):
        self.searches.append(deepcopy(args))
        assert args['earliest_time'] == '-1h' and args['latest_time'] == 'now'
        assert not any(token in args['query'].lower() for token in ('index=*', 'botsv3'))
        assert '|' not in args['query'], 'Fixture evaluator supports only the validated plain selection'
        branches = selection_atoms(args['query'].removeprefix('search').strip(), branches=True)
        assert branches and all(op == '=' for branch in branches for _, op, _ in branch)
        rows = [deepcopy(row) for row in self.records
                if WINDOW_END - timedelta(hours=1) <= datetime.fromisoformat(row['_time']) <= WINDOW_END and any(
            all(str(row.get(field, '')).casefold() == value.casefold() for field, _op, value in branch)
            for branch in branches)]
        self.returned_records.extend(deepcopy(rows))
        return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}}


def assert_executed(scenario, state, expected_ids):
    assert scenario.searches, state.get('validation_reason')
    assert state['output']['execution_status'] == 'complete', state['output']
    assert state['output']['rows_returned'] == len(expected_ids)
    # Compare independently defined record identities, not merely row counts.
    assert {row['record_id'] for row in scenario.returned_records} == set(expected_ids)
    assert len(scenario.probes) + len(scenario.searches) <= 5
    assert state['intent_scope_validation']['coverage_authority']['completeness_proven'] is False
    assert scenario.model_roles.count('writer') == 1


@pytest.mark.parametrize('documented', [False, True], ids=['native-label-witness', 'documented-native-format'])
@pytest.mark.parametrize('has_failures', [True, False], ids=['A-final-failures', 'B-final-zero'])
def test_verified_discovery_does_not_determine_final_occurrence(documented, has_failures):
    success = {'type': 'USER_AUTH', 'res': 'success'} if documented else {'action': 'success'}
    failure = {'type': 'USER_AUTH', 'res': 'failed'} if documented else {'action': 'failure'}
    corpus = [event('success-record', **success), event('other-source-failure', source='not-selected', **failure),
              event('outside-window-failure', minutes_ago=120, **failure)]
    if has_failures:
        corpus += [event('failure-record-1', **failure), event('failure-record-2', **failure)]
    scenario = IndependentScenario(records=corpus, documented=documented)
    state = scenario.run()
    assert_executed(scenario, state, {'failure-record-1', 'failure-record-2'} if has_failures else set())
    binding = state['field_strategy_output']['source_bindings'][0]['binding']
    if documented:
        assert binding['semantic_support']['failure_predicate_supported'] is True
        assert binding['occurrence_evidence']['failure_observed'] is False
    else:
        # A catalog definition no longer grants deployment-specific semantics.
        # This fixture's native sample supplies the explicit label conjunction;
        # the separately executed corpus still determines the actual answer.
        assert binding['binding_kind'] == 'request_local_value_map'
        assert binding['sample_stats']['witness_records'] == 1
        assert binding['occurrence_evidence']['failure_observed'] is True


def test_c_empty_window_reuses_real_recent_definition_then_executes_zero():
    scenario = IndependentScenario(documented=True)
    # Keep the exact connection/profile identity and the server-owned cache.
    # Seed by a real successful graph discovery, never by a forged receipt.
    with scenario.patched():
        first = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 60})
        assert first['field_strategy_output']['source_bindings'][0]['binding']['evidence_level'] == 'live_verified'
        scenario.model_roles.clear(); scenario.probes.clear(); scenario.searches.clear()
        scenario.empty_window = True
        current = graph.build_graph().invoke({'question': QUESTION}, {'recursion_limit': 60})
    assert_executed(scenario, current, set())
    binding = current['field_strategy_output']['source_bindings'][0]['binding']
    assert binding['evidence_level'] == 'recent_verified'
    assert binding['occurrence_evidence']['failure_observed'] is False
    assert binding['semantic_support']['reuse']['prior_verified_scope']
    verification = current['field_strategy_output']['domain_verifications'][0]
    assert verification['current_window_empty'] is True
    assert verification['transport_complete'] is True


@pytest.mark.parametrize('kind', ['opaque', 'contradictory-familiar-source'], ids=['D-opaque-codes', 'E-name-is-not-semantics'])
def test_unsupported_meaning_never_reaches_final_search(kind):
    scenario = IndependentScenario(documented=True, records=[event('uninterpreted-record', result_code='R17')])
    if kind == 'opaque':
        scenario.sample_rows = [{'event_kind': 'authentication', 'result_code': 'R17',
                                 '_raw': 'event_kind=authentication result_code=R17'}]
    else:
        old, new = scenario.sources[0], 'linux_audit'
        profile = scenario.inputs.profile
        profile['indexes'][0]['sourcetypes'] = [new]
        profile['sourcetype_to_indexes'] = {new: ['identity']}
        profile['sourcetype_field_inventory'][new] = profile['sourcetype_field_inventory'].pop(old)
        profile['sourcetype_semantics'][new] = profile['sourcetype_semantics'].pop(old)
        scenario.sources = [new]
        scenario.sample_rows = [{'type': 'SYSCALL', 'res': 'failed', 'operation': 'open',
                                 '_raw': 'type=SYSCALL msg=audit(1729000000.123:1234): operation=open res=failed'}]
    state = scenario.run()
    assert scenario.probes
    assert scenario.model_roles == ['planner']
    assert not scenario.searches
    assert state['output']['execution_status'] == 'not_executed'
    assert state['semantic_clarification']['required'] is False
    assert state['validation_reason'].startswith('discovery_incomplete:')
    assert 'No final answer search ran' in state['semantic_clarification']['prompt']


def test_f_mixed_source_encodings_use_independent_exact_branches_and_records():
    scenario = IndependentScenario(multiple=True, records=[
        event('native-failure', action='failure'), event('native-success', action='success'),
        event('other-failure', source='auth:independent', decision='rejected'),
        event('other-success', source='auth:independent', decision='allowed'),
        event('cross-source-decoy', source='auth:independent', action='failure', decision='allowed')])
    scenario.args['query'] = ('search (index=identity sourcetype="auth:fixture" event_kind=authentication action=failure) '
                              'OR (index=identity sourcetype="auth:independent" event_kind=authentication decision=rejected)')
    state = scenario.run()
    assert_executed(scenario, state, {'native-failure', 'other-failure'})
    bindings = state['field_strategy_output']['source_bindings']
    assert len(bindings) == 2
    assert state['field_strategy_output']['roles']['authentication_outcome']['binding_status'] == 'source_specific'
    assert all(source['binding']['sample_stats']['witness_records'] == 1 for source in bindings)
    assert all(source['binding']['occurrence_evidence']['failure_observed'] is True for source in bindings)


def test_catalog_opaque_mapping_cannot_certify_deployment_or_erase_verified_source():
    class OpaqueMappingScenario(IndependentScenario):
        def probe(self, args, **kwargs):
            result = super().probe(args, **kwargs)
            if 'auth:independent' in args['query'] and 'table *' in args['query']:
                result['structured']['results'] = [{
                    'event_kind': 'authentication', 'decision': 'R17',
                    '_raw': 'event_kind=authentication decision=R17'}]
                result['structured']['total_rows'] = 1
            return result

    scenario = OpaqueMappingScenario(multiple=True, records=[
        event('verified-failure', action='failure'),
        event('unresolved-code', source='auth:independent', decision='R17')])
    mapping = scenario.inputs.profile['sourcetype_semantics']['auth:independent']['semantic_mappings']['authentication_outcome']
    mapping['values']['failure'] = ['R17']
    state = scenario.run()
    assert_executed(scenario, state, {'verified-failure'})
    assert [s['dataset']['sourcetype'] for s in state['field_strategy_output']['source_bindings']] == ['auth:fixture']
    assert any(s['sourcetype'] == 'auth:independent'
        for s in state['output']['coverage_authority']['unsearched_datasets'])
