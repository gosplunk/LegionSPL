"""Real candidate selection and semantic gates with offline transport fixtures.

Dataset purpose is established by endpoint-bound, hash-verified fixture files,
never inferred from convenient index names. No classifier or query gate is mocked.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import random
from unittest.mock import patch

import pytest

import langgraph_multi_model_soc as graph
from coverage_runtime import environment_identity
from intent_scope import selection_atoms
from public_result_projection import project_public_result
from scripts.tests.test_authentication_evidence_independence import IndependentScenario
from scripts.tests.test_investigation_discovery_gate import QUESTION


ENDPOINT = 'https://fixture-splunk.invalid:8089/services/mcp'
OPERATIONAL = ('z_operations', 'native_records')
EMPTY = [('a_unclassified', 'Auth:Capitalized'), ('a_unclassified', 'auth:flat')]


class SelectionScenario(IndependentScenario):
    def __init__(self, *, large=False, empty_prefix=False, denied=False, final_zero=False, shuffle=None):
        super().__init__(documented=True)
        self.inputs = replace(self.inputs, environment_id=environment_identity(ENDPOINT))
        self.denied, self.final_zero = denied, final_zero
        blocked = ([('_internal', f'auth:internal:{n}') for n in range(20)] +
                   [('botsv3', f'auth:historical:{n}') for n in range(19)]) if large else []
        self.synthetic = [('a_generated', f'Auth:Fixture:{n:02d}') for n in range(62)] if large else [
            ('a_generated', 'Auth:Capitalized'), ('a_generated', 'auth:flat')]
        unknown = [('unknown_sources', f'auth:opaque:{n}') for n in range(9)] if large else []
        pairs = blocked + (EMPTY if empty_prefix else self.synthetic) + [OPERATIONAL] + unknown
        self.empty_pairs = set(EMPTY if empty_prefix else self.synthetic)
        self.supported_pairs = {OPERATIONAL}
        self.denied_pair = EMPTY[0] if empty_prefix else OPERATIONAL
        self.probed_pairs, self.returned_ids = [], []
        self.synthetic = [] if empty_prefix else self.synthetic
        profile = self.inputs.profile
        original_source = self.sources[0]
        card = deepcopy(profile['sourcetype_semantics'][original_source])
        inventory = deepcopy(profile['sourcetype_field_inventory'][original_source])
        indexes = {}
        for index, source in pairs:
            indexes.setdefault(index, []).append(source)
        if shuffle is not None:
            rng = random.Random(shuffle)
            items = list(indexes.items()); rng.shuffle(items)
            indexes = dict(items)
            for sources in indexes.values(): rng.shuffle(sources)
        profile['indexes'] = [{'index': index, 'sourcetypes': sources} for index, sources in indexes.items()]
        profile['sourcetype_to_indexes'] = {source: [index] for index, source in pairs}
        profile['sourcetype_semantics'] = {source: deepcopy(card) for _index, source in pairs}
        profile['sourcetype_field_inventory'] = {source: deepcopy(inventory) for _index, source in pairs}
        self.index, self.sources = OPERATIONAL[0], [OPERATIONAL[1]]
        self.args['query'] = (f'search index="{self.index}" sourcetype="{self.sources[0]}" '
                              'type=USER_AUTH res=failed')

    @staticmethod
    def pair(args):
        atoms = selection_atoms(args['query'].split('|', 1)[0].removeprefix('search').strip())
        values = {field: value for field, op, value in atoms if op == '='}
        return values.get('index'), values.get('sourcetype')

    def probe(self, args, **kwargs):
        pair = self.pair(args)
        self.probed_pairs.append(pair)
        # Enforce the original bounds, read-only budget and HTTP fence in the
        # common transport before returning this source's independent response.
        data = super().probe(args, **kwargs)
        if self.denied and pair == self.denied_pair:
            raise PermissionError('fixture source access denied')
        if pair in self.empty_pairs:
            data['structured'].update(results=[], total_rows=0)
        elif pair not in self.supported_pairs:
            data['structured'].update(results=[{'operation': 'process_execute', 'res': 'exit_1',
                                                '_raw': 'operation=process_execute res=exit_1'}], total_rows=1)
        return data

    def search(self, args, **kwargs):
        self.searches.append(deepcopy(args))
        assert self.pair(args) == (self.index, self.sources[0])
        assert args['earliest_time'] == '-1h' and args['latest_time'] == 'now'
        assert len(self.probes) + len(self.searches) <= 5
        rows = [] if self.final_zero else [{
            'record_id': 'independent-final-failure', 'type': 'USER_AUTH', 'res': 'failed',
            'host': 'fixture-operational-host', '_raw': 'final corpus record', '_time': 'fixture-current-window'}]
        self.returned_ids = [row['record_id'] for row in rows]
        return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}}


@contextmanager
def provenance_files(tmp_path, scenario, *, operational=True, synthetic=True):
    manifest = tmp_path / 'source-manifest.json'
    records = []
    if synthetic:
        records += [{'index': index, 'sourcetype': source, 'kind': 'synthetic', 'manifest_id': 'fixture'}
                    for index, source in scenario.synthetic]
    if operational:
        records.append({'index': OPERATIONAL[0], 'sourcetype': OPERATIONAL[1],
                        'kind': 'operational', 'manifest_id': 'fixture'})
    manifest.write_text(json.dumps({'scope': 'offline fixture owner dataset declarations',
                                    'datasets': [{key: value for key, value in row.items() if key != 'manifest_id'}
                                                 for row in records]}))
    registry = tmp_path / 'dataset-provenance.json'
    registry.write_text(json.dumps({
        'version': '1.0', 'environment_id': scenario.inputs.environment_id,
        'manifests': [{'id': 'fixture', 'path': manifest.name,
                       'sha256': hashlib.sha256(manifest.read_bytes()).hexdigest(),
                       'source': 'offline generator-owned fixture manifest'}],
        'records': records,
    }))
    with patch.dict('os.environ', {'AGTSMITH_DATASET_PROVENANCE_PATH': str(registry)}), \
         patch('runtime_config.get_splunk_mcp_url', return_value=ENDPOINT):
        # Exercise the actual loader/classifier; no preclassified rows injected.
        from environment_profile import load_dataset_provenance_registry, classify_dataset_provenance
        loaded = load_dataset_provenance_registry(environment_id=scenario.inputs.environment_id)
        assert loaded['status'] == 'available', loaded
        assert classify_dataset_provenance({'index': OPERATIONAL[0], 'sourcetype': OPERATIONAL[1]}, loaded)['kind'] == (
            'operational' if operational else 'unknown')
        yield loaded


def run(scenario, question=QUESTION):
    with scenario.patched():
        return graph.build_graph().invoke({'question': question}, {'recursion_limit': 60})


def assert_completed(scenario, state, *, zero=False, scoped=True):
    assert len(scenario.searches) == 1, (
        state.get('validation_reason'),
        (state.get('semantic_candidate_output') or {}).get('selected_candidate', {}).get('live_evidence', {}).get('reason'))
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['rows_returned'] == (0 if zero else 1)
    assert scenario.returned_ids == ([] if zero else ['independent-final-failure'])
    assert len(scenario.probes) + len(scenario.searches) <= 5
    assert state['query_budget_output']['used'] <= 5
    if scoped:
        assert state['query_budget_output']['reserved_final_queries'] == 1
        assert state['output']['coverage_authority']['completeness_proven'] is False


@pytest.mark.parametrize('shuffle', [None, 11, 37])
def test_filter_and_rank_entire_inventory_before_eligible_limit(tmp_path, shuffle):
    scenario = SelectionScenario(large=True, shuffle=shuffle)
    with provenance_files(tmp_path, scenario):
        state = run(scenario)
    assert_completed(scenario, state)
    assert scenario.probed_pairs[0] == OPERATIONAL
    assert not any(pair in scenario.synthetic or pair[0] in {'_internal', 'botsv3'} for pair in scenario.probed_pairs)
    proof = state['output']['coverage_authority']
    assert [(row['index'], row['sourcetype']) for row in proof['datasets']] == [OPERATIONAL]
    discovery = state['field_strategy_output']['coverage_discovery']
    assert len(discovery['candidates']) <= 64
    assert any(row['dataset']['index'] == 'a_generated' for row in discovery['excluded_candidates'])
    public = project_public_result(state['output'])
    assert 'a_generated' in public['summary'] or 'synthetic' in str(public.get('discovery', {}))
    omitted = proof['unsearched_datasets']
    assert len(omitted) > 6
    assert public['coverage_authority']['unsearched_datasets'] == omitted
    assert 'not included in the answer search' in public['summary']
    assert 'were not searched:' not in public['summary']
    assert f'{len(omitted)} other inventory sources were not included in the answer search' in public['summary']
    assert 'scope details are in request diagnostics' in public['summary']
    last = omitted[-1]
    assert last['index'] + '/' + last['sourcetype'] not in public['summary']


@pytest.mark.parametrize('zero', [False, True])
def test_two_empty_unknown_candidates_allow_third_with_final_slot_reserved(tmp_path, zero):
    scenario = SelectionScenario(empty_prefix=True, final_zero=zero)
    with provenance_files(tmp_path, scenario, operational=False, synthetic=False):
        state = run(scenario)
    assert scenario.probed_pairs[:3] == [*EMPTY, OPERATIONAL]
    assert_completed(scenario, state, zero=zero)
    assert not any('index=*' in row['query'] or 'botsv3' in row['query'] for row in scenario.searches)
    assert 'No final answer search ran' not in state['output']['summary']
    assert state['output']['coverage_authority']['unsearched_datasets']


def explicit_synthetic_scenario():
    scenario = SelectionScenario()
    selected = scenario.synthetic[0]
    scenario.empty_pairs.clear()
    scenario.supported_pairs.add(selected)
    scenario.index, scenario.sources = selected[0], [selected[1]]
    # Literal dataset questions use the ordinary field strategy. Supply an
    # independent source-owned definition, rather than treating purpose or a
    # convenient label as an authentication-semantic approval.
    scenario.inputs.profile['sourcetype_semantics'][selected[1]]['semantic_mappings'] = {
        'authentication_outcome': {
            'kind': 'value_map', 'fields': ['res'],
            'values': {'success': ['success'], 'failure': ['failed']},
            'complete_attempt_universe': True, 'mapping_version': 'fixture_explicit_v1'}}
    scenario.args['query'] = (f'search index="{selected[0]}" sourcetype="{selected[1]}" '
                              'res=failed')
    question = QUESTION + f' in index={selected[0]} sourcetype="{selected[1]}"'
    return scenario, selected, question


def test_explicit_literal_synthetic_scope_is_available_without_silent_substitution(tmp_path):
    scenario, selected, question = explicit_synthetic_scenario()
    with provenance_files(tmp_path, scenario):
        state = run(scenario, question)
        public = project_public_result(state['output'])
    assert_completed(scenario, state, scoped=False)
    assert scenario.probed_pairs and all(pair == selected for pair in scenario.probed_pairs)
    assert all(pair != OPERATIONAL for pair in scenario.probed_pairs)
    for result in (state['output'], public):
        assert 'synthetic' in result['summary'].lower()
        assert selected[0] + '/' + selected[1] in result['summary']
        assert any(row['kind'] == 'synthetic' and row['dataset'] == {
            'index': selected[0], 'sourcetype': selected[1]}
            for row in result['dataset_provenance'])


def test_changed_manifest_blocks_with_administrator_action_not_an_answer_field(tmp_path):
    scenario = SelectionScenario()
    with provenance_files(tmp_path, scenario):
        (tmp_path / 'source-manifest.json').write_text('changed after configuration')
        state = run(scenario)
    assert not scenario.model_roles and not scenario.probes and not scenario.searches
    assert state['coverage_authority']['reason'] == 'dataset_scope_configuration_invalid'
    assert state['semantic_disposition_output']['guardrail_disposition'] == 'authority_block'
    assert not state.get('semantic_clarification')
    assert 'connection administrator' in state['guardrail_reason']


def test_normal_authentication_predicate_without_coverage_cannot_implicitly_use_synthetic_scope(tmp_path):
    scenario, selected, _explicit_question = explicit_synthetic_scenario()
    question = 'Show failed authentication records in the last hour'
    with provenance_files(tmp_path, scenario), scenario.patched():
        state = graph.build_graph().invoke({'question': question}, {'recursion_limit': 60})
    contract = state['analyst_requirement_contract']
    assert not contract.get('coverage_request')
    assert not contract.get('dataset_locks', {}).get('indexes')
    assert any(row['semantic_role'] == 'authentication_outcome' and row['value'] == 'failure'
               for row in contract['predicates'])
    # The shared source cursor now enforces dataset scope before probes or a
    # writer. A non-certificate event request cannot bypass provenance policy.
    assert 'writer' not in scenario.model_roles
    assert selected not in scenario.probed_pairs
    excluded = state['field_strategy_output']['coverage_discovery']['excluded_candidates']
    assert any((row['dataset']['index'], row['dataset']['sourcetype']) == selected
               and row['reason'] == 'synthetic_dataset_not_explicitly_selected' for row in excluded)
    assert not scenario.searches
    assert state['output']['execution_status'] == 'not_executed'
    assert state['output']['supported'] is False
    assert state['validation_reason'].startswith('discovery_incomplete:')


def test_real_explicit_scope_predicate_mutation_is_rejected_despite_valid_question_identity(tmp_path):
    from analyst_execution_gate import require_analyst_query_authorized
    scenario, _selected, question = explicit_synthetic_scenario()
    with provenance_files(tmp_path, scenario), scenario.patched():
        state = graph.build_graph().invoke({'question': question}, {'recursion_limit': 60})
        contract = state['analyst_requirement_contract']
        # A real ingest-owned contract must pass the same final boundary. Its
        # matching question hash cannot authorize changing the requested value.
        require_analyst_query_authorized(question, scenario.args,
            requirement_contract=contract, field_strategy=state['field_strategy_output'])
        changed = deepcopy(contract)
        changed['predicates'][0]['value'] = 'success'
        with pytest.raises(PermissionError, match='contract_authority_mismatch'):
            require_analyst_query_authorized(question, scenario.args,
                requirement_contract=changed, field_strategy=state['field_strategy_output'])


def test_quoted_explicit_scope_contract_wire_roundtrip_preserves_all_fields():
    from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract
    from spl_summary_authority import contracts_wire_identical
    _scenario, _selected, question = explicit_synthetic_scenario()
    original = build_analyst_requirement_contract(question)
    parsed = parse_analyst_requirement_contract(original.to_dict())
    assert parsed is not None
    assert contracts_wire_identical(original.to_dict(), parsed.to_dict())
    assert parsed.population_authority.question_sha256 == original.population_authority.question_sha256
    assert parsed.time.earliest == '-1h' and parsed.time.latest == 'now'
    assert parsed.predicates[0].value == 'failure'


def test_actual_access_denial_stops_before_other_candidates_or_execution(tmp_path):
    scenario = SelectionScenario(empty_prefix=True, denied=True)
    with provenance_files(tmp_path, scenario, operational=False, synthetic=False):
        state = run(scenario)
    assert scenario.probed_pairs == [EMPTY[0]]
    assert not scenario.searches
    assert state['output']['execution_status'] == 'not_executed'
    assert state['semantic_disposition_output']['guardrail_disposition'] == 'authority_block'
    assert state['query_budget_output']['used'] == 1
    assert state['semantic_clarification']['required'] is False


def test_empty_candidates_never_consume_reserved_final_slot_or_claim_zero(tmp_path):
    scenario = SelectionScenario(empty_prefix=True)
    scenario.empty_pairs.add(OPERATIONAL)
    # Add more empty unknown sources than the shared discovery allowance.
    profile = scenario.inputs.profile
    extras = [f'auth:empty:{n}' for n in range(5)]
    profile['indexes'].append({'index': 'b_unclassified', 'sourcetypes': extras})
    for source in extras:
        profile['sourcetype_to_indexes'][source] = ['b_unclassified']
        profile['sourcetype_semantics'][source] = deepcopy(profile['sourcetype_semantics'][OPERATIONAL[1]])
        profile['sourcetype_field_inventory'][source] = deepcopy(profile['sourcetype_field_inventory'][OPERATIONAL[1]])
        scenario.empty_pairs.add(('b_unclassified', source))
    with provenance_files(tmp_path, scenario, operational=False, synthetic=False):
        state = run(scenario)
    assert len(scenario.probes) == 4
    assert not scenario.searches
    assert state['query_budget_output']['remaining'] >= 1
    assert state['output']['execution_status'] == 'not_executed'
    assert 'No final answer search ran' in state['output']['summary']


def test_two_nonempty_unresolved_candidates_do_not_hide_useful_third_source(tmp_path):
    scenario = SelectionScenario(empty_prefix=True)
    scenario.empty_pairs.clear()  # Real opaque process rows, not an empty window.
    with provenance_files(tmp_path, scenario, operational=False, synthetic=False):
        state = run(scenario)
    assert scenario.probed_pairs == [*EMPTY, OPERATIONAL]
    assert_completed(scenario, state)
    assert state['query_budget_output']['remaining'] == 1
    assert state['field_strategy_output']['coverage_discovery']['iterations'] == 3


@pytest.mark.parametrize('zero', [False, True])
def test_real_elapsed_discovery_cannot_spend_reserved_answer_time_or_duplicate_execution(tmp_path, monkeypatch, zero):
    from types import SimpleNamespace
    import authentication_sample_evidence
    import investigation_discovery
    import semantic_candidate_select
    from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle, assert_answer

    clock = [1000.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(investigation_discovery, 'time', fake_time)
    monkeypatch.setattr(semantic_candidate_select, 'time', fake_time)
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    actual_interpreter = authentication_sample_evidence.interpret_authentication_sample

    def timed_interpretation(*args, **kwargs):
        # Execute the production decision. Account separately for realistic
        # native interpretation/profile work; do not fabricate its approval.
        result = actual_interpreter(*args, **kwargs)
        clock[0] += 10.95
        return result

    monkeypatch.setattr(authentication_sample_evidence, 'interpret_authentication_sample', timed_interpretation)

    class ElapsedOracle(AbsoluteOracle):
        def sample_for(self, source):
            if source.startswith('z_unexplained'):
                return [{'_time': self.sample[0]['_time'], 'activity_kind': 'uninterpreted_operation',
                    'opaque_outcome': 'Z9', '_raw': 'activity_kind=uninterpreted_operation opaque_outcome=Z9'}]
            return super().sample_for(source)

        def discovery(self, args, **kwargs):
            assert kwargs['timeout_seconds'] >= 2.0
            value = super().discovery(args, **kwargs)
            clock[0] += 2.0
            return value

        def evaluate(self, args):
            value = super().evaluate(args)
            clock[0] += 4.0
            return value

    scenario = ElapsedOracle('supported_zero' if zero else 'rare_failure_after_initial_sample')
    native_source = scenario.sources[0]
    extras = ['z_unexplained_' + str(i) for i in range(4)]
    scenario.sources.extend(extras)
    profile = scenario.inputs.profile
    profile['indexes'][0]['sourcetypes'] = list(scenario.sources)
    for source in extras:
        profile['sourcetype_to_indexes'][source] = [scenario.index]
        profile['sourcetype_semantics'][source] = deepcopy(profile['sourcetype_semantics'][native_source])
        profile['sourcetype_field_inventory'][source] = deepcopy(profile['sourcetype_field_inventory'][native_source])
        profile['index_sourcetype_field_inventory'][scenario.index][source] = deepcopy(
            profile['index_sourcetype_field_inventory'][scenario.index][native_source])
    expected = []
    if not zero:
        # More than a five-row preview, with independent corpus identities.
        record = deepcopy(scenario.records[-1])
        expected = ['independent-failure-' + str(i) for i in range(8)]
        scenario.records = [{**deepcopy(record), 'record_id': identity} for identity in expected]
    # The fixed absolute48h UI bounds are the test authority; rolling wording
    # is covered separately and must not be compared to a different fixture now.
    assert int(scenario.bounds['latest_time']) - int(scenario.bounds['earliest_time']) == 172800
    state = scenario.run()
    assert_answer(scenario, state, expected)
    discovery = state['field_strategy_output']['coverage_discovery']
    assert discovery['duration_ms'] == pytest.approx(51800, abs=4)
    assert discovery['stop_reason'] == 'discovery_budget_exhausted'
    assert len(scenario.probes) == 4 and len(scenario.searches) == 1
    assert scenario.searches[0]['row_limit'] == scenario.args['row_limit']
    selection = state['semantic_candidate_output']
    assert selection['mode'] == 'prefer'
    assert selection['selected_candidate']['parser_validation']['status'] == 'SPL_PARSE_UNAVAILABLE'
    assert selection['limits']['total_probe_budget_seconds'] == 0
    assert selection['probes_used'] == 1 and selection['reusable_execution']
    assert state['query_budget_output']['used'] == 5
    assert state['query_budget_output']['events'][-1]['purpose'] == 'candidate_answer_search'
    assert state['query_budget_output']['answer_search_seconds'] == 4.0
    assert state['splunk_data']['execution_reused'] is True
    assert state['splunk_data']['execution_origin'] == 'complete_candidate_probe'
