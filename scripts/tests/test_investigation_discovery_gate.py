"""Integrated discovery routes using synthetic source evidence, never live data.

Model output, field inventory, semantic probes, parser service and final search
are deterministic fixtures. The graph's routing, semantic binding and execution
policy remain real; no fixture asserts complete environment coverage.
"""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

import pytest

import langgraph_multi_model_soc as graph
import spl_field_strategy
import spl_structure_validate
from environment_coverage_authority import TrustedCoverageRegistry
from environment_profile import KNOWN_SOURCETYPE_SEMANTICS
from run_coverage_authority_cohort import fixture_inputs


QUESTION = "Show failed authentication activity in the last hour"


def environment(*, alternate=False, multiple=False):
    inputs = fixture_inputs({
        'certified_datasets': [{'index': 'identity', 'sourcetype': 'auth:fixture'}],
        'environment_id': 'synthetic-discovery-environment', 'status': 'complete',
    })
    index = 'directory_events' if alternate else 'identity'
    field = 'decision' if alternate else 'action'
    sourcetype = 'custom:identity' if alternate else 'auth:fixture'
    sources = [sourcetype, 'auth:independent'] if multiple else [sourcetype]
    profile = deepcopy(inputs.profile)
    profile['indexes'] = [{'index': index, 'sourcetypes': sources}]
    profile['sourcetype_to_indexes'] = {source: [index] for source in sources}
    profile['sourcetype_field_inventory'] = {
        source: {'fields': [{'field': name} for name in (field, 'host', 'user', 'src', '_time', '_raw')]}
        for source in sources
    }
    mapping = {
        'description': 'Synthetic authentication event stream',
        'use_cases': ['identity_auth_activity'], 'field_aliases': {},
        'sources': ['fixture:source-semantics'], 'confidence': 'high',
        'semantic_mappings': {'authentication_outcome': {
            'kind': 'value_map', 'fields': [field],
            'values': {'success': ['allowed' if alternate else 'success'],
                       'failure': ['rejected' if alternate else 'failure']},
            'complete_attempt_universe': True, 'mapping_version': 'fixture_v1',
        }},
    }
    profile['sourcetype_semantics'] = {source: deepcopy(mapping) for source in sources}
    if multiple:
        independent = deepcopy(mapping)
        independent['semantic_mappings']['authentication_outcome'].update(
            fields=['decision'], values={'success': ['allowed'], 'failure': ['rejected']})
        profile['sourcetype_semantics']['auth:independent'] = independent
        profile['sourcetype_field_inventory']['auth:independent'] = {
            'fields': [{'field': name} for name in ('decision', 'host', 'user', 'src', '_time', '_raw')]}
    return replace(inputs, profile=profile, registry=TrustedCoverageRegistry(),
                   review_records=()), sources, field, mapping


class Scenario:
    def __init__(self, *, alternate=False, multiple=False, denied=False,
                 semantics=True, zero=False):
        self.inputs, self.sources, self.field, self.mapping = environment(
            alternate=alternate, multiple=multiple)
        self.denied, self.semantics, self.zero = denied, semantics, zero
        self.index = self.inputs.profile['indexes'][0]['index']
        self.failure_literal = 'rejected' if alternate else 'failure'
        self.model_roles, self.probes, self.searches = [], [], []
        self.args = {
            'query': 'search index=' + self.index + ' sourcetype="' + self.sources[0] + '" '
                     + self.field + '=' + ('rejected' if alternate else 'failure') + ' event_kind="authentication"',
            'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 100,
        }

    def model(self, **kwargs):
        role = kwargs['call_role']
        self.model_roles.append(role)
        if role == 'planner':
            return {'selected_tool': 'splunk_run_query', 'intent': 'failed_login_activity',
                    'likely_indexes': [self.index], 'likely_sourcetypes': self.sources,
                    'likely_fields': [self.field, 'host'], 'confidence': .9,
                    'tool_args': {'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 100}}
        if role == 'writer':
            return {'selected_tool': 'splunk_run_query', 'tool_args': deepcopy(self.args)}
        if role in {'analyst_reviewer', 'security_reviewer', 'peer_reviewer', 'peer_reviewer_2'}:
            return {'approved': True, 'confidence': .9, 'revised_tool_args': deepcopy(self.args),
                    'revised_selected_tool': 'splunk_run_query', 'issues': []}
        if role == 'evidence_reviewer':
            return {'confidence': .9, 'evidence_quality': 'good', 'key_findings': ['Synthetic match']}
        raise AssertionError('Unexpected inference role: ' + role)

    def relevance_peer(self, **kwargs):
        assert kwargs["call_role"] == "security_relevance_peer"
        self.model_roles.append(kwargs["call_role"])
        return {"verdict": "uncertain"}

    def probe(self, args, **kwargs):
        self.probes.append({'args': deepcopy(args), 'intent': kwargs.get('intent')})
        assert args['earliest_time'] == '-1h' and args['latest_time'] == 'now'
        assert 1 <= args['row_limit'] <= 200
        assert 'index=*' not in args['query'] and 'botsv3' not in args['query'].lower()
        if self.denied:
            raise PermissionError('synthetic source access denied')
        query = args['query']
        field = 'decision' if 'auth:independent' in query else self.field
        if 'fieldsummary' in query:
            rows = [{'field': name, 'count': 20} for name in (field, 'host', 'user', 'src', '_time', '_raw')]
        elif 'sampled_events' in query:
            rows = [{'sampled_events': 20, 'populated_events': 20,
                     'recognized_events': 20 if self.semantics else 0,
                     'recognized_distinct': 2 if self.semantics else 0,
                     'required_literal_hits': 10 if self.semantics else 0,
                     'observed_values': ['success', 'failure'] if field == 'action'
                                        else ['allowed', 'rejected']}]
        else:
            value = ('failure' if field == 'action' else 'rejected')
            context = 'authentication' if self.semantics else 'unrelated_operation'
            rows = [{'_raw': f'event_kind={context} {field}={value}', 'event_kind': context, field: value,
                     'host': 'synthetic-host', 'user': 'synthetic-user', 'src': '192.0.2.1', '_time': 'synthetic-time'}]
        return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}}

    def search(self, args, **kwargs):
        self.searches.append(deepcopy(args))
        from intent_scope import selection_atoms
        def selections(query):
            result = set()
            for branch in selection_atoms(query.split('|', 1)[0].removeprefix('search').strip(), branches=True):
                equality = {}
                for field, op, value in branch:
                    if op == '=': equality.setdefault(field, set()).add(value)
                if not any(len(v) > 1 for v in equality.values()): result.add(frozenset(branch))
            return result
        actual, expected = selections(args['query']), selections(self.args['query'])
        assert actual and (actual <= expected if kwargs.get('intent') == 'source_answer_search' else actual == expected)
        assert args['earliest_time'] == '-1h' and args['latest_time'] == 'now'
        rows = [] if self.zero else [{'_time': 'synthetic-time', 'host': 'synthetic-host',
                                      self.field: self.failure_literal, 'user': 'synthetic-user', 'src': '192.0.2.1', '_raw': 'synthetic event'}]
        return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}}

    @contextmanager
    def patched(self):
        # Independent scenarios cannot reuse one another's positive probe cache.
        with ExitStack() as stack:
            # These existing tests exercise the model-writer fallback and its
            # mutation gates. The new source-plan suite exercises compilation.
            if not getattr(self, 'compiled_source_plan', False):
                stack.enter_context(patch('source_selection.compile_verified_record_plan', return_value=None))
            stack.enter_context(patch.dict(spl_field_strategy._LIVE_FIELD_CACHE, {}, clear=True))
            stack.enter_context(patch.dict(spl_field_strategy._SEMANTIC_VALUE_CACHE, {}, clear=True))
            stack.enter_context(patch('coverage_runtime._runtime_inputs', return_value=self.inputs))
            for module in ('environment_profile', 'spl_field_binding', 'spl_field_discovery',
                           'spl_field_strategy', 'spl_structure_validate'):
                stack.enter_context(patch(module + '.load_environment_profile', return_value=self.inputs.profile))
            stack.enter_context(patch.object(graph, 'load_environment_profile', return_value=self.inputs.profile))
            stack.enter_context(patch.dict(KNOWN_SOURCETYPE_SEMANTICS,
                self.inputs.profile['sourcetype_semantics']))
            stack.enter_context(patch.object(graph, 'RAG_ENABLED', False))
            stack.enter_context(patch.object(graph, '_template_override_mode', return_value='never'))
            stack.enter_context(patch.object(graph, 'retrieve_saved_query_shortcut', return_value={}))
            stack.enter_context(patch('spl_domain_knowledge.bind_domain_knowledge_for_plan', return_value={'matched': False}))
            stack.enter_context(patch.object(graph, '_call_ollama_json', side_effect=self.model))
            stack.enter_context(patch('spl_query_repair.call_ollama_json', side_effect=self.model))
            stack.enter_context(patch('security_relevance_peer.call_ollama_json', side_effect=self.relevance_peer))
            sync_network = stack.enter_context(patch('httpx.Client.send', side_effect=AssertionError('Offline fixture attempted network')))
            async_network = stack.enter_context(patch('httpx.AsyncClient.send', side_effect=AssertionError('Offline fixture attempted network')))
            stack.enter_context(patch('minimal_question_to_answer.run_splunk_query_args', side_effect=self.probe))
            stack.enter_context(patch.object(graph, 'run_splunk_query_args', side_effect=self.search))
            stack.enter_context(patch('spl_candidate_validation.validate_spl_with_parser',
                                     return_value={'status': 'SPL_PARSE_PASSED', 'passed': True, 'available': True}))
            stack.enter_context(patch.object(graph, '_summarize_with_timeout',
                                     return_value='Synthetic scoped authentication search completed.'))
            yield self
            sync_network.assert_not_called()
            async_network.assert_not_called()

    def run(self, question=QUESTION):
        with self.patched():
            return graph.build_graph().invoke({'question': question}, {'recursion_limit': 60})


def test_natural_occurrence_question_reaches_planner_without_a_complete_certificate():
    scenario = Scenario()
    with scenario.patched():
        state = {'question': QUESTION}
        state.update(graph.ingest_question(state))
        state.update(graph.guardrail_check(state))
    assert state['supported'], state
    assert graph.route_after_guardrail(state) == 'planner'
    assert state['analyst_requirement_contract']['time']['earliest'] == '-1h'
    assert state['analyst_requirement_contract']['coverage_request']['qualifier'] == 'failed'
    assert state['coverage_authority']['planning_allowed'] is True
    assert state['coverage_authority']['authorized'] is False
    assert not scenario.model_roles and not scenario.probes and not scenario.searches


@pytest.mark.parametrize('alternate', [False, True])
def test_bounded_evidence_reaches_validated_scoped_execution_without_complete_claim(alternate):
    scenario = Scenario(alternate=alternate)
    state = scenario.run()
    assert scenario.model_roles.count('planner') == 1
    assert scenario.model_roles.count('writer') == 1
    assert scenario.probes, state
    assert scenario.searches, state
    assert len(scenario.probes) + len(scenario.searches) <= 5
    assert state['output']['execution_status'] == 'complete', state['output']
    assert state['output']['supported'], state['output']
    binding = state['field_strategy_output']['roles']['authentication_outcome']
    assert binding['binding_status'] == 'verified'
    assert binding['evidence_level'] == 'live_verified'
    assert state['analyst_requirement_contract']['time']['earliest'] == '-1h'
    proof = state['intent_scope_validation']['coverage_authority']
    assert proof['status'] == 'REQUEST_SCOPED'
    assert proof['authorized'] is True
    assert proof.get('completeness_proven') is not True
    from public_result_projection import project_public_result
    public = project_public_result(state['output'])
    assert public['coverage_authority']['status'] == 'REQUEST_SCOPED'
    assert public['coverage_authority']['completeness_proven'] is False
    assert 'Scope: ' + scenario.index + '/' + scenario.sources[0] in public['summary']
    assert 'Complete environment coverage is not established' in public['summary']
    assert 'unique login-attempt count' in public['summary']
    assert all('query_args' not in probe for probe in public['discovery']['probes'])
    assert 'discovery' not in public['coverage_authority']
    assert not any('botsv3' in call['query'].lower() or 'index=*' in call['query']
                   for call in scenario.searches)


@pytest.mark.parametrize('failure', ['denied', 'semantics'])
def test_discovery_failure_reports_incomplete_or_denied_without_requesting_source_logic(failure):
    scenario = Scenario(denied=failure == 'denied', semantics=failure != 'semantics',
                        multiple=failure == 'multiple')
    state = scenario.run()
    assert scenario.model_roles.count('planner') == 1, state
    assert not scenario.searches, state
    assert state['output']['execution_status'] == 'not_executed', state['output']
    assert state['output']['supported'] is False
    clarification = state.get('semantic_clarification') or state['output'].get('semantic_clarification')
    assert clarification and clarification['required'] is False
    assert not clarification.get('question')
    assert clarification.get('prompt') or clarification.get('question')
    assert state['analyst_requirement_contract']['time']['earliest'] == '-1h'
    predicates = state['analyst_requirement_contract']['predicates']
    assert any(p['semantic_role'] == 'authentication_outcome' and p['value'] == 'failure'
               for p in predicates)
    assert len(scenario.probes) <= 4
    if failure == 'denied':
        assert len(scenario.probes) == 1
        assert state['semantic_disposition_output']['guardrail_disposition'] == 'authority_block'
        assert state['semantic_disposition_output']['can_probe'] is False
        assert scenario.model_roles == ['planner']
        assert 'access' in str(clarification).lower() or 'inaccessible' in str(clarification).lower()
    elif failure == 'semantics':
        assert scenario.probes
        assert state['validation_reason'].startswith('discovery_incomplete:')
        assert state['semantic_disposition_output']['disposition'] == 'incomplete'
        assert any(word in str(clarification).lower() for word in ('failure', 'semantic', 'authentication'))
    else:
        assert any(word in str(clarification).lower() for word in ('source', 'dataset', 'sourcetype'))


def test_scoped_zero_is_recorded_as_executed_and_does_not_certify_fleet_absence():
    scenario = Scenario(zero=True)
    state = scenario.run()
    assert scenario.searches, state
    assert state['output']['execution_status'] == 'complete', state['output']
    assert state['output']['rows_returned'] == 0
    proof = state['intent_scope_validation']['coverage_authority']
    assert proof['status'] == 'REQUEST_SCOPED'
    assert proof['authorized'] is True
    assert proof.get('completeness_proven') is not True
    assert 'No event query ran' not in state['output']['summary']
    from public_result_projection import project_public_result
    public = project_public_result(state['output'])
    assert public['execution_status'] == 'complete'
    assert 'Complete environment coverage is not established' in public['summary']
    assert 'Scope: ' + scenario.index + '/' + scenario.sources[0] in public['summary']


def test_explicit_all_activity_still_requires_complete_population_authority():
    scenario = Scenario()
    state = scenario.run('Show all failed authentication activity in the last hour')
    assert not scenario.searches
    assert state['output']['execution_status'] == 'not_executed'
    assert state['output']['supported'] is False
    assert state['analyst_requirement_contract']['time']['earliest'] == '-1h'
    assert state['coverage_authority']['authorized'] is False
    assert 'complete' in state['output']['summary'].lower() or 'whole' in state['output']['summary'].lower()


def test_exhausted_request_budget_cannot_start_unaccounted_discovery_or_execution():
    scenario = Scenario()
    with scenario.patched():
        state = graph.build_graph().invoke({
            'question': QUESTION,
            'query_budget_output': {'version': '1.0', 'limit': 5, 'used': 5,
                                    'remaining': 0, 'events': [], 'exhausted': True},
        }, {'recursion_limit': 60})
    assert not scenario.probes and not scenario.searches
    assert state['output']['execution_status'] == 'not_executed'
    assert state['output']['supported'] is False
    assert state['validation_reason'] == 'discovery_incomplete:discovery_budget_exhausted'
    assert state['semantic_clarification']['required'] is False
    decision = state['field_strategy_output']['coverage_discovery']['decisions'][0]
    assert decision['reason'] == 'discovery_budget_exhausted'
    assert 'not executed' in decision['limitations'][0]


def test_sample_dataset_cannot_replace_evidence_grounded_authentication_scope():
    scenario = Scenario()
    scenario.args['query'] = 'search index=botsv3 sourcetype="auth:fixture" action=failure'
    state = scenario.run()
    assert scenario.model_roles.count('planner') == 1
    assert not scenario.searches, state
    assert state['output']['execution_status'] == 'not_executed'
    assert state['output']['supported'] is False
    assert state['analyst_requirement_contract']['time']['earliest'] == '-1h'


def test_clarification_continuation_preserves_original_show_intent_and_one_hour_scope():
    from investigation_clarification import prepare_clarification_request
    from scripts.tests.test_authentication_evidence_independence import IndependentScenario

    initial = IndependentScenario(documented=True)
    # Both outcome fields are present in the actual native record; selecting
    # one operation requires analyst intent, unlike failed discovery transport.
    initial.sample_rows = [{'event_kind': 'authentication', 'action': 'failure', 'outcome': 'success',
        '_raw': '{"event_kind":"authentication","action":"failure","outcome":"success"}'}]
    stopped = initial.run()
    assert stopped['semantic_clarification']['required']
    assert not initial.searches
    assert stopped['coverage_authority']['reason'] == 'request_scoped_semantics_unverified'
    assert stopped['coverage_authority']['final_allowed'] is False
    deferred = [row for row in stopped['stage_logs'] if row['stage'] == 'writer'][-1]
    assert 'writer_inference_dispatched=false' in deferred['details']
    assert deferred['model'] == '' and initial.model_roles == ['planner']
    parent = {
        **deepcopy(stopped['output']), 'question': QUESTION,
        'request_id': 'synthetic-original-request',
        'investigation_id': 'synthetic-original-investigation',
        # The bare graph fixture above omits the outer durable wrapper. A real
        # saved pending step retains this original execution-time authority.
        'graph_checkpoint': {'version': '1.0', 'persistent': True,
                             'request_anchor_epoch': 1792756800},
        'case_context': {'case_id': 'synthetic-case', 'node_id': 'pending-source'},
        'analyst_requirement_contract': stopped['analyst_requirement_contract'],
        'semantic_clarification': stopped['semantic_clarification'],
        'request_context': {'mode': 'live', 'pipeline': 'multi_model',
                            'session_id': 'synthetic-original-session'},
    }
    reply = 'Use index=identity sourcetype="auth:fixture" and define failed authentication as action=failure.'
    prepared = prepare_clarification_request({
        'question': reply, 'clarification_response': reply,
        'clarification_request_id': 'synthetic-original-request',
        'clarification_investigation_id': 'synthetic-original-investigation',
        'case_id': 'synthetic-case', 'parent_node_id': 'pending-source',
        'request_time_bounds': {'earliest_time': '-24h', 'latest_time': 'now'},
        'mode': 'demo',
    }, load_node=lambda case_id, node_id: deepcopy(parent),
       load_case=lambda case_id: {'timeline': [{'node_id': 'pending-source'}]})
    assert prepared['question'] == QUESTION
    assert prepared['request_time_bounds'] == {'earliest_time': '-1h', 'latest_time': 'now'}
    assert prepared['clarification_context']['execution_time'] == {
        'mode': 'saved_parent_anchor', 'request_anchor_epoch': 1792756800,
        'requested_bounds': {'earliest_time': '-1h', 'latest_time': 'now'}}
    assert prepared['mode'] == 'live'
    assert prepared['_clarification_effective_question'].startswith(QUESTION)
    assert reply in prepared['_clarification_effective_question']
    continued = IndependentScenario(documented=True)
    continued.sample_rows = deepcopy(initial.sample_rows)
    continued.args['query'] = 'search index=identity sourcetype="auth:fixture" event_kind=authentication action=failure'
    with continued.patched():
        state = graph.build_graph().invoke({
            'question': prepared['_clarification_effective_question'],
            'clarification_context': prepared['clarification_context'],
            'request_time_bounds': prepared['request_time_bounds'],
        }, {'recursion_limit': 60})
    assert continued.sample_rows == initial.sample_rows
    contract = state['analyst_requirement_contract']
    assert contract['time']['earliest'] == '-1h' and contract['time']['latest'] == 'now'
    assert any(p['semantic_role'] == 'authentication_outcome' and p['value'] == 'failure'
               for p in contract['predicates'])
    assert not contract['measures'], 'A show request must not silently become a count.'
    assert continued.model_roles.count('planner') == 1
    assert continued.model_roles.count('writer') == 1
    assert continued.searches, state
    assert all(call['earliest_time'] == '-1h' and call['latest_time'] == 'now'
               for call in continued.searches)
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['selected_tool'] == 'splunk_run_query'


@pytest.mark.parametrize('alternate', [False, True])
def test_scoped_activity_allows_only_bounded_terminal_row_presentation(alternate):
    scenario = Scenario(alternate=alternate)
    presentation = ' | table _time host user ' + scenario.field + ' | sort -_time | head 100'
    scenario.args['query'] += presentation
    state = scenario.run()
    assert scenario.searches, state
    assert state['output']['execution_status'] == 'complete', state['output']
    assert state['intent_scope_validation']['passed']
    assert state['intent_scope_validation']['coverage_authority']['status'] == 'REQUEST_SCOPED'
    assert state['final_plan']['tool_args']['query'] == scenario.args['query']
    assert all(call['query'].endswith(presentation) for call in scenario.searches)
    assert all(call['earliest_time'] == '-1h' and call['latest_time'] == 'now'
               for call in scenario.searches)


@pytest.mark.parametrize('suffix', [
    ' | table _time host user action | sort -_time | head 100 | search source="other.log"',
    ' | table _time host user action | sort -_time | head 100 | append [ search index=identity sourcetype="auth:fixture" action=success ]',
    ' | table _time host user action | sort -_time | head 101',
])
def test_presentation_cannot_conceal_late_population_changes_or_exceed_row_budget(suffix):
    scenario = Scenario()
    scenario.args['query'] += suffix
    state = scenario.run()
    assert scenario.model_roles.count('writer') == 1
    assert not scenario.searches, state
    assert state['output']['execution_status'] == 'not_executed'
    assert state['output']['supported'] is False
    assert state['analyst_requirement_contract']['time']['earliest'] == '-1h'


def test_discovery_stage_receipt_retains_measured_duration():
    scenario = Scenario()
    clock = [10.0]
    def probe(*args, **kwargs):
        clock[0] += .125
        return scenario.probe(*args, **kwargs)
    with scenario.patched():
        state = {'question': QUESTION}
        for node in (graph.ingest_question, graph.guardrail_check, graph.planner_node,
                     graph.field_bind_node, graph.field_discovery_node, graph.field_strategy_node):
            state.update(node(state))
        with patch('minimal_question_to_answer.run_splunk_query_args', side_effect=probe), patch.object(
            graph.time, 'monotonic', side_effect=lambda: clock[0]):
            result = graph.discovery_step_node(state)
    assert result['field_strategy_duration_ms'] == 125
    assert result['stage_logs'][-1]['duration_ms'] == 125
    assert len(scenario.probes) == 1
    assert result['field_strategy_output']['coverage_discovery']['probes'][0]['duration_ms'] == 125
