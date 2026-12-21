"""Actual discovery-node timing and deterministic stage attribution.

Only service/model transports and a monotonic clock are fixtures. Native
semantic interpretation, source approval, graph routing and stage logs run as
implemented; no test supplies a preapproved discovery result.
"""
import json

import langgraph_multi_model_soc as graph
from scripts.tests.test_adaptive_investigation_discovery import (
    ColdContextScenario, initial_state,
)


def test_repeated_discovery_visits_report_deltas_and_keep_cumulative_total(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    clock = [1000.0]

    class TimedNativeEvidence(ColdContextScenario):
        def probe(self, args, **kwargs):
            result = super().probe(args, **kwargs)
            clock[0] += 1.25 if len(self.probes) == 1 else 2.75
            return result

    scenario = TimedNativeEvidence()
    with scenario.patched():
        state = initial_state(scenario)
        monkeypatch.setattr('investigation_discovery.time.monotonic', lambda: clock[0])
        state.update(graph.field_strategy_node(state))
        state.update(graph.discovery_step_node(state))
        assert len(scenario.probes) == 1 and not state['discovery_state']['done']
        assert state['stage_logs'][-1]['duration_ms'] == 1250
        assert state['field_strategy_duration_ms'] == 1250

        # A checkpoint can remain idle between visits; that gap is neither
        # search work nor part of this visit's duration.
        state['discovery_state'] = json.loads(json.dumps(state['discovery_state']))
        clock[0] += 500
        state.update(graph.discovery_step_node(state))
        assert len(scenario.probes) == 2 and state['discovery_state']['done']
        assert state['field_strategy_output']['source_bindings'][0]['binding']['occurrence_evidence']['failure_observed'] is False
        visits = [row for row in state['stage_logs'] if row['stage'] == 'discovery_step']
        assert [row['duration_ms'] for row in visits] == [1250, 2750]
        assert sum(row['duration_ms'] for row in visits) == state['field_strategy_duration_ms'] == 4000
        assert 'discovery_total_duration_ms=4000' in visits[-1]['details']
        assert all(row['model'] == '' for row in visits)

        # Visiting an already completed cursor cannot redispatch a search or
        # attribute the previous cumulative work to a fresh visit.
        state.update(graph.discovery_step_node(state))
        assert len(scenario.probes) == 2
        assert state['stage_logs'][-1]['duration_ms'] == 0
        assert state['field_strategy_duration_ms'] == 4000


def test_deterministic_recovery_and_candidate_selection_do_not_claim_models(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))

    class MetadataPlanner(ColdContextScenario):
        def model(self, **kwargs):
            proposal = super().model(**kwargs)
            if kwargs['call_role'] == 'planner':
                proposal['selected_tool'] = 'splunk_get_metadata'
                proposal['tool_args']['type'] = 'hosts'
            return proposal

    scenario = MetadataPlanner()
    state = scenario.run()
    assert state['output']['execution_status'] == 'complete'
    assert len(scenario.probes) == 2 and len(scenario.searches) == 1
    assert scenario.model_roles.count('planner') == scenario.model_roles.count('writer') == 1
    for method in ('deterministic_event_tool_recovery', 'deterministic_candidate_evidence'):
        stages = [row for row in state['stage_logs'] if 'method=' + method in row['details']]
        assert len(stages) == 1, method
        assert stages[0]['model'] == ''
    writer_calls = [row for row in state['stage_logs'] if row['stage'] == 'writer' and row['model']]
    assert len(writer_calls) == 1
    assert writer_calls[0]['title'] == 'Writer generated the bounded SPL candidate'
