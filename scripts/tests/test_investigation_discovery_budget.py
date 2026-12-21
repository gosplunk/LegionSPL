"""Actual shared discovery fence with inert read-only transport fixtures."""
from copy import deepcopy
from unittest.mock import patch
import pytest

from analyst_requirements import build_analyst_requirement_contract
from investigation_discovery import DiscoveryAllowance, permitted_candidates

QUESTION = 'Show failed authentication activity in the last hour'
DOMAINS = {'candidates': [{'dataset': {'index': 'identity', 'sourcetype': 'auth:fixture'}}]}
ARGS = {'query': 'search index=identity sourcetype="auth:fixture" | head 50 | fields * | fieldsummary maxvals=1',
        'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 200}


def allowance():
    return DiscoveryAllowance({'question': QUESTION,
        'analyst_requirement_contract': build_analyst_requirement_contract(QUESTION).to_dict()}, DOMAINS)


def test_existing_shared_query_budget_keeps_one_final_slot_and_uses_one_attempt():
    subject = allowance()
    with patch('minimal_question_to_answer.run_splunk_query_args',
               return_value={'structured': {'results': [], 'total_rows': 0, 'truncated': False}}) as run:
        for _ in range(4):
            subject.run(ARGS, intent='field_strategy_verification')
        with pytest.raises(PermissionError, match='budget_exhausted'):
            subject.run(ARGS)
        assert run.call_count == 4
        assert all(c.kwargs['max_attempts'] == 1 and 0 < c.kwargs['timeout_seconds'] <= 15 for c in run.call_args_list)
    assert subject.budget['remaining'] == 1 and len(subject.events) == 4


@pytest.mark.parametrize('change', [
    {'earliest_time': '-24h'}, {'latest_time': '-1h'}, {'row_limit': 201},
    {'query': 'search index=* sourcetype="auth:fixture" | head 1'},
    {'query': 'search index=elsewhere sourcetype="auth:fixture" | head 1'},
    {'query': 'search index=identity sourcetype="auth:other" | head 1'},
    {'query': 'search index=identity sourcetype="auth:fixture" | stats count'},
    {'query': 'search index=identity sourcetype="auth:fixture" | head 201'},
    {'query': 'search index=identity sourcetype="auth:fixture" | stats count | head 1'},
    {'query': 'search index=identity sourcetype="auth:fixture" | head 1 | delete'},
])
def test_invalid_scope_time_sample_or_policy_never_reaches_transport(change):
    subject = allowance()
    with patch('minimal_question_to_answer.run_splunk_query_args') as run:
        with pytest.raises(PermissionError):
            subject.run({**ARGS, **change})
        run.assert_not_called()


@pytest.mark.parametrize('setting', ['AGTSMITH_TOTAL_PROBE_BUDGET_SEC', 'AGTSMITH_SEMANTIC_PROBE_TIMEOUT_SEC', 'AGTSMITH_MAX_EVIDENCE_QUERIES'])
def test_administrator_zero_resource_budget_is_respected(setting, monkeypatch):
    monkeypatch.setenv(setting, '0')
    with patch('minimal_question_to_answer.run_splunk_query_args') as run:
        with pytest.raises(PermissionError, match='budget_exhausted'):
            allowance().run(ARGS)
        run.assert_not_called()


def test_denied_access_stops_later_probes_and_is_not_zero_results():
    subject = allowance()
    with patch('minimal_question_to_answer.run_splunk_query_args', side_effect=PermissionError('access denied')) as run:
        with pytest.raises(PermissionError): subject.run(ARGS)
        with pytest.raises(PermissionError): subject.run(ARGS)
        assert run.call_count == 1
    assert subject.stop_reason == 'discovery_access_denied'
    assert subject.events[0]['status'] == 'failed'


def test_actual_discovery_runtime_allowance_exhaustion_stops_before_next_dispatch():
    subject = allowance()
    subject.started -= 46
    with patch('minimal_question_to_answer.run_splunk_query_args') as run:
        with pytest.raises(PermissionError, match='budget_exhausted'): subject.run(ARGS)
        run.assert_not_called()


def test_candidate_hints_do_not_authorize_internal_or_implicit_historical_sources():
    proof = {'discovery': deepcopy(DOMAINS)}
    proof['discovery']['candidates'] += [
        {'dataset': {'index': '_audit', 'sourcetype': 'auth:fixture'}},
        {'dataset': {'index': 'botsv3', 'sourcetype': 'auth:fixture'}},
    ]
    # Historical/synthetic origin is declared evidence, never an index-name rule.
    registry={'status':'available','records':[{'index':'botsv3','sourcetype':'auth:fixture','kind':'synthetic','provenance':{}}]}
    with patch('environment_profile.load_dataset_provenance_registry',return_value=registry):
        result = permitted_candidates(QUESTION, proof)
    assert [r['dataset']['index'] for r in result['candidates']] == ['identity']
    assert len(result['excluded_candidates']) == 2
