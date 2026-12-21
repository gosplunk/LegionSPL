"""One atomic request allowance across semantic repair and response recovery."""
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from unittest.mock import patch

import pytest

from scripts import inference_tasks as tasks


@pytest.mark.parametrize('configured', ['0', '1', '2', '10'])
def test_query_repair_spends_shared_allowance_before_any_writer_recovery(configured):
    with patch('runtime_config.get_runtime_setting', return_value=configured), tasks.tracked_investigation('query-first'):
        tasks.claim_query_repair()
        assert not tasks.query_repair_budget_available()
        assert not tasks.claim_writer_response_recovery()
        with pytest.raises(RuntimeError, match='native_query_repair_limit_exhausted'):
            tasks.claim_query_repair()
        assert tasks._REPAIR_BUDGET.get()['used'] == 1


@pytest.mark.parametrize('configured', ['0', '1', '2', '10'])
def test_writer_recovery_spends_same_allowance_before_static_or_live_repairs(configured):
    with patch('runtime_config.get_runtime_setting', return_value=configured), tasks.tracked_investigation('response-first'):
        assert tasks.claim_writer_response_recovery()
        assert not tasks.query_repair_budget_available()
        assert not tasks.claim_writer_response_recovery()
        with pytest.raises(RuntimeError, match='native_query_repair_limit_exhausted'):
            tasks.claim_query_repair()
        assert tasks._REPAIR_BUDGET.get()['used'] == 1


@pytest.mark.parametrize('configured', ['0', '5'])
def test_concurrent_adapter_and_stage_claims_share_one_atomic_counter(configured):
    with patch('runtime_config.get_runtime_setting', return_value=configured), tasks.tracked_investigation('concurrent'):
        contexts = [copy_context() for _ in range(16)]
        def claim(pair):
            index, context = pair
            def act():
                if index % 2:
                    return tasks.claim_writer_response_recovery()
                try:
                    tasks.claim_query_repair()
                    return True
                except RuntimeError:
                    return False
            return context.run(act)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(claim, enumerate(contexts)))
        assert sum(results) == 1
        assert not tasks.query_repair_budget_available()
        assert tasks._REPAIR_BUDGET.get()['used'] == 1


def test_unscoped_single_legacy_repair_remains_possible_but_automatic_recovery_does_not():
    with patch('runtime_config.get_runtime_setting', return_value='0'):
        assert tasks._REPAIR_BUDGET.get() is None
        tasks.claim_query_repair()
        assert not tasks.claim_writer_response_recovery()


def test_a_separate_explicit_request_gets_a_separate_bounded_allowance():
    with patch('runtime_config.get_runtime_setting', return_value='0'):
        for request in ('first', 'explicit-child'):
            with tasks.tracked_investigation(request):
                assert tasks.query_repair_budget_available()
                tasks.claim_query_repair()
                assert not tasks.query_repair_budget_available()


def test_later_analysis_failure_does_not_repeat_an_executed_search():
    from scripts.tests.test_investigation_system_graph_integration import CorpusGraph, QUESTION
    scenario = CorpusGraph(case_id='benign_single_auth_failure')
    model = scenario.model
    failed_analysis = []
    def unavailable_analysis(**kwargs):
        if str((kwargs.get('context_manifest') or {}).get('purpose', '')).endswith('_evidence_analysis'):
            failed_analysis.append(kwargs['call_role'])
            raise RuntimeError('synthetic analyst transport unavailable')
        return model(**kwargs)
    scenario.model = unavailable_analysis
    state = scenario.run(QUESTION)
    assert len(failed_analysis) == 1
    assert len(scenario.searches) == 1
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['investigation']['analysis']['status'] in {'unavailable', 'invalid'}
    assert not any(call['call_role'] in {'repair', 'query_repair'} for call in scenario.calls)
