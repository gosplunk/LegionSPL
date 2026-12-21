"""Terminal candidate rejection through actual repair, projection and storage."""
from copy import deepcopy
import time
import pytest

import langgraph_multi_model_soc as graph
from public_result_projection import project_public_result
from scripts.tests.test_investigation_system_graph_integration import CorpusGraph
from scripts.tests.test_web_ui_pivots import wus


class ExhaustedRepair(CorpusGraph):
    def __init__(self):
        super().__init__()
        self.args['query'] += ' | stats count'

    def model(self, **kwargs):
        if kwargs['call_role'] == 'repair':
            self.calls.append(deepcopy(kwargs))
            error = RuntimeError('private provider detail must not become public prose')
            error.inference_failure_kind = 'reasoning_only_exhaustion'
            raise error
        return super().model(**kwargs)


def test_actual_failed_repair_is_terminal_not_clarification_and_has_no_zero_counts(tmp_path, monkeypatch):
    scenario = ExhaustedRepair()
    state = scenario.run()
    assert not scenario.searches
    assert [call['call_role'] for call in scenario.calls].count('repair') == 1
    output = state['output']
    assert output['writer_output'] if 'writer_output' in output else output['query_writer_output']
    assert output['query_validation_failure']['repair_failure_kind'] == 'reasoning_only_exhaustion'
    assert output['failed_stage'] == 'validate_final_plan'
    assert output['failure_code'] == 'FINAL_QUERY_VALIDATION_FAILED'
    assert output['outcome']['code'] == 'validation_failed'
    assert output['rows_returned'] is None and output['total_rows'] is None
    assert output['execution_status'] == 'not_executed'
    for key in ('final_query_allowed', 'can_probe', 'candidate_repair_needed', 'candidate_execution_allowed'):
        assert output['semantic_disposition'][key] is False
    assert output['semantic_disposition']['after_recovery'] is True
    view = project_public_result(output)
    assert view['outcome']['code'] == 'validation_failed'
    assert 'reasoning' in view['summary'] and 'record output' in view['summary']
    assert 'private provider detail' not in view['summary']
    assert 'stats\\s' not in view['summary']
    assert 'internal_reason' not in view['query_validation_failure']
    assert not view.get('semantic_clarification', {}).get('required')
    import case_store
    from scripts.langgraph_case_state import snapshot_graph_case_state
    monkeypatch.setattr(case_store, 'case_store_backend', lambda: 'sqlite')
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path)
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path/'cases.sqlite')
    monkeypatch.setattr(wus, 'persist_case_result', case_store.persist_case_result)
    monkeypatch.setattr(wus, 'snapshot_graph_case_state', snapshot_graph_case_state)
    monkeypatch.setattr(wus, '_append_query_audit', lambda *args: None)
    monkeypatch.setattr(wus, '_active_model_profile', lambda: 'fixture')
    finalized = wus._finalize_ask_response({'result': deepcopy(output)},
        {'question': output['question'], 'effective_question': output['question'], 'request_id': 'fixture-terminal-validation',
         'mode_payload': {}, 'case_id': '', 'parent_node_id': ''}, {'username': 'fixture-analyst'})
    context = finalized['result']['case_context']
    node = case_store.build_case_timeline(context['case_id'])[0]
    assert node['status'] == 'blocked' and node['execution_status'] == 'not_executed'
    assert node['row_count'] is None and node['state_preview']['rows_returned'] is None


@pytest.mark.parametrize('case_id', ['supported_zero', 'auth_distribution_with_alternatives'])
def test_later_candidate_failure_keeps_actual_prior_search_receipt_and_counts(case_id):
    scenario = CorpusGraph(case_id)
    state = scenario.run()
    assert scenario.searches
    original = deepcopy(state['splunk_data']['mapped_query'])
    count = len(state['splunk_data']['structured']['results'])
    blocked = deepcopy(state['final_plan'])
    blocked['tool_args']['query'] = 'search index=unexecuted_candidate'
    terminal = graph._terminal_query_validation_failure(state, plan=blocked,
        failure_reason='REQUIRED_RESULT_SHAPE_MISMATCH:records',
        requirement_report={'failures': ['REQUIRED_RESULT_SHAPE_MISMATCH:records']},
        repair_meta={'attempted': True, 'failure_kind': 'reasoning_only_exhaustion'}, started=time.monotonic())
    with scenario.patched_services():
        output = graph.summarize_node({**state, **terminal})['output']
    assert output['execution_status'] == 'complete'
    assert output['query_args'] == original
    assert output['rows_returned'] == count and output['total_rows'] == count
    assert output['outcome']['code'] == 'validation_failed'
    assert 'unexecuted_candidate' not in output['selected_spl_details'][0]['query']
    view = project_public_result(output)
    assert view['execution_status'] == 'complete' and view['rows_returned'] == count
    assert view['query_args'] == original


def test_prior_writer_recovery_exhausts_allowance_without_inventing_a_query_repair_call():
    from scripts import inference_tasks as tasks
    from unittest.mock import patch
    with tasks.tracked_investigation('fixture-prior-writer-recovery'), patch('runtime_config.get_runtime_setting', return_value='0'):
        assert tasks.claim_writer_response_recovery()
        result = graph._terminal_query_validation_failure({}, plan={},
            failure_reason='REQUIRED_RESULT_SHAPE_MISMATCH:records',
            requirement_report={'failures': ['REQUIRED_RESULT_SHAPE_MISMATCH:records']},
            repair_meta={}, started=time.monotonic())
    assert result['query_validation_failure']['repair_status'] == 'not_attempted'
    assert result['query_validation_failure']['repair_attempted'] is False
    assert 'No additional repair was available' in result['guardrail_reason']
    assert 'returned no final query' not in result['guardrail_reason']
    assert result['semantic_disposition_output']['can_probe'] is False
