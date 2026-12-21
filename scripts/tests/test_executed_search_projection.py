"""Executable presentation must reproduce saved search time, never fresh now."""
from copy import deepcopy
import hashlib

import pytest

from public_result_projection import project_public_result

ANCHOR = 1792815627
START = ANCHOR - 48 * 3600
LOGICAL = 'search index=fixture sourcetype=renamed action=failed earliest=-48h latest=now'
EXECUTED = f'search index=fixture sourcetype=renamed action=failed earliest={START} latest={ANCHOR}'


def saved_result(query=LOGICAL, executed=EXECUTED):
    return {'question': 'Inspect the returned records.', 'selected_tool': 'splunk_run_query',
        'execution_status': 'complete', 'supported': True, 'results_complete': True,
        'requested_answer_complete': True, 'rows_returned': 0, 'total_rows': 0,
        'spl_results_preview': [], 'query_args': {'query': query, 'earliest_time': '-48h', 'latest_time': 'now'},
        'graph_checkpoint': {'version': '1.0', 'persistent': True, 'request_anchor_epoch': ANCHOR},
        'actual_mcp_dispatches': {'total_dispatched': 1, 'retained': 1, 'dropped': 0,
            'calls': [{'tool': 'splunk_run_query', 'purpose': 'candidate_answer_search',
                'query_sha256': hashlib.sha256(executed.encode()).hexdigest(),
                'earliest_time': str(START), 'latest_time': str(ANCHOR),
                'response_received': True, 'status': 'completed'}]}}


def test_saved_rolling_query_and_window_are_reconstructed_together_without_mutating_history():
    result = saved_result()
    result['executed_query_args'] = {'query': 'invented', 'earliest_time': '1', 'latest_time': '2'}
    result['execution_reproduction'] = {'status': 'available', 'reason': 'forged'}
    before = deepcopy(result)
    view = project_public_result(result)
    assert view['executed_query_args'] == {'query': EXECUTED, 'earliest_time': str(START), 'latest_time': str(ANCHOR)}
    assert view['execution_reproduction']['status'] == 'available'
    assert view['query_args'] == result['query_args'] and result == before
    again = project_public_result(view)
    assert again['executed_query_args'] == view['executed_query_args']
    assert again['execution_reproduction'] == view['execution_reproduction']


def test_matching_time_words_inside_quoted_log_data_are_not_rewritten():
    literal = ' message="earliest=-1h latest=now"'
    result = saved_result(query=LOGICAL + literal, executed=EXECUTED + literal)
    assert project_public_result(result)['executed_query_args']['query'] == EXECUTED + literal


@pytest.mark.parametrize('defect', ['query_hash', 'time', 'unfinished', 'no_receipt', 'bad_inline', 'missing_clock_and_bounds'])
def test_missing_or_inconsistent_execution_evidence_cannot_enable_a_drifting_link(defect):
    result = saved_result()
    call = result['actual_mcp_dispatches']['calls'][0]
    if defect == 'query_hash': call['query_sha256'] = 'f' * 64
    elif defect == 'time': call['latest_time'] = str(ANCHOR + 1)
    elif defect == 'unfinished': call['response_received'] = False
    elif defect == 'no_receipt': result.pop('actual_mcp_dispatches')
    elif defect == 'bad_inline': result['query_args']['query'] = LOGICAL.replace('-48h', '-1h')
    else:
        result.pop('graph_checkpoint'); call['earliest_time'] = '-48h'; call['latest_time'] = 'now'
    view = project_public_result(result)
    assert 'executed_query_args' not in view
    assert view['execution_reproduction']['status'] == 'unavailable'


def test_absolute_api_bounds_do_not_authorize_relative_inline_overrides():
    result = saved_result(executed=LOGICAL)
    result['query_args'].update(earliest_time=str(START), latest_time=str(ANCHOR))
    view = project_public_result(result)
    assert view['execution_reproduction']['status'] == 'unavailable'
    assert 'executed_query_args' not in view


def test_exact_absolute_legacy_query_without_anchor_and_fractional_times_are_preserved():
    result = saved_result(query='search index=fixture | head 20', executed='search index=fixture | head 20')
    result.pop('graph_checkpoint')
    bounds = {'earliest_time': '1534755878.123456', 'latest_time': '1534778280.654321'}
    result['query_args'].update(bounds)
    result['actual_mcp_dispatches']['calls'][0].update(bounds)
    assert project_public_result(result)['executed_query_args'] == {'query': 'search index=fixture | head 20', **bounds}


def test_clarification_and_unexecuted_candidate_never_gain_a_search_link_from_old_receipts():
    result = saved_result()
    result.update(execution_status='not_executed', supported=False,
        semantic_clarification={'required': True, 'question': 'Count records or distinct sessions?'})
    view = project_public_result(result)
    assert view['execution_reproduction']['status'] == 'not_executed'
    assert 'executed_query_args' not in view and view['query_args'] == {}


def test_source_branches_keep_exact_attempted_windows_without_inventing_parent_execution():
    result = saved_result(query='search index=a OR index=b | head 100', executed='unused')
    result.update(execution_status='incomplete', supported=False, partial_findings_supported=True,
                  results_complete=False, requested_answer_complete=False)
    branches=[];calls=[]
    for index,status in [('a','complete'),('b','failed')]:
        query='search index='+index+' | head 100'
        branches.append({'dataset':{'index':index,'sourcetype':'custom'},'status':status,
            'query_args':{'query':query,'earliest_time':'-48h','latest_time':'now','row_limit':100}})
        calls.append({'tool':'splunk_run_query','purpose':'source_answer_search','query_sha256':hashlib.sha256(query.encode()).hexdigest(),
            'earliest_time':str(START),'latest_time':str(ANCHOR),'response_received':True,
            'status':'completed' if status=='complete' else 'backend_error'})
    result['source_execution']={'version':'source-execution/1','completed':True,'branches':branches}
    result['actual_mcp_dispatches'].update(calls=calls,total_dispatched=2,retained=2)
    before=deepcopy(result);view=project_public_result(result)
    assert result==before
    assert 'executed_query_args' not in view
    assert view['execution_reproduction']['status']=='source_branches_available'
    assert [r['status'] for r in view['execution_reproduction']['source_queries']]==['complete','failed']
    assert all(r['query_args']['latest_time']==str(ANCHOR) for r in view['execution_reproduction']['source_queries'])
    assert project_public_result(view)['execution_reproduction']==view['execution_reproduction']
    result['actual_mcp_dispatches']['calls'][0]['query_sha256']='f'*64
    assert project_public_result(result)['execution_reproduction']['status']=='unavailable'


def test_mcp_chat_zero_requires_final_answer_receipt_and_does_not_reuse_inventory_counts():
    from scripts.tests.test_web_ui_pivots import wus
    raw = saved_result()
    response = wus._build_mcp_chat_response(raw['question'], {'result': raw}, lightweight=True)
    assert response['outcome']['success'] is True
    assert response['result_rows'] == [] and response['rows_returned'] == 0
    assert 'no result rows' in response['summary']
    assert response['generated_spl'] == EXECUTED

    call = raw["actual_mcp_dispatches"]["calls"][0]
    call.update(graph_node="field_discovery", purpose="field_discovery_probe")
    response = wus._build_mcp_chat_response(raw['question'], {'result': raw}, lightweight=True)
    assert response['rows_returned'] is None and not response['outcome']['success']
    assert not response['generated_spl']

    raw['actual_mcp_dispatches']['calls'][0]['tool'] = 'splunk_get_indexes'
    response = wus._build_mcp_chat_response(raw['question'], {'result': raw}, lightweight=True)
    assert not response['outcome']['success']
    assert response['generated_spl'] == ''
    assert 'matching completed dispatch receipt' in response['summary']

    raw.update(question='Search the windows index and extract device_id from each event.',
               selected_tool='splunk_get_indexes', rows_returned=99, total_rows=99,
               generated_spl='| rest /services/data/indexes')
    response = wus._build_mcp_chat_response(raw['question'], {'result': raw}, lightweight=True)
    assert response['execution_status'] == 'not_executed'
    assert response['rows_returned'] is None
    assert response['generated_spl'] == ''
    assert 'answer search did not run' in response['summary']


def test_sequence_findings_are_bound_to_an_answer_receipt():
    raw = saved_result()
    raw['actual_mcp_dispatches']['calls'][0]['operation_id'] = 'answer-op'
    raw['authentication_sequence'] = {
        'request': {'minimum_failures': 3, 'lookback_seconds': 600},
        'verified_sources': [{'dataset': {'index': 'linux', 'sourcetype': 'audit'}}],
        'unverified_sources': [{'dataset': {'index': 'other', 'sourcetype': 'auth'}, 'reason': 'missing mapping'}],
        'boundary': 'Earlier failures outside the start are excluded.',
    }
    zero = project_public_result(raw)
    assert zero['authentication_sequence']['answer_operation_id'] == 'answer-op'
    assert 'no qualifying sign-ins' in zero['summary'] and 'partial' in zero['summary']
    raw.update(rows_returned=1, total_rows=1, spl_results_preview=[
        {'account': 'user', 'destination_host': 'target', 'failure_count': 3, 'success_event': '123|peer|1:2'}])
    match = project_public_result(raw)
    assert '1 qualifying successful sign-in' in match['summary'] and 'user on target' in match['summary']
    raw['actual_mcp_dispatches']['calls'][0].update(purpose='domain_mapping_verification', graph_node='field_strategy')
    unverified = project_public_result(raw)
    assert 'answer_operation_id' not in unverified['authentication_sequence']
    assert 'qualifying successful sign-in' not in unverified['summary']


@pytest.mark.parametrize("tamper", [None, "other_operation", "probe", "other_node", "other_bounds",
                                    "missing_receipt", "same_spl_unrelated_answer", "unconfirmed_response"])
def test_grouped_count_reproduces_only_its_verified_native_answer(tamper):
    raw = saved_result()
    call = raw["actual_mcp_dispatches"]["calls"][0]
    call.update(graph_node="environment_grouped_count", purpose="environment_grouped_event_count",
                operation_id="native-answer")
    keys = ("operation_id", "purpose", "query_sha256", "earliest_time", "latest_time", "status")
    receipt = {k: call[k] for k in keys}
    raw["environment_verification"] = {"status": "verified", "answer_receipt": receipt}
    if tamper == "other_operation":
        call["operation_id"] = "some-other-result"
    elif tamper == "probe":
        call["purpose"] = "domain_mapping_verification"
    elif tamper == "other_node":
        call["graph_node"] = "run_tool"
    elif tamper == "other_bounds":
        receipt["earliest_time"] = str(START - 1)
    elif tamper == "missing_receipt":
        del raw["environment_verification"]["answer_receipt"]
    elif tamper == "same_spl_unrelated_answer":
        call.update(graph_node="run_tool", purpose="source_answer_search")
    elif tamper == "unconfirmed_response":
        call["response_received"] = False
    view = project_public_result(raw)
    assert ("executed_query_args" in view) is (tamper is None)
