"""Synthetic terminal failures preserve observed progress without executing SPL."""
import json
from pathlib import Path
import shutil
import subprocess
from unittest.mock import Mock

import pytest

import langgraph_multi_model_soc as graph
from investigation_failure_diagnostics import public_failure_diagnostics, retain_node_failure
from scripts.tests.test_web_ui_pivots import wus


def writer_error():
    error = ValueError('json_object_not_found')
    error.investigation_id = 'fixture-investigation'
    error.actual_model_calls = [
        {'role': 'writer', 'model': 'fixture-writer', 'success': False,
         'metrics': {'endpoint': 'http://user:SECRET@inference.test:11434/api/chat?token=SECRET#SECRET',
                     'raw_response': 'PRIVATE MODEL CONTENT', 'done': True, 'done_reason': 'length'}},
        {'role': 'planner', 'model': 'fixture-planner', 'success': True},
    ]
    error.actual_mcp_dispatches = {'total_dispatched': 0, 'calls': []}
    return error


@pytest.mark.parametrize('streaming', [False, True])
def test_actual_failed_node_and_completed_state_survive_both_graph_paths(streaming):
    error = writer_error()
    state = {'question': 'q', 'stage_logs': [
        {'stage': 'planner', 'duration_ms': 12, 'details': ['PRIVATE CONTENT']},
        {'stage': 'field_strategy', 'duration_ms': 5},
        # An in-node diagnostic does not establish that the failed node completed.
        {'stage': 'writer', 'title': 'Recovery started'},
    ], 'planner_output': {'intent': 'failed_login_activity'}}
    generation = Mock(side_effect=error)
    execute = Mock(side_effect=AssertionError('SPL must not execute after model failure'))

    @retain_for_test('writer')
    def writer(current):
        generation()
        execute()

    class App:
        def invoke(self, _initial):
            return writer(state)

        def stream(self, _initial, **_kwargs):
            yield 'values', {'stage_logs': [{'stage': 'planner', 'duration_ms': 12}]}
            writer(state)

    with pytest.raises(ValueError) as raised:
        graph._invoke_multi_model_graph(App(), {'question': 'q'},
            progress_cb=(lambda *_args: None) if streaming else None)
    assert raised.value is error
    assert error.failed_stage == 'writer'
    assert error.last_state == state
    public = wus._public_error_payload(error, request_id='fixture-request')
    assert public['failed_stage'] == 'writer'
    assert public['completed_stages'] == [
        {'stage': 'planner', 'duration_ms': 12}, {'stage': 'field_strategy', 'duration_ms': 5}]
    assert public['failure_model_calls'][0]['endpoint'] == 'http://inference.test:11434/api/chat'
    assert public['actual_model_calls'][0]['model'] == 'fixture-writer'
    assert public['actual_mcp_dispatches']['total_dispatched'] == 0
    assert 'execution_status' not in public and 'skipped_nodes' not in public
    encoded = json.dumps(public)
    assert 'SECRET' not in encoded and 'PRIVATE' not in encoded
    generation.assert_called_once()
    execute.assert_not_called()


def retain_for_test(name):
    return lambda function: retain_node_failure(name, function)


def test_unknown_stage_is_not_invented_as_planner():
    diagnostic = public_failure_diagnostics(ValueError('private error'))
    assert diagnostic == {'failed_stage': 'unknown', 'completed_stages': [], 'failure_model_calls': []}


def test_writer_http_deadline_is_not_reported_as_malformed_output_or_successful_cancellation():
    from scripts.runtime_config import InvestigationTimeout
    error = InvestigationTimeout('http_total_deadline_exhausted')
    error.failed_stage = 'writer'
    error.inference_timeout_source = 'inference_request_deadline'
    error.inference_failure_kind = 'timeout'
    error.last_state = {'stage_logs': [{'stage': 'planner', 'duration_ms': 47000}]}
    result = wus._public_error_payload(error)
    assert result['code'] == 'TIMEOUT'
    assert result['timeout_component'] == 'inference_request_deadline'
    assert result['remote_cancellation_confirmed'] is False
    assert result['failed_stage'] == 'writer'
    assert result['completed_stages'] == [{'stage': 'planner', 'duration_ms': 47000}]


def test_insufficient_recovery_time_has_actionable_contract_diagnostics():
    from scripts.inference_contract import OutputContractError
    error = OutputContractError('inference_reasoning_only_exhaustion')
    error.inference_failure_kind = 'reasoning_only_exhaustion'
    error.inference_recovery_decision = 'insufficient_recovery_deadline'
    result = wus._public_error_payload(error)
    assert result['code'] == 'MODEL_RESPONSE_INVALID'
    assert result['recovery_decision'] == 'insufficient_recovery_deadline'
    assert 'exhausted its response budget on reasoning' in result['message']
    assert 'no final answer' in result['message']
    assert 'No search' not in result['message']  # Analysis may fail after a search.
    assert 'Validate the assigned model and runner' in result['hint']


def run_js(script):
    if not shutil.which('node'):
        pytest.skip('Node is required for the browser consumer regression')
    return subprocess.run(['node', '-e', script], check=True, capture_output=True, text=True).stdout


def test_failure_ui_keeps_completed_planner_and_displays_actual_writer():
    # Execute the actual rendered functions; this also checks Python/JS escaping.
    html = wus._mcp_page_body()
    functions = html[html.index('  function setPlanningStatus('):html.index('  function appendChat(')]
    output = run_js('''
const node=()=>({textContent:'pending',className:'',classList:{add(){}}});
const statusPill=node(),planningStatus=node(),intent=node(),writer=node(),tool=node(),runtime=node(),rag=node(),domainHints=node(),summaryTitle=node();
let lastMcpChatResult=null;
''' + functions + '''
const failure={failed_stage:'writer',completed_stages:[{stage:'planner',duration_ms:12}],
 actual_mcp_dispatches:{total_dispatched:0},actual_model_calls:[{role:'writer',model:'actual-writer'}],
 failure_model_calls:[{role:'writer',model:'actual-writer',endpoint:'http://inference.test/api/chat'},
                      {role:'planner',model:'actual-planner'}]};
applyMcpFailure(failure);
if(planningStatus.textContent!=='Complete')throw Error('Planner completion was lost');
if(summaryTitle.textContent!=='SPL Writer failed')throw Error('Wrong failure stage');
if(writer.textContent!=='writer_model=actual-writer')throw Error('Actual writer was lost');
if(runtime.textContent!=='spl_run_ms=not executed')throw Error('No-dispatch receipt was lost');
if(lastMcpChatResult.actual_model_calls!==failure.actual_model_calls)throw Error('Call ledger was discarded');
if(!domainHints.textContent.includes('actual-planner'))throw Error('Planner model was lost');
setStatus('error','bad',{});
if(planningStatus.textContent!=='Status unavailable')throw Error('Unknown failure called planner failure');
console.log('ok');
''')
    assert output.strip() == 'ok'


@pytest.mark.parametrize('consumer', ['consumeAskStream', 'consumeTrailAskStream'])
def test_stream_error_preserves_failure_envelope(consumer):
    source = Path(wus.__file__).read_text()
    start = source.index('async function ' + consumer + '(')
    end = source.index('  function handleAskStreamStage(' if consumer == 'consumeAskStream'
                       else 'function syncInvestRunButtons(', start)
    function = source[start:end]
    if consumer == 'consumeAskStream':
        function = function.replace('{{', '{').replace('}}', '}')
    output = run_js('''
const payload={code:'MODEL_RESPONSE_INVALID',failed_stage:'writer',actual_model_calls:[{model:'actual-writer'}]};
const window={},compactStore=null;
function parseSseBuffer(buffer,handle){if(buffer)handle('error',payload);return '';}
''' + function + '''
let reads=0;const reader={async read(){return reads++?{done:true}:{value:new TextEncoder().encode('error')};},releaseLock(){}};
const resp={body:{getReader(){return reader;}}};
''' + consumer + '''(resp,()=>{}).then(()=>{throw Error('Expected error');}).catch(error=>{
if(error.diagnostics!==payload)throw Error('Failure envelope discarded');console.log('ok');});
''')
    assert output.strip() == 'ok'
