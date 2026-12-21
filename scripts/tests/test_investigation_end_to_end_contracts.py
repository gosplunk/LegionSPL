"""Synthetic normal-interface checks; no authenticated/live-environment claim.

The existing graph fixture supplies model and MCP transport responses only.
Real contracts, semantic binding, graph observations, call/dispatch journals,
ask parsing, finalization, public projection and frontend state remain active.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import json
from pathlib import Path
import subprocess
from unittest.mock import patch
from uuid import UUID

import pytest

import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract
from public_result_projection import project_public_result
from semantic_coverage_concepts import requested_concept
from scripts.inference_tasks import TASK_TRACKER
from scripts.mcp_dispatch_ledger import begin_dispatch, received_dispatch, finish_dispatch
from scripts.tests.test_authentication_evidence_independence import IndependentScenario
from scripts.tests.test_investigation_discovery_gate import Scenario, QUESTION
from scripts.tests.test_web_ui_pivots import wus

ROOT = Path(__file__).resolve().parents[2]
ALTERNATE = 'Have there been any failed logons in the last hour?'


@contextmanager
def recorded_scenario(scenario):
    """Journal calls at synthetic transport boundaries, never fabricate a gate."""
    def model(**kwargs):
        role = kwargs['call_role']
        task = TASK_TRACKER.begin(role=role, model='SYNTHETIC-' + role, node_id=role)
        try:
            value = scenario.model(**kwargs)
        except Exception as exc:
            TASK_TRACKER.finish(task, success=False, error=type(exc).__name__)
            raise
        TASK_TRACKER.finish(task, success=True, metrics={'provider': 'synthetic_fixture'})
        return value

    def transport(function, args, **kwargs):
        handle = begin_dispatch('splunk_run_query', args, purpose=kwargs.get('intent', ''))
        try:
            value = function(args, **kwargs)
        except Exception as exc:
            finish_dispatch(handle, 'error', error_type=type(exc).__name__)
            raise
        received_dispatch(handle, 200)
        finish_dispatch(handle, 'completed')
        return value

    with scenario.patched(), patch.object(graph, '_call_ollama_json', side_effect=model), patch(
        'minimal_question_to_answer.run_splunk_query_args',
        side_effect=lambda args, **kwargs: transport(scenario.probe, args, **kwargs)), patch.object(
        graph, 'run_splunk_query_args',
        side_effect=lambda args, **kwargs: transport(scenario.search, args, **kwargs)):
        yield


def observed_run(scenario, question=QUESTION):
    events = []
    def progress(node, _pct, _label, _title, skipped=False, phase='enter', duration=None, observation=None):
        if observation:
            events.append({'node': node, 'skipped': skipped, 'phase': phase,
                           'observation': deepcopy(observation)})
    progress.playbook_observer = True
    with recorded_scenario(scenario):
        payload = graph.run_multi_model_soc(question, write_artifact=False, progress_cb=progress)
    return payload['result'], events


def frontend(payload):
    """Run shipped state modules with inert element lookups and no network."""
    from playbook_topology import describe_playbook_topology
    code = r'''
const fs=require('node:fs'),vm=require('node:vm');
const input=JSON.parse(fs.readFileSync(0,'utf8')),document={getElementById:()=>null};
const window={document,crypto:require('node:crypto').webcrypto};
for(const name of ['investigation-trail.js','playbook-state.js'])
 vm.runInNewContext(fs.readFileSync('assets/legion/'+name,'utf8'),{window,document,console});
(async()=>{
 const trail=window.LegionInvestigationTrail;
 if(input.kind==='runtime'){
  const state=window.LegionPlaybookState.create(input.descriptor);state.start(input.result.request_id);
  for(const event of input.events||[])state.consume({...event,request_id:input.result.request_id});
  state.hydrate(input.result);
  return{snapshot:state.snapshot(),classification:trail.classifyOutcome(input.result)};
 }
 trail.attach({getState:()=>({})});
 const key=trail.restore({result:input.result,settings:{mode:'live',pipeline:'multi_model'}});
 trail.setClarificationReply(input.reply);
 const continuation=trail.submission(input.reply);
 const original=trail.pendingClarification();
 trail.beginNew();const fresh=trail.submission('Show failed authentication activity in the last hour.');
 const newPending=trail.pendingClarification();await trail.select(key);
 return{continuation,fresh,newPending,original,restored:trail.pendingClarification()};
})().then(value=>console.log(JSON.stringify(value))).catch(error=>{console.error(error);process.exitCode=1;});
'''
    result = subprocess.run(['node', '-e', code], input=json.dumps({
        **payload, 'descriptor': describe_playbook_topology()}), text=True,
        capture_output=True, check=False, cwd=ROOT, timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize('question', [
    ALTERNATE,
    'Show failed logon activity in the last hour.',
    'Show failed logons in the last hour.',
    'Do I have any failed logons in the last hour?',
    'Show failed logins over the last hour.',
])
def test_bounded_logon_wording_uses_same_real_event_contract_and_graph(question):
    request = requested_concept(question)
    assert request and request.concept_id == 'AUTHENTICATION_ACTIVITY'
    assert request.operation in {'find', 'show'} and request.qualifier == 'failed'
    scenario = Scenario()
    raw, _events = observed_run(scenario, question)
    assert raw['execution_status'] == 'complete', raw
    assert scenario.model_roles.count('planner') == scenario.model_roles.count('writer') == 1
    assert scenario.searches
    assert raw['coverage_authority']['status'] == 'REQUEST_SCOPED'
    assert raw['coverage_authority']['completeness_proven'] is False
    assert all(call['earliest_time'] == '-1h' and call['latest_time'] == 'now'
               for call in scenario.searches)
    assert raw['actual_model_call_count'] == len(scenario.model_roles)
    assert raw['actual_mcp_dispatches']['total_dispatched'] == len(scenario.probes) + len(scenario.searches)


@pytest.mark.parametrize('question', [
    'Have there been any failed logons in the last hour on my production tenant machines?',
    'Show failed logons in the last hour excluding service accounts.',
    'Show failed logons in the last hour on my Linux machines.',
    'Show failed logons over all time.',
    'Have there been any failed logons in the last 0 hours?',
    'Show failed logons in the last hour from source=other.log.',
])
def test_alias_recognition_does_not_erase_material_qualifiers_or_unbounded_time(question):
    assert requested_concept(question) is None


def test_successful_logon_alias_preserves_outcome_and_bounded_time_without_changing_counts():
    question = 'Have there been any successful logons in the last 2 hours?'
    contract = build_analyst_requirement_contract(question)
    assert dict(contract.coverage_request)['qualifier'] == 'successful'
    assert contract.time.earliest == '-2h' and contract.time.latest == 'now'
    assert any(p.semantic_role == 'authentication_outcome' and p.value == 'success'
               for p in contract.predicates)
    count = build_analyst_requirement_contract('how many failed logons have I had in the last 24 hours?')
    assert dict(count.coverage_request)['operation'] == 'count'
    assert count.measures[0].function == 'count'


def test_visited_writer_node_is_not_reported_as_writer_inference_or_answer_search():
    scenario = Scenario(semantics=False)
    raw, events = observed_run(scenario)
    raw['request_id'] = 'synthetic-discovery-incomplete-request'
    public = project_public_result(raw)
    assert scenario.model_roles == ['planner'] and not scenario.searches
    assert raw['actual_mcp_dispatches']['total_dispatched'] == len(scenario.probes) > 0
    assert [row['role'] for row in public['actual_model_calls']] == ['planner']
    assert not any(row['stage'] == 'writer' for row in public['model_workflow'])
    ui = frontend({'kind': 'runtime', 'result': public, 'events': events})
    assert raw['validation_reason'].startswith('discovery_incomplete:')
    assert raw['semantic_disposition']['disposition'] == 'incomplete'
    assert public['semantic_clarification']['required'] is False
    assert not public['semantic_clarification']['question']
    assert ui['snapshot']['run']['status'] == 'blocked'
    assert ui['classification']['clarification']['required'] is False
    assert ui['classification']['searchExecuted'] is False
    writer = ui['snapshot']['nodes']['writer']
    assert writer['observed'] and writer['execution_type'] == 'Writer controller (no inference)'
    assert writer['status'] == 'blocked' and writer['inference_dispatched'] is False
    assert writer['duration_ms'] is not None
    assert not writer.get('model')
    assert not ui['snapshot']['nodes'].get('run_tool')


def test_successful_graph_call_journal_matches_frontend_writer_and_execution_status():
    scenario = Scenario(zero=True)
    raw, events = observed_run(scenario, ALTERNATE)
    raw['request_id'] = 'synthetic-zero-request'
    public = project_public_result(raw)
    ui = frontend({'kind': 'runtime', 'result': public, 'events': events})
    assert raw['execution_status'] == 'complete' and raw['rows_returned'] == 0
    assert ui['classification']['searchExecuted'] is True
    assert ui['snapshot']['run']['status'] == 'completed'
    assert ui['snapshot']['nodes']['writer']['execution_type'] == 'Model inference'
    assert ui['snapshot']['nodes']['writer']['model'] == 'SYNTHETIC-writer'
    assert 'Complete environment coverage is not established' in public['summary']


def test_frontend_clarification_and_new_payloads_use_real_parser_then_normal_graph_and_finalizer():
    initial = IndependentScenario(documented=True)
    # Two conflicting outcome definitions in a returned authentication record
    # leave the requested operation ambiguous. This is the real discovery-gate
    # continuation scenario; unavailable/unknown semantics must not ask the
    # analyst to supply source logic merely to escape incomplete discovery.
    initial.sample_rows = [{'event_kind': 'authentication', 'action': 'failure', 'outcome': 'success',
        '_raw': '{"event_kind":"authentication","action":"failure","outcome":"success"}'}]
    pending, events = observed_run(initial)
    assert initial.probes and not initial.searches
    assert initial.model_roles == ['planner']
    assert pending['semantic_clarification']['required'] is True
    assert pending['semantic_clarification']['reasons'] == ['authentication_sample_multiple_contexts_or_outcomes']
    assert 'Which authentication operation' in pending['semantic_clarification']['question']
    pending.update(question=QUESTION, request_id='synthetic-pending-request',
        case_context={'case_id': 'synthetic-case', 'node_id': 'pending'},
        graph_checkpoint={'persistent': True, 'version': '1.0', 'request_anchor_epoch': 1792702800.0},
        request_context={'mode': 'live', 'pipeline': 'multi_model', 'write_artifact': False,
                         'request_time_bounds': {'earliest_time': '-1h', 'latest_time': 'now'}})
    reply = 'Use index=identity sourcetype="auth:fixture" and define failed authentication as action=failure.'
    runtime = frontend({'kind': 'runtime', 'result': project_public_result(pending), 'events': events})
    assert runtime['snapshot']['run']['status'] == 'clarification'
    assert runtime['snapshot']['nodes']['writer']['status'] == 'deferred'
    assert runtime['snapshot']['nodes']['writer']['inference_dispatched'] is False
    assert runtime['classification']['searchExecuted'] is False
    assert not runtime['snapshot']['nodes'].get('run_tool')
    ui = frontend({'kind': 'trail', 'result': project_public_result(pending), 'reply': reply})
    assert ui['newPending'] is None
    assert ui['restored']['reply'] == reply
    assert ui['restored']['clarification_request_id'] == 'synthetic-pending-request'
    assert set(ui['fresh']) == {'question', 'client_submission_id'}
    assert ui['fresh']['question'] == 'Show failed authentication activity in the last hour.'
    assert UUID(ui['fresh']['client_submission_id']).version == 4
    assert ui['fresh']['client_submission_id'] != ui['continuation']['client_submission_id']
    with patch.object(wus, 'load_case_node', side_effect=AssertionError('New must not inherit a saved parent')) as load:
        fresh_parsed, fresh_error = wus._parse_ask_request_data(ui['fresh'])
    assert fresh_error is None
    assert not fresh_parsed['clarification_context']
    assert fresh_parsed['case_id'] == fresh_parsed['parent_node_id'] == ''
    load.assert_not_called()
    with patch.object(wus, 'load_case_node', return_value=deepcopy(pending)), patch.object(
        wus, 'load_case', return_value={'timeline': [{'node_id': 'pending'}]}):
        parsed, error = wus._parse_ask_request_data(ui['continuation'])
    assert error is None, error
    assert parsed['question'] == QUESTION
    assert parsed['request_time_bounds'] == {'earliest_time': '-1h', 'latest_time': 'now'}
    assert parsed['clarification_context']['response'] == reply
    continued = Scenario()
    with recorded_scenario(continued), ExitStack() as stack:
        # Dispatch revalidates the same durable parent that parsing accepted.
        stack.enter_context(patch.object(wus, 'load_case_node', return_value=deepcopy(pending)))
        stack.enter_context(patch.object(wus, 'load_environment_profile', return_value=continued.inputs.profile))
        stack.enter_context(patch.object(wus, 'run_multi_model_soc', side_effect=graph.run_multi_model_soc))
        result = wus._run_parsed_ask_investigation(parsed)
        stored = {}
        def persist(**values):
            stored.update(deepcopy(values))
            return {'case_id': 'synthetic-case', 'node_id': 'continued', 'parent_node_id': 'pending'}
        for name, value in [('_mitre_attack_bundle', {}), ('_mitre_attack_validate', {}),
                            ('_active_spl_asset_matches_for_intent', []), ('_build_structured_pivot_context', {}),
                            ('_build_graph_case_state_payload', {})]:
            stack.enter_context(patch.object(wus, name, return_value=value))
        stack.enter_context(patch.object(wus, '_append_query_audit'))
        stack.enter_context(patch.object(wus, 'persist_case_result', side_effect=persist))
        response = wus._finalize_ask_response(result, parsed, {'username': 'synthetic', 'role': 'user'})
    assert stored['node_type'] == 'clarification'
    assert stored['parent_node_id'] == 'pending'
    assert stored['result_body']['request_time_bounds']['earliest_time'] == '-1h'
    assert continued.searches, json.dumps({
        'validation_reason': response['result'].get('validation_reason'),
        'semantic_clarification': response['result'].get('semantic_clarification'),
        'discovery': response['result'].get('discovery'),
    }, sort_keys=True)
    assert response['result']['execution_status'] == 'complete'
    assert response['result']['case_context']['parent_node_id'] == 'pending'
    assert response['result']['clarification_context']['original_question'] == QUESTION
    assert any(call['role'] == 'writer' for call in response['result']['actual_model_calls'])
    assert all(call['earliest_time'] == '-1h' for call in continued.searches)
