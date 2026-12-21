"""Real LangGraph checkpoint/recovery boundaries; external I/O is counted.

These are persistence tests, not semantic/search acceptance. The independent
corpus tests exercise the production investigation decisions separately.
"""
from typing import TypedDict
import json
import sqlite3
import pytest
from langgraph.graph import StateGraph, START, END
from scripts import investigation_checkpoint as cp


@pytest.fixture(autouse=True)
def private_store(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_GRAPH_CHECKPOINT_ROOT', str(tmp_path / 'graphs'))
    monkeypatch.setattr(cp, '_compatibility_digest', lambda: 'tested-runtime')


class State(TypedDict, total=False):
    question: str
    evidence: dict
    output: dict


def graph(saver, search, after_search=lambda: None):
    def execute(state):
        _, rows = cp.durable_tool_call('splunk_run_query', {'query': 'search index=fixture | head 1'},
                                      'fixture', search)
        after_search()
        return {'evidence': rows}
    builder = StateGraph(State)
    builder.add_node('intake', lambda state: {'question': state['question']})
    builder.add_node('search', execute)
    builder.add_node('answer', lambda state: {'output': {'supported': True, 'evidence': state['evidence']}})
    builder.add_edge(START, 'intake'); builder.add_edge('intake', 'search')
    builder.add_edge('search', 'answer'); builder.add_edge('answer', END)
    return builder.compile(checkpointer=saver)


def test_crash_after_response_before_checkpoint_replays_saved_response_once():
    calls = []
    search = lambda: (calls.append('dispatch') or {}, {'results': [{'x': 42}]})
    def crash():raise RuntimeError('simulated_worker_death_after_response')
    with cp.request_scope('alice', 'submission-123', {'question': 'q'}), cp.graph_run() as run:
        app = graph(run.saver, search, crash)
        with pytest.raises(RuntimeError, match='simulated_worker_death'):
            app.invoke({'question': 'q'}, run.config, durability='sync')
        assert app.get_state(run.config).next == ('search',)
    with cp.request_scope('alice', 'submission-123', {'question': 'q'}), cp.graph_run() as run:
        app = graph(run.saver, search)
        final = app.invoke(None, run.config, durability='sync')
        assert final['output']['evidence']['results'] == [{'x': 42}]
        assert run.replayed[0]['kind'] == 'mcp'
        assert not app.get_state(run.config).next
    assert calls == ['dispatch']


def test_unknown_dispatched_outcome_is_not_resubmitted_after_restart():
    calls = []
    def search():
        calls.append('dispatch')
        raise TimeoutError('no response; server outcome unknown')
    for expected in (TimeoutError, cp.CheckpointRecoveryError):
        with cp.request_scope('alice', 'unknown-123', {'question': 'q'}), cp.graph_run() as run:
            app = graph(run.saver, search)
            with pytest.raises(expected):
                app.invoke(None if app.get_state(run.config).values else {'question': 'q'}, run.config, durability='sync')
    assert calls == ['dispatch']


def test_completed_graph_is_returned_by_actual_invoke_interface_without_reexecution():
    from langgraph_multi_model_soc import _invoke_multi_model_graph
    calls = []
    for _ in range(2):
        with cp.request_scope('alice', 'complete-123', {'question': 'q'}), cp.graph_run() as run:
            app = graph(run.saver, lambda: (calls.append('dispatch') or {}, {'results': []}))
            result = _invoke_multi_model_graph(app, {'question': 'q'})
            assert result['output']['supported'] is True
    assert calls == ['dispatch']


def test_same_submission_on_different_principals_has_separate_graphs():
    identities = []
    for user in ('alice', 'bob'):
        with cp.request_scope(user, 'same-id', {'q': 1}), cp.graph_run() as run:
            identities.append(run.investigation_id)
    assert identities[0] != identities[1]


def test_configured_graph_step_limit_is_enforced_by_actual_langgraph(monkeypatch):
    from langgraph.errors import GraphRecursionError
    from langgraph_multi_model_soc import _invoke_multi_model_graph
    monkeypatch.setenv('AGTSMITH_MAX_INVESTIGATION_GRAPH_STEPS', '3')
    visits = []
    with cp.request_scope('analyst', 'bounded-loop', {'q': 'test'}), cp.graph_run() as run:
        builder = StateGraph(dict)
        builder.add_node('discover', lambda state: visits.append(1) or {'question': 'q'})
        builder.add_edge(START, 'discover')
        builder.add_edge('discover', 'discover')
        with pytest.raises(GraphRecursionError):
            _invoke_multi_model_graph(builder.compile(checkpointer=run.saver), {'question': 'q'})
    assert len(visits) == 3


def test_request_lock_excludes_concurrent_worker_and_releases_on_exit():
    with cp.request_scope('alice', 'same-id', {'q': 1}):
        with pytest.raises(cp.CheckpointRecoveryError, match='worker_active'):
            with cp.request_scope('alice', 'same-id', {'q': 1}):pass
    with cp.request_scope('alice', 'same-id', {'q': 1}):pass


def test_changed_payload_or_runtime_cannot_resume_authorized_old_state(monkeypatch):
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run():pass
    with cp.request_scope('alice', 'same-id', {'q': 2}):
        with pytest.raises(cp.CheckpointRecoveryError, match='identity_mismatch'):
            with cp.graph_run():pass
    monkeypatch.setattr(cp, '_compatibility_digest', lambda: 'different-runtime')
    with cp.request_scope('alice', 'same-id', {'q': 1}):
        with pytest.raises(cp.CheckpointRecoveryError, match='runtime_changed'):
            with cp.graph_run():pass


def test_model_and_delivery_results_are_durable_and_not_called_twice():
    calls = []
    for _ in range(2):
        with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run() as run:
            assert cp.durable_model_call({'model': 'assigned', 'prompt': 'p'},
                lambda: calls.append('model') or {'proposal': 'safe'}) == {'proposal': 'safe'}
            assert run.operation('delivery', {'request': 'original'},
                lambda: calls.append('case-save') or {'node': 'original'}) == {'node': 'original'}
    assert calls == ['model', 'case-save']


def test_failed_resumption_retains_original_model_and_search_receipts():
    model = {'id': 'original-model-call', 'role': 'planner'}
    search = {'started_at': 'original-dispatch', 'query_sha256': 'query', 'status': 'complete'}
    with cp.request_scope('alice', 'failed-resume', {'q': 1}), cp.graph_run() as run:
        run.operation('model', {'original': 1}, lambda: {'value': {}, 'receipts': [model]})
        run.operation('mcp', {'original': 1}, lambda: {'value': [], 'receipts': [search]})

    @cp.checkpoint_investigation
    def fail():
        raise RuntimeError('later node failed')

    with cp.request_scope('alice', 'failed-resume', {'q': 1}):
        with pytest.raises(RuntimeError, match='later node failed') as raised:
            fail()
    assert raised.value.actual_model_calls == [model]
    assert raised.value.actual_mcp_dispatches['calls'] == [search]
    assert raised.value.actual_mcp_dispatches['total_dispatched'] == 1


def test_rolling_window_is_pinned_and_log_strings_are_untouched():
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run() as run:
        args = {'query': 'search index=x earliest=-48h latest=now message="text earliest=-1h"',
                'earliest_time': '-48h', 'latest_time': 'now'}
        resolved = cp.pin_rolling_time(args)
        assert resolved['earliest_time'] == str(int(run.created_at) - 172800)
        assert resolved['latest_time'] == str(int(run.created_at))
        assert 'message="text earliest=-1h"' in resolved['query']
        assert 'earliest=-48h' not in resolved['query']
        assert args['earliest_time'] == '-48h'
        anchor = run.created_at
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run() as run:
        assert run.created_at == anchor
        assert cp.pin_rolling_time(args) == resolved


def test_explicit_absolute_window_and_native_calendar_bounds_are_preserved():
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run():
        for earliest, latest in [('1000', '2000'), ('-1d@d', '@d')]:
            args = {'query': 'search index=x', 'earliest_time': earliest, 'latest_time': latest}
            assert cp.pin_rolling_time(args) == args


def test_model_call_budget_survives_resume(monkeypatch):
    monkeypatch.setenv('AGTSMITH_MAX_INVESTIGATION_MODEL_CALLS', '1')
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run():
        cp.durable_model_call({'prompt': 'first'}, lambda: {'ok': True})
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run():
        with pytest.raises(cp.CheckpointRecoveryError, match='model_call_budget'):
            cp.durable_model_call({'prompt': 'second'}, lambda: pytest.fail('must not dispatch'))


def test_private_context_never_retains_request_owner_token():
    with cp.request_scope('alice', 'same-id', {'q': 1}) as scope:
        cp.saved_request_context({'question': 'q', '_request_checkpoint': {'claim_token': 'SECRET'}})
        assert cp.saved_request_context() == {'question': 'q'}
        assert scope['path'].stat().st_mode & 0o777 == 0o600


def test_bound_ingest_before_dispatch_or_real_graph_checkpoint_allows_recovery():
    with cp.request_scope('alice', 'same-id', {'q': 1}):
        assert not cp.recovery_available()
        cp.saved_request_context({'question': 'q'})
        assert cp.recovery_available()
        with cp.graph_run() as run:
            app = graph(run.saver, lambda: ({}, {'results': []}))
            app.invoke({'question': 'q'}, run.config, durability='sync')
            assert cp.recovery_available()


def test_case_saved_before_delivery_receipt_is_recovered_without_second_case(tmp_path, monkeypatch):
    import case_store
    from scripts.tests.test_web_ui_pivots import wus
    monkeypatch.setenv('AGTSMITH_CASE_STORE_BACKEND', 'sqlite')
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path / 'cases.sqlite')
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path)
    request = {'request_id': 'req_01234567', 'effective_question': 'q', 'question': 'q',
               'parent_node_id': '', 'case_id': ''}
    saved = []
    def delivery():
        body = {'request_id': request['request_id'], 'question': 'q', 'effective_question': 'q',
                'execution_status': 'complete', 'supported': True, 'summary': 'saved evidence'}
        saved.append(case_store.persist_case_result(session_id='', question='q', result_body=body,
            graph_case_state={}, case_id=None, parent_node_id=None, node_type='investigation'))
        raise RuntimeError('worker died after the case transaction')
    with cp.request_scope('alice', 'delivery-123', {'question': 'q'}), cp.graph_run() as run:
        with pytest.raises(RuntimeError):
            run.operation('delivery', {'request_id': request['request_id']}, delivery)
    with cp.request_scope('alice', 'delivery-123', {'question': 'q'}), cp.graph_run() as run:
        response = run.operation('delivery', {'request_id': request['request_id']},
            lambda: pytest.fail('must not save a second case'), recover=lambda: wus._recover_saved_ask_delivery(request))
        assert response['result']['case_context']['node_id'] == saved[0]['node_id']
        assert response['request_replay']['search_redispatched'] is False
        assert len(case_store.build_case_timeline(saved[0]['case_id'])) == 1


def test_unknown_delivery_does_not_create_a_failure_case(monkeypatch):
    from scripts.tests.test_web_ui_pivots import wus
    error = cp.CheckpointRecoveryError('external_action_outcome_unknown')
    error.action_kind = 'delivery'
    monkeypatch.setattr(wus, 'persist_case_result', lambda **kw: pytest.fail('duplicate failure case'))
    wus._persist_failed_ask_result(error, {'request_id': 'req_01234567'}, {'username': 'alice'})
    assert error.failure_case_persistence_unavailable


def test_unavailable_delivery_lookup_preserves_unknown_save_boundary():
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run() as run:
        def unavailable():raise OSError('fixture database unavailable')
        with pytest.raises(OSError):run.operation('delivery', {'q': 1}, unavailable)
        with pytest.raises(cp.CheckpointRecoveryError) as error:
            run.operation('delivery', {'q': 1}, lambda: pytest.fail('duplicate save'), recover=unavailable)
        assert error.value.action_kind == 'delivery'


def test_pending_dispatch_cannot_be_evaded_by_changed_arguments():
    with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run() as run:
        def broken():raise TimeoutError('unknown')
        with pytest.raises(TimeoutError):run.operation('mcp', {'query': 'one'}, broken)
        with pytest.raises(cp.CheckpointRecoveryError, match='outcome_unknown'):
            run.operation('mcp', {'query': 'different'}, lambda: pytest.fail('new search after unknown outcome'))


def test_optional_model_timeout_keeps_own_fence_but_allows_search_and_delivery():
    calls = []
    failure = TimeoutError('optional specialist unavailable')
    def optional_model():
        calls.append('optional-model')
        raise failure
    with cp.request_scope('analyst', 'optional-model', {'q': 'test'}), cp.graph_run() as run:
        with pytest.raises(TimeoutError) as raised:
            cp.durable_model_call({'role': 'security_reviewer', 'action': 'optional'}, optional_model)
        assert raised.value is failure
        _, data = cp.durable_tool_call('splunk_run_query', {'query': 'search index=fixture | head 1'},
            'candidate_answer_search', lambda: (calls.append('search') or {}, {'results': []}))
        assert data == {'results': []}
        delivered = run.operation('delivery', {'request': 'original'},
            lambda: calls.append('delivery') or {'execution_status': 'complete', 'analysis_status': 'unavailable'})
        assert delivered['analysis_status'] == 'unavailable'
        with pytest.raises(cp.CheckpointRecoveryError, match='outcome_unknown'):
            cp.durable_model_call({'role': 'security_reviewer', 'action': 'optional'}, optional_model)
        assert run.conn.execute("SELECT status FROM legion_operations WHERE kind='model'").fetchone() == ('started',)
    assert calls == ['optional-model', 'search', 'delivery']


def test_unknown_search_can_deliver_truthful_failure_without_authorizing_new_search():
    calls = []
    def lost_search():
        calls.append('search')
        raise TimeoutError('search response lost')
    with cp.request_scope('analyst', 'unknown-search-delivery', {'q': 'test'}), cp.graph_run() as run:
        with pytest.raises(TimeoutError):
            run.operation('mcp', {'query': 'original'}, lost_search)
        result = run.operation('delivery', {'request': 'original'},
            lambda: calls.append('delivery') or {'supported': False, 'execution_status': 'unknown'})
        assert result['execution_status'] == 'unknown'
        with pytest.raises(cp.CheckpointRecoveryError, match='outcome_unknown'):
            run.operation('mcp', {'query': 'different'}, lambda: pytest.fail('must not start a new search'))
    with cp.request_scope('analyst', 'unknown-search-delivery', {'q': 'test'}), cp.graph_run() as run:
        assert run.operation('delivery', {'request': 'original'}, lambda: pytest.fail('duplicate delivery')) == result
        with pytest.raises(cp.CheckpointRecoveryError, match='outcome_unknown'):
            run.operation('mcp', {'query': 'original'}, lost_search)
    assert calls == ['search', 'delivery']


def test_durable_model_preserves_original_cancellation_and_does_not_redispatch():
    from scripts.investigation_context import InvestigationCancelled
    failure = InvestigationCancelled('request cancelled')
    calls = []
    def cancelled():
        calls.append(True)
        raise failure
    with cp.request_scope('analyst', 'cancelled-model', {'q': 'test'}), cp.graph_run():
        with pytest.raises(InvestigationCancelled) as raised:
            cp.durable_model_call({'action': 'cancelled'}, cancelled)
        assert raised.value is failure
        with pytest.raises(cp.CheckpointRecoveryError, match='outcome_unknown'):
            cp.durable_model_call({'action': 'cancelled'}, cancelled)
    assert calls == [True]


def test_http_delivery_persists_validated_answer_when_durable_specialist_times_out(tmp_path, monkeypatch):
    from copy import deepcopy
    from unittest.mock import patch
    import case_store
    import langgraph_multi_model_soc as production_graph
    from scripts.langgraph_case_state import snapshot_graph_case_state
    from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle
    from scripts.tests.test_web_ui_pivots import wus

    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path / 'cases.sqlite')
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path)
    monkeypatch.setattr(case_store, 'case_store_backend', lambda: 'sqlite')
    monkeypatch.setattr(wus, 'persist_case_result', case_store.persist_case_result)
    monkeypatch.setattr(wus, 'load_case_node', case_store.load_case_node)
    monkeypatch.setattr(wus, 'snapshot_graph_case_state', snapshot_graph_case_state)
    monkeypatch.setattr(wus, 'run_multi_model_soc', production_graph.run_multi_model_soc)
    monkeypatch.setattr(wus, 'AUDIT_ROOT', tmp_path)
    monkeypatch.setattr(wus, 'QUERY_AUDIT_LOG', tmp_path / 'query-audit.jsonl')
    scenario = AbsoluteOracle('rare_failure_after_initial_sample')
    model_attempts = []

    @cp.checkpoint_generation
    def model(**kwargs):
        model_attempts.append(kwargs['call_role'])
        purpose = (kwargs.get('context_manifest') or {}).get('purpose')
        if kwargs['call_role'] == 'security_reviewer' or purpose == 'security_evidence_analysis':
            raise TimeoutError('fixture configured security specialist unavailable')
        return scenario.model(**kwargs)

    def transport(args, **kwargs):
        _, structured = cp.durable_tool_call('splunk_run_query', args, kwargs.get('intent', ''),
            lambda: ({}, scenario.discovery(args, **kwargs)['structured']))
        return {'structured': structured, 'mapped_query': deepcopy(args)}

    question = 'Show failed authentication activity.'
    request = {'question': question, 'effective_question': question, 'request_id': 'req_optional_security',
        'client_submission_id': 'optional-security-delivery-123', 'session_id': 'fixture-session',
        'mode': 'live', 'mode_payload': {'effective_mode': 'live'}, 'pipeline': 'multi_model',
        'write_artifact': False, 'request_time_bounds': scenario.bounds, 'case_id': '', 'parent_node_id': ''}
    user = {'username': 'fixture-analyst', 'role': 'analyst'}
    with scenario.patched_services(), patch.object(production_graph, 'call_ollama_json', side_effect=model), \
         patch.object(production_graph, 'run_splunk_query_args', side_effect=transport), \
         patch('minimal_question_to_answer.run_splunk_query_args', side_effect=transport):
        response = wus._execute_ask_request(request, user)
        output = response['result']
        assert output['execution_status'] == 'complete' and output['supported'] is True
        assert output['rows_returned'] == 1
        assert output['investigation']['analysis']['status'] == 'unavailable'
        assert scenario.returned_ids == ['rare-failure-outside-initial-50']
        assert len(scenario.searches) == 1
        assert 'security_reviewer' in model_attempts
        context = output['case_context']
        saved = case_store.load_case_node(context['case_id'], context['node_id'])
        assert saved['execution_status'] == 'complete'
        assert saved['investigation']['analysis']['status'] == 'unavailable'
        attempts_before_replay = list(model_attempts)
        replay = wus._execute_ask_request({**request, 'request_id': 'req_optional_security_retry'}, user)
        assert replay['request_replay']['search_redispatched'] is False
        assert replay['result']['case_context'] == context
        assert model_attempts == attempts_before_replay and len(scenario.searches) == 1
        assert len(case_store.build_case_timeline(context['case_id'])) == 1
    checkpoint = case_store.read_investigation_request_checkpoint(
        username=user['username'], client_submission_id=request['client_submission_id'])
    assert checkpoint['status'] == 'completed'
    database = next((tmp_path / 'graphs').glob('*.sqlite3'))
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM legion_operations WHERE kind='model' AND status='started'").fetchone()[0] >= 1
        assert connection.execute("SELECT count(*) FROM legion_operations WHERE kind='delivery' AND status='completed'").fetchone()[0] == 1


def test_model_response_replays_for_same_graph_task_despite_recomputed_timestamp():
    calls = []
    @cp.checkpoint_generation
    def generate(**kwargs):
        calls.append(kwargs)
        return {'text': 'original'}
    fail = [True]
    def node(state):
        response = generate(model='assigned', call_role='writer', user_payload={'diagnostic_timestamp': len(calls)})
        if fail[0]:raise RuntimeError('after generation')
        return {'output': {'supported': True, **response}}
    for _ in range(2):
        with cp.request_scope('alice', 'same-id', {'q': 1}), cp.graph_run() as run:
            builder = StateGraph(State)
            builder.add_node('writer', node);builder.add_edge(START, 'writer');builder.add_edge('writer', END)
            app = builder.compile(checkpointer=run.saver)
            if fail[0]:
                with pytest.raises(RuntimeError):app.invoke({'question': 'q'}, run.config, durability='sync')
            else:
                assert app.invoke(None, run.config, durability='sync')['output']['text'] == 'original'
        fail[0] = False
    assert len(calls) == 1


def test_distinct_same_role_actions_in_one_node_replay_their_own_responses():
    calls = []
    @cp.checkpoint_generation
    def generate(**kwargs):
        slot = kwargs['user_payload']['slot']
        calls.append(slot)
        return {'slot': slot}
    fail = [True]
    def node(state):
        responses = [generate(model='assigned', call_role='regex_sme',
            user_payload={'slot': slot, 'diagnostic_timestamp': len(calls)}) for slot in ('source', 'destination')]
        if fail[0]:raise RuntimeError('after both slot responses')
        return {'output': {'supported': True, 'slots': [response['slot'] for response in responses]}}
    for _ in range(2):
        with cp.request_scope('alice', 'two-slots', {'q': 1}), cp.graph_run() as run:
            builder = StateGraph(State)
            builder.add_node('extract', node);builder.add_edge(START, 'extract');builder.add_edge('extract', END)
            app = builder.compile(checkpointer=run.saver)
            if fail[0]:
                with pytest.raises(RuntimeError):app.invoke({'question': 'q'}, run.config, durability='sync')
            else:
                assert app.invoke(None, run.config, durability='sync')['output']['slots'] == ['source', 'destination']
        fail[0] = False
    assert calls == ['source', 'destination']


# Recovery must retain the existing provider repair allowance as well as results.
from scripts.inference_tasks import (
    _REPAIR_BUDGET, claim_query_repair, claim_writer_response_recovery,
    query_repair_budget_available, tracked_investigation,
)


class RecoveryAllowanceState(TypedDict, total=False):
    question: str
    proposal: dict
    output: dict


@pytest.fixture
def recovery_allowance_environment(monkeypatch):
    monkeypatch.setenv('AGTSMITH_QUERY_REPAIR_LIMIT', '1')


def _allowance_provider(calls, recovery):
    @cp.checkpoint_generation
    def generate(**kwargs):
        if kwargs['call_role'] == 'repair':
            claim_query_repair()
        elif recovery:
            assert claim_writer_response_recovery()
        calls.append(kwargs['call_role'])
        return {'proposal': 'returned source-grounded candidate'}
    return generate


@pytest.mark.parametrize('recovery', [False, True], ids=['query-repair', 'writer-response-recovery'])
def test_response_replay_consumes_allowance_at_call_position_before_next_repair(recovery, recovery_allowance_environment):
    calls = []
    generate = _allowance_provider(calls, recovery)
    role = 'writer' if recovery else 'repair'

    def build(run, crash):
        def draft(state):
            # This saved response must remain usable after process restart.
            result = generate(model='assigned', call_role=role, user_payload={'question': state['question']})
            if crash:
                raise RuntimeError('worker_died_after_model_response')
            assert not query_repair_budget_available()
            assert _REPAIR_BUDGET.get() == ({'used': 1, 'writer_response_recovery_used': True}
                                          if recovery else {'used': 1})
            return {'proposal': result, 'output': {'saved_response_used': True}}
        graph = StateGraph(RecoveryAllowanceState)
        graph.add_node('draft', draft)
        graph.add_edge(START, 'draft')
        graph.add_edge('draft', END)
        return graph.compile(checkpointer=run.saver)

    with cp.request_scope('analyst', 'replay-allowance', {'question': 'q'}), cp.graph_run() as run:
        with tracked_investigation(run.investigation_id), pytest.raises(RuntimeError, match='worker_died'):
            build(run, True).invoke({'question': 'q'}, run.config, durability='sync')
    with cp.request_scope('analyst', 'replay-allowance', {'question': 'q'}), cp.graph_run() as run:
        with tracked_investigation(run.investigation_id):
            assert query_repair_budget_available()
            final = build(run, False).invoke(None, run.config, durability='sync')
            assert final['output']['saved_response_used']
            assert run.replayed[0]['kind'] == 'model'
    assert calls == [role]


@pytest.mark.parametrize('recovery', [False, True], ids=['query-repair', 'writer-response-recovery'])
def test_checkpoint_skipped_consuming_node_cannot_grant_new_provider_repair(recovery, recovery_allowance_environment):
    calls = []
    generate = _allowance_provider(calls, recovery)
    role = 'writer' if recovery else 'repair'

    def build(run, crash):
        def draft(state):
            return {'proposal': generate(model='assigned', call_role=role, user_payload={'question': state['question']})}
        def later(state):
            if crash:
                raise RuntimeError('worker_died_in_later_node')
            # This is a genuinely new model operation. Its provider claim must
            # see consumption from the checkpoint-skipped earlier node.
            generate(model='assigned', call_role='repair', user_payload={'question': 'different repair'})
            pytest.fail('a second repair reached the provider')
        graph = StateGraph(RecoveryAllowanceState)
        graph.add_node('draft', draft)
        graph.add_node('later', later)
        graph.add_edge(START, 'draft')
        graph.add_edge('draft', 'later')
        graph.add_edge('later', END)
        return graph.compile(checkpointer=run.saver)

    with cp.request_scope('analyst', 'later-allowance', {'question': 'q'}), cp.graph_run() as run:
        with tracked_investigation(run.investigation_id), pytest.raises(RuntimeError, match='worker_died'):
            build(run, True).invoke({'question': 'q'}, run.config, durability='sync')
    with cp.request_scope('analyst', 'later-allowance', {'question': 'q'}), cp.graph_run() as run:
        app = build(run, False)
        assert app.get_state(run.config).next == ('later',)
        with tracked_investigation(run.investigation_id), pytest.raises(RuntimeError, match='native_query_repair_limit_exhausted'):
            app.invoke(None, run.config, durability='sync')
    assert calls == [role]


@pytest.mark.parametrize('recovery', [False, True], ids=['query-repair', 'writer-response-recovery'])
def test_failed_model_retains_consumed_allowance_and_actual_receipts_after_restart(recovery, recovery_allowance_environment):
    from scripts.inference_tasks import TASK_TRACKER
    calls = []
    failure = TimeoutError('provider response unavailable')
    role = 'writer' if recovery else 'repair'

    def unavailable():
        if recovery:
            assert claim_writer_response_recovery()
        else:
            claim_query_repair()
        calls.append(role)
        attempt = TASK_TRACKER.begin(role=role, model='assigned', node_id='fixture-provider')
        TASK_TRACKER.finish(attempt, success=False, error='TimeoutError')
        raise failure

    with cp.request_scope('analyst', 'failed-allowance', {'question': 'q'}), cp.graph_run() as run:
        with tracked_investigation(run.investigation_id), pytest.raises(TimeoutError) as raised:
            cp.durable_model_call({'role': role, 'slot': 'failed'}, unavailable)
        assert raised.value is failure
        row = run.conn.execute("SELECT status,result_json FROM legion_operations WHERE kind='model'").fetchone()
        assert row[0] == 'started'
        saved = json.loads(row[1])
        assert saved['recovery_allowance']['used'] == 1
        assert saved['response_saved'] is False and 'value' not in saved

    with cp.request_scope('analyst', 'failed-allowance', {'question': 'q'}), cp.graph_run() as run:
        with tracked_investigation(run.investigation_id):
            assert query_repair_budget_available()
            assert cp.durable_model_call({'role': 'security_reviewer', 'slot': 'different'},
                lambda: {'analysis': 'optional review'}) == {'analysis': 'optional review'}
            assert not query_repair_budget_available()
            with pytest.raises(RuntimeError, match='native_query_repair_limit_exhausted'):
                cp.durable_model_call({'role': 'repair', 'slot': 'later'}, claim_query_repair)
            with pytest.raises(cp.CheckpointRecoveryError, match='outcome_unknown'):
                cp.durable_model_call({'role': role, 'slot': 'failed'}, unavailable)
        receipts = run.receipts('model')
        assert len(receipts) == 1
        assert receipts[0]['success'] is False and receipts[0]['role'] == role
    assert calls == [role]


def test_model_with_no_receipt_fences_unknown_allowance_but_allows_search_and_delivery():
    with cp.request_scope('analyst', 'unknown-model-budget', {'q': 'test'}), cp.graph_run() as run:
        # Equivalent journal boundary to process death before the exception
        # handler can retain the provider's consumed recovery allowance.
        with pytest.raises(SystemExit):
            run.operation('model', {'role': 'writer'}, lambda: (_ for _ in ()).throw(SystemExit()))
    with cp.request_scope('analyst', 'unknown-model-budget', {'q': 'test'}), cp.graph_run() as run:
        with pytest.raises(cp.CheckpointRecoveryError, match='model_recovery_allowance_unknown'):
            cp.durable_model_call({'role': 'repair'}, lambda: pytest.fail('unknown prior allowance'))
        assert cp.durable_tool_call('splunk_run_query', {'query': 'search index=fixture | head 1'},
            'candidate_answer_search', lambda: ({}, {'results': []}))[1] == {'results': []}
        assert run.operation('delivery', {'request': 'original'},
            lambda: {'analysis_status': 'unavailable'}) == {'analysis_status': 'unavailable'}
