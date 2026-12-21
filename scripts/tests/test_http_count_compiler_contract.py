"""Typed and requirement-derived HTTP counts through real source/graph gates."""
from copy import deepcopy
import json
import re

import pytest

from analyst_requirements import (build_analyst_requirement_contract,
    validate_plan_requirements, verified_native_http_plan_fields)
from intent_scope import authoritative_scalar_plan
from spl_plan_compiler import AnalyticalPlanCompileError
from spl_plan_migration import bind_analytical_plan, compile_bound_analytical_plan
from spl_query_schema import parse_analytical_plan
from spl_semantic_coverage import evaluate_semantic_coverage
from scripts.tests.test_http_discovery_lifecycle import (
    HttpCountOracle, WINDOW, pending_http_count, parse_http_reply, invoke_parsed_http)


class TypedHttpCountOracle(HttpCountOracle):
    def __init__(self, *, planner='typed', status_field='status', encoding='integer', **kwargs):
        super().__init__(**kwargs)
        self.planner_kind, self.status_field = planner, status_field
        for row in self.records:
            value = row.pop('status')
            row[status_field] = str(value) if encoding == 'string' else value
            raw = json.loads(row['_raw']); raw.pop('status'); raw[status_field] = row[status_field]
            row['_raw'] = json.dumps(raw)
        profile = self.inputs.profile
        aliases = profile['sourcetype_semantics'][self.target]['field_aliases']
        if 'status' in aliases:aliases['status'] = [status_field]
        for inventory in [profile['sourcetype_field_inventory'][self.target],
                          profile['index_sourcetype_field_inventory'][self.index][self.target]]:
            for field in inventory['fields']:
                if field['field'] == 'status':field['field'] = status_field
        self.args['query'] = self.args['query'].replace('status', status_field)

    def typed_plan(self):
        return {'version': '1.0', 'datasets': [{'index': self.index, 'sourcetype': self.target,
            'filters': [{'semantic_role': 'http_status', 'operator': 'gte', 'value': 500},
                        {'semantic_role': 'http_status', 'operator': 'lt', 'value': 600}]}],
            'normalizations': [], 'analysis': {'dimensions': [],
                'measures': [{'function': 'count', 'name': 'events'}], 'output_fields': ['events']},
            'execution': {'earliest': self.bounds['earliest_time'], 'latest': self.bounds['latest_time'],
                          'row_limit': 100, 'materialization': 'bounded'}}

    def model(self, **kwargs):
        role = kwargs['call_role']
        if role.startswith('planner'):
            value = super().model(**kwargs)
            plan = self.typed_plan()
            if self.planner_kind == 'omitted_predicates':plan['datasets'][0]['filters'] = []
            value['analytical_plan'] = plan
            return value
        if role in {'writer', 'query_repair'}:
            self.calls.append(deepcopy(kwargs))
            # Recorded live failure forms; a correct answer must come from
            # the complete source-backed count, never these bad proposals.
            query = f'search index="{self.index}" sourcetype="{self.target}" '
            query += f'{self.status_field}>=500 {self.status_field}<600 | '
            query += 'stats count(events) AS count' if role == 'writer' else 'timechart count'
            return {'selected_tool': 'splunk_run_query', 'tool_args': {**self.args, 'query': query}}
        if role in {'analyst_reviewer', 'security_reviewer', 'peer_reviewer', 'peer_reviewer_2'}:
            self.calls.append(deepcopy(kwargs))
            return {'approved': True, 'confidence': 0.8, 'issues': []}
        return super().model(**kwargs)

    def sample_for(self, source):
        if not hasattr(self, 'status_field'):return super().sample_for(source)
        if source == self.target:
            return deepcopy([row for row in self.records if int(row[self.status_field]) < 500])
        return super().sample_for(source)

    def discovery(self, args, **kwargs):
        if '__agtsmith_http_status' not in args['query'] or 'sampled_events' not in args['query']:
            return super().discovery(args, **kwargs)
        assert self.status_field in args['query']
        assert all(self.epoch(args[key]) == self.epoch(value) for key, value in self.bounds.items())
        self.probes.append(deepcopy(args))
        rows = [row for row in self.sample_for(self.target) if self.in_window(row, args)]
        values = [row[self.status_field] for row in rows if self.status_field in row]
        recognized = [int(value) for value in values if re.fullmatch(r'[1-5]\d{2}', str(value))]
        observed = {'sampled_events': len(rows), 'populated_events': len(values),
            'recognized_events': len(recognized), 'recognized_distinct': len(set(recognized)),
            'observed_values': list(map(str, sorted(set(recognized)))), 'required_literal_hits': 0}
        return {'structured': {'results': [observed], 'total_rows': 1, 'truncated': False}}

    def evaluate(self, args):
        self.final_dispatches.append(deepcopy(args))
        assert all(self.epoch(args[key]) == self.epoch(value) for key, value in self.bounds.items())
        stages = args['query'].strip().removeprefix('search ').split('|')
        rows = [deepcopy(row) for row in self.records if self.in_window(row, args)
                and self.selected(row, stages[0].strip())]
        self.returned_ids = [row['record_id'] for row in rows]
        for stage in stages[1:]:
            count = re.fullmatch(r'\s*stats\s+count(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*', stage, re.I)
            fields = re.fullmatch(r'\s*fields\s+([A-Za-z_][A-Za-z0-9_]*)\s*', stage, re.I)
            head = re.fullmatch(r'\s*head\s+(\d+)\s*', stage, re.I)
            assert count or fields or head, 'Unsupported independent count transport: ' + stage
            if count:rows = [{count[1] or 'count': len(rows)}]
            elif fields:rows = [{fields[1]: row[fields[1]]} for row in rows]
            else:rows = rows[:int(head[1])]
        self.searches.append(deepcopy(args))
        return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}}


@pytest.fixture(autouse=True)
def private_cache(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'auth.json'))


def question(oracle):
    return f'Count HTTP server error records {WINDOW} in index="{oracle.index}" sourcetype="{oracle.target}".'


@pytest.mark.parametrize('zero', [False, True])
@pytest.mark.parametrize('planner', ['typed', 'omitted_predicates'])
@pytest.mark.parametrize('status_field,encoding', [('status', 'integer'), ('response_code', 'string')])
def test_known_scoped_count_executes_without_bad_writer_even_when_planner_omits_predicates(zero, planner, status_field, encoding):
    oracle = TypedHttpCountOracle(zero=zero, planner=planner, status_field=status_field,
                                 encoding=encoding, distractors=5)
    state = oracle.run(question(oracle))
    assert state['output']['execution_status'] == 'complete', state.get('validation_reason')
    assert state['output']['spl_results_preview'] == [{'events': 0 if zero else 2}]
    assert state['output']['rows_returned'] == 1
    assert oracle.returned_ids == ([] if zero else ['server-error-earliest', 'server-error-middle'])
    assert len(oracle.searches) == 1 and len(oracle.probes) + len(oracle.searches) <= 5
    assert not any(call['call_role'] in {'writer','query_repair'} for call in oracle.calls)
    assert state['writer_output']['source'] == 'analytical_plan_compiler'
    assert state['coverage_authority']['completeness_proven'] is False
    assert all(event['purpose'] != 'candidate_zero_baseline' for event in state['query_budget_output']['events'])
    if zero:
        classification = state['semantic_candidate_output']['selected_candidate']['zero_classification']
        assert classification['reason_code'] == 'REQUESTED_POPULATION_SCALAR_ZERO'
        assert classification['underlying_data_presence'] == 'unknown'


def test_real_saved_measure_reply_reaches_graph_and_direct_typed_binder_with_same_ingest_contract():
    oracle = TypedHttpCountOracle(distractors=0)
    parent = pending_http_count(oracle)
    parsed, error = parse_http_reply(parent, 'Count matching log records')
    assert error is None
    state = invoke_parsed_http(oracle, parsed)
    assert state['output']['execution_status'] == 'complete', state.get('validation_reason')
    assert state['output']['spl_results_preview'] == [{'events': 2}]
    assert state['analyst_requirement_contract']['coverage_request']['operation'] == 'count'
    assert not any(call['call_role'] in {'writer','query_repair'} for call in oracle.calls)
    raw_plan = oracle.typed_plan()
    bound_args = {'field_bind':state['field_bind_output'], 'field_strategy':state['field_strategy_output']}
    with oracle.patched_services():
        with pytest.raises(AnalyticalPlanCompileError, match='request_incomplete:http_request_unconsumed'):
            compile_bound_analytical_plan(parsed['effective_question'], raw_plan, **bound_args)
        bound = bind_analytical_plan(parsed['effective_question'], raw_plan,
            requirement_contract=state['analyst_requirement_contract'], **bound_args)
        compiled = compile_bound_analytical_plan(parsed['effective_question'], raw_plan,
            requirement_contract=state['analyst_requirement_contract'], **bound_args)
    assert bound.measures == [{'function':'count','name':'events'}]
    assert compiled['tool_args']['earliest_time'] == oracle.bounds['earliest_time']
    assert compiled['tool_args']['latest_time'] == oracle.bounds['latest_time']
    assert 'status>=500' in compiled['tool_args']['query'] and 'status<600' in compiled['tool_args']['query']


@pytest.mark.parametrize('supplied', [{}, {'version':'malformed'}, 'invalid', []])
def test_supplied_malformed_contract_never_silently_reparses(supplied):
    oracle = TypedHttpCountOracle(distractors=0)
    with pytest.raises(AnalyticalPlanCompileError, match='requirement_contract_question_mismatch'):
        compile_bound_analytical_plan(question(oracle), oracle.typed_plan(), requirement_contract=supplied)


def test_other_questions_contract_cannot_bind_a_valid_typed_plan():
    oracle = TypedHttpCountOracle(distractors=0)
    supplied = build_analyst_requirement_contract(question(oracle) + ' excluding service accounts')
    with pytest.raises(AnalyticalPlanCompileError, match='requirement_contract_question_mismatch'):
        bind_analytical_plan(question(oracle), oracle.typed_plan(), requirement_contract=supplied)


@pytest.mark.parametrize('modifier', [' excluding service accounts', ' for tenant alpha', ' with blocked operations'])
def test_unknown_count_population_is_not_consumed_by_deterministic_compilation(modifier):
    oracle = TypedHttpCountOracle(distractors=0, planner='omitted_predicates')
    state = oracle.run(question(oracle).rstrip('.') + modifier)
    assert not oracle.calls and not oracle.probes and not oracle.searches
    assert state['output']['execution_status'] != 'complete'


def test_missing_source_authority_cannot_create_a_count_plan():
    oracle = TypedHttpCountOracle(distractors=0, documented=False)
    for row in oracle.records:
        row['_raw'] = json.dumps({'temperature': row[oracle.status_field], 'message': 'Unrelated measurement'})
    state = oracle.run(question(oracle))
    assert not oracle.searches and state['output']['execution_status'] != 'complete'
    with oracle.patched_services():
        assert authoritative_scalar_plan(state['analyst_requirement_contract'],
                                        field_strategy=state['field_strategy_output']) is None


@pytest.fixture(scope='module')
def verified_count_state():
    oracle = TypedHttpCountOracle(distractors=0)
    state = oracle.run(question(oracle))
    assert state['output']['execution_status'] == 'complete'
    return oracle, state


@pytest.mark.parametrize('mutation', ['source', 'index', 'time', 'field', 'shadow', 'broader_400'])
def test_native_http_witness_does_not_transfer_to_a_changed_plan(verified_count_state, mutation):
    oracle, state = verified_count_state
    plan = deepcopy(state['writer_output']['analytical_plan'])
    if mutation == 'source':plan['datasets'][0]['sourcetype'] = 'other_source'
    elif mutation == 'index':plan['datasets'][0]['index'] = 'other_index'
    elif mutation == 'time':plan['execution']['earliest'] = '2026-10-23T11:00:00Z'
    elif mutation == 'field':
        for predicate in plan['datasets'][0]['filters']:predicate['field'] = 'other_code'
    elif mutation == 'shadow':
        plan['normalizations'] = [{'output':'status', 'kind':'coalesce', 'fields':['other_code','status']}]
    else:plan['datasets'][0]['filters'][0]['value'] = 400
    with oracle.patched_services():
        parsed = parse_analytical_plan(plan)
        assert parsed is not None
        if mutation in {'source','index','time','shadow'}:
            assert verified_native_http_plan_fields(parsed, state['field_strategy_output']) == set()
        checked = validate_plan_requirements(state['analyst_requirement_contract'], parsed,
            field_strategy=state['field_strategy_output'])
        assert checked['passed'] is False, checked


@pytest.mark.parametrize('replacement', ['status>=400', 'other_code>=500', 'status>=501'])
def test_native_role_alias_never_approves_a_different_executed_predicate(verified_count_state, replacement):
    oracle, state = verified_count_state
    args = deepcopy(state['writer_output']['tool_args'])
    args['query'] = args['query'].replace('status>=500', replacement)
    with oracle.patched_services():
        report = evaluate_semantic_coverage(question=question(oracle),
            analytical_plan=state['writer_output']['analytical_plan'], query_args=args,
            requirement_contract=state['analyst_requirement_contract'],
            field_strategy=state['field_strategy_output'], enforce_intent_scope=True)
    assert report['passed'] is False, report


@pytest.mark.parametrize('failure', ['null', 'missing_column', 'missing_row', 'multiple_rows', 'truncated', 'partial', 'malformed', 'ERROR', 'FATAL'])
def test_proven_population_never_upgrades_invalid_scalar_evidence_to_zero(failure):
    class BrokenResultOracle(TypedHttpCountOracle):
        def evaluate(self, args):
            data = super().evaluate(args)
            if failure == 'null':data['structured']['results'] = [{'events': None}]
            elif failure == 'missing_column':data['structured']['results'] = [{'other': 0}]
            elif failure == 'missing_row':data['structured'].update(results=[], total_rows=0)
            elif failure == 'multiple_rows':data['structured'].update(results=[{'events':2},{'events':999}], total_rows=2)
            elif failure == 'truncated':data['structured']['truncated'] = True
            elif failure == 'partial':data['structured']['is_partial'] = True
            elif failure in {'ERROR','FATAL'}:
                data['structured']['messages'] = [{'type':failure, 'text':'Synthetic backend failure'}]
            else:data = {'structured': {'results': 'unavailable'}}
            return data
    oracle = BrokenResultOracle(zero=True, distractors=0)
    state = oracle.run(question(oracle))
    assert oracle.final_dispatches
    assert state['output']['execution_status'] != 'complete'
    assert all(event['purpose'] != 'candidate_zero_baseline' for event in state['query_budget_output']['events'])
    assert not state.get('semantic_candidate_output', {}).get('reusable_execution')


def test_diagnostic_info_and_untrusted_row_error_text_do_not_invalidate_scalar_zero():
    class DiagnosticOracle(TypedHttpCountOracle):
        def evaluate(self, args):
            data = super().evaluate(args)
            data['structured']['messages'] = [{'type':'INFO','text':'ERROR text can occur in logs'}]
            data['structured']['results'][0]['messages'] = [{'type':'FATAL','text':'event data'}]
            return data
    oracle = DiagnosticOracle(zero=True, distractors=0)
    state = oracle.run(question(oracle))
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['spl_results_preview'] == [
        {'events':0, 'messages':[{'type':'FATAL','text':'event data'}]}]
    assert len(oracle.final_dispatches) == 1
