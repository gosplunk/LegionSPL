"""Quoted event-search literals and first-record bounds are ingest-owned."""
from copy import deepcopy

import pytest

from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from request_time_contract import request_time_bounds
from selection_ast import parse_selection, SelectionSyntaxError
from semantic_disposition import classify_semantic_disposition

BOUNDS = {'earliest_time': '1534755878', 'latest_time': '1534778280'}
QUESTION = ('Show first 20 records containing "needle.exe" in index="fixture" '
            'sourcetype="native" and explain their security significance.')
QUERY = 'search index="fixture" sourcetype="native" "needle.exe" | head 20'


def report(query=QUERY, question=QUESTION, **updates):
    with request_time_bounds(BOUNDS):
        contract = build_analyst_requirement_contract(question)
    args = {'query': query, **BOUNDS, 'row_limit': 20, **updates}
    return contract, evaluate_candidate_intent(contract.to_dict(), args)


def test_independently_defined_literal_source_time_and_record_limit_are_proved():
    contract, result = report()
    assert result['passed'], result['failures']
    assert {item.kind: item.value for item in contract.required_literals} == {
        'raw_search_term': 'needle.exe', 'record_limit': '20'}
    assert any(p.field == '_raw' and p.operator == 'search_term' and p.value == 'needle.exe'
               for p in contract.population_authority.predicates)
    assert contract.time.earliest == BOUNDS['earliest_time']
    assert not contract.predicates  # No guessed Image/CommandLine field binding.
    assert report(QUERY.replace('head 20', 'head limit=20'))[1]['passed']


@pytest.mark.parametrize('query', [
    'search index="fixture" sourcetype="native" | head 20',
    'search index="fixture" sourcetype="native" | stats count',
    'search index="fixture" sourcetype="native" "needle.exe" | stats count',
    'search index="other" sourcetype="native" "needle.exe" | head 20',
    'search index="fixture" sourcetype="other" "needle.exe" | head 20',
    'search index="fixture" sourcetype="native" "different.exe" | head 20',
    'search index="fixture" sourcetype="native" Image="needle.exe" | head 20',
    'search (index="fixture" sourcetype="native" "needle.exe") OR (index="fixture" sourcetype="native") | head 20',
    'search index="fixture" sourcetype="native" "needle.exe" | head 10',
    'search index="fixture" sourcetype="native" "needle.exe" | head 10 | head 20',
    'search index="fixture" sourcetype="native" "needle.exe" | head 20 | search host=other',
    'search index="fixture" sourcetype="native" "needle.exe" | head limit=20 earliest=1534755878 latest=1534778280',
])
def test_changed_population_measure_or_malformed_head_cannot_execute(query):
    contract, result = report(query)
    assert not result['passed']
    assert not result['semantic_disposition']['candidate_execution_allowed']


def test_epoch_time_change_and_too_small_transport_limit_are_rejected():
    assert not report(earliest_time='1534755000')[1]['passed']
    assert not report(row_limit=10)[1]['passed']


def test_malformed_head_after_bounded_repair_is_query_failure_not_field_clarification():
    query = QUERY.replace('head 20', 'head limit=20 earliest=1534755878 latest=1534778280')
    result = report(query)[1]
    assert 'INTENT_SCOPE_INVALID_COMMAND:head' in result['failures']
    disposition = classify_semantic_disposition(result['failures'], after_recovery=True)
    assert disposition['disposition'] == 'hard_block'
    assert not disposition['clarification_reasons']
    assert not disposition['can_probe']


@pytest.mark.parametrize('query', [QUERY.replace(' "needle.exe"', ''), QUERY.replace('head 20', 'head 10')])
def test_missing_explicit_record_contract_after_repair_does_not_ask_for_field_meaning(query):
    result = report(query)[1]
    disposition = classify_semantic_disposition(result['failures'], after_recovery=True)
    assert disposition['disposition'] == 'hard_block'
    assert not disposition['clarification_reasons']


def test_unknown_population_qualifier_is_not_dropped():
    question = QUESTION.replace(' and explain their security significance.', ' excluding administrators.')
    contract, result = report(question=question)
    assert contract.population_authority.unresolved_population_terms
    assert not result['passed']


@pytest.mark.parametrize('limit', ['0', '-1', '201', '9' * 5000])
def test_invalid_or_unbounded_record_count_cannot_drop_the_literal_requirement(limit):
    contract, result = report(question=QUESTION.replace('first 20', 'first ' + limit))
    assert contract.population_authority.unresolved_population_terms
    assert not result['passed']


@pytest.mark.parametrize('literal', [r'alpha\" host=other \\ beta',
    r'alpha\" index=other \\ beta', 'failed authentication in the last 7 days'])
def test_quoted_escaped_text_is_data_not_an_extra_field_or_source(literal):
    question = QUESTION.replace('needle.exe', literal)
    query = QUERY.replace('needle.exe', literal)
    contract, result = report(query, question)
    assert result['passed'], result['failures']
    assert not any(p.field == 'host' for p in contract.population_authority.predicates)
    assert contract.dataset_locks.indexes == ('fixture',)
    assert not contract.predicates
    assert contract.time.earliest == BOUNDS['earliest_time']
    assert literal in parse_selection('index=fixture "' + literal + '"').spl()


def test_bare_unknown_text_where_strings_and_wildcards_do_not_gain_authority():
    for expression, where in [('index=fixture unquoted', False), ('"needle.exe"', True),
                              ('index=fixture "needle*"', False)]:
        with pytest.raises(SelectionSyntaxError):parse_selection(expression, where=where)


def test_raw_term_survives_ast_projections_and_changes_proof_identity():
    from selection_ast import project_scalar_negations
    from conditional_negation_proof import _selection_identity
    left = parse_selection('index=fixture "left phrase"')
    right = parse_selection('index=fixture "right phrase"')
    assert _selection_identity(left) != _selection_identity(right)
    projected, population, fields = project_scalar_negations(left)
    assert 'left phrase' in projected.spl() and 'left phrase' in population.spl()


def test_leading_whitespace_does_not_move_literal_data_into_source_authority():
    literal = r'alpha\" index=other \\ beta'
    question = '  ' + QUESTION.replace('needle.exe', literal)
    contract, result = report(QUERY.replace('needle.exe', literal), question)
    assert result['passed'], result['failures']
    assert contract.dataset_locks.indexes == ('fixture',)


def test_explicit_first_records_are_event_evidence_not_index_inventory():
    from investigation_progress import classify_review_profile, is_inventory_question
    assert not is_inventory_question(QUESTION)
    assert classify_review_profile(QUESTION, template_intent='top_indexes') == 'security'
    ordinary = QUESTION.replace(' and explain their security significance.', '.')
    assert classify_review_profile(ordinary, template_intent='top_indexes') == 'operational'


def _literal_corpus(query=QUERY):
    from dataclasses import replace
    from scripts.tests.test_investigation_system_graph_integration import CorpusGraph
    class LiteralCorpus(CorpusGraph):
        def __init__(self):
            super().__init__(operational=True)
            self.index, self.sources = 'fixture', ['native']
            self.records = [{'record_id': f'match-{i}', 'index': 'fixture', 'sourcetype': 'native',
                             '_time': str(1534756000 + i), '_raw': 'A needle.exe observed record.', 'host': 'fixture-host'}
                            for i in range(25)] + [
                {'record_id': 'different-content', 'index': 'fixture', 'sourcetype': 'native',
                 '_time': '1534757000', '_raw': 'An unrelated record.'}]
            profile = deepcopy(self.inputs.profile)
            profile.update(indexes=[{'index': 'fixture', 'sourcetypes': ['native']}],
                sourcetype_to_indexes={'native': ['fixture']}, sourcetype_semantics={},
                sourcetype_field_inventory={'native': {'fields': ['_raw', '_time', 'record_id', 'host']}},
                index_sourcetype_field_inventory={'fixture': {'native': {'fields': ['_raw', '_time', 'record_id', 'host']}}})
            self.inputs = replace(self.inputs, profile=profile)
            self.args = {'query': query, **BOUNDS, 'row_limit': 20}

        def sample_for(self, source):
            return deepcopy(getattr(self, 'records', []))

        def discovery(self, args, **kwargs):
            self.probes.append(deepcopy(args))
            fields = [{'field': field, 'count': 26} for field in ('_raw', '_time', 'record_id', 'host')]
            rows = fields if 'fieldsummary' in args['query'] else self.records[:50]
            return {'structured': {'results': deepcopy(rows), 'total_rows': len(rows), 'truncated': False}}

        def evaluate(self, args):
            # Independent finite-corpus transport: do not use Legion's AST or
            # acceptance flags to compute expected matches/record population.
            assert args['query'] in {QUERY, QUERY.replace(' | head', ' host="fixture-host" | head')}
            assert {key: args[key] for key in BOUNDS} == BOUNDS
            self.searches.append(deepcopy(args))
            matches = [row for row in self.records if row['index'] == 'fixture'
                       and row['sourcetype'] == 'native' and 'needle.exe' in row['_raw']
                       and (' host="fixture-host" ' not in args['query'] or row.get('host') == 'fixture-host')
                       and 1534755878 <= int(row['_time']) < 1534778280][:20]
            self.returned_ids = [row['record_id'] for row in matches]
            return {'structured': {'results': deepcopy(matches), 'total_rows': len(matches), 'truncated': False}}
    return LiteralCorpus()


@pytest.mark.parametrize('invalid_head', [False, True])
def test_literal_record_question_runs_real_graph_or_rejects_malformed_query(invalid_head):
    query = QUERY.replace('head 20', 'head limit=20 earliest=1534755878 latest=1534778280') if invalid_head else QUERY
    scenario = _literal_corpus(query)
    state = scenario.run(QUESTION, time_bounds=BOUNDS)
    if invalid_head:
        assert not scenario.searches
        assert state['output']['execution_status'] == 'not_executed'
        assert not (state['output'].get('semantic_clarification') or {}).get('required')
        return
    assert scenario.searches, state.get('validation_reason')
    assert scenario.returned_ids == [f'match-{i}' for i in range(20)]
    assert state['output']['execution_status'] == 'complete'
    assert state['output']['review_profile'] == 'security'
    assert state['output']['investigation']['analysis']['status'] == 'complete'
    assert state['output']['investigation']['analysis']['role'] == 'security_reviewer'
    assert any(call['call_role'] == 'security_reviewer' for call in scenario.calls)


def test_actual_literal_parent_selected_entity_runs_a_fresh_validated_child_graph():
    from investigation_pivots import resolve_investigation_pivot
    parent_scenario = _literal_corpus()
    parent = parent_scenario.run(QUESTION, time_bounds=BOUNDS)
    chosen = next(row for row in parent['output']['investigation']['pivots']
                  if row['pivot_kind'] == 'inspect_entity' and row.get('target_field') == 'host')
    before = deepcopy(parent['output'])
    with parent_scenario.patched_services():
        child_request = resolve_investigation_pivot(parent['output'], chosen['signature'])
    assert 'and explain their security significance where host=' in child_request['question']
    child_scenario = _literal_corpus(QUERY.replace(' | head', ' host="fixture-host" | head'))
    child = child_scenario.run(child_request['question'], parent=child_request['parent_investigation'],
                               time_bounds=child_request['request_time_bounds'])
    assert child_scenario.searches, child.get('validation_reason')
    assert child_scenario.returned_ids == [f'match-{i}' for i in range(20)]
    packet = child['output']['investigation']['evidence']
    assert packet['parent_packet_id'] == parent['output']['investigation']['evidence']['packet_id']
    assert child['output']['execution_status'] == 'complete'
    assert parent['output'] == before


@pytest.mark.parametrize('phrase',['Show up to 100 records','List first 100 records','Return up to 100 event records'])
def test_generic_record_preview_limit_is_ingest_owned(phrase):
    question=phrase+' where host="alpha" in index="fixture" sourcetype="native"'
    query='search index="fixture" sourcetype="native" host="alpha" | head 100'
    with request_time_bounds(BOUNDS):contract=build_analyst_requirement_contract(question)
    assert any(l.kind=='record_limit' and l.value=='100' for l in contract.required_literals)
    from spl_writer_prompt import build_writer_user_payload, build_writer_system_prompt
    payload=build_writer_user_payload(question=question,planner_output={},analyst_requirement_contract=contract.to_dict(),compact=True)
    assert any(l['kind']=='record_limit' and l['value']=='100' for l in payload['authoritative_requirements']['required_literals'])
    assert 'terminal | head N' in build_writer_system_prompt(question=question,analyst_requirement_contract=contract.to_dict(),compact=True)
    args={'query':query,**BOUNDS,'row_limit':100}
    assert evaluate_candidate_intent(contract.to_dict(),args)['passed']
    for changed in [query.replace('head 100','head 10'),query.replace('host="alpha"','host="beta"'),query+' | search user="other"']:
        assert not evaluate_candidate_intent(contract.to_dict(),{**args,'query':changed})['passed']


@pytest.mark.parametrize('limit',['0','-1','201','9'*100])
def test_invalid_generic_record_preview_limit_does_not_become_unbounded(limit):
    question=f'Show up to {limit} records in index="fixture" sourcetype="native"'
    with request_time_bounds(BOUNDS):contract=build_analyst_requirement_contract(question)
    assert any(l.value=='record_preview_limit_out_of_bounds' for l in contract.required_literals)
    assert not evaluate_candidate_intent(contract.to_dict(),{'query':'search index="fixture" sourcetype="native"',**BOUNDS,'row_limit':100})['passed']
