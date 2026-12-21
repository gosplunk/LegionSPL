"""Absolute authentication language retains intent and its exact event window.

The graph oracle uses approved fictional records and a finite transport. Only
provider/profile/transport boundaries are replaced; no semantic decision,
candidate validator, final answer or graph stage is mocked.
"""
from copy import deepcopy
from datetime import datetime
import re

import pytest

from analyst_requirements import build_analyst_requirement_contract
import langgraph_multi_model_soc as graph
from request_time_contract import request_time_bounds
from semantic_coverage_concepts import requested_concept
from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle, assert_answer
from scripts.tests.test_investigation_system_graph_integration import CASES


START, END = '2026-10-22T20:00:00Z', '2026-10-22T21:00:00Z'
RANGE = f'from {START} to {END}'
QUESTION = 'Show failed authentication activity ' + RANGE


@pytest.mark.parametrize('population,operation,qualifier', [
    ('Show failed authentication activity', 'show', 'failed'),
    ('Show authentication failures', 'show', 'failed'),
    ('Find successful authentication events', 'find', 'successful'),
    ('Have there been any failed logons', 'find', 'failed'),
    ('Show failed logins on any of my systems', 'show', 'failed'),
    ('How many failed logins have I had', 'count', 'failed'),
    ('Count failed authentication events', 'count', 'failed'),
])
def test_absolute_time_changes_no_authentication_meaning(population, operation, qualifier):
    question = population + ' ' + RANGE
    concept = requested_concept(question)
    assert (concept.concept_id, concept.operation, concept.qualifier) == (
        'AUTHENTICATION_ACTIVITY', operation, qualifier)
    contract = build_analyst_requirement_contract(question)
    assert dict(contract.coverage_request) == concept.to_dict()
    assert (contract.time.earliest, contract.time.latest) == (START, END)
    assert contract.time.supported and contract.time.source == 'analyst_text'
    assert any(predicate.semantic_role == 'authentication_outcome'
               and predicate.value == ('failure' if qualifier == 'failed' else 'success')
               for predicate in contract.predicates)


@pytest.mark.parametrize('clause', [
    RANGE,
    f'from {START} inclusive to {END} exclusive',
    f'between {START} and {END}',
    'from 2026-10-22T16:00:00-04:00 to 2026-10-22T17:00:00-04:00',
    'from 2026-10-22 20:00:00 UTC to 2026-10-22 21:00:00 UTC',
])
def test_recognized_absolute_clause_keeps_original_literal_scope_and_time(clause):
    question = ('Show failed authentication activity ' + clause
                + ' where host="fixture-auth-host" and account="fixture-user"'
                  ' in index="identity" sourcetype="native_auth"')
    concept = requested_concept(question)
    assert concept and concept.qualifier == 'failed'
    contract = build_analyst_requirement_contract(question)
    assert (contract.time.earliest, contract.time.latest) == (START, END)
    assert {(p.field, p.operator, p.value) for p in contract.population_authority.predicates} == {
        ('host', '=', 'fixture-auth-host'), ('account', '=', 'fixture-user'),
        ('index', '=', 'identity'), ('sourcetype', '=', 'native_auth')}


@pytest.mark.parametrize('question', [
    QUESTION + ' excluding administrators',
    'Show failed authentication activity from tenant alpha ' + RANGE,
    QUESTION + ' and only from service accounts',
    QUESTION + ' and authentication successes',
    'Show failed authentication activity "' + RANGE + '"',
    QUESTION + ' from 2026-10-21T20:00:00Z to 2026-10-21T21:00:00Z',
    'Show failed authentication activity from 2026-13-22T20:00:00Z to ' + END,
    'Show failed authentication activity from 2026-10-22T20:00:00+25:00 to ' + END,
    f'Show failed authentication activity from {START} exclusive to {END}',
    f'Show failed authentication activity from {START} to {END} inclusive',
    'Show failed authentication activity from 2026-10-22T20:00:00.001Z to ' + END,
    f'Show failed authentication activity from {END} to {START}',
])
def test_absolute_clause_cannot_consume_unknown_constraints_or_invalid_time(question):
    assert requested_concept(question) is None


def _epoch(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


class NaturalAbsoluteAuthenticationOracle(AbsoluteOracle):
    def __init__(self, *, zero=False):
        super().__init__()
        self.bounds = {'earliest_time': START, 'latest_time': END}
        self.args.update(self.bounds)
        # Keep producer timestamps consistent with the independently chosen
        # fixed interval. No expected record identity is supplied to a model.
        def retime(row, instant):
            row['_time'] = instant
            row['_raw'] = re.sub(r'audit\(\d+(?:\.\d+)?:',
                'audit(' + str(int(_epoch(instant))) + '.000:', row['_raw'])
            return row
        self.sample = [retime(row, '2026-10-22T20:10:00Z') for row in self.sample]
        base = CASES['benign_single_auth_failure']['records'][0]
        self.records = []
        for label, instant in [('earliest-included', START),
                               ('inside-included', '2026-10-22T20:30:00Z'),
                               ('latest-excluded', END),
                               ('before-excluded', '2026-10-22T19:59:59Z')]:
            row = retime(deepcopy(base), instant)
            row.update(record_id=label, index=self.index, sourcetype=self.sources[0])
            if zero:
                row['res'] = 'success'
                row['_raw'] = row['_raw'].replace('res=failed', 'res=success')
            self.records.append(row)

    def in_window(self, row, args):
        return _epoch(args['earliest_time']) <= _epoch(row['_time']) < _epoch(args['latest_time'])

    @staticmethod
    def invoke(question):
        # Deliberately omit structured API bounds: the real ingest contract
        # must derive both endpoints from the original analyst sentence.
        with request_time_bounds(None):
            return graph.build_graph().invoke({'question': question}, {'recursion_limit': 75})


@pytest.fixture(autouse=True)
def private_semantic_cache(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH', str(tmp_path / 'observations.json'))


@pytest.mark.parametrize('zero', [False, True])
def test_natural_absolute_question_executes_correct_half_open_population(zero):
    oracle = NaturalAbsoluteAuthenticationOracle(zero=zero)
    with oracle.patched_services():
        state = oracle.invoke(QUESTION)
    public = assert_answer(oracle, state, [] if zero else ['earliest-included', 'inside-included'])
    assert state['question'] == QUESTION
    assert oracle.probes and all(row['res'] == 'success' for row in oracle.sample)
    assert len(oracle.searches) == 1
    assert public['investigation']['attack']['supported'] == []


@pytest.mark.parametrize('modifier', [
    ' excluding administrators',
    ' and only from service accounts',
    ' from tenant alpha',
])
def test_unknown_absolute_population_stops_with_same_verified_source_and_valid_candidate(modifier):
    oracle = NaturalAbsoluteAuthenticationOracle()
    scoped = QUESTION + ' in index="identity" sourcetype="native_auth"'
    with oracle.patched_services():
        # Establish that this exact source, native semantics and candidate
        # work before asking the graph to preserve an additional constraint.
        supported = oracle.invoke(scoped)
        assert_answer(oracle, supported, ['earliest-included', 'inside-included'])
        before = len(oracle.searches)
        unsupported = oracle.invoke(scoped + modifier)
    assert len(oracle.searches) == before
    assert unsupported['output'].get('execution_status') != 'complete'
    assert not unsupported['output'].get('executed_query')
    assert unsupported['question'] == scoped + modifier
