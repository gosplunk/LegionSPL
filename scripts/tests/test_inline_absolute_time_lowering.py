"""Recorded writer syntax through real decisions and an independent time oracle."""
from copy import deepcopy
from datetime import datetime
from decimal import Decimal
import re

import pytest

from request_time_contract import lower_equivalent_inline_absolute_times
from semantic_disposition import classify_semantic_disposition
from scripts.tests.test_http_discovery_lifecycle import HttpRecordOracle


START, END = '2018-08-20T09:04:38Z', '2018-08-20T15:18:00Z'
BOUNDS = {'earliest_time': START, 'latest_time': END}
QUESTION = ('In the historical BOTSv3 dataset, show up to 20 HTTP server error records '
            f'from {START} inclusive to {END} exclusive.')


@pytest.mark.parametrize('value', [START, '"'+START+'"', "'"+START+"'", '2018-08-20T05:04:38-04:00'])
def test_equivalent_inline_instants_are_lowered_without_changing_request_or_input(value):
    original = {'query': f'search index=fixture earliest={value} latest={END} | head 20', **BOUNDS}
    snapshot = deepcopy(original)
    lowered, receipts = lower_equivalent_inline_absolute_times(original)
    assert lowered['query'] == 'search index=fixture earliest=1534755878 latest=1534778280 | head 20'
    assert {key: lowered[key] for key in BOUNDS} == BOUNDS
    assert original == snapshot and len(receipts) == 2


def test_fractional_offsets_are_exact_and_never_rounded_to_a_different_interval():
    args = {'query': 'search index=fixture earliest="2018-08-20T05:04:38.123456-04:00"',
            'earliest_time': '1534755878.123456', 'latest_time': END}
    lowered, receipts = lower_equivalent_inline_absolute_times(args)
    assert lowered['query'].endswith('earliest=1534755878.123456') and receipts
    args['earliest_time'] = '1534755878.123455'
    assert lower_equivalent_inline_absolute_times(args) == (args, [])


@pytest.mark.parametrize('value', ['2018-08-20', '2018-02-30T09:04:38Z', '2018-08-20T09:04:38',
    '2018-08-20T09:04:38Zjunk', '2018-08-20T09:04:37Z', '2018-08-20T09:04:38+24:00',
    '2018-08-20T09:04:38+00:60'])
def test_unknown_or_mismatched_inline_values_remain_visible_to_validation(value):
    args = {'query': f'search index=fixture earliest={value}', **BOUNDS}
    assert lower_equivalent_inline_absolute_times(args) == (args, [])


@pytest.mark.parametrize('query', [
    f'search index=fixture "earliest={START}" message="latest={END}" | head 20',
    f'search index=fixture | eval earliest="{START}" | where latest="{END}"',
    f'search index=fixture [search index=other earliest={START}] latest={END}',
    f'| tstats count where index=fixture earliest={START}',
])
def test_log_literals_subsearches_and_other_stages_are_not_reinterpreted(query):
    args = {'query': query, **BOUNDS}
    assert lower_equivalent_inline_absolute_times(args) == (args, [])


def test_generated_time_defect_is_bounded_query_repair_then_failure_not_field_clarification():
    reason = 'INTENT_SCOPE_INVALID_TIME_SELECTOR:earliest'
    initial = classify_semantic_disposition([reason])
    assert initial['disposition'] == 'bounded_recovery'
    final = classify_semantic_disposition([reason], after_recovery=True)
    assert final['disposition'] == 'hard_block'
    assert final['clarification_reasons'] == [] and not final['final_query_allowed']


class RecordedHttpTimeOracle(HttpRecordOracle):
    """Real source discovery/validation; finite transport evaluates selectors."""
    def __init__(self, *, zero=False, omit_source=False, inline_start=START):
        super().__init__(index='botsv3', source='access_combined', zero=zero, distractors=0)
        self.bounds = dict(BOUNDS)
        self.inline_start, self.omit_source = inline_start, omit_source
        for row in self.records:
            row['_time'] = (START if row['record_id'].endswith('earliest') else END
                            if row['record_id'].endswith('excluded-latest') else '2018-08-20T10:00:00Z')
        self.args = {'query': self.recorded_query(include_source=True), **BOUNDS, 'row_limit': 100}

    def run(self, question):
        # This suite targets retained model-writer/repair time lowering. Native
        # record compilation is qualified separately and bypasses those calls.
        from unittest.mock import patch
        with patch('source_selection.compile_verified_record_plan', return_value=None):
            return super().run(question)

    def recorded_query(self, *, include_source):
        scope = ' sourcetype="access_combined"' if include_source else ''
        return (f'search index="botsv3"{scope} status>=500 status<600 '
                f'earliest={self.inline_start} latest={END} | head 20')

    def model(self, **kwargs):
        role = kwargs['call_role']
        if role in {'writer', 'repair', 'query_repair'}:
            self.calls.append(deepcopy(kwargs))
            args = {**self.args, 'query': self.recorded_query(include_source=role != 'writer' or not self.omit_source)}
            return ({**args, 'repair_reason': 'Preserve original source/time and HTTP status population.'}
                    if role == 'repair' else {'selected_tool': 'splunk_run_query', 'tool_args': args})
        if role == 'security_reviewer' and (kwargs.get('context_manifest') or {}).get('purpose') != 'security_evidence_analysis':
            self.calls.append(deepcopy(kwargs))
            return {'approved': True, 'confidence': 0.8, 'issues': []}
        return super().model(**kwargs)

    @staticmethod
    def selected(row, selection):
        selectors = list(re.finditer(r'\b(earliest|latest)=([^\s]+)', selection))
        instant = Decimal(str(datetime.fromisoformat(row['_time'].replace('Z', '+00:00')).timestamp()))
        for match in selectors:
            assert re.fullmatch(r'\d+(?:\.\d+)?', match[2]), 'Transport received unsupported inline date syntax'
            bound = Decimal(match[2])
            assert bound == (Decimal(1534755878) if match[1] == 'earliest' else Decimal(1534778280))
            if match[1] == 'earliest' and instant < bound or match[1] == 'latest' and instant >= bound:
                return False
        selection = re.sub(r'\b(?:earliest|latest)=[^\s]+', '', selection)
        return HttpRecordOracle.selected(row, selection)


@pytest.mark.parametrize('omit_source', [False, True])
@pytest.mark.parametrize('zero', [False, True])
def test_recorded_writer_and_repair_forms_execute_exact_window_through_real_graph(zero, omit_source):
    scenario = RecordedHttpTimeOracle(zero=zero, omit_source=omit_source)
    state = scenario.run(QUESTION)
    assert scenario.searches, state.get('validation_reason')
    assert scenario.returned_ids == ([] if zero else ['server-error-earliest', 'server-error-middle'])
    result = state['output']
    assert result['execution_status'] == 'complete' and result['requested_answer_complete']
    assert result.get('semantic_clarification', {}).get('required') is not True
    assert 'earliest=1534755878 latest=1534778280' in scenario.searches[-1]['query']
    assert {key: scenario.searches[-1][key] for key in BOUNDS} == BOUNDS
    assert len(scenario.probes) + len(scenario.searches) <= 5
    if omit_source:
        assert any(call['call_role'] == 'repair' for call in scenario.calls)


@pytest.mark.parametrize('bad_time', ['2018-08-20', '2018-08-20T09:04:37Z', '2018-08-20T09:04:38'])
def test_malformed_or_changed_writer_and_repair_times_never_execute_or_request_field_meaning(bad_time):
    scenario = RecordedHttpTimeOracle(inline_start=bad_time)
    state = scenario.run(QUESTION)
    assert not scenario.searches
    assert state['output']['requested_answer_complete'] is not True
    assert state.get('semantic_clarification', {}).get('required') is not True


def test_model_agreement_between_inline_and_api_bounds_cannot_override_original_request():
    scenario = RecordedHttpTimeOracle(inline_start='2018-08-20T09:04:37Z')
    scenario.args['earliest_time'] = '2018-08-20T09:04:37Z'
    state = scenario.run(QUESTION)
    assert not scenario.searches
    assert state['output']['requested_answer_complete'] is not True
    assert state.get('semantic_clarification', {}).get('required') is not True
