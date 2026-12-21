"""Offline source-format applicability; no model or local dataset assumptions."""
from copy import deepcopy
import pytest
from authentication_sample_evidence import interpret_authentication_sample


def audit_row(outcome='success', **overrides):
    row = {'type': 'USER_AUTH', 'res': outcome,
           '_raw': f'type=USER_AUTH msg=audit(1700000000.125:42): pid=123 uid=1000 auid=1000 ses=2 msg=\'op=PAM:authentication acct="fixture-user" exe="/usr/bin/login" hostname=? addr=? terminal=pts/1 res={outcome}\''}
    return {**row, **overrides}


def bind(rows, *, source='unfamiliar:renamed', index='alternate_records'):
    return interpret_authentication_sample({'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}},
        dataset={'index': index, 'sourcetype': source}, earliest='-1h', latest='now', required_outcome='failure')


def test_documented_format_support_does_not_require_failure_occurrence_or_familiar_name():
    source, reason = bind([audit_row()])
    assert not reason
    binding = source['binding']
    assert binding['predicate_projection']['failure'] == {'field': 'res', 'operator': 'eq', 'value': 'failed'}
    assert binding['semantic_support']['failure_predicate_supported'] is True
    assert binding['semantic_support']['positive_failure_example_required'] is False
    assert binding['occurrence_evidence']['failure_observed'] is False
    assert binding['observed_values'] == ['success']
    assert binding['evidence'][0]['provenance']
    assert source['context_predicates'] == [{'field': 'type', 'operator': 'eq', 'value': 'USER_AUTH'}]


def test_failure_observation_is_a_separate_fact_not_final_query_result():
    source, _ = bind([audit_row('failed')])
    assert source['binding']['occurrence_evidence']['failure_observed'] is True
    assert 'final_matching_records' not in source['binding']['occurrence_evidence']


def test_mixed_audit_types_cannot_expand_authentication_scope():
    unrelated = {'type': 'USER_ACCT', 'res': 'failed', '_raw': audit_row('failed')['_raw'].replace('USER_AUTH', 'USER_ACCT')}
    source, _ = bind([unrelated, audit_row()])
    assert source['binding']['occurrence_evidence']['applicable_records'] == 1
    assert source['binding']['occurrence_evidence']['failure_observed'] is False


@pytest.mark.parametrize('row', [
    audit_row(res='failed'),
    audit_row(type='USER_ACCT'),
    audit_row(_raw=audit_row()['_raw'].replace('USER_AUTH', 'USER_ACCT')),
    audit_row(_raw=audit_row()['_raw'].replace('res=success', 'res=success res=failed')),
    audit_row(_raw=audit_row()['_raw'].replace('pid=123 ', '')),
    audit_row(_raw=audit_row()['_raw'].replace('msg=audit(1700000000.125:42):', 'message="report audit"')),
    audit_row(_raw='message="type=USER_AUTH res=success"'),
])
def test_name_and_sample_labels_cannot_override_contradictory_or_unknown_format(row):
    source, reason = bind([row], source='linux_audit', index='linux')
    assert not source and reason


def test_optional_enrichment_is_not_an_outcome_override():
    row = audit_row();row['_raw'] += '\x1dRES="failed" UID="fixture"'
    source, reason = bind([row])
    assert not reason and not source['binding']['occurrence_evidence']['failure_observed']


def test_empty_window_does_not_identify_a_format_by_name():
    source, reason = bind([], source='linux_audit')
    assert not source and reason == 'authentication_sample_empty'
