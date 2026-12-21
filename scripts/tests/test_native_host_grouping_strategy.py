"""Native host grouping must not acquire unproved alias-normalization advice."""
import pytest

from analyst_execution_gate import require_analyst_query_authorized
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from spl_field_strategy import clear_field_verification_cache, resolve_field_strategy, strategy_prompt_payload


QUESTION = ('Count records in index=linux sourcetype=linux_audit where type=USER_AUTH and res=failed '
            'in the last 24 hours, broken down by host.')
NATIVE_QUERY = 'search index=linux sourcetype=linux_audit type=USER_AUTH res=failed | stats count as events by host'
DOMAIN = {'index': 'linux', 'sourcetype': 'linux_audit'}


@pytest.fixture(autouse=True)
def isolated_field_probe_cache():
    clear_field_verification_cache()
    yield
    clear_field_verification_cache()


def strategy(fields, *, domains=None, intent='event_search', profile=None, contract=None):
    domains = domains or [DOMAIN]
    def verify(index, sourcetype, earliest, latest):
        assert earliest == '-24h' and latest == 'now'
        result = fields[(index, sourcetype)] if isinstance(fields, dict) else fields
        if isinstance(result, BaseException):
            raise result
        return result
    return resolve_field_strategy(QUESTION, {'intent': intent},
        field_bind_output={'intent': intent, 'indexes': list(dict.fromkeys(row['index'] for row in domains)),
                           'index_expr': 'index=linux', 'candidate_domains': domains,
                           'sourcetype': domains[0]['sourcetype']},
        profile=profile or {}, verifier=verify, cache_ttl_seconds=0,
        analyst_requirement_contract=contract or build_analyst_requirement_contract(QUESTION).to_dict())


def test_requested_native_host_wins_over_observed_alias_candidates():
    result = strategy({'host', 'hostname', 'dvc', 'type', 'res'})
    host = result['roles']['host']
    assert host['classification'] == 'native'
    assert host['trusted_fields'] == ['host']
    assert host['coalesce_expression'] == 'host'
    assert host.get('binding_status') != 'verified'  # no invented semantic alias proof
    assert result['trusted_role_mappings']['host'] == ['host']
    assert 'host' not in result['trusted_coalesce_hints']
    assert {'host', 'hostname', 'dvc'}.issubset(result['source_field_inventory']['observed_fields'])
    assert {'hostname', 'dvc'}.issubset({item['field'] for item in host['evidence']})
    payload = strategy_prompt_payload(result)
    assert payload['role_classifications']['host'] == 'native'
    assert payload['trusted_role_mappings']['host'] == ['host']
    assert 'host' not in payload['trusted_coalesce_hints']


def test_native_count_passes_full_gate_while_unproved_alias_eval_stays_blocked():
    result = strategy({'host', 'hostname', 'dvc', 'type', 'res'})
    args = {'query': NATIVE_QUERY, 'earliest_time': '-24h', 'latest_time': 'now', 'row_limit': 100}
    report = require_analyst_query_authorized(QUESTION, args, field_strategy=result)
    assert report['passed']
    changed = {**args, 'query': NATIVE_QUERY.replace('| stats', '| eval host=coalesce(host,hostname,dvc) | stats')}
    report = evaluate_candidate_intent(build_analyst_requirement_contract(QUESTION), changed, field_strategy=result)
    assert 'INTENT_SCOPE_UNPROVEN:pre_aggregation_eval' in report['failures']
    assert not report['semantic_disposition']['candidate_execution_allowed']
    with pytest.raises(PermissionError, match='analyst_execution_blocked'):
        require_analyst_query_authorized(QUESTION, changed, field_strategy=result)


def test_missing_native_host_does_not_become_verified_from_alias_names_or_profile():
    result = strategy({'hostname', 'dvc', 'type', 'res'}, profile={
        'sourcetype_field_inventory': {'linux_audit': {'fields': ['host', 'hostname', 'dvc']}}})
    assert 'host' not in result['roles']['host']['trusted_fields']
    assert result['roles']['host']['classification'] != 'native'
    assert result['roles']['host'].get('binding_status') != 'verified'


@pytest.mark.parametrize('second', [{'host', 'hostname', 'dvc'}, {'hostname', 'dvc'}, PermissionError('fixture access denied')])
def test_native_host_must_be_verified_across_every_selected_domain(second):
    other = {'index': 'other', 'sourcetype': 'other:auth'}
    result = strategy({('linux', 'linux_audit'): {'host', 'hostname', 'dvc'},
                       ('other', 'other:auth'): second}, domains=[DOMAIN, other])
    expected = not isinstance(second, BaseException) and 'host' in second
    assert (result['roles']['host']['classification'] == 'native') is expected
    if expected:
        assert result['roles']['host']['trusted_fields'] == ['host']
    else:
        assert 'host' not in result['roles']['host']['trusted_fields']


def test_failed_live_probe_cannot_promote_profile_host_to_native():
    result = strategy(PermissionError('fixture denied'))
    assert result['roles']['host']['classification'] == 'unresolved'
    assert not result['roles']['host']['trusted_fields']
    assert not result['trusted_coalesce_hints']


def test_other_role_resolution_is_unchanged_by_host_preference():
    result = strategy({'host', 'hostname', 'dvc', 'uri', 'uri_path'}, intent='apache_suspicious_activity')
    assert result['roles']['host']['trusted_fields'] == ['host']
    assert result['roles']['uri']['classification'] == 'alias_coalesce'
    assert result['roles']['uri']['trusted_fields'] == ['uri', 'uri_path']
    assert result['trusted_coalesce_hints']['uri'] == 'coalesce(uri,uri_path)'


def test_explicit_derived_host_output_is_not_replaced_by_native_preference():
    contract = build_analyst_requirement_contract(QUESTION).to_dict()
    contract['derivations'] = [{'output': 'host', 'kind': 'case', 'source': 'hostname'}]
    result = strategy({'host', 'hostname', 'dvc'}, contract=contract)
    assert result['roles']['host']['classification'] == 'alias_coalesce'
    assert result['roles']['host']['trusted_fields'] == ['host', 'hostname', 'dvc']
