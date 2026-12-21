"""An untrusted proposal may only rank exactly the analyst's grouped event count."""
import pytest
from analyst_requirements import build_analyst_requirement_contract
import environment_rank_sources as ranks


def state(question):
    return {'question': question, 'analyst_requirement_contract': build_analyst_requirement_contract(question).to_dict()}


def test_measure_reuses_threshold_and_event_class_from_request():
    raw = state('Show me the highest-risk accounts in the last hour. Risk means at least three failed logins.')
    assert ranks.measure(raw)['minimum'] == 3


@pytest.mark.parametrize('question', [
    'Which accounts have a stored risk score of at least three in the last hour?',
    'Which accounts had an average voltage of at least three in the last hour?',
    'Count failed logins by account in the last hour.',
    'Show accounts with at least three failed logins excluding Bob in the last hour.',
])
def test_other_measures_and_predicates_are_not_lowered_to_event_count(question):
    assert ranks.measure(state(question)) is None


def test_minimal_non_authentication_mapping_uses_its_entity_and_only_configured_outcome(tmp_path, monkeypatch):
    import domain_investigation as domains
    import json
    monkeypatch.setattr(domains, 'SETTINGS_PATH', tmp_path / 'domain_settings.json')
    source = {'index': 'quay', 'sourcetype': 'x:71', 'enabled': True, 'capability': 'application',
              'source_aliases': ['Parcel readers'], 'bindings': {'destination': 'bay_x91', 'outcome': 'flag_z'},
              'outcomes': {'failure': 'Q'}, 'context': [{'field': 'type_b', 'value': 'scan'}]}
    profile = {'indexes': [{'index': 'quay', 'sourcetypes': ['x:71']}],
               'inventory_receipt': {'status': 'observed', 'authorization_refreshed': True, 'identity': 'test'}}
    domains.save_domain_setting(source, profile)
    question = 'Which destinations had at least three rejected scans in the last hour?'
    request = state(question)
    request['source_environment'] = profile
    earliest, latest = '1796074762', '1796078362'
    request['analyst_requirement_contract']['time'].update(earliest=earliest, latest=latest)
    card, = ranks.catalog(request)
    decision = {'measure': ranks.measure(request), 'source_ids': [card['id']], 'group_role': 'destination',
                'outcome': 'failure', 'action': 'verify', 'time_bounds': {'earliest_time': earliest, 'latest_time': latest}}
    calls = []

    def dispatch(args, *, intent, max_attempts):
        calls.append(intent)
        assert args['earliest_time'] == earliest and args['latest_time'] == latest
        if intent == 'domain_mapping_verification':
            assert "'flag_z'=\"Q\"" in args['query'] and "'type_b'=\"scan\"" in args['query']
            assert "'bay_x91'" in args['query']
            rows = [{'index': 'quay', 'sourcetype': 'x:71', 'records': '7', 'bound_count': '6',
                     'success_count': '0', 'failure_count': '6',
                     'witness': json.dumps({'destination': 'pier-A', 'outcome': 'Q', 'raw': 'parcel scanner event'})}]
        else:
            assert 'stats count AS event_count BY index sourcetype realm destination' in args['query']
            assert 'where event_count>=3' in args['query']
            rows = [{'index': 'quay', 'sourcetype': 'x:71', 'realm': '(source-local)', 'destination': 'pier-A', 'event_count': '6'}]
        return {'structured': {'results': rows, 'truncated': False}}

    result = ranks.execute(request, decision, dispatch)
    assert calls == ['domain_mapping_verification', 'environment_grouped_event_count']
    assert result['status'] == 'verified' and result['rows'][0]['destination'] == 'pier-A'
    assert result['coverage']['verified_sources'][0]['outcome_field'] == 'flag_z'
    assert not result['coverage']['unverified_sources']

    from copy import deepcopy
    from scripts import mcp_dispatch_ledger as ledger
    monkeypatch.setattr('playbook_observation.current_graph_node', lambda: 'environment_grouped_count')
    def tracked(args, *, intent, max_attempts):
        handle = ledger.begin_dispatch('splunk_run_query', args, intent)
        response = dispatch(args, intent=intent, max_attempts=max_attempts)
        ledger.received_dispatch(handle, 200)
        ledger.finish_dispatch(handle, 'completed')
        return response

    with ledger.tracked_mcp_dispatches():
        result = ranks.execute(request, decision, tracked)
        plan = {**request, 'environment_interpretation': decision,
                'environment_source_proofs': result['source_proofs'], 'environment_verification':
                {k: v for k, v in result.items() if k not in ('rows','tool_result','source_proofs')},
                'splunk_data': result['tool_result']}
        args = result['query_args']
        assert ranks.completion(plan, args)['passed']
        for key, replacement in [('measure', {'minimum': 1}), ('outcome', 'success')]:
            changed = {**plan, 'environment_interpretation': {**decision, key: replacement}}
            assert not ranks.completion(changed, args)['passed']
        changed = deepcopy(plan)
        changed['splunk_data']['structured']['results'][0]['event_count'] = 90
        assert not ranks.completion(changed, args)['passed']
        changed = deepcopy(plan)
        changed['environment_verification']['answer_receipt']['operation_id'] = 'wrong'
        assert not ranks.completion(changed, args)['passed']
        assert not ranks.completion(plan, {**args, 'earliest_time': '5'})['passed']
    # The identical strings without the transport's actual receipts cannot
    # certify a search in another run.
    assert not ranks.completion(plan, args)['passed']

    calls.clear()
    request['query_budget_output'] = {'limit': 5, 'used': 4, 'remaining': 1}
    denied = ranks.execute(request, decision, dispatch)
    assert denied['reason_code'] == 'search_budget_insufficient' and not calls
    del request['query_budget_output']

    def unauthorized(*args, **kwargs):
        return {'structured': {'status_code': 403}}
    denied = ranks.execute(request, decision, unauthorized)
    assert denied['reason_code'] == 'source_access_denied' and not denied['answer_receipt']

    def no_records(*args, **kwargs):
        return {'structured': {'results': [], 'truncated': False}}
    unavailable = ranks.execute(request, decision, no_records)
    assert unavailable['reason_code'] == 'source_binding_unverified' and not unavailable['answer_receipt']


@pytest.mark.parametrize('phrase', ['excluding service accounts', 'only for host=abc', 'not from a jump host',
                                    'ordered by account', 'whose realm is HQ'])
def test_count_refuses_unsupported_extra_constraint(phrase):
    request = state(f'Show accounts with at least three failed logins {phrase} in the last hour.')
    assert ranks.measure(request) is None


def test_explicit_top_n_is_not_dropped():
    request = state('Show the top three accounts with at least four failed logins in the last hour.')
    assert ranks.measure(request)['minimum'] == 4 and ranks.measure(request)['limit'] == 3


@pytest.mark.parametrize('modifier,phrase', [
    (' from the same address', ''),
    (' from the same address', 'from the same address'),
    (' for privileged accounts only', ''),
    (' and at least ten successful logins', ''),
    (' and two failed scans', ''),
])
def test_extra_material_constraints_never_dispatch_a_broader_count(monkeypatch, modifier, phrase):
    import domain_investigation as domains
    row = {'index': 'quay', 'sourcetype': 'reader', 'enabled': True, 'capability': 'application',
           'bindings': {'account': 'badge', 'outcome': 'flag', 'destination': 'door'},
           'outcomes': {'failure': 'denied'}, 'context': []}
    monkeypatch.setattr(domains, 'load_domain_settings', lambda: [row])
    question = f'Show accounts with at least three failed logins{modifier} in the last hour.'
    request = state(question)
    request['source_environment'] = {'indexes': [{'index': 'quay', 'sourcetypes': ['reader']}],
                                     'inventory_receipt': {'status':'observed','authorization_refreshed':True,'identity':'x'}}
    request['analyst_requirement_contract']['time'].update(earliest='10000', latest='13600')
    decision = {'action':'verify', 'measure':ranks.measure(request), 'group_role':'account', 'outcome':'failure',
                'source_ids':[ranks.catalog(request)[0]['id']], 'source_phrase':phrase,
                'time_bounds':{'earliest_time':'10000','latest_time':'13600'}}
    calls = []
    def dispatch(*args, **kwargs):
        calls.append(args)
        return {'structured': {'results':[], 'truncated':False}}
    result = ranks.execute(request, decision, dispatch)
    assert not calls and result['status'] == 'blocked'
