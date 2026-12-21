"""Search-visible inventory contracts with independent metadata responses."""
from unittest.mock import patch

from source_inventory import discover_inventory

QUESTION = 'Show failed authentication activity in the last hour'


def response(rows):
    return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}}


def test_bounded_metadata_does_not_require_admin_api_and_keeps_late_sources():
    calls = []
    def runner(args, **kw):
        calls.append((args, kw))
        return response([{'index': 'opaque', 'sourcetypes': ['type_'+str(i) for i in range(500)], 'sourcetype_count':500}])
    result = discover_inventory({'question':QUESTION}, runner=runner, use_cache=False)
    assert len(calls) == 1
    assert calls[0][0]['query'].startswith('| tstats values(source) as sources count where index=* NOT index=_*')
    assert calls[0][0]['row_limit'] == 200 and calls[0][1]['max_attempts'] == 1
    assert 'type_499' in result['source_environment']['indexes'][0]['sourcetypes']
    assert result['source_inventory_receipt']['observed_sources'] == 500
    assert result['source_inventory_receipt']['truncated'] is False
    assert result['source_inventory_receipt']['complete'] is False
    assert result['query_budget_output']['remaining'] == 4


def test_explicit_dataset_scope_is_applied_to_inventory():
    calls = []
    def runner(args, **kw):
        calls.append(args)
        return response([{'index':'chosen','sourcetypes':['custom'],'sourcetype_count':1}])
    result = discover_inventory({'question':QUESTION+' in index=chosen sourcetype=custom'}, runner=runner, use_cache=False)
    assert calls and 'index="chosen"' in calls[0]['query'] and 'sourcetype="custom"' in calls[0]['query']
    assert result['source_environment']['indexes'] == [{'index':'chosen','sourcetypes':['custom']}]


def test_truncated_metadata_reports_unassessed_not_absent():
    result = discover_inventory({'question':QUESTION}, runner=lambda *a,**kw:
        response([{'index':'opaque','sourcetypes':['first'],'sourcetype_count':8000}]), use_cache=False)
    receipt = result['source_inventory_receipt']
    assert receipt['truncated'] and not receipt['complete']
    assert any('not assessed' in line for line in receipt['limitations'])


def test_failure_preserves_answer_capacity_and_never_imports_legacy_names():
    def denied(*a, **kw): raise PermissionError('no tstats permission')
    result = discover_inventory({'question':QUESTION}, runner=denied, use_cache=False)
    assert result['source_inventory_receipt']['status'] == 'unavailable'
    assert result['source_environment']['indexes'] == []
    assert result['query_budget_output']['remaining'] == 3


def test_inventory_cache_is_scoped_to_connection_identity_and_expires(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_SOURCE_INVENTORY_CACHE_DIR', str(tmp_path))
    calls = []
    def runner(*a, **kw):
        calls.append(1)
        return response([{'index':'private','sourcetypes':['private:events']}])
    with patch('source_inventory.context_identity', return_value='connection-A-user-A'):
        discover_inventory({'question':QUESTION}, runner=runner, now=1000)
        warm = discover_inventory({'question':QUESTION}, runner=runner, now=1001)
        assert not warm['source_inventory_receipt']['saved_inventory_reused']
        assert warm['source_inventory_receipt']['authorization_refreshed']
        assert len(calls) == 2
        discover_inventory({'question':QUESTION}, runner=runner, now=1301)
        assert len(calls) == 3
    with patch('source_inventory.context_identity', return_value='connection-B-user-B'):
        def unavailable(*a, **kw): raise PermissionError()
        cold = discover_inventory({'question':QUESTION}, runner=unavailable, now=1002)
        assert not cold['source_inventory_receipt']['saved_inventory_reused']
        assert cold['source_environment']['indexes'] == []


def test_unavailable_metadata_can_fall_back_to_bounded_search_without_admin_rights():
    calls = []
    def runner(args, **kw):
        calls.append(args)
        if args['query'].startswith('| tstats'): raise PermissionError('metadata command unavailable')
        assert args['query'].startswith('search index=* NOT index=_* | head 200 | stats')
        return response([{'index':'visible','source_cards':'{"sourcetype":"custom","sources":"input-a"}','sourcetype_count':1}])
    result = discover_inventory({'question':QUESTION}, runner=runner, use_cache=False)
    assert len(calls) == 2
    assert result['source_environment']['indexes'] == [{'index':'visible','sourcetypes':['custom']}]
    assert result['source_inventory_receipt']['interface'] == 'bounded_authorized_event_inventory'
    assert not result['source_inventory_receipt']['complete']
    assert result['query_budget_output']['remaining'] == 3


def test_revoked_visibility_is_not_restored_from_warm_inventory(tmp_path, monkeypatch):
    monkeypatch.setenv('AGTSMITH_SOURCE_INVENTORY_CACHE_DIR', str(tmp_path))
    with patch('source_inventory.context_identity', return_value='same-token-user'):
        discover_inventory({'question':QUESTION}, runner=lambda *a,**k:response([{'index':'old-private','sourcetype':'old'}]), now=1000)
        result = discover_inventory({'question':QUESTION}, runner=lambda *a,**k:response([{'index':'remaining','sourcetype':'current'}]), now=1001)
    assert result['source_environment']['indexes'] == [{'index':'remaining','sourcetypes':['current']}]
    assert result['source_inventory_receipt']['prior_inventory_changed']


def test_observed_channel_labels_disambiguate_shared_sourcetype_without_authorizing_semantics():
    import json
    result = discover_inventory({'question':QUESTION}, runner=lambda *a,**k:response([
        {'index':'renamed-a','source_cards':json.dumps({'sourcetype':'unfamiliar','sources':['XmlWinEventLog:Security']})},
        {'index':'renamed-b','source_cards':json.dumps({'sourcetype':'unfamiliar','sources':['XmlWinEventLog:Microsoft-Windows-Sysmon/Operational']})}]), use_cache=False)
    from source_selection import candidate_evidence, evidence_requirements
    p=result['source_environment'];r=evidence_requirements(QUESTION)
    a=candidate_evidence({'index':'renamed-a','sourcetype':'unfamiliar'},p,r)
    b=candidate_evidence({'index':'renamed-b','sourcetype':'unfamiliar'},p,r)
    assert a['priority'] > b['priority']
    assert a['execution_readiness'] == b['execution_readiness'] == 'unverified'


def test_metadata_card_batch_keeps_relevant_source_after_200_index_names():
    import json
    cards=[json.dumps({'index':'index_'+str(i),'sourcetype':'custom','sources':['input']}) for i in range(600)]
    result=discover_inventory({'question':QUESTION}, runner=lambda *a,**k:response([{'inventory_cards':cards,'source_pair_count':600}]),use_cache=False)
    assert len(result['source_environment']['indexes'])==600
    assert any(r['index']=='index_599' for r in result['source_environment']['indexes'])
    assert not result['source_inventory_receipt']['truncated']


def test_arbitrary_source_path_is_only_a_general_relevance_hint():
    import json
    from source_selection import candidate_evidence, evidence_requirements
    question = 'Show certificate issuance in the last hour'
    result = discover_inventory({'question': question}, runner=lambda *a, **k: response([
        {'inventory_cards': [json.dumps({'index': 'opaque', 'sourcetype': 'custom:x',
            'sources': ['/producer/certificate_issuance/current']})], 'source_pair_count': 1}]), use_cache=False)
    profile = result['source_environment']
    assessment = candidate_evidence({'index': 'opaque', 'sourcetype': 'custom:x'}, profile,
        evidence_requirements(question))
    assert assessment['priority'] == 1
    assert assessment['semantic_status'] == assessment['execution_readiness'] == 'unverified'
    assert assessment['supporting_evidence'] == [{'kind': 'observed_source_label',
        'terms': ['certificate', 'issuance'], 'supports': 'relevance_only', 'scope': 'exact_dataset'}]


def test_historical_question_inventory_uses_the_exact_analyst_window():
    from analyst_requirements import build_analyst_requirement_contract
    q='Show DNS queries from 2025-01-01T00:00:00Z inclusive to 2025-01-02T00:00:00Z exclusive'
    calls=[]
    def runner(args,**kw):calls.append(args);return response([])
    discover_inventory({'question':q,'analyst_requirement_contract':build_analyst_requirement_contract(q).to_dict()},runner=runner,use_cache=False)
    assert calls[0]['latest_time']=='2025-01-02T00:00:00Z'
    assert calls[0]['earliest_time']=='2025-01-01T00:00:00Z'


def test_internal_inventory_follows_existing_question_policy_without_index_names():
    calls = []
    def runner(args, **kw):
        calls.append(args)
        return response([{'index':'_internal','sourcetypes':['splunkd'],'sourcetype_count':1}])
    result = discover_inventory({'question':'Show Splunk platform health in the last hour'}, runner=runner, use_cache=False)
    assert len(calls) == 1
    assert 'where (index=* OR index=_*) by index sourcetype' in calls[0]['query']
    assert 'NOT index=_*' not in calls[0]['query']
    assert result['source_environment']['indexes'] == [{'index':'_internal','sourcetypes':['splunkd']}]
    assert not any('excluded by' in x for x in result['source_inventory_receipt']['limitations'])


def test_default_internal_policy_exclusion_is_disclosed_as_unassessed():
    result = discover_inventory({'question':QUESTION}, runner=lambda *a,**kw:response([]), use_cache=False)
    assert any('excluded by the existing query policy' in x and 'not assessed' in x
        for x in result['source_inventory_receipt']['limitations'])

def test_unsupported_time_window_does_not_dispatch_inventory():
    state = {"question": QUESTION, "analyst_requirement_contract": {
        "time": {"supported": False, "reason": "conflicting_bounds"}}}
    calls = []
    result = discover_inventory(state, runner=lambda *a, **kw: calls.append(a), use_cache=False)
    assert not calls
    assert result["source_inventory_receipt"]["status"] == "not_assessed"
    assert result["source_inventory_receipt"]["reason"] == "conflicting_bounds"
