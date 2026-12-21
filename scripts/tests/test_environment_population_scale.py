"""Inspect full controller selection separately from the planner's bounded choices."""
import json

import domain_investigation as domains
import environment_rank_sources as ranks


def installation(monkeypatch, count=80):
    pairs = [{'index': f'q{n:05d}', 'sourcetypes': ['evt:43']} for n in range(2000)]
    mappings = [{'index': row['index'], 'sourcetype': 'evt:43', 'enabled': True,
                 'source_aliases': ['Operations logins'], 'capability': 'authentication',
                 'bindings': {'account': 'actor', 'realm': 'tenant', 'outcome': 'result'},
                 'outcomes': {'failure': 'F', 'success': 'S'}, 'context': []} for row in pairs[:count]]
    monkeypatch.setattr(domains, 'load_domain_settings', lambda: mappings)
    return {'question': 'Using Operations logins, which accounts had at least three failed logins in the last hour?',
            'source_environment': {'indexes': pairs, 'inventory_receipt': {'identity': 'scoped',
                'status': 'observed', 'authorization_refreshed': True}}}, mappings


def test_eighty_partitions_resolve_from_one_choice_and_one_probe(monkeypatch):
    state, mappings = installation(monkeypatch)
    [choice] = ranks.catalog(state)
    assert choice['member_count'] == 80
    assert choice['label'] == 'Operations logins'
    assert len(json.dumps(choice)) < 1500
    selected = {'source_ids': [choice['id']], 'source_phrase': 'Operations logins', 'group_role': 'account', 'outcome': 'failure'}
    members, limits = ranks._selection(state, selected)
    assert len(members) == 80 and not limits
    queries = []
    def query(args, **kwargs):
        queries.append(args)
        return {'structured': {'results': [], 'truncated': False}}
    items = [{'dataset': {'index': pair[0], 'sourcetype': pair[1]}, 'mapping': row}
             for pair, (_, row) in members.items()]
    proof = domains.verify_sequence_sources(items, '100', '200', query, group_role='account', outcome='failure')
    assert len(queries) == 1 and queries[0]['row_limit'] == 80
    assert len(queries[0]['query']) < 7000
    assert all(f'index="{row["index"]}"' in queries[0]['query'] for row in mappings)
    assert len(proof['unverified_sources']) == 80  # empty response cannot certify bindings
    mappings[-1]['index'] = 'opaque_renamed'
    assert len(ranks._selection(state, selected)[0]) == 79  # new name is not authorized yet
    state['source_environment']['indexes'].append({'index': 'opaque_renamed', 'sourcetypes': ['evt:43']})
    renamed, _ = ranks._selection(state, selected)
    assert len(renamed) == 80 and ('opaque_renamed', 'evt:43') in renamed


def test_truncated_inventory_or_unoffered_populations_cannot_certify_complete_scope(monkeypatch):
    state, mappings = installation(monkeypatch, 16)
    for i, row in enumerate(mappings):
        row['source_aliases'] = [f'Login family {i}']
    cards = ranks.catalog(state)
    assert len(cards) == ranks.PLANNER_CHOICE_LIMIT
    decision = {'source_ids': [c['id'] for c in cards], 'group_role': 'account', 'outcome': 'failure'}
    _, limits = ranks._selection(state, decision)
    assert any('displayed choices' in msg for msg in limits)
    state['source_environment']['inventory_receipt']['truncated'] = True
    _, limits = ranks._selection(state, {**decision, 'source_phrase': cards[0]['label'], 'source_ids': [cards[0]['id']]})
    assert any('inventory' in msg for msg in limits)


def test_customer_population_expands_partitions_with_different_physical_field_sets(monkeypatch):
    state, mappings = installation(monkeypatch, 2)
    mappings[1]['bindings'].update(account='member_x18', destination='node_z28')
    mappings[1]['outcomes'].pop('success')
    [choice] = ranks.catalog(state)
    assert choice['member_count'] == 2
    assert 'destination' in choice['bindings']
    selected, _ = ranks._selection(state, {'source_ids': [choice['id']]})
    assert {row['bindings']['account'] for _, row in selected.values()} == {'actor', 'member_x18'}


def test_long_partition_names_only_dispatch_native_sized_probes(monkeypatch):
    state, mappings = installation(monkeypatch, 80)
    items = []
    for i, row in enumerate(mappings):
        row['index'] = f'q{i:04d}_' + 'x' * 75
        items.append({'dataset': {'index': row['index'], 'sourcetype': row['sourcetype']}, 'mapping': row})
    queries = []
    def query(args, **kwargs):
        queries.append(args['query'])
        return {'structured': {'results': [], 'truncated': False}}
    checked = domains.verify_sequence_sources(items, '100', '200', query, group_role='account', outcome='failure')
    assert len(queries) == 1 and len(queries[0]) <= domains.MCP_QUERY_CHARACTER_LIMIT
    deferred = {gap['dataset']['index'] for gap in checked['unverified_sources'] if gap.get('deferred')}
    included = {item['dataset']['index'] for item in items if 'index="' + item['dataset']['index'] + '"' in queries[0]}
    assert included and deferred and not included & deferred and len(included | deferred) == 80
