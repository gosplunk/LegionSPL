"""Profile retrieval cannot contradict exact analyst dataset scope."""
import json
from unittest.mock import patch
from environment_profile import resolve_authoritative_domains_for_question
from spl_rag_context import build_resolved_domain_hints

PROFILE = {'indexes': [{'index': 'alpha', 'sourcetypes': ['CaseType', 'casetype', 'other']}, {'index': 'beta', 'sourcetypes': ['CaseType']}]}


def resolve(question):
    with patch('environment_profile.load_environment_profile', return_value=PROFILE), patch('environment_profile._domain_embedding_index_scores', return_value={}):
        return resolve_authoritative_domains_for_question(question, 'cloud_api_activity')


def test_exact_profile_scope_and_case_are_preserved():
    rows = resolve('Count events in index=alpha sourcetype=CaseType')
    assert len(rows) == 1 and rows[0]['index'] == 'alpha'
    assert rows[0]['sourcetypes'] == ['CaseType']
    assert resolve('Count events in index=alpha sourcetype=CASETYPE') == []
    assert resolve('Count events in index=missing sourcetype=CaseType') == []


def test_partial_and_wildcard_locks_filter_observed_domains_only():
    rows = resolve('Count events in sourcetype=CaseType')
    assert {r['index'] for r in rows} == {'alpha', 'beta'}
    assert all(r['sourcetypes'] == ['CaseType'] for r in rows)
    rows = resolve('Count events in index=a* sourcetype=Case*')
    assert len(rows) == 1 and rows[0]['index'] == 'alpha' and rows[0]['sourcetypes'] == ['CaseType']


def test_writer_hint_has_no_unrelated_alias_or_claim_of_verified_authority(tmp_path):
    profile = tmp_path / 'profile.json'; profile.write_text(json.dumps(PROFILE))
    with patch('spl_rag_context.build_index_alias_map', return_value={'alpha_alias': 'alpha', 'unrelated': 'beta'}):
        text = build_resolved_domain_hints('Count events in index=alpha sourcetype=CaseType', intent='cloud_api_activity', profile_path=profile)
    assert 'index=alpha' in text and 'sourcetypes=CaseType' in text
    assert 'beta' not in text and 'INDEX_ALIASES' not in text
    assert 'Profile candidates only' in text


def test_source_card_retains_literal_facts_without_broader_example_or_case_collision():
    from copy import deepcopy
    from sourcetype_cards import cards_for_question, format_cards_context
    cards = [
        {'sourcetype': 'CaseType', 'indexes': ['alpha', 'beta'], 'top_fields': ['CaseField'], 'gold_query_fragment': 'search (index=alpha OR index=beta) sourcetype=CaseType | stats count'},
        {'sourcetype': 'casetype', 'indexes': ['alpha'], 'top_fields': ['wrong_field'], 'gold_query_fragment': 'search index=alpha sourcetype=casetype | stats count'},
    ]
    before = deepcopy(cards)
    selected = cards_for_question('Count events in index=alpha sourcetype=CaseType', cards=cards)
    assert len(selected) == 1 and selected[0]['indexes'] == ['alpha']
    assert selected[0]['top_fields'] == ['CaseField']
    rendered = format_cards_context(selected)
    assert 'beta' not in rendered and 'query_fragment' not in rendered and 'wrong_field' not in rendered
    assert cards == before
    cards[0]['gold_query_fragment'] = 'search index=alpha sourcetype=CaseType | stats count'
    assert 'query_fragment' in format_cards_context(cards_for_question('Count events in index=alpha sourcetype=CaseType', cards=cards))


def test_source_card_omits_population_broadening_but_keeps_field_facts():
    from sourcetype_cards import cards_for_question, format_cards_context
    card = {'sourcetype': 'CaseType', 'indexes': ['alpha'], 'top_fields': ['Detail'],
            'gold_query_fragment': 'search index=alpha sourcetype=CaseType (EventCode=42 OR Detail=*) | stats count'}
    question = 'Count EventCode=42 events in index=alpha sourcetype=CaseType'
    text = format_cards_context(cards_for_question(question, cards=[card]))
    assert 'Detail' in text and 'query_fragment' not in text
    card['gold_query_fragment'] = 'search index=alpha sourcetype=CaseType EventCode=42 | stats count by host'
    assert card['gold_query_fragment'] in format_cards_context(cards_for_question(question, cards=[card]))
