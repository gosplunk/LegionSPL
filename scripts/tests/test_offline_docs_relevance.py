"""Approved source selection must supply relevant complete units or nothing."""
from pathlib import Path
from unittest.mock import patch
from spl_offline_docs_rag import build_offline_docs_context, _extract_spl_examples, _guidance_excerpt


def render(question, rows, **kwargs):
    with patch('spl_offline_docs_rag._load_index', return_value=({'topic_count': len(rows)}, rows)):
        return build_offline_docs_context(question, **kwargs)


def test_explicit_event_population_cannot_retrieve_other_event_specific_guide():
    row = {'title': 'Windows Event Code 4688', 'path': 'docs/reference/rag_sources/search_commands_eventcode_4688.md', 'text': 'Windows event process guidance.'}
    assert render('For EventCode 22, count DNS queries', [row]) == ''
    assert '4688' in render('Explain Windows EventCode 4688 process creation', [row])


def test_unknown_topic_does_not_get_document_from_baseline_path_bonus():
    row = {'title': 'stats', 'path': 'search-reference/stats', 'text': 'Use stats to count grouped events.'}
    assert render('quasar luminosity calibration', [row]) == ''
    assert render('', [row]) == ''
    assert 'stats' in render('stats count', [row])


def test_grammar_alone_cannot_deliver_unrelated_raw_event_example():
    row = {'title': 'General syntax', 'path': 'approved/syntax',
           'text': '```spl\n| stats latest(_time) as latest_time latest(_raw) as latest_event by host\n```'}
    assert render('Count records as requests by method, ordered numerically.', [row]) == ''
    assert 'latest(_raw)' in render('Use stats latest(_raw) by host.', [row])


def test_select_complete_relevant_table_row_with_headers():
    text = Path('docs/reference/rag_sources/search_commands_rex.md').read_text()
    excerpt = _guidance_excerpt(text, tokens={'json'}, max_chars=220)
    assert '| `spath` | JSON/XML data | Search-time |' in excerpt
    assert '| Method | Use Case | Performance |' in excerpt
    assert '###' not in excerpt
    assert _guidance_excerpt(text, tokens={'json'}, max_chars=25) == ''


def test_relevant_code_selected_instead_of_first_example_and_literals_preserved():
    text = '```spl\nsearch index=example | stats count\n```\n```spl\nsearch index=example note="a  b" | eval first=mvindex(values,0)\n```'
    example = _extract_spl_examples(text, max_chars=200, tokens={'mvindex'})
    assert 'mvindex' in example and 'a  b' in example
    assert _extract_spl_examples(text, max_chars=20, tokens={'mvindex'}) == ''


def test_topic_order_and_index_build_time_do_not_change_context():
    a = {'title': 'Stats count', 'path': 'approved/a', 'text': 'Use stats to count matching events.'}
    b = {'title': 'Stats grouping', 'path': 'approved/b', 'text': 'Use stats to group event counts.'}
    assert render('stats', [a, b]) == render('stats', [b, a])


def test_generic_document_title_cannot_hide_conflicting_event_example():
    row = {'title': 'Windows statistics', 'path': 'approved/statistics', 'text': 'Use stats to count events.\n```spl\nsearch index=windows EventCode=41 | stats count\n```'}
    mismatched = render('Count Windows EventCode 42 events with stats', [row], max_topics=1)
    assert 'EventCode=41' not in mismatched and 'Use stats to count events.' in mismatched
    assert 'EventCode=41' not in render('Count Windows EventCode 41 events with stats', [row], max_topics=1)
    assert 'EventCode=41' in render('Count EventCode 41 events in index=windows with stats', [row], max_topics=1)


def test_whole_example_delivery_respects_original_population_not_just_event_number():
    question = 'Count EventCode=42 events in index=alpha sourcetype=CaseType using stats'
    for query in [
        'search index=other sourcetype=CaseType EventCode=42 | stats count',
        'search index=alpha sourcetype=CaseType (EventID=42 OR EventCode=42 OR Detail=*) | stats count',
        'search index=alpha sourcetype=CaseType | stats count',
    ]:
        row = {'title': 'Statistics syntax', 'path': 'approved/stats', 'text': 'Use stats to count events.\n```spl\n' + query + '\n```'}
        text = render(question, [row], max_topics=1)
        assert 'example_spl:' not in text
        assert 'Use stats to count events.' in text
    good = 'search index=alpha sourcetype=CaseType EventCode=42 | stats count by host'
    row = {'title': 'Statistics syntax', 'path': 'approved/stats', 'text': '```spl\n'+good+'\n```'}
    assert good in render(question, [row], max_topics=1)
    # Generic syntax fragments need not answer the requested aggregation.
    row['text'] = '```spl\n| stats dc(Target) AS distinct_targets BY Group\n```'
    assert 'stats dc(Target)' in render(question, [row], max_topics=1)


def test_rejected_example_keywords_cannot_crowd_out_deliverable_syntax():
    question = 'Using index=alpha sourcetype=CaseType count distinct Target values grouped by Group with stats'
    broad = {'title': 'General playbook', 'path': 'approved/playbook',
             'text': 'Use stats to count events.\n```spl\nsearch index=other sourcetype=Other Target=* Group=* | stats dc(Target) as distinct_values BY Group\n```'}
    useful = {'title': 'Distinct aggregation', 'path': 'approved/stats',
              'text': '```spl\n| stats dc(Target) AS distinct_values BY Group\n```'}
    text = render(question, [broad, useful], max_topics=1)
    assert 'title=Distinct aggregation' in text
    assert 'index=other' not in text


def test_nothing_retrieved_when_only_complete_example_has_wrong_population():
    row = {'title': 'Statistics syntax', 'path': 'approved/stats',
           'text': '```spl\nsearch index=other sourcetype=Other | stats count\n```'}
    assert render('Count events in index=alpha sourcetype=CaseType using stats', [row], max_topics=1) == ''


def test_result_tables_are_not_syntax_guidance_even_with_topic_overlap():
    observations = '| Threat Category | Event Count | Affected Hosts |\n|---|---|---|\n| DNS anomaly | 54321 | 1 |'
    assert _guidance_excerpt(observations, tokens={'dns'}, max_chars=300) == ''
    row = {'title': 'Worked DNS example', 'path': 'approved/example', 'text': observations}
    assert render('Count DNS events with stats', [row]) == ''
    quoted_results = '| Host | Count |\n|---|---|\n| `dns.example` | 42 |'
    assert _guidance_excerpt(quoted_results, tokens={'dns'}, max_chars=300) == ''


def test_reference_tables_retain_numeric_examples_and_field_descriptions():
    patterns = '| Pattern | Description | Example Match |\n|---|---|---|\n| `\\d+` | One or more digits | 12345 |'
    assert _guidance_excerpt(patterns, tokens={'digits'}, max_chars=300) == patterns
    fields = '| Field | Description |\n|---|---|\n| `_time` | Event timestamp in seconds. |'
    assert _guidance_excerpt(fields, tokens={'timestamp'}, max_chars=300) == fields


def test_aggregate_fragment_relevance_uses_request_measures_not_shared_raw_fields():
    from spl_offline_docs_rag import _extract_spl_examples
    question='In index=sample extract a JSON array from _raw and count events by its length.'
    unrelated='| stats latest(_time) as latest_time latest(_raw) as latest_event by host'
    count='| stats count as Records by host'
    text='```spl\n'+unrelated+'\n```\n```spl\n'+count+'\n```'
    assert _extract_spl_examples(text,max_chars=1000,question=question)==count
    assert _extract_spl_examples('```spl\n'+unrelated+'\n```',max_chars=1000,question='Show the latest raw event for each host.')==unrelated
    # An extraction example with aggregation keeps its independent existing
    # relevance/population proof; this helper only filters aggregate fragments.
    extraction='| spath input=_raw path=object.member output=member | stats count by member'
    assert _extract_spl_examples('```spl\n'+extraction+'\n```',max_chars=1000,question=question)==extraction
