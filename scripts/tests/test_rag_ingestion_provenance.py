"""Synthetic lineage controls, without protected corpora or reference queries."""
import json
from unittest.mock import patch
from build_spl_offline_docs_rag_index import build_index
from spl_offline_docs_rag import build_offline_docs_context, clear_offline_docs_cache
from spl_rag_context import _build_skillpack_context, _build_authoring_guidance


def record(**metadata):
    return {'title': 'stats', 'path': 'search-reference/stats', 'text': 'Use stats to count events and aggregate fields. This is approved documentation about grouping search results by host.', **metadata}


def test_ingestion_filters_original_lineage_and_retains_approved_provenance(tmp_path):
    rows = [record(source='official_docs'), record(metadata={'purpose': 'evaluation'}), record(path='artifacts/benchmarks/search-reference/stats'), record(evaluator_only=True)]
    payload = build_index(rows, max_text_chars=1000)
    assert payload['topic_count'] == 1 and payload['provenance_rejected_count'] == 3
    assert payload['topics'][0]['provenance']['source'] == 'official_docs'
    path = tmp_path / 'index.json'; path.write_text(json.dumps(payload))
    assert 'Use stats to count events' in build_offline_docs_context('stats grouping', index_path=path)


def test_runtime_rejects_stale_index_evaluator_lineage(tmp_path):
    path = tmp_path / 'index.json'
    path.write_text(json.dumps({'topic_count': 1, 'topics': [record(metadata={'dataset_split': 'benchmark'})]}))
    clear_offline_docs_cache()
    assert build_offline_docs_context('stats', index_path=path) == ''


def test_skillpack_and_authoring_routes_obey_same_structured_lineage(tmp_path):
    path = tmp_path / 'skills.json'
    good = {'intent': 'stats', 'keywords': ['stats'], 'gold_query': 'search index=approved | stats count'}
    bad = {**good, 'source': 'benchmark', 'gold_query': 'search index=evaluator | stats count'}
    guidance = {'intent': 'stats', 'match_tokens': ['stats'], 'preferred_query_shape': 'search index=evaluator | stats count', 'metadata': {'evaluator_only': True}}
    path.write_text(json.dumps({'gold_intent_skills': [good, bad], 'authoring_guidance': [guidance]}))
    with patch('spl_rag_context.SKILLPACK_PATH', path):
        rendered = _build_skillpack_context('stats', intent='stats')
        assert 'index=approved' in rendered and 'index=evaluator' not in rendered
        assert _build_authoring_guidance('stats') == ''


def test_approved_reference_filename_separators_do_not_hide_relevant_documents():
    from pathlib import Path
    paths = ['docs/reference/rag_sources/spl_quick_reference.md', 'docs/reference/rag_sources/search_commands_timechart.md']
    rows = [{'title': Path(path).stem, 'path': path, 'text': Path(path).read_text()} for path in paths]
    built = build_index(rows, max_text_chars=1000)
    assert {row['path'] for row in built['topics']} == set(paths)
    unrelated = {'title': 'Office logistics', 'path': 'docs/office_logistics.md', 'text': 'Book the meeting room and order lunch. ' * 5}
    assert build_index([unrelated], max_text_chars=1000)['topic_count'] == 0


def test_mixed_reference_never_delivers_write_units(tmp_path):
    safe = 'Use stats to count events in a read-only search. This command summarizes the supplied result population.'
    unsafe = 'search index=example | outputlookup forbidden.csv'
    row = record(text=safe + '\n```spl\n' + unsafe + '\n```')
    built = build_index([row], max_text_chars=1000)
    assert built['topic_count'] == 1
    assert 'outputlookup' not in built['topics'][0]['text']
    path = tmp_path / 'index.json'; path.write_text(json.dumps({'topic_count': 1, 'topics': [row]}))
    rendered = build_offline_docs_context('stats outputlookup', index_path=path)
    assert safe.split('.')[0] in rendered
    assert 'outputlookup' not in rendered
