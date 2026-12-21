"""Actual approved-doc/card producer context reaches writer without code clipping."""
from unittest.mock import patch
from spl_context_units import bounded_context_units
from spl_offline_docs_rag import _extract_spl_examples, build_offline_docs_context
from sourcetype_cards import format_cards_context
from spl_rag_context import build_role_rag_context, _best_lines
from spl_writer_prompt import build_writer_user_payload


def test_lexical_domain_hint_is_advisory_and_atomic_through_final_budget():
    from spl_domain_knowledge import DomainResolution, format_domain_knowledge_context
    resolution = DomainResolution(
        pattern_id='template_top_indexes', intent='top_indexes',
        preferred_tool='splunk_run_query', query='search index=example note="a  b" | stats count by index',
        confidence=0.8, explanation='An index-ranking syntax example.', anti_patterns=(), source='test',
    )
    context = format_domain_knowledge_context(resolution, max_chars=1000)
    assert 'advisory' in context
    assert 'authoritative for this question' not in context
    assert 'a  b' in context
    assert bounded_context_units(context, len(context)) == context
    assert bounded_context_units(context, len(context) - 1) == ''
    assert format_domain_knowledge_context(resolution, max_chars=40) == ''


def test_search_reference_heading_is_prose_not_executable_example():
    text='Search Reference & Security Monitoring Guide **Audience**: Security Analysts\nUse stats to count events.'
    assert _extract_spl_examples(text,max_chars=420)==''
    assert _extract_spl_examples('```\n'+text+'\n```',max_chars=420)==''
    query='search index=foo message="a  b" | stats count by host'
    assert _extract_spl_examples('```spl\n'+query+'\n```',max_chars=420)==query
    assert _extract_spl_examples('```spl\n'+query+'\n```',max_chars=20)==''


def test_complete_code_units_survive_or_are_wholly_omitted_at_budget():
    query='search index=foo message="a  b"\n| stats count by host'
    text='[DOCS]\nexample_spl:\n```spl\n'+query+'\n```\nShort approved guidance.'
    assert query in bounded_context_units(text,500)
    small=bounded_context_units(text,50)
    assert 'search' not in small and 'example_spl' not in small and '```' not in small
    assert 'Short approved guidance.' in small
    assert query in _best_lines(text,['stats'],max_chars=500)
    assert 'search' not in _best_lines(text,['stats'],max_chars=20)


def test_source_card_fragment_is_whole_and_literal_bytes_preserved():
    query='search index=foo source="a  b" | stats count by host'
    card={'sourcetype':'syslog','indexes':['foo'],'gold_query_fragment':query}
    assert query in format_cards_context([card],max_chars=500)
    assert 'query_fragment' not in format_cards_context([card],max_chars=80)
    assert 'source="a ' not in format_cards_context([card],max_chars=80)


def test_approved_docs_producer_to_real_writer_payload_never_promotes_prose():
    query='search index=foo message="a  b" | stats count by host'
    text='Search Reference & Security Monitoring Guide **Audience**: Analysts\nCount events with stats.\n```spl\n'+query+'\n```'
    index={'built_at':'fixture','topics':[{'title':'Stats count','path':'approved/stats.md','text':text}]}
    with patch('spl_offline_docs_rag._load_index',return_value=(index,index['topics'])):
        docs=build_offline_docs_context('stats count events',max_chars=1000)
    assert 'document_excerpt=' in docs
    assert 'example_spl=Search Reference' not in docs
    assert query in docs
    with patch('spl_rag_context.offline_docs_index_available',return_value=True),patch('spl_rag_context.build_offline_docs_context',return_value=docs):
        context=build_role_rag_context('stats count events',role='writer',max_chars=1200)
    payload=build_writer_user_payload(question='stats count events',planner_output={},rag_context=context,compact=True,allow_template_fallback=False)
    assert query in payload['specialized_context']
    assert 'approved/stats.md' in payload['specialized_context']
    assert len(context)<=1200


def test_local_learning_respects_structured_evaluator_provenance():
    from spl_rag_context import _build_local_learning_context
    public={'kind':'spl_pattern_asset','intent':'stats','proposal':{'query_template':'search index=approved | stats count'}}
    evaluator={'kind':'spl_pattern_asset','intent':'stats','tags':['benchmark'],'proposal':{'query_template':'search index=evaluator_reference | stats count'}}
    with patch('spl_rag_context.approved_learning_records',return_value=[public,evaluator]),patch('spl_rag_context.filter_holdout_records',side_effect=lambda rows:(rows,[])):
        context=_build_local_learning_context('stats count',max_chars=1000)
    assert 'index=approved' in context
    assert 'evaluator_reference' not in context


def test_optional_embedding_code_rendering_preserves_complete_query():
    from spl_embedding_rag import build_embedding_context
    query='search index=approved message="a  b" | stats count by host'
    hits=[{'kind':'approved_document','id':'stats','query':query}]
    with patch('spl_embedding_rag.embedding_enabled',return_value=True),patch('spl_embedding_rag.index_available',return_value=True),patch('spl_embedding_rag.retrieve_documents',return_value=hits):
        assert query in build_embedding_context('stats',max_chars=500)
        bounded=build_embedding_context('stats',max_chars=60)
        assert 'search index=' not in bounded and 'example_spl' not in bounded


def test_compact_index_locator_delivers_actual_complete_approved_prose_to_writer():
    from pathlib import Path
    from spl_offline_docs_rag import _approved_document_text, _prose_excerpt
    path='docs/reference/rag_sources/search_commands_eventcode_4688.md'
    row={'title':'Windows Event Code 4688','path':path,'text':'# Windows '+('collapsed metadata '*150)+'truncated...'}
    source,origin=_approved_document_text(row)
    assert origin=='approved_document'
    assert 'Windows Event Code 4688 logs process creation events.' in source
    index={'built_at':'fixture','topic_count':1}
    with patch('spl_offline_docs_rag._load_index',return_value=(index,[row])):
        docs=build_offline_docs_context('Windows EventCode count events',max_chars=700,max_topics=2)
        context=build_role_rag_context('Windows count events',role='writer',max_chars=1400)
    assert 'document_excerpt=' in docs and 'content_source=approved_document' in docs
    payload=build_writer_user_payload(question='Windows count events',planner_output={},rag_context=context,compact=True,allow_template_fallback=False)
    assert 'document_excerpt=' in payload['specialized_context']
    assert len(context)<=1400
    assert _prose_excerpt('A complete fact. The trailing incomplete fact...',tokens={'fact'},max_chars=80)=='A complete fact.'
    literal='Use `field="a. B"` to match the exact literal.'
    assert _prose_excerpt(literal,tokens={'field'},max_chars=100)==literal
    assert _prose_excerpt(literal,tokens={'field'},max_chars=20)==''
    missing,_=_approved_document_text({'path':'config/ui.env','text':'Safe indexed prose.'})
    assert missing=='Safe indexed prose.'


def test_numbered_prose_lists_are_atomic_not_manufactured_sentences():
    from spl_offline_docs_rag import _prose_excerpt
    text='The workflow performs these steps:\n1. Queries the approved knowledge base.\n2. Reports actual results.'
    assert _prose_excerpt(text,tokens={'Queries'},max_chars=150)==text
    assert _prose_excerpt(text,tokens={'Queries'},max_chars=70)==''
    assert _prose_excerpt('Queries the knowledge base\n2.',tokens={'Queries'},max_chars=100)==''


def test_optional_domain_guidance_uses_shared_population_proof_at_every_handoff():
    from spl_domain_knowledge import DomainResolution, format_domain_knowledge_context
    question='For index=approved sourcetype=example count events by host.'
    wrong='| tstats count where index=* NOT index=_* by index | sort - count'
    good='search index=approved sourcetype=example | stats count by host'
    def resolution(query):
        return DomainResolution('generic', 'top_indexes', 'splunk_run_query', query, .9,
                                'Optional syntax.', ('wrong-pattern',), 'test')
    assert format_domain_knowledge_context(resolution(wrong),question=question,max_chars=1000)==''
    assert good in format_domain_knowledge_context(resolution(good),question=question,max_chars=1000)
    assert format_domain_knowledge_context(resolution(good.replace('approved','other')),question=question,max_chars=1000)==''
    for compact in (False,True):
        payload=build_writer_user_payload(question=question,planner_output={},compact=compact,
            domain_knowledge_output={'matched':True,'query':wrong,'context':'conflicting advice'},
            allow_template_fallback=False)
        assert 'domain_knowledge' not in payload and 'domain_oracle_context' not in payload
        payload=build_writer_user_payload(question=question,planner_output={},compact=compact,
            domain_knowledge_output={'matched':True,'query':good},allow_template_fallback=False)
        assert payload['domain_knowledge']['canonical_query']==good
    with patch('spl_domain_knowledge.resolve_domain_knowledge',return_value=resolution(wrong)):
        writer=build_role_rag_context(question,role='writer',max_chars=1400)
        repair=build_role_rag_context(question,role='repair',max_chars=1400,failure_reason='domain_anti_pattern')
    assert wrong not in writer and 'wrong-pattern' not in repair
