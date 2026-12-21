"""Evaluator lineage is excluded at real inference retrieval boundaries."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from retrieval_eligibility import inference_record_eligible
import spl_domain_knowledge as domains
import spl_embedding_rag as embeddings
import domain_embedding_retrieval as domain_embeddings
import build_spl_embedding_index as builder
import saved_query_library as saved


class RetrievalEligibilityTests(unittest.TestCase):
    def test_structured_provenance_rejects_evaluator_records_not_document_prose(self):
        for provenance in ({'kind': 'benchmark_case'}, {'tags': ['inventory', 'benchmark']},
                {'source_path': '/archive/benchmarks/questions.json'}, {'tags': ['gold_oracle']},
                {'metadata': {'source': 'evaluator'}}, {'provenance': {'split': 'holdout'}},
                {'is_evaluation': True}, {'purpose': 'diagnostic_mutation'}):
            self.assertFalse(inference_record_eligible({'text': 'any unchanged content', **provenance}))
        self.assertTrue(inference_record_eligible({'kind': 'approved_doc', 'source': 'official_docs',
            'text': 'Benchmark evaluation and holdout are mentioned as prose.', 'query': 'search benchmark=*'}))
        self.assertTrue(inference_record_eligible({'kind': 'template', 'is_benchmark': False}))

    def test_raw_domain_catalog_kept_but_benchmark_cannot_win_matching(self):
        template={'intent': 'unique_test', 'triggers': ['unique test request'], 'query_template': 'search index=approved | stats count', 'priority': 90}
        rows=[dict(template,id='approved',tags=['documentation']),
              dict(template,id='renamed_candidate',tags=['benchmark'],priority=999),
              dict(template,id='source_only_candidate',source='benchmarks/oracles.json',priority=999)]
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'patterns.json';path.write_text(json.dumps({'patterns': rows}));original=path.read_bytes()
            domains.load_patterns.cache_clear()
            try:
                with patch.object(domains,'patterns_path',return_value=path),patch.object(domains,'BUILTIN_PATTERNS',[]):
                    self.assertEqual(len(domains.load_patterns()),3)
                    matches=domains.match_patterns('unique test request',intent='unique_test')
                    self.assertEqual([item.id for item,_ in matches],['approved'])
                    self.assertEqual(domains.resolve_domain_knowledge('unique test request',intent='unique_test').pattern_id,'approved')
                self.assertEqual(path.read_bytes(),original)
            finally:domains.load_patterns.cache_clear()

    def test_embedding_fallback_filters_before_ranking_and_keeps_approved_doc(self):
        docs=[{'id':'approved','kind':'official_doc','text':'count by host benchmarking guidance'},
              {'id':'renamed','kind':'benchmark_case','text':'count by host','query':'search reference_answer'}]
        with patch.object(embeddings,'load_index',return_value={'documents':docs}),patch.object(embeddings,'embed_query',return_value=[]):
            hits=embeddings.retrieve_documents('count host',top_k=10)
            self.assertEqual([doc['id'] for doc in hits],['approved'])
        with patch.object(embeddings,'load_index',return_value={'documents':docs[1:]}),patch.object(embeddings,'embed_query') as embed:
            self.assertFalse(embeddings.index_available())
            self.assertEqual(embeddings.retrieve_documents('count host'),[])
            embed.assert_not_called()
        with tempfile.TemporaryDirectory() as directory,patch.object(embeddings,'embed_query') as embed:
            path=Path(directory)/'new.json'
            self.assertFalse(embeddings.upsert_index_document(docs[1],path=str(path)))
            self.assertFalse(path.exists());embed.assert_not_called()

    def test_domain_embedding_scores_never_include_tagged_evaluation_domain(self):
        docs=[{'index':'approved','sourcetype':'events','embedding':[1,0]},
              {'index':'hidden','sourcetype':'events','embedding':[1,0],'metadata':{'kind':'evaluation'}}]
        with patch.object(domain_embeddings,'domain_embedding_enabled',return_value=True),patch.object(domain_embeddings,'load_domain_index',return_value={'documents':docs}),patch.object(embeddings,'embed_query',return_value=[1,0]):
            self.assertEqual(domain_embeddings.retrieve_domain_scores('count host'),{'approved::events':1.0})

    def test_embedding_builder_does_not_promote_evaluator_cases(self):
        with patch.object(builder,'TEMPLATES',[]),patch.object(builder,'_load_cases',return_value=[{'id':'case','question':'private evaluator question'}]),patch.object(builder,'load_cards',return_value=[]),patch.object(builder,'approved_learning_records',return_value=[]):
            self.assertEqual(builder.build_documents(),[])

    def test_learning_alias_conversion_and_shortcut_cannot_launder_benchmark_tags(self):
        row={'id':'renamed','source':'analyst_saved','kind':'spl_pattern_asset','tags':['benchmark'],
             'supporting_question':'count host','proposal':{'query_template':'search index=lab | stats count'}}
        self.assertIsNone(saved.learning_record_to_index_doc(row))
        self.assertEqual(saved._shortcut_from_record(row,score=1.0,mode='auto',reason='test')['mode'],'none')
        with patch.object(saved,'approved_learning_records',return_value=[row]):
            self.assertEqual(saved._eligible_shortcut_records(),[])
        row['tags']=['operations']
        self.assertIsNotNone(saved.learning_record_to_index_doc(row))

    def test_render_boundary_rechecks_tagged_hits(self):
        with patch.object(embeddings,'embedding_enabled',return_value=True),patch.object(embeddings,'index_available',return_value=True),patch.object(embeddings,'retrieve_documents',return_value=[{'kind':'benchmark_case','query':'reference_answer_should_not_render'}]):
            self.assertNotIn('reference_answer_should_not_render',embeddings.build_embedding_context('count host'))
