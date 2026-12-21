"""General official syntax reaches actual writer and bounded repair producers."""
import json
import unittest
from unittest.mock import patch
from analyst_derivations import RequiredDerivation, proves_derivation
from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements
from intent_scope import evaluate_candidate_intent
from spl_function_reference import build_function_reference_context
from spl_rag_context import build_role_rag_context
from spl_writer_prompt import build_writer_user_payload
import spl_query_repair


class SplFunctionReferenceTests(unittest.TestCase):
    def test_array_count_receives_both_whole_sources_in_writer_and_repair(self):
        question = 'Extract a JSON array from raw data and count its elements in index=sample.'
        context = build_role_rag_context(question, role='writer', max_chars=1400)
        for marker in ('spath(_raw,', 'mvcount(multivalue)', 'len(value) measures characters'):
            self.assertIn(marker, context)
        captured = []
        with patch.object(spl_query_repair, 'call_ollama_json',
                          side_effect=lambda **kw: captured.append(kw) or {}):
            spl_query_repair.attempt_query_repair_once(
                question=question, model='offline-test', allow_template_fallback=False,
                failed_query_args={'query': 'search index=sample | stats count',
                                   'earliest_time': '-1h', 'latest_time': 'now', 'row_limit': 10},
                failure_reason='REQUIRED_DERIVATION_MISSING')
        self.assertEqual(len(captured), 1)
        actual = captured[0]['user_payload']['rag_context']
        self.assertIn('spath(_raw,', actual)
        self.assertIn('mvcount(multivalue)', actual)
        self.assertEqual(actual.count('```json'), 2)
        self.assertTrue(actual.endswith('```'))
        self.assertLessEqual(len(actual), 1000)
        # An explicit smaller caller budget remains authoritative; no partial
        # source or dangling syntax example is sent to make both sources fit.
        bounded = build_role_rag_context(question, role='repair', max_chars=400)
        self.assertNotIn('```', bounded)

    def test_complete_cited_source_units_and_unrelated_questions(self):
        for question, expected in [('Extract a nested JSON field', 'spath(_raw,'),
                                   ('Split a string and select an element', 'mvindex(split(')]:
            context = build_function_reference_context(question)
            self.assertLessEqual(len(context),500)
            source=json.loads(context.split('```json\n')[1].split('\n```')[0])
            self.assertIn('https://help.splunk.com/',source['source'])
            self.assertIn(expected,source['guidance'])
            self.assertEqual(source['language'],'SPL1')
            self.assertEqual(build_function_reference_context(question,max_chars=len(context)-1),'')
        self.assertEqual(build_function_reference_context('Count events by host'),'')

    def test_writer_and_actual_repair_call_receive_same_complete_syntax(self):
        for question, expected in [('Extract object.member from raw JSON into extracted in index=sample.', 'spath(_raw,'),
                                   ('Split a text string and measure first element length in index=sample.', 'mvindex(split(')]:
            contract=build_analyst_requirement_contract(question)
            context=build_role_rag_context(question,role='writer',max_chars=1400)
            payload=build_writer_user_payload(question=question,planner_output={},analyst_requirement_contract=contract,
                rag_context=context,compact=True,allow_template_fallback=False)
            self.assertIn(expected,payload['specialized_context'])
            captured=[]
            with patch.object(spl_query_repair,'call_ollama_json',side_effect=lambda **kw:captured.append(kw) or {}):
                spl_query_repair.attempt_query_repair_once(question=question,
                    failed_query_args={'query':'search index=sample | stats count','earliest_time':'-1h','latest_time':'now','row_limit':10},
                    failure_reason='REQUIRED_DERIVATION_MISSING',model='offline_test',requirement_contract=contract,
                    allow_template_fallback=False)
            self.assertEqual(len(captured),1)
            actual=captured[0]['user_payload']['rag_context']
            self.assertIn(expected,actual)
            self.assertIn('https://help.splunk.com/',actual)
            self.assertTrue(actual.endswith('```'))
            self.assertLessEqual(len(actual),500)

    def test_actual_native_writer_call_contains_complete_reference(self):
        import langgraph_multi_model_soc as graph
        question='Extract object.member from raw JSON into extracted and count events by extracted in index=sample.'
        captured=[]
        response={'selected_tool':'splunk_run_query','tool_args':{'query':'search index=sample | eval extracted=spath(_raw,"object.member") | stats count by extracted','earliest_time':'-7d','latest_time':'now','row_limit':100}}
        with patch.object(graph,'_preferred_analytical_candidate',return_value=(None,{})), patch.object(
                graph,'_call_ollama_json',side_effect=lambda **kw:captured.append(kw) or response), patch.object(
                graph,'_revise_writer_if_invalid',side_effect=lambda question,plan,**kw:plan), patch.object(
                graph,'RAG_ENABLED',True):
            state=graph.ingest_question({'question':question})
            state['planner_output']={'selected_tool':'splunk_run_query','intent':'analyze'}
            graph.writer_node(state)
        writer=[call for call in captured if call['call_role']=='writer']
        self.assertEqual(len(writer),1)
        self.assertIn('spath(_raw,',writer[0]['user_payload']['specialized_context'])
        self.assertIn('https://help.splunk.com/',writer[0]['user_payload']['specialized_context'])

    def test_two_argument_eval_spath_exact_input_path_output(self):
        d=RequiredDerivation('json_path','object.Member','extracted')
        for stage in ['eval extracted=spath(_raw,"object.Member")',
                      'eval extracted=(SPATH(\'_raw\', "object.Member"))']:
            self.assertTrue(proves_derivation(stage,d),stage)
        for stage in ['eval extracted=spath("object.Member")','eval extracted=spath(object.Member)',
                      'eval extracted=spath(other,"object.Member")','eval extracted=spath("_raw","object.Member")',
                      'eval extracted=spath(_raw,\'object.Member\')','eval extracted=spath(_raw,"object.member")',
                      'eval Extracted=spath(_raw,"object.Member")','eval extracted=spath(_raw,"object.Member",0)',
                      'eval extracted=spath(_raw,"object.Member")+"x"']:
            self.assertFalse(proves_derivation(stage,d),stage)

    def test_native_contract_accepts_eval_spath_without_rewriting(self):
        question=('Using only index=sample, sourcetype="audit:json", extract object.Member from the raw JSON into extracted '
                  'and count events grouped by extracted. Return exactly these columns: extracted count.')
        c=build_analyst_requirement_contract(question)
        good='search index=sample sourcetype="audit:json" | eval extracted=spath(_raw,"object.Member") | stats count by extracted'
        for query, expected in [(good,True),(good.replace('spath(_raw,','spath(other,'),False),
                                (good.replace('"object.Member"','"object.member"'),False),
                                (good.replace(' | eval extracted',' | eval _raw="wrong" | eval extracted'),False)]:
            result=evaluate_candidate_intent(c,{'query':query,'earliest_time':'-7d','latest_time':'now','row_limit':100})
            self.assertEqual(result['passed'],expected,result)

if __name__=='__main__':unittest.main()
