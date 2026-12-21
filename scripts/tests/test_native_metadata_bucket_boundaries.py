"""Actual native request boundaries for metadata budgets and bucket proofs."""
from copy import deepcopy
import os
import unittest
from unittest.mock import patch
from analyst_derivations import RequiredDerivation, proves_derivation, _unwrap_expression_parentheses
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from scripts.tests.test_native_analyst_contract import CASES, args, strategy
import langgraph_multi_model_soc as graph
import spl_field_strategy as fields
import spl_field_discovery as discovery
from result_collection_budget import trusted_metadata_collection_limit

class NativeMetadataBoundaryTests(unittest.TestCase):
    def setUp(self): fields.clear_field_verification_cache()

    def test_native_rank_six_does_not_limit_inventory_but_resource_caps_do(self):
        case=next(c for c in CASES if 'top_protocol' in c['id'])
        for operator,caller,expected in [(200,None,200),(80,None,80),(200,10,10),(200,1,1)]:
            fields.clear_field_verification_cache()
            with patch('scripts.runtime_config.get_runtime_setting',return_value=str(operator)):
                state=graph.ingest_question({'question':case['question'],**({'requested_result_row_limit':caller} if caller else {})})
            state.update(planner_output={'tool_args':{'row_limit':6},'constraints':{'max_row_limit':6}},
                         field_bind_output={'intent':'windows_sysmon_network_activity','sourcetype':'XmlWinEventLog','indexes':['windows_sysmon'],'index_expr':'index=windows_sysmon'})
            calls=[]
            def response(arguments,**kw):
                calls.append((arguments,kw))
                return {'structured':{'results':[],'truncated':False,'total_rows':0}}
            with patch('minimal_question_to_answer.run_splunk_query_args',side_effect=response),patch.object(fields,'load_environment_profile',return_value={}):
                graph.field_strategy_node(state)
            inventory=[a for a,k in calls if k['intent']=='field_strategy_verification']
            self.assertEqual(len(inventory),1)
            self.assertEqual(inventory[0]['row_limit'],expected)
            self.assertIn('index="windows_sysmon"',inventory[0]['query'])
            self.assertEqual(state['result_collection_budget']['row_limit'],min(6,caller or 200,operator))

    def test_malformed_controller_authority_fails_closed(self):
        for budget in ({}, {'version':1,'owner':'native_request','row_limit':6,'operator_cap':200,'requested_limit':True}):
            with self.assertRaises(ValueError):trusted_metadata_collection_limit(budget)

    def test_adjacent_discovery_preserves_explicit_scope_and_inventory_cap(self):
        profile={'sourcetype_to_indexes':{'XmlWinEventLog':['windows_sysmon','unrelated']}}
        bound={'sourcetype':'XmlWinEventLog','indexes':['windows_sysmon'],'index_expr':'index=windows_sysmon'}
        with patch('minimal_question_to_answer.run_splunk_query_args',return_value={'structured':{'results':[{'field':'Protocol'}],'truncated':True,'total_rows':189}}) as backend:
            output=discovery.discover_fields_for_plan('Using only index=windows_sysmon sourcetype=XmlWinEventLog count events.',{'tool_args':{'row_limit':6}},profile=profile,bound=bound,include_raw_sample=False,max_row_limit=10)
        request=backend.call_args.args[0]
        self.assertEqual(request['row_limit'],10)
        self.assertNotIn('unrelated',request['query'])
        self.assertFalse(output['inventory_complete'])
        self.assertEqual(output['inventory_row_limit'],10)
        for invalid in (True,0,'10'):
            with patch('minimal_question_to_answer.run_splunk_query_args') as backend:
                with self.assertRaises(ValueError):discovery.discover_fields_for_plan('Count events.',{},profile=profile,bound=bound,max_row_limit=invalid)
                backend.assert_not_called()

    def test_raw_sample_uses_same_authoritative_scope_and_negation_is_not_broadened(self):
        profile={'sourcetype_to_indexes':{'XmlWinEventLog':['windows_sysmon','unrelated']}}
        bound={'sourcetype':'XmlWinEventLog','index_expr':'index=unrelated'}
        with patch.object(discovery,'_live_field_inventory',return_value=([{'field':'Protocol'}],'')) as inventory, patch.object(discovery,'_sample_raw_snippet',return_value='') as raw:
            discovery.discover_fields_for_plan('Only index=windows_sysmon sourcetype=XmlWinEventLog count events.',{},profile=profile,bound=bound)
        self.assertEqual(inventory.call_args.args[1],['windows_sysmon'])
        self.assertEqual(raw.call_args.args[0],'index="windows_sysmon"')
        for expression in ('not index=unrelated','NOT   index=unrelated','index=windows_sysmon AND NOT index=unrelated'):
            with patch('minimal_question_to_answer.run_splunk_query_args') as backend:
                discovery.discover_fields_for_plan('Count events.',{},profile=profile,bound={**bound,'index_expr':expression})
                backend.assert_not_called()


class NativeModuloBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.case=next(c for c in CASES if 'hourly' in c['id'])
        self.contract=build_analyst_requirement_contract(self.case['question'])
        self.query='search index=windows_sysmon sourcetype=XmlWinEventLog EventCode=3 | eval bucket_epoch = _time - (_time % 3600) | stats count by Protocol bucket_epoch | sort bucket_epoch | table bucket_epoch Protocol count'

    def test_exact_modulo_and_close_expression_domain_controls(self):
        d=RequiredDerivation('epoch_bucket','_time','bucket_epoch',seconds=3600)
        stage='eval bucket_epoch = _time - (_time % 3600)'
        self.assertFalse(proves_derivation(stage,d,time_bounds=self.contract.time))
        for bad in [stage.replace('% 3600','% 3601'),stage+' + 1',stage.replace('_time %','other %'),stage.replace('_time -','"_time" -')]:
            self.assertFalse(proves_derivation(bad,d,time_bounds=self.contract.time))
        for bounds in [None,{'earliest':'-7d','latest':'now'},{'earliest':'-1','latest':'10'},{'earliest':'1','latest':'1'},{'earliest':'2026-09-28T14:00:00','latest':'2026-09-29T14:00:00'}]:
            self.assertFalse(proves_derivation(stage,d,time_bounds=bounds))
        self.assertFalse(proves_derivation(stage.replace('_time','other'),RequiredDerivation('epoch_bucket','other','bucket_epoch',seconds=3600),time_bounds=self.contract.time))
        report=evaluate_candidate_intent(self.contract,args(self.case,self.query),field_strategy=strategy(self.case))
        self.assertFalse(report['passed'],report['failures'])
        self.assertEqual(report['semantic_disposition']['guardrail_disposition'], 'unproven_warning')

    def test_whole_expression_parentheses_preserve_typed_proof_and_domains(self):
        d=RequiredDerivation('epoch_bucket','_time','bucket_epoch',seconds=3600)
        expression='_time - (_time % 3600)'
        for wrapped in ['('+expression+')','((( '+expression+' )))']:
            stage='eval bucket_epoch='+wrapped
            self.assertFalse(proves_derivation(stage,d,time_bounds=self.contract.time))
            for bad in [stage.replace('% 3600','% 3601'), stage+' + 1', stage.replace('_time %','other %'), stage.replace('_time -','"_time" -'), stage[:-1], stage+')']:
                self.assertFalse(proves_derivation(bad,d,time_bounds=self.contract.time),bad)
            for bounds in [None,{'earliest':'-7d','latest':'now'},{'earliest':'-1','latest':'10'}, {'earliest':'2026-09-28T14:00:00','latest':'2026-09-29T14:00:00'}]:
                self.assertFalse(proves_derivation(stage,d,time_bounds=bounds))
        self.assertTrue(proves_derivation('eval bucket_epoch=((floor(_time/3600)*3600))',d,time_bounds=self.contract.time))

    def test_parenthesis_scanner_preserves_operands_and_quoted_literals(self):
        for expression in ['(a)+(b)', '(a) + 1', '("unterminated)', '(a))', '((a)']:
            self.assertEqual(_unwrap_expression_parentheses(expression),expression)
        self.assertEqual(_unwrap_expression_parentheses('(("a)\\"(b"))'),'"a)\\"(b"')
        self.assertEqual(_unwrap_expression_parentheses("(('_time'))"),"'_time'")
        self.assertEqual(_unwrap_expression_parentheses('(split(QueryName,"."))'),'split(QueryName,".")')

    def test_real_graph_preserves_supported_unknown_and_wrong_scope_distinctions(self):
        profile={'indexes':[{'index':'windows_sysmon','sourcetypes':['XmlWinEventLog']}],'sourcetype_to_indexes':{'XmlWinEventLog':['windows_sysmon']}}
        for kind,query in [('valid',self.query.replace('_time - (_time % 3600)','floor(_time/3600)*3600')),('unknown',self.query),('unknown',self.query.replace('_time - (_time % 3600)','(( _time - (_time % 3600) ))')),('unknown',self.query.replace('_time - (_time % 3600)','round(_time/3600)*3600')),('wrong',self.query.replace('EventCode=3','EventCode=22')),('unsafe',self.query+' | outputlookup forbidden.csv')]:
            with patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}),patch.object(graph,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile),patch.object(graph,'_apply_learning_assets',side_effect=lambda q,p:p),patch.object(graph,'_call_ollama_json',side_effect=AssertionError('no inference')):
                state=graph.ingest_question({'question':self.case['question']})
                plan={'selected_tool':'splunk_run_query','tool_args':args(self.case,query),'intent':'windows_sysmon_network_activity','source':'injected_control'}
                state.update(supported=True,writer_output=deepcopy(plan),final_plan=deepcopy(plan),field_strategy_output=strategy(self.case))
                result=graph.validate_final_plan_node(state)
            self.assertEqual(result['validation_ok'],kind=='valid',result)
            if kind=='valid':self.assertEqual(result['final_plan']['tool_args']['query'],query)
            if kind=='unknown':
                self.assertEqual(result['semantic_disposition_output']['guardrail_disposition'],'unproven_warning',result)
                self.assertFalse(result['semantic_disposition_output']['candidate_execution_allowed'])
            if kind=='wrong':self.assertIn(result['semantic_disposition_output']['guardrail_disposition'],('authority_block','semantic_contradiction'))

class SelectionProofDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.case=next(c for c in CASES if 'identity_nonservice' in c['id'])
        self.contract=build_analyst_requirement_contract(self.case['question'])
        self.query='search index=botsv3 sourcetype="aws:cloudtrail" NOT userIdentity.type=AWSService NOT eventSource=kms.amazonaws.com | stats count by userIdentity.type | rename userIdentity.type AS identity_type'

    def test_unknown_selection_does_not_claim_required_fields_are_absent(self):
        report=evaluate_candidate_intent(self.contract,args(self.case,self.query),field_strategy=strategy(self.case))
        self.assertFalse(report['passed'])
        self.assertIn('INTENT_SCOPE_UNPROVEN:negated_selection',report['failures'])
        self.assertFalse(any(reason.startswith('INTENT_SCOPE_REQUIRED_MISSING') for reason in report['failures']),report['failures'])
        self.assertEqual(report['semantic_disposition']['guardrail_disposition'],'unproven_warning')
        self.assertFalse(report['semantic_disposition']['candidate_execution_allowed'])

    def test_independent_scope_facts_and_contradictions_remain_recorded(self):
        for index in ['botsv3','unrelated']:
            query=self.query.replace('sourcetype="aws:cloudtrail" NOT','sourcetype="aws:cloudtrail" | search NOT').replace('index=botsv3','index='+index)
            report=evaluate_candidate_intent(self.contract,args(self.case,query),field_strategy=strategy(self.case))
            self.assertFalse(report['passed'])
            self.assertTrue(any(row['field']=='index' and row['value']==index for row in report['intent_scope']['restrictions']))
            if index=='unrelated':
                self.assertTrue(any(reason.startswith('INTENT_SCOPE_UNAUTHORIZED:') for reason in report['failures']),report['failures'])
            self.assertFalse(report['semantic_disposition']['candidate_execution_allowed'])

    def test_real_graph_unknown_selection_is_blocked_without_false_contradiction(self):
        profile={'indexes':[{'index':'botsv3','sourcetypes':['aws:cloudtrail']}],'sourcetype_to_indexes':{'aws:cloudtrail':['botsv3']}}
        with patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}),patch.object(graph,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile),patch.object(graph,'_apply_learning_assets',side_effect=lambda q,p:p),patch.object(graph,'_call_ollama_json',side_effect=AssertionError('no inference')):
            state=graph.ingest_question({'question':self.case['question']})
            plan={'selected_tool':'splunk_run_query','tool_args':args(self.case,self.query),'intent':'aws_cloudtrail_activity','source':'injected_control'}
            state.update(supported=True,writer_output=deepcopy(plan),final_plan=deepcopy(plan),field_strategy_output=strategy(self.case))
            result=graph.validate_final_plan_node(state)
        self.assertFalse(result['validation_ok'])
        self.assertEqual(result['semantic_disposition_output']['guardrail_disposition'],'unproven_warning')
        self.assertFalse(result['semantic_disposition_output']['candidate_execution_allowed'])
