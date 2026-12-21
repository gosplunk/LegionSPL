"""Stats field syntax cannot borrow eval quoting or source identity."""
import copy
import os
import unittest
from unittest.mock import patch
from spl_field_expressions import literal_field_operand
from spl_semantic_coverage import _spl_measures
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from scripts.tests.test_native_analyst_contract import CASES,args,strategy,explicit_lexical_control


class StatsOperandContextTests(unittest.TestCase):
    def test_field_operand_quotes_are_context_specific_and_exact(self):
        for operand in ['Nested.Field','"Nested.Field"']:
            self.assertEqual(literal_field_operand(operand,context='stats'),'Nested.Field')
        for operand in ["'Nested.Field'",'"Nested.Field','Nested.Field"','eval(Nested.Field)','coalesce(a,b)']:
            self.assertIsNone(literal_field_operand(operand,context='stats'))
        for operand,field in [("'Nested.Field'",'Nested.Field'),('Field','Field')]:
            self.assertEqual(literal_field_operand(operand,context='eval'),field)
        for operand in ['Nested.Field','"Nested.Field"','"Field"',"''Field''"]:
            self.assertIsNone(literal_field_operand(operand,context='eval'))
        with self.assertRaises(ValueError):literal_field_operand('Field',context='unknown')

    def test_semantic_coverage_does_not_turn_unknown_field_into_event_count(self):
        for operand in ['Nested.Field','"Nested.Field"',"eval('Nested.Field')"]:
            self.assertEqual(_spl_measures('search index=x | stats dc('+operand+') as n'),{'dc:nested.field'})
        for operand in ["'Nested.Field'",'eval(Nested.Field)','eval("Nested.Field")']:
            self.assertNotEqual(_spl_measures('search index=x | stats dc('+operand+') as n'),{'dc:nested.field'})
        self.assertEqual(_spl_measures('search index=x | stats count'),{'count:*'})
        self.assertEqual(_spl_measures('search index=x | stats count(eval(status=500))'),{'count:*'})
        self.assertNotEqual(_spl_measures("search index=x | stats count('Field')"),{'count:*'})
        self.assertEqual(_spl_measures("search index=x | stats count(eval(if(status=500,'Nested.Field',null())))"),{'count:nested.field'})

    def test_real_ingest_and_final_gate_preserve_valid_forms_and_block_wrong_quotes(self):
        import langgraph_multi_model_soc as mm
        case=next(c for c in CASES if 'rarest' in c['id'])
        profile={'indexes':[{'index':'botsv3','sourcetypes':['aws:cloudtrail']}], 'sourcetype_to_indexes':{'aws:cloudtrail':['botsv3']}}
        variants=[(operand,True) for operand in ['userIdentity.arn','"userIdentity.arn"',"eval('userIdentity.arn')"]]
        variants += [(operand,False) for operand in ["'userIdentity.arn'",'eval(userIdentity.arn)','eval("userIdentity.arn")','"useridentity.arn"',"eval('userIdentity.principalId')"]]
        for operand,expected in variants:
            query=explicit_lexical_control(case,case['reference_query']).replace('dc(userIdentity.arn)','dc('+operand+')')
            with self.subTest(operand=operand),patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}),patch.object(mm,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile),patch.object(mm,'_apply_learning_assets',side_effect=lambda question,plan:plan),patch.object(mm,'_call_ollama_json',side_effect=AssertionError('generation forbidden')):
                state=mm.ingest_question({'question':case['question']})
                plan={'selected_tool':'splunk_run_query','tool_args':args(case,query),'intent':'search','source':'injected_control'}
                state.update(supported=True,final_plan=copy.deepcopy(plan),writer_output=copy.deepcopy(plan),field_strategy_output=strategy(case))
                result=mm.validate_final_plan_node(state)
                self.assertEqual(result['validation_ok'],expected,result.get('validation_reason'))
                if expected:self.assertEqual(result['final_plan']['tool_args']['query'],query)

    def test_wrong_operand_cannot_satisfy_required_measure_or_ranking(self):
        case=next(c for c in CASES if 'rarest' in c['id'])
        query=explicit_lexical_control(case,case['reference_query']).replace('dc(userIdentity.arn)',"dc('userIdentity.arn')")
        report=evaluate_candidate_intent(build_analyst_requirement_contract(case['question']),args(case,query),field_strategy=strategy(case))
        self.assertFalse(report['passed'])
        self.assertTrue(any('REQUIRED_MEASURE_MISSING' in item for item in report['failures']))
        # Omit the explicit primary output alias to exercise metric-derived
        # ranking proof, rather than the independent exact-sort requirement.
        question=case['question'].replace('order principals ascending, then eventName alphabetically ascending.','')
        contract=build_analyst_requirement_contract(question)
        self.assertTrue(evaluate_candidate_intent(contract,args(case,case['reference_query']),field_strategy=strategy(case))['passed'])
        ranked=evaluate_candidate_intent(contract,args(case,query),field_strategy=strategy(case))
        self.assertTrue(any('REQUIRED_RANKING_MEASURE_MISMATCH' in item for item in ranked['failures']))

if __name__=='__main__':unittest.main()
