"""Comma/space rename lists preserve simultaneous literal field identity."""
import copy
import os
import unittest
from unittest.mock import patch
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent, UnprovenScope
from intent_proof_transforms import literal_rename_pairs, rename_outputs, identity_rename
from scripts.tests.test_native_analyst_contract import CASES, args, strategy


class LiteralRenamePipelineProof(unittest.TestCase):
    def setUp(self):
        self.case = next(c for c in CASES if 'hourly' in c['id'])
        self.contract = build_analyst_requirement_contract(self.case['question'])
        self.query = 'search index=windows_sysmon sourcetype="XmlWinEventLog" EventCode=3 | bucket span=1h _time | stats count by _time Protocol | rename _time as bucket_epoch Protocol as Protocol count as count'

    def check(self, query):
        return evaluate_candidate_intent(self.contract, args(self.case, query), field_strategy=strategy(self.case))

    def test_alias_command_and_mixed_separators_preserve_hourly_epoch_values(self):
        for command in ['bucket span=1h _time', 'bin span=1h _time', 'bin _time span=60m']:
            for rename in ['_time as bucket_epoch Protocol as Protocol count as count', '_time as bucket_epoch, Protocol as Protocol, count as count', "'_time' AS bucket_epoch, Protocol AS Protocol count as count"]:
                query = self.query.replace('bucket span=1h _time', command).split('| rename')[0] + '| rename ' + rename
                self.assertTrue(self.check(query)['passed'], self.check(query)['failures'])

    def test_simultaneous_swaps_are_not_sequential_overwrites(self):
        visible, required = rename_outputs('a as b b as a', {'a', 'b', 'c'}, {'a'})
        self.assertEqual(visible, {'a', 'b', 'c'});self.assertEqual(required, {'b'})
        self.assertEqual(literal_rename_pairs('a as a b as b'), [('a', 'a'), ('b', 'b')])

    def test_malformed_and_conflicting_mappings_do_not_gain_proof(self):
        for expression in ['a as b trailing', 'a as b,', 'a as b,, c as d', 'a as b a as c', 'a as c b as c', 'a as b;', 'a AS', '* as x', 'a as bcas c']:
            with self.subTest(expression=expression), self.assertRaises(UnprovenScope):
                literal_rename_pairs(expression)
        for expression in ['missing as c', 'a as b']:
            with self.assertRaises(UnprovenScope):rename_outputs(expression, {'a', 'b'}, {'a'})

    def test_nearby_wrong_time_case_alias_and_population_still_fail(self):
        for old, new in [('span=1h', 'span=6h'), ('_time as bucket_epoch', '_time as different_epoch'), ('_time as bucket_epoch', '_time as Bucket_epoch'), ('Protocol as Protocol', 'Protocol as Other'), ('count as count', 'count as bucket_epoch'), ('EventCode=3', 'EventCode=22')]:
            self.assertFalse(self.check(self.query.replace(old, new))['passed'], (old, new))

    def test_exact_self_rename_preserves_open_schema_and_presence(self):
        from analyst_derivations import RequiredDerivation, proves_derivation
        for expression in ['a as a', 'a as a b as b', "'nested.Field' as nested.Field", 'Missing as Missing']:
            self.assertTrue(identity_rename(expression), expression)
        for expression in ['', 'a as A', 'a as a a as a', 'a as b b as b', '* as *', 'a as a trailing']:
            self.assertFalse(identity_rename(expression), expression)
        d=RequiredDerivation('split_element_length','Name','size',delimiter='.')
        stage='eval size=if(isnull(Name),"",len(mvindex(split(Name,"."),0)))'
        self.assertTrue(proves_derivation(stage,d,preceding_stages=['search index=x Name=*','rename Name as Name']))
        for prior in ['rename Name as name','eval Name=null()','rename Other as Name']:
            self.assertFalse(proves_derivation(stage,d,preceding_stages=['search index=x Name=*',prior]))

    def test_native_json_self_rename_does_not_poison_later_aggregate_schema(self):
        import langgraph_multi_model_soc as mm
        case=next(c for c in CASES if 'json_identity' in c['id'])
        query=case['reference_query'].replace('| spath path=', '| rename awsRegion as awsRegion | spath input=_raw ')
        profile={'indexes':[{'index':'botsv3','sourcetypes':['aws:cloudtrail']}], 'sourcetype_to_indexes':{'aws:cloudtrail':['botsv3']}}
        variants=[(query,True)]+[(query.replace('awsRegion as awsRegion',bad),False) for bad in
                    ['awsRegion as awsregion','awsRegion as awsRegion awsRegion as awsRegion', 'awsRegion as other', 'other as awsRegion', '* as *']]
        variants.append((query+' | fields - awsRegion',False))
        for candidate,expected in variants:
            with self.subTest(query=candidate), patch.dict(os.environ, {'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), patch.object(mm,'load_environment_profile',return_value=profile), patch('spl_structure_validate.load_environment_profile',return_value=profile), patch.object(mm,'_apply_learning_assets',side_effect=lambda question,plan:plan), patch.object(mm,'_call_ollama_json',side_effect=AssertionError('generation forbidden')):
                state=mm.ingest_question({'question':case['question']})
                plan={'selected_tool':'splunk_run_query','tool_args':args(case,candidate),'intent':'search','source':'injected_control'}
                state.update(supported=True,final_plan=copy.deepcopy(plan),writer_output=copy.deepcopy(plan),field_strategy_output=strategy(case))
                result=mm.validate_final_plan_node(state)
                self.assertEqual(result['validation_ok'],expected,result.get('validation_reason'))
                if expected:self.assertEqual(result['final_plan']['tool_args']['query'],candidate)

    def test_actual_native_final_validation_preserves_candidate_bytes(self):
        import langgraph_multi_model_soc as mm
        profile = {'indexes': [{'index': 'windows_sysmon', 'sourcetypes': ['XmlWinEventLog']}], 'sourcetype_to_indexes': {'XmlWinEventLog': ['windows_sysmon']}}
        with patch.dict(os.environ, {'LANGGRAPH_ENABLE_QUERY_REPAIR': '0', 'AGTSMITH_TEMPLATE_OVERRIDE': 'never'}), patch.object(mm, 'load_environment_profile', return_value=profile), patch('spl_structure_validate.load_environment_profile', return_value=profile), patch.object(mm, '_apply_learning_assets', side_effect=lambda question, plan: plan), patch.object(mm, '_call_ollama_json', side_effect=AssertionError('generation forbidden')):
            state = mm.ingest_question({'question': self.case['question']})
            plan = {'selected_tool': 'splunk_run_query', 'tool_args': args(self.case, self.query), 'intent': 'search', 'source': 'injected_control'}
            state.update(supported=True, final_plan=copy.deepcopy(plan), writer_output=copy.deepcopy(plan), field_strategy_output=strategy(self.case))
            result = mm.validate_final_plan_node(state)
            self.assertTrue(result['validation_ok'], result.get('validation_reason'))
            self.assertEqual(result['final_plan']['tool_args']['query'], self.query)


if __name__ == '__main__':unittest.main()
