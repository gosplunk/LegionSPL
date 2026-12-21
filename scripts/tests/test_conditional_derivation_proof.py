"""Grammar proofs use the actual prior selection, never evaluator field facts."""
import copy
import os
import unittest
from unittest.mock import patch
from analyst_derivations import RequiredDerivation, proves_derivation
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from scripts.tests.test_native_analyst_contract import CASES, args, strategy


class ConditionalDerivationProofTests(unittest.TestCase):
    def test_spath_positional_and_named_paths_preserve_exact_identity(self):
        derivation=RequiredDerivation('json_path','nested.Type','kind')
        for stage in ['spath input=_raw nested.Type output=kind', 'spath nested.Type output=kind',
                      'SPATH output=kind path=nested.Type input=_raw', 'spath "nested.Type" output=kind']:
            self.assertTrue(proves_derivation(stage,derivation),stage)
        for stage in ['spath input=other nested.Type output=kind','spath nested.type output=kind',
                      'spath nested.Type output=Kind','spath nested.Type nested.Type output=kind',
                      'spath nested.Type path=nested.Type output=kind','spath output=kind',
                      'spath nested.Type output=kind unknown=yes','spath "nested.Type output=kind']:
            self.assertFalse(proves_derivation(stage,derivation),stage)

    def test_conditional_presence_proof_and_nearby_unknown_forms(self):
        d=RequiredDerivation('split_element_length','payload.name','size',delimiter='.')
        inner='length(mvindex(split(\'payload.name\',"."),0))'
        prefix=['search index=events \'payload.name\'=*']
        for expr in [f'if(isnull(\'payload.name\'),"unused,()",{inner})',
                     f'if(isnotnull(\'payload.name\'),{inner},"unused")']:
            self.assertTrue(proves_derivation('eval size='+expr,d,preceding_stages=prefix))
        valid=f'eval size=if(isnull(\'payload.name\'),"",{inner})'
        for prior in [[], ['search index=events'], ['search index=events payload.name=""'],
                      ['search index=events (payload.name=* OR Other=1)'],
                      prefix+['eval payload.name=Other'], prefix+['rename payload.name as Other'],
                      ['search index=events NOT payload.name=""'],
                      ['search index=events payload.Name=*']]:
            self.assertFalse(proves_derivation(valid,d,preceding_stages=prior),prior)
        for expr in [valid.replace('isnull','mvcount'),valid.replace('isnull','isnotnull'),
                     valid.replace("isnull('payload.name')","isnull('other')"),
                     valid.replace('split(\'payload.name\',".")','split(\'payload.name\',",")'),
                     valid.replace(',0)',',1)'), valid.replace('eval size','eval Size'), valid.replace(',"",',',unknown_function(),')]:
            self.assertFalse(proves_derivation(expr,d,preceding_stages=prefix),expr)
        # Both disjuncts prove presence; no claim that either field is scalar.
        self.assertTrue(proves_derivation(valid,d,preceding_stages=['search index=events (payload.name=one OR payload.name=two)']))

    def test_condition_parser_is_bounded_and_preserves_quoted_literals(self):
        from analyst_derivations import _function_arguments
        self.assertEqual(_function_arguments('IF(isnull(F),"x,()",len(F))','if'),
                         ['isnull(F)','"x,()"','len(F)'])
        for expression in ['if(isnull(F),"x",len(F)))','if(isnull(F),"x,len(F))',
                           'if(isnull(F),,len(F))','if(isnull(F),"x",len(F)) + 1']:
            self.assertIsNone(_function_arguments(expression,'if'))
        d=RequiredDerivation('epoch_bucket','_time','bucket',seconds=3600)
        stage='eval bucket=if(isnotnull(_time),floor(_time/3600)*3600,0)'
        self.assertFalse(proves_derivation(stage,d,preceding_stages=['search index=x |bad']))
        self.assertTrue(proves_derivation(stage,d,preceding_stages=['search index=x _time=*']))

    def test_actual_ingest_to_final_validator_for_equivalent_forms(self):
        import langgraph_multi_model_soc as mm
        profile={'indexes':[{'index':'botsv3','sourcetypes':['aws:cloudtrail']},{'index':'windows_sysmon','sourcetypes':['XmlWinEventLog']}],
                 'sourcetype_to_indexes':{'aws:cloudtrail':['botsv3'],'XmlWinEventLog':['windows_sysmon']}}
        for marker in ('json_identity','dns_first'):
            case=next(c for c in CASES if marker in c['id'])
            query=case['reference_query']
            if marker=='json_identity':
                query=query.replace('path=userIdentity.type','input=_raw userIdentity.type')
                bad=[query.replace('userIdentity.type','userIdentity.arn'),query.replace('input=_raw','input=other'),query.replace('output=identity_kind','output=kind')]
            else:
                query=query.replace('len(mvindex(split(QueryName,"."),0))','if(isnull(QueryName),"",length(mvindex(split(QueryName,"."),0)))')
                bad=[query.replace('QueryName=*','Other=*'),query.replace('isnull(QueryName)','isnull(Other)'),query.replace('split(QueryName,".")','split(QueryName,",")'), query.replace(' QueryName=* QueryName!=""','').replace(' | stats',' | search QueryName=* QueryName!="" | stats'), query.replace(' | eval',' | eval QueryName=Other | eval')]
            self.assertNotEqual(query,case['reference_query'])
            for candidate,expected in [(query,True)]+[(item,False) for item in bad]:
                with self.subTest(case=case['id'],query=candidate), patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), \
                     patch.object(mm,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile), \
                     patch.object(mm,'_apply_learning_assets',side_effect=lambda question,plan:plan),patch.object(mm,'_call_ollama_json',side_effect=AssertionError('generation forbidden')):
                    state=mm.ingest_question({'question':case['question']})
                    plan={'selected_tool':'splunk_run_query','tool_args':args(case,candidate),'intent':'search','source':'injected_control'}
                    state.update(supported=True,writer_output=copy.deepcopy(plan),final_plan=copy.deepcopy(plan),field_strategy_output=strategy(case))
                    result=mm.validate_final_plan_node(state)
                    self.assertEqual(result['validation_ok'],expected,result.get('validation_reason'))
                    if expected:self.assertEqual(result['final_plan']['tool_args']['query'],candidate)

if __name__=='__main__':unittest.main()
