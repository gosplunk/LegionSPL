"""Prove lossless arithmetic only after a supported native time-bin lineage."""
from copy import deepcopy
import os
import unittest
from unittest.mock import patch
from analyst_derivations import RequiredDerivation, query_epoch_bucket_proof
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from query_templates import _split_pipeline
from scripts.tests.test_native_analyst_contract import CASES, args, strategy
import langgraph_multi_model_soc as graph


class BinnedEpochIdentityTests(unittest.TestCase):
    def setUp(self):
        self.case = next(c for c in CASES if 'sixhour' in c['id'])
        self.contract = build_analyst_requirement_contract(self.case['question'])
        self.query = ('search index=botsv3 sourcetype="aws:cloudtrail" | bucket span=6h _time '
                      '| eval bucket_epoch=round(_time/3600,0)*3600 '
                      '| stats dc(eventName) as operations by bucket_epoch')

    def check(self, query):
        return evaluate_candidate_intent(self.contract, args(self.case, query), field_strategy=strategy(self.case))

    def test_exact_grid_identity_and_plain_preaggregate_copy(self):
        for expression in ['round(_time/3600,0)*3600', '(ROUND((_time / 7200),0)*7200)', '_time']:
            query = self.query.replace('round(_time/3600,0)*3600', expression)
            report = self.check(query)
            self.assertTrue(report['passed'], report['failures'])

    def test_rounding_without_supported_grid_is_not_equivalence(self):
        for old,new in [('round(_time/3600,0)*3600','round(_time/14400,0)*14400'),
                        ('span=6h','span=1h'), ('span=6h','span=6h aligntime=@d+1h'),
                        ('round(_time/3600,0)*3600','round(_time/3600,1)*3600'),
                        ('round(_time/3600,0)*3600','round(_time/3600,0)*3601'),
                        ('round(_time/3600,0)*3600','round((_time+1)/3600,0)*3600'),
                        ('round(_time/3600,0)*3600','round(other/3600,0)*3600'),
                        ('round(_time/3600,0)*3600','round(_time/3600,False)*3600'),
                        ('round(_time/3600,0)*3600','round(_time/3600,0)*3600+1'),
                        ('| bucket span=6h _time ',''),
                        ('| eval bucket_epoch','| eval _time=0 | eval bucket_epoch'),
                        ('| stats','| eval bucket_epoch=0 | stats'),
                        ('| stats','| fields - bucket_epoch | stats')]:
            with self.subTest(old=old,new=new):
                self.assertFalse(self.check(self.query.replace(old,new))['passed'])

    def test_arithmetic_proof_requires_bounded_original_absolute_time(self):
        d=RequiredDerivation('epoch_bucket','_time','segment',seconds=7200)
        stages=_split_pipeline('search index=alpha | bin _time span=2h | eval segment=round(_time/3600,0)*3600 | stats count by segment')
        self.assertTrue(query_epoch_bucket_proof(stages,d,time_bounds={'earliest':'0','latest':'20000'}))
        for bounds in [None,{'earliest':'-1','latest':'20000'},{'earliest':'0','latest':str(2**53)},
                       {'earliest':'2','latest':'1'},{'earliest':'-24h','latest':'now'},
                       {'earliest':'2026-01-01T00:00:00','latest':'2026-01-02T00:00:00'}]:
            self.assertFalse(query_epoch_bucket_proof(stages,d,time_bounds=bounds),bounds)

    def test_scope_measure_projection_and_field_case_remain_authoritative(self):
        for old,new in [('index=botsv3','index=other'),('dc(eventName)','count(eventName)'),
                        ('by bucket_epoch','by other'),('eval bucket_epoch','eval Bucket_epoch'),
                        ('_time/3600','_Time/3600')]:
            self.assertFalse(self.check(self.query.replace(old,new))['passed'])

    def test_actual_request_to_final_validation_preserves_candidate(self):
        profile={'indexes':[{'index':'botsv3','sourcetypes':['aws:cloudtrail']}],
                 'sourcetype_to_indexes':{'aws:cloudtrail':['botsv3']}}
        for query,accepted in [(self.query,True),(self.query.replace('span=6h','span=1h'),False),
                               (self.query+' | outputlookup forbidden.csv',False)]:
            with patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}),patch.object(graph,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile),patch.object(graph,'_apply_learning_assets',side_effect=lambda q,p:p),patch.object(graph,'_call_ollama_json',side_effect=AssertionError('no inference')):
                state=graph.ingest_question({'question':self.case['question']})
                plan={'selected_tool':'splunk_run_query','tool_args':args(self.case,query),'intent':'aws_cloudtrail_activity','source':'injected_control'}
                state.update(supported=True,writer_output=deepcopy(plan),final_plan=deepcopy(plan),field_strategy_output=strategy(self.case))
                result=graph.validate_final_plan_node(state)
            self.assertEqual(result['validation_ok'],accepted,result)
            if accepted:self.assertEqual(result['final_plan']['tool_args']['query'],query)
