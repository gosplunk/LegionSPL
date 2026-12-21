"""Independent controls beyond same-index fixed cohort: cross-pairs and origin."""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from run_coverage_authority_cohort import fixture_inputs
from semantic_coverage_concepts import profile_revision
from environment_coverage_authority import TrustedCoverageRegistry
from analyst_execution_gate import require_analyst_query_authorized
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import authoritative_scalar_plan
from spl_plan_compiler import analytical_plan_to_tool_args

class CoverageExtraTests(unittest.TestCase):
    def setUp(self):
        self.case=json.loads((Path(__file__).resolve().parents[2]/'benchmarks/coverage_authority_public_v1.json').read_text())['cases'][0]
        self.inputs=fixture_inputs(self.case)
    def gate(self,question,query):
        c=build_analyst_requirement_contract(question)
        return require_analyst_query_authorized(question,{'query':query,'earliest_time':c.time.earliest,'latest_time':c.time.latest,'row_limit':100})
    def test_http_concept_is_independently_reviewed_not_auth_alias(self):
        cert=self.inputs.registry.reviewed_claims[0]
        http=replace(cert,concept='HTTP_ACTIVITY')
        inputs=replace(self.inputs,registry=TrustedCoverageRegistry((http,)),review_records=(replace(self.inputs.review_records[0],certificate=http),))
        question='Count all HTTP events in the last 20 minutes.'
        with patch('coverage_runtime._runtime_inputs',return_value=inputs):
            plan=authoritative_scalar_plan(build_analyst_requirement_contract(question))
            self.assertIsNotNone(plan)
            self.assertTrue(require_analyst_query_authorized(question,analytical_plan_to_tool_args(plan)['tool_args'])['passed'])
            with self.assertRaises(PermissionError):self.gate(self.case['question'],self.case['query'])
    def test_cross_index_sourcetype_products_do_not_equal_certified_union(self):
        profile=deepcopy(self.inputs.profile);profile['indexes']=[{'index':'one','sourcetypes':['auth:a','auth:b']},{'index':'two','sourcetypes':['auth:a','auth:b']}]
        old=self.inputs.registry.reviewed_claims[0]
        cert=replace(old,profile_revision=profile_revision(profile),datasets=(replace(old.datasets[0],index='one'),replace(old.datasets[1],index='two')))
        inputs=replace(self.inputs,profile=profile,registry=TrustedCoverageRegistry((cert,)),review_records=(replace(self.inputs.review_records[0],certificate=cert),))
        with patch('coverage_runtime._runtime_inputs',return_value=inputs):
            good='search (index=one sourcetype="auth:a") OR (index=two sourcetype="auth:b") | stats count as events'
            self.assertTrue(self.gate(self.case['question'],good)['passed'])
            bad='search (index=one sourcetype="auth:b") OR (index=two sourcetype="auth:a") | stats count as events'
            with self.assertRaises(PermissionError):self.gate(self.case['question'],bad)
    def test_state_and_binding_payload_cannot_create_review_authority(self):
        import langgraph_multi_model_soc as graph
        inputs=replace(self.inputs,registry=TrustedCoverageRegistry())
        with patch('coverage_runtime._runtime_inputs',return_value=inputs):
            state={'question':self.case['question'],'coverage_authority':{'authorized':True,'status':'COMPLETE'},'field_strategy_output':{'coverage_authority':self.inputs.registry.reviewed_claims[0]}}
            result=graph.guardrail_check(state)
            self.assertTrue(result['supported']);self.assertEqual(graph.route_after_guardrail(result),'planner')
            self.assertFalse(result['coverage_authority']['authorized'])
            self.assertFalse(result['semantic_disposition_output']['final_query_allowed'])
            with self.assertRaises(PermissionError):
                require_analyst_query_authorized(self.case['question'],{'query':self.case['query'],'earliest_time':self.case['earliest_time'],'latest_time':self.case['latest_time'],'row_limit':100},field_strategy=state['field_strategy_output'])
    def test_expired_record_and_non_exact_review_fail_even_with_registered_claim(self):
        for record in [replace(self.inputs.review_records[0],expires_at=(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()),replace(self.inputs.review_records[0],population_semantics='relevant_datasets_only')]:
            with self.subTest(record=record.population_semantics),patch('coverage_runtime._runtime_inputs',return_value=replace(self.inputs,review_records=(record,))):
                with self.assertRaises(PermissionError):self.gate(self.case['question'],self.case['query'])
    def test_malformed_inventory_and_unproven_source_or_datamodel_are_not_authority(self):
        malformed=replace(self.inputs,profile={**self.inputs.profile,'indexes':None})
        with patch('coverage_runtime._runtime_inputs',return_value=malformed),self.assertRaises(PermissionError):self.gate(self.case['question'],self.case['query'])
        old=self.inputs.registry.reviewed_claims[0]
        for field,value in [('source','one.log'),('datamodel','Authentication')]:
            cert=replace(old,datasets=(replace(old.datasets[0],**{field:value}),old.datasets[1]))
            inputs=replace(self.inputs,registry=TrustedCoverageRegistry((cert,)),review_records=(replace(self.inputs.review_records[0],certificate=cert),))
            with patch('coverage_runtime._runtime_inputs',return_value=inputs),self.assertRaises(PermissionError):self.gate(self.case['question'],self.case['query'])
    def test_base_certificate_does_not_certify_cross_dataset_qualifier_fields(self):
        with patch('coverage_runtime._runtime_inputs',return_value=self.inputs):
            # A global verified alias still cannot prove that every member uses
            # this field/value to represent failure, rather than silently losing B.
            args={'query':self.case['query'].replace(' | stats',' action=failure | stats'), 'earliest_time':'-20m','latest_time':'now','row_limit':100}
            with self.assertRaises(PermissionError):
                require_analyst_query_authorized('Count failed authentication events in the last 20 minutes.',args,field_strategy={'roles':{'authentication_outcome':{'trusted_fields':['action'],'binding_status':'verified'}}})

    def test_ambiguous_activity_count_does_not_silently_choose_event_measure(self):
        with patch('coverage_runtime._runtime_inputs',return_value=self.inputs):
            question='Count authentication activity in the last 20 minutes.'
            self.assertEqual(dict(build_analyst_requirement_contract(question).coverage_request)['operation'],'clarify_measure')
            with self.assertRaises(PermissionError):self.gate(question,self.case['query'])

    def test_concept_cannot_be_changed_under_authentic_question_hash(self):
        contract=build_analyst_requirement_contract(self.case['question']).to_dict()
        contract['coverage_request']['concept_id']='HTTP_ACTIVITY'
        with patch('coverage_runtime._runtime_inputs',return_value=self.inputs),self.assertRaises(PermissionError):
            require_analyst_query_authorized(self.case['question'],{'query':self.case['query'],'earliest_time':'-20m','latest_time':'now','row_limit':100},requirement_contract=contract)

if __name__=='__main__':unittest.main()
