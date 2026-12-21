"""Advisory typed-plan repair skips preserve writer authority and all gates."""
import copy
import os
import unittest
from unittest.mock import patch
import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract,evaluate_candidate_requirements
from spl_prompt_packets import compact_planner_output
from spl_writer_prompt import build_writer_user_payload
validate_query_args = graph.validate_query_args
from scripts.tests.test_planner_binding_diagnostics import plan,QUESTION


class OptionalPlannerRepairRoutingTests(unittest.TestCase):
    def process(self,candidate,mode='prefer',question=QUESTION):
        contract=build_analyst_requirement_contract(question).to_dict()
        with patch.dict(os.environ,{'AGTSMITH_ANALYTICAL_PLANNER_MODE':mode}),patch.object(graph,'_call_ollama_json',return_value={'analytical_plan':copy.deepcopy(candidate)}) as call:
            output=graph._process_planner_analytical_plan(question,{'selected_tool':'splunk_run_query','intent':'unknown','analytical_plan':copy.deepcopy(candidate)},planner_model='assigned-local',requirement_contract=contract)
        return output,call.call_count,contract

    def test_prefer_observe_skip_only_invalid_optional_repair_without_authority(self):
        invalid=plan();invalid['analysis']['measures'][0]['name']='events'
        for mode in ('prefer','observe'):
            output,calls,_=self.process(invalid,mode)
            self.assertEqual(calls,0);status=output['analytical_plan_status']
            self.assertFalse(status['valid']);self.assertFalse(status['repair_attempted']);self.assertFalse(status['repair_succeeded'])
            self.assertEqual(status['repair_disposition'],'skipped_optional')
            self.assertNotIn('analytical_plan',output);self.assertEqual(output['analytical_plan_proposal'],invalid)
            self.assertEqual(output['planner_authority'],'advisory_unvalidated')

    def test_valid_first_plan_is_retained_and_enforce_still_attempts_repair(self):
        for mode in ('prefer','observe','enforce'):
            output,calls,_=self.process(plan(),mode);self.assertEqual(calls,0);self.assertTrue(output['analytical_plan_status']['valid']);self.assertIn('analytical_plan',output)
        invalid=plan();invalid['analysis']['measures'][0]['name']='events'
        output,calls,_=self.process(invalid,'enforce');self.assertEqual(calls,1)
        self.assertFalse(output['analytical_plan_status']['valid']);self.assertEqual(output['analytical_plan_status']['repair_disposition'],'failed_required')

    def test_native_failed_repair_and_skip_produce_identical_writer_payload(self):
        for invalid in (None,{},plan()):
            if invalid:invalid['analysis']['measures'][0]['name']='events'
            failed,count,contract=self.process(invalid,'enforce');skipped,skip_count,_=self.process(invalid,'prefer')
            self.assertEqual(count,1);self.assertEqual(skip_count,0)
            self.assertEqual(compact_planner_output(failed),compact_planner_output(skipped))
            shared={'question':QUESTION,'analyst_requirement_contract':contract,'compact':True,'allow_template_fallback':False,'field_bind_output':{'observed_fields':['Kind']},'field_strategy_output':{'status':'verified','literal_source_evidence':{'observed_fields':['Kind']}}}
            self.assertEqual(build_writer_user_payload(planner_output=failed,**shared),build_writer_user_payload(planner_output=skipped,**shared))

    def test_skip_does_not_change_contract_or_authorize_wrong_dataset_time_or_write(self):
        question=QUESTION+' Use the absolute time window from 2026-01-01 00:00:00 UTC to 2026-01-02 00:00:00 UTC.'
        invalid=plan();invalid['analysis']['measures'][0]['name']='events'
        output,_,contract=self.process(invalid,question=question)
        self.assertEqual(output['analytical_plan_status']['analyst_requirement_contract'],contract)
        base={'query':'search index=main Kind!=Service | stats count by Kind | rename Kind as identity_kind','earliest_time':'2026-01-01T00:00:00Z','latest_time':'2026-01-02T00:00:00Z','row_limit':100}
        self.assertTrue(validate_query_args(base,question=question)[0])
        for mutation in ({'query':base['query'].replace('index=main','index=other')},{'earliest_time':'-30d'},{'query':'search index=main | delete'}):
            with self.subTest(mutation=mutation):
                candidate={**base,**mutation}
                safety_ok=validate_query_args(candidate,question=question)[0]
                semantic_ok=evaluate_candidate_requirements(contract,candidate)['passed']
                self.assertFalse(safety_ok and semantic_ok)
                if 'earliest_time' in mutation:
                    self.assertIn('REQUIRED_TIME_WINDOW_MISMATCH',evaluate_candidate_requirements(contract,candidate)['failures'])

    def test_metadata_mismatch_still_requires_clarification_after_skip(self):
        contract=build_analyst_requirement_contract(QUESTION).to_dict()
        with patch.dict(os.environ,{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'prefer'}),patch.object(graph,'RAG_ENABLED',False),patch.object(graph,'_template_override_mode',return_value='never'),patch.object(graph,'_call_ollama_json',side_effect=AssertionError('no extra model call')):
            planned=graph._process_planner_analytical_plan(QUESTION,{'selected_tool':'splunk_get_info','intent':'unknown'},planner_model='assigned-local',requirement_contract=contract)
            result=graph.writer_node({'question':QUESTION,'planner_output':planned,'analyst_requirement_contract':contract})
        self.assertFalse(result['supported'])
        self.assertTrue(result['semantic_clarification']['required'])
        self.assertEqual(result['writer_output'],{})
        self.assertIn('PLANNER_TOOL_REQUEST_MISMATCH',result['semantic_clarification']['reasons'])

    def test_native_planner_stage_records_skipped_optional_not_success(self):
        invalid=plan();invalid['analysis']['measures'][0]['name']='events'
        with patch.dict(os.environ,{'AGTSMITH_ANALYTICAL_PLANNER_MODE':'prefer'}),patch.object(graph,'RAG_ENABLED',False),patch.object(graph,'_call_ollama_json',return_value={'selected_tool':'splunk_run_query','intent':'unknown','analytical_plan':invalid}) as call:
            output=graph.planner_node({'question':QUESTION,'analyst_requirement_contract':build_analyst_requirement_contract(QUESTION).to_dict()})
        self.assertEqual(call.call_count,1)
        self.assertEqual(output['planner_output']['analytical_plan_status']['repair_disposition'],'skipped_optional')
        self.assertIn('initial_plan_repair=skipped_optional',str(output['stage_logs']))

if __name__=='__main__':unittest.main()
