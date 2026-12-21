"""Native request-to-field-strategy controls without a model-created plan."""
import sys
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from spl_field_strategy import resolve_field_strategy, clear_field_verification_cache

QUESTION = ('Using only index=windows_sysmon, sourcetype="XmlWinEventLog", for EventCode 3, '
            'count distinct destination IP values grouped by Protocol. Return exactly these columns: '
            'Protocol destinations. Use the absolute time window from 2026-09-28 14:00:00 UTC '
            'to 2026-09-29 14:00:00 UTC.')
QUERY = 'search index=windows_sysmon sourcetype="XmlWinEventLog" EventCode=3 | stats dc(DestinationIp) as destinations by Protocol'

class RequestFieldStrategyTests(unittest.TestCase):
    def setUp(self):
        clear_field_verification_cache()
        self.requests = []

    def transport(self, args, **kwargs):
        self.requests.append((args, kwargs))
        if kwargs.get('intent') == 'source_native_sample':
            rows = [{'DestinationIp': ('192.0.2.1' if i % 2 else '198.51.100.2'),
                     'SourceIp': '203.0.113.9', 'EventCode': '3',
                     'Channel': 'Microsoft-Windows-Sysmon/Operational', 'Protocol': 'tcp'} for i in range(20)]
        elif kwargs.get('intent') == 'field_strategy_verification':
            rows = [{'field': f} for f in ('DestinationIp', 'SourceIp', 'EventCode', 'Channel', 'Protocol')]
        else:
            rows = [{'sampled_events': 20, 'populated_events': 20, 'recognized_events': 20,
                     'recognized_distinct': 2, 'required_literal_hits': 0,
                     'observed_values': ['192.0.2.1', '198.51.100.2'], 'mapped_channel_events': 20}]
        return {'structured': {'results': rows, 'total_rows': len(rows), 'truncated': False}}

    def strategy(self, question=QUESTION, planner=None, channel_ok=True):
        state = graph.ingest_question({'question': question})
        state.update(planner_output=planner or {}, field_bind_output={
            'intent': 'windows_sysmon_network_activity', 'sourcetype': 'XmlWinEventLog',
            'index_expr': 'index=windows_sysmon', 'indexes': ['windows_sysmon'],
            'dataset_locks': {'indexes': ['windows_sysmon'], 'sourcetypes': ['XmlWinEventLog']},
        })
        def response(args, **kw):
            result = self.transport(args, **kw)
            if not channel_ok and kw.get('intent', '').startswith('semantic_binding'):
                result['structured']['results'][0]['mapped_channel_events'] = 0
            return result
        with patch('minimal_question_to_answer.run_splunk_query_args', side_effect=response), \
             patch('spl_field_strategy.load_environment_profile', return_value={}), \
             patch('environment_profile.load_environment_profile', return_value={
                 'indexes': [{'index': 'windows_sysmon', 'sourcetypes': ['XmlWinEventLog']}]}):
            state.update(graph.field_bind_node(state))
            state.update(graph.field_strategy_node(state))
            while state.get('discovery_state') and not state['discovery_state']['done']:
                state.update(graph.discovery_step_node(state))
        return state

    def test_original_measure_drives_live_binding_without_planner(self):
        state = self.strategy()
        role = state['field_strategy_output']['roles']['dest_ip']
        self.assertEqual(role['binding_status'], 'verified')
        self.assertEqual(role['trusted_fields'], ['DestinationIp'])
        probe = next(args['query'] for args, kw in self.requests if kw.get('intent') == 'semantic_binding_dest_ip')
        self.assertIn('EventCode="3" | head ', probe)
        self.assertIn('Channel="Microsoft-Windows-Sysmon/Operational"', probe)
        self.assertIn('tostring(DestinationIp)', probe)
        # Splunk collapses duplicate stats expressions to their final alias.
        self.assertIn('count(eval(if(len(__agtsmith_ip)>0,1,null()))) as populated_events', probe)
        self.assertIn('sum(eval(if(len(__agtsmith_ip)>0,1,0))) as recognized_events', probe)
        args = {'query': QUERY, 'earliest_time': '1790604000', 'latest_time': '1790690400', 'row_limit': 100}
        self.assertTrue(evaluate_candidate_intent(state['analyst_requirement_contract'], args,
            field_strategy=state['field_strategy_output'])['passed'])
        args['query'] = QUERY.replace('dc(DestinationIp)', 'dc(SourceIp)')
        self.assertFalse(evaluate_candidate_intent(state['analyst_requirement_contract'], args,
            field_strategy=state['field_strategy_output'])['passed'])

    def test_invalid_planner_does_not_remove_required_role(self):
        state = self.strategy(planner={'analytical_plan': {}, 'analytical_plan_status': {'valid': False}})
        self.assertEqual(state['field_strategy_output']['roles']['dest_ip']['trusted_fields'], ['DestinationIp'])

    def test_wrong_channel_does_not_authorize_direction(self):
        state = self.strategy(channel_ok=False)
        role = state['field_strategy_output']['roles']['dest_ip']
        self.assertEqual(role['binding_status'], 'unresolved')
        self.assertIn('SEMANTIC_BINDING_EVENT_CHANNEL_UNPROVEN', role['reason_codes'])

    def test_missing_explicit_event_population_cannot_borrow_catalog_mapping(self):
        state = self.strategy(question=QUESTION.replace('for EventCode 3, ', ''))
        self.assertEqual(state['field_strategy_output']['roles']['dest_ip']['binding_status'], 'unresolved')

class OperationFieldStrategyTests(unittest.TestCase):
    def setUp(self):
        clear_field_verification_cache()

    def resolve(self, sourcetype="aws:cloudtrail", names=("eventName", "awsRegion")):
        question = f'Using only index=botsv3, sourcetype="{sourcetype}", count distinct API operation names grouped by AWS region.'
        contract = build_analyst_requirement_contract(question).to_dict()
        requests = []
        def transport(args, **kw):
            requests.append(args["query"])
            rows = ([{"field": name} for name in names] if kw.get("intent") == "field_strategy_verification"
                    else [{"sampled_events": 20, "populated_events": 20, "recognized_events": 20,
                           "recognized_distinct": 2, "observed_values": ["GetObject", "ListBuckets"]}])
            return {"structured": {"results": rows, "truncated": False, "total_rows": len(rows)}}
        with patch('minimal_question_to_answer.run_splunk_query_args', side_effect=transport), \
             patch('spl_field_strategy.load_environment_profile', return_value={}):
            result = resolve_field_strategy(question=question, planner_output={}, field_bind_output={
                "intent": "aws_cloudtrail_activity", "sourcetype": sourcetype,
                "indexes": ["botsv3"], "index_expr": "index=botsv3"}, analyst_requirement_contract=contract)
        return result, requests

    def test_conceptual_operation_uses_scoped_native_source(self):
        result, requests = self.resolve()
        role = result["roles"]["operation"]
        self.assertEqual(role["binding_status"], "verified")
        self.assertEqual(role["trusted_fields"], ["eventName"])
        self.assertTrue(any("tostring(eventName)" in query for query in requests))

    def test_same_name_unregistered_dataset_is_not_semantic_proof(self):
        result, _ = self.resolve(sourcetype="custom:event")
        self.assertEqual(result["roles"]["operation"]["binding_status"], "unresolved")

    def test_concept_name_alone_is_not_registered_source(self):
        result, _ = self.resolve(names=("operation", "awsRegion"))
        self.assertEqual(result["roles"]["operation"]["binding_status"], "unresolved")

if __name__ == '__main__':unittest.main()
