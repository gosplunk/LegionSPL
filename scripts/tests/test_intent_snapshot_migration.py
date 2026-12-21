"""Independent migration adversaries and public serialization compatibility."""
import copy
import json
import unittest
from analyst_requirements import build_analyst_requirement_contract, AnalystRequirementContract
from migrate_intent_contract_snapshots import review_contract

class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.question='In index fixture sourcetype events, report distinct user cardinality by host.'
        self.new=build_analyst_requirement_contract(self.question).to_dict()
        self.old=copy.deepcopy(self.new);self.old.pop('population_authority')
        for m in self.old['measures']:
            if m['function']=='dc':
                m.pop('field',None);m.pop('semantic_role',None)
    def test_json_round_trip_preserves_full_authority(self):
        for question in (self.question,'Count all events in index=fixture.','Count malicious events in index=fixture.'):
            contract=build_analyst_requirement_contract(question)
            serialized=contract.to_dict()
            self.assertEqual(serialized,json.loads(json.dumps(serialized)))
            self.assertEqual(serialized,AnalystRequirementContract.from_dict(json.loads(json.dumps(serialized))).to_dict())
    def test_explicit_distinct_field_addition_is_reviewable(self):
        review=review_contract(self.question,self.old,self.new)
        self.assertTrue(review['approved'],review)
        self.assertEqual(review['measure_improvements'][0]['semantic_role'],'user')
    def test_optional_native_proof_preserves_legacy_schema_and_round_trips_when_present(self):
        self.assertNotIn('native_event_population_complete', self.new['population_authority'])
        native=build_analyst_requirement_contract('Show PowerShell process creation records in index=fixture over the last hour.').to_dict()
        self.assertIs(native['population_authority']['native_event_population_complete'], True)
        self.assertEqual(native, AnalystRequirementContract.from_dict(json.loads(json.dumps(native))).to_dict())
    def test_extension_does_not_hide_existing_semantic_drift(self):
        for key,value in [('dimensions',['source']),('predicates',[{'semantic_role':'host','operator':'eq','value':'alpha'}]),('required_outputs',[]),('measures',[])]:
            with self.subTest(key=key):
                new=copy.deepcopy(self.new);new[key]=value
                self.assertFalse(review_contract(self.question,self.old,new)['approved'])
    def test_wrong_measure_field_and_forged_population_are_refused(self):
        for mutate in ('field','semantic_role','restriction','hash','complete','native_complete','version'):
            with self.subTest(mutate=mutate):
                new=copy.deepcopy(self.new)
                if mutate=='field':new['measures'][0]['field']='target_user'
                if mutate=='semantic_role':new['measures'][0]['semantic_role']='target_user'
                if mutate=='restriction':new['population_authority']['predicates'].append({'field':'host','operator':'=','value':'alpha','authority':'USER_EXPLICIT'})
                if mutate=='hash':new['population_authority']['question_sha256']='forged'
                if mutate=='complete':new['population_authority']['scalar_population_complete']=True
                if mutate=='native_complete':new['population_authority']['native_event_population_complete']=True
                if mutate=='version':new['population_authority']['version']='999'
                self.assertFalse(review_contract(self.question,self.old,new)['approved'])
    def test_planner_inference_cannot_be_migrated_as_explicit_authority(self):
        new=copy.deepcopy(self.new);new['population_authority']['predicates'][0]['authority']='PLANNER_INFERRED'
        self.assertFalse(review_contract(self.question,self.old,new)['approved'])

if __name__=='__main__':unittest.main()
