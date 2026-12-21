"""Conceptual measure roles are not literal source names delivered to writer."""
import unittest
from analyst_requirements import build_analyst_requirement_contract, parse_analyst_requirement_contract, evaluate_candidate_requirements
QUESTION='Using only index=botsv3, sourcetype="aws:cloudtrail", count distinct API operation names grouped by AWS region. Return exactly these columns: awsRegion operations.'
class NativeSemanticMeasureBinding(unittest.TestCase):
 def test_wire_distinguishes_role_from_literal(self):
  contract=build_analyst_requirement_contract(QUESTION);payload=contract.to_dict();measure=payload['measures'][0]
  self.assertEqual(measure['semantic_role'],'operation');self.assertNotIn('field',measure)
  self.assertEqual(parse_analyst_requirement_contract(payload),contract)
  legacy=contract.to_dict();legacy['measures'][0]['field']=legacy['measures'][0].pop('semantic_role')
  self.assertEqual(parse_analyst_requirement_contract(legacy),contract)
  literal=build_analyst_requirement_contract(QUESTION.replace('API operation names','eventName')).to_dict()['measures'][0]
  self.assertEqual(literal['field'],'eventName');self.assertNotIn('semantic_role',literal)
 def test_only_verified_exact_source_satisfies_conceptual_measure(self):
  contract=build_analyst_requirement_contract(QUESTION)
  strategy={'roles':{'operation':{'semantic_role':'operation','binding_status':'verified','trusted_fields':['eventName']}}}
  for field,valid in [('eventName',True),('operation',False),('eventname',False),('eventSource',False)]:
   args={'query':f'search index=botsv3 sourcetype="aws:cloudtrail" | stats dc({field}) as operations by awsRegion','earliest_time':'-7d','latest_time':'now','row_limit':100}
   with self.subTest(field=field):self.assertEqual(evaluate_candidate_requirements(contract,args,field_strategy=strategy)['passed'],valid)
  args={'query':'search index=botsv3 sourcetype="aws:cloudtrail" | stats dc(operation) as operations by awsRegion','earliest_time':'-7d','latest_time':'now','row_limit':100}
  for unknown in (None,{}, {'roles':{'operation':{'semantic_role':'operation','binding_status':'unverified','trusted_fields':['operation']}}}):
   self.assertFalse(evaluate_candidate_requirements(contract,args,field_strategy=unknown)['passed'])
 def test_normalization_hint_requires_actual_source_provenance(self):
  contract=build_analyst_requirement_contract(QUESTION)
  strategy={'roles':{'operation':{'semantic_role':'operation','binding_status':'verified','trusted_fields':['eventName'],'normalization':{'output':'operation'}}}}
  for prefix,valid in [('',False),('eval operation=eventName | ',True),('eval operation=coalesce(eventName) | ',True),('eval operation=coalesce(eventName,eventSource) | ',False),('eval operation=eventName | eval operation=eventSource | ',False)]:
   args={'query':'search index=botsv3 sourcetype="aws:cloudtrail" | '+prefix+'stats dc(operation) as operations by awsRegion','earliest_time':'-7d','latest_time':'now','row_limit':100}
   with self.subTest(prefix=prefix):self.assertEqual(evaluate_candidate_requirements(contract,args,field_strategy=strategy)['passed'],valid)
 def test_explicit_literal_plan_alias_requires_lossless_source(self):
  import copy,json
  from pathlib import Path
  from analyst_requirements import validate_plan_requirements
  scenarios=json.loads((Path(__file__).resolve().parents[2]/'benchmarks/scenario_splits/generated/train.json').read_text())['scenarios']
  case=next(c for c in scenarios if c['id']=='scenario_62fe2ec005c1f0ea5dd1')
  contract=build_analyst_requirement_contract(case['question'])
  for source,valid in [('answers',True),('query',False),('Answers',False)]:
   plan=copy.deepcopy(case['reference_plan']);next(n for n in plan['normalizations'] if n['output']=='answer')['fields']=[source]
   with self.subTest(source=source):self.assertEqual(validate_plan_requirements(contract,plan,allow_unverified_semantic_aliases=True)['passed'],valid)
 def test_native_binding_preserves_literal_source_against_profile_aliases(self):
  from intent_scope import authoritative_scalar_plan
  from spl_plan_migration import compile_bound_analytical_plan
  for field,alias in [('host','hostname'),('src_ip','sourceip')]:
   question=f'Count non-null {field} values in index=audit in the last 20 minutes'
   contract=build_analyst_requirement_contract(question)
   candidate=compile_bound_analytical_plan(question,authoritative_scalar_plan(contract),field_bind={'index_expr':'index=audit','profile_native_fields':[field,alias]})
   self.assertIn(f'count({field})',candidate['tool_args']['query'])
   self.assertNotIn('coalesce(',candidate['tool_args']['query'])
if __name__=='__main__':unittest.main()
