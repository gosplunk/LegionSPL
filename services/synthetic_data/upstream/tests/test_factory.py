import unittest,tempfile,time,json,copy,dataclasses
from pathlib import Path
from unittest.mock import patch
from legionlab.factory.engine import Definition,realize,COMPLEXITIES,combination
from legionlab.factory.selection import population,select,coverage_tokens
from legionlab.factory.service import Consumer,coverage
from legionlab.factory.semantics import reference,pipeline,mutations
from legionlab.canonical import canonical,digest
from legionlab.models import GateError
from legionlab.safety import load_config
from legionlab.composition.qualification import validate_environment
ROOT=Path(__file__).resolve().parents[1]
class FactoryTests(unittest.TestCase):
 def test_deterministic_and_time_binding(self):
  d=Definition(12);a=realize(d,1700000000);b=realize(d,1700000000);self.assertEqual(canonical(a),canonical(b));self.assertNotEqual(a['environment_id'],realize(d,1700000001)['environment_id']);self.assertEqual(a['definition_id'],realize(d,1700000001)['definition_id'])
 def test_two_to_ten_sources_and_objective_complexity(self):
  for n in range(2,11):
   for c in COMPLEXITIES:
    e=realize(Definition(n,source_count=n,complexity=c),1700000000);self.assertEqual(n,len(e['sources']));self.assertEqual(n,len({s['sourcetype'] for s in e['sources']}));self.assertTrue(e['tasks']);self.assertIn('complexity_basis',e['features'])
 def test_chain_oracle_independent_and_duplicates(self):
  e=realize(Definition(22,source_count=10),1700000000)
  with patch('legionlab.native.NativeClient.execute',side_effect=AssertionError),patch('legionlab.factory.semantics.pipeline',side_effect=AssertionError):
   for t in e['tasks']:self.assertEqual(t['oracle'],reference(e['observations']*2,t['operation']))
 def test_raw_reference_has_no_manual_extraction(self):
  e=realize(Definition(2),1700000000)
  for t in e['tasks']:
   q=pipeline(t['operation']);self.assertNotIn('spath',q);self.assertNotIn(' rex ',q);self.assertEqual(2,len(mutations(t['operation'])))
 def test_all_chain_stages_required(self):
  e=realize(Definition(2),1700000000);t=next(t['operation'] for t in e['tasks'] if t['operation']['name']=='auth_process_network');self.assertTrue(reference(e['observations'],t));self.assertEqual([],reference([o for o in e['observations'] if o['role']!='process'],t))
 def test_recomputed_hash_does_not_trust_mapping(self):
  e=realize(Definition(2),int(time.time())-4000);e['sources'][0]['mapping']['src']='_raw | delete';e['environment_hash']=digest({k:v for k,v in e.items() if k!='environment_hash'})
  with self.assertRaises(GateError):validate_environment(e,load_config(ROOT/'config/lab.v1.json'))
 def test_pool_identity_disjoint(self):
  self.assertEqual(5,len({Definition(22,use_class=p).public_id() for p in ('DEVELOPMENT','TRAINING_GENERATION','PROMOTION','CONFIRMATION','DISPOSABLE_QUALIFICATION')}))
 def test_consumer_allowlist_and_filters(self):
  with tempfile.TemporaryDirectory() as tmp:
   c=Consumer(Path(tmp),{});m=c.register(Definition(2));self.assertNotIn('oracle',json.dumps(m));self.assertNotIn('reference_spl',json.dumps(m));self.assertEqual(1,len(c.list(complexity='COMPLEX')['environments']));self.assertEqual([],c.list(complexity='SIMPLE')['environments']);self.assertEqual('UNPREPARED',c.fixture(m['environment_id'])['status']);self.assertTrue(c.schemas(m['environment_id'])['sources'])
 def test_private_export_denied_even_by_known_id(self):
  with tempfile.TemporaryDirectory() as tmp:
   c=Consumer(Path(tmp),{})
   with self.assertRaises(GateError):c.register(Definition(2,use_class='PROMOTION'))
   self.assertEqual([],c.list()['environments'])
   for method in (c.metadata,c.schemas,c.receipts,c.fixture):
    with self.assertRaises(GateError):method(Definition(2,use_class='PROMOTION').public_id())
 def test_training_cannot_export_development(self):
  with tempfile.TemporaryDirectory() as tmp:
   c=Consumer(Path(tmp),{});eid=c.register(Definition(2))['environment_id'];training=Consumer(Path(tmp),{},'training')
   with self.assertRaises(GateError):training.metadata(eid)
 def test_path_traversal_denied(self):
  with self.assertRaises(GateError):Consumer(Path('/tmp'),{}).metadata('../../credentials')
 def test_coverage_selection_is_reproducible_and_explained(self):
  p=list(population(20));a=select(p,4);b=select(p,4);self.assertEqual([s['definition'] for s in a],[s['definition'] for s in b]);self.assertTrue(all(s['new_features'] for s in a));self.assertGreater(len(set().union(*(coverage_tokens(s['definition'].document()) for s in a))),len(coverage_tokens(a[0]['definition'].document())))
 def test_population_scale_definitions_without_native(self):
  docs=[d.document() for d in population(1000)];self.assertEqual(1000,len({d['environment_id'] for d in docs}));self.assertGreaterEqual(sum(len(d['tasks']) for d in docs),10000)
 def test_partial_and_failed_receipts_never_ready(self):
  with tempfile.TemporaryDirectory() as tmp:
   c=Consumer(Path(tmp),{});m=c.register(Definition(2));self.assertEqual([],c.qualified(m['environment_id'])['scenarios']);self.assertTrue(c.fixture(m['environment_id'])['regeneration_required'])
 def test_public_client_uses_only_cli_and_no_shell(self):
  from legionlab.consumer import Client,ConsumerError
  from subprocess import CompletedProcess
  client=Client('/provider/bin/legionlab')
  with patch('legionlab.consumer.subprocess.run',return_value=CompletedProcess([],0,'{"api_version":"legionlab.consumer/1","status":"OK"}','')) as run:
   self.assertEqual('OK',client.metadata('factory2_000000000000000000000000')['status']);self.assertNotIn('shell',run.call_args.kwargs);self.assertEqual('inspect',run.call_args.args[0][4])
  with patch('legionlab.consumer.subprocess.run',return_value=CompletedProcess([],4,'','denied')):
   with self.assertRaises(ConsumerError):client.metadata('id')
 def test_pagination_is_bounded(self):
  with tempfile.TemporaryDirectory() as tmp:
   c=Consumer(Path(tmp),{})
   for n in range(3):c.register(Definition(n))
   page=c.list(limit=2);self.assertEqual(3,page['total']);self.assertEqual(2,page['next_offset']);self.assertEqual(1,len(c.list(limit=2,offset=2)['environments']))
   with self.assertRaises(GateError):c.list(limit=100000)

 def test_effective_complexity_is_objective_not_requested_label(self):
  from legionlab.factory.service import objective_complexity
  d=Definition(2,complexity='SIMPLE',source_count=10).document()
  self.assertEqual('COMPLEX',objective_complexity(d['features'])['level'])
  d=Definition(2,complexity='SIMPLE',source_count=2).document()
  self.assertEqual('SIMPLE',objective_complexity(d['features'])['level'])
 def test_generated_definitions_are_not_qualified_by_catalog_membership(self):
  with tempfile.TemporaryDirectory() as tmp:
   c=Consumer(Path(tmp),{});m=c.register(Definition(91));self.assertEqual([],c.list(qualified_only=True)['environments']);self.assertEqual('USE_SEPARATE_QUALIFIED_SCENARIOS_ENDPOINT',m['qualification_status'])
