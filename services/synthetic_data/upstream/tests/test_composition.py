import copy,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from legionlab.canonical import digest,canonical
from legionlab.models import GateError
from legionlab.composition.models import EnvironmentSpec,TASKS
from legionlab.composition.generator import generate
from legionlab.composition.oracle import reference
from legionlab.composition.compiler import normalize,pipeline,mutations
from legionlab.composition.sources import generate_ta
from legionlab.composition.qualification import persist,validate_environment

class CompositionTests(unittest.TestCase):
 def test_determinism_and_pool_identity(self):
  spec=EnvironmentSpec(44,1792760000);self.assertEqual(canonical(generate(spec)),canonical(generate(spec)))
  self.assertNotEqual(spec.environment_id,EnvironmentSpec(45,1792760000).environment_id)
  with self.assertRaises(GateError):EnvironmentSpec(44,1792760000,use_class='PROMOTION').validate()
 def test_graph_relationships_are_shared_and_adversarial(self):
  e=generate(EnvironmentSpec(44,1792760000));self.assertEqual(1,len({h['public_ip'] for h in e['entities']['hosts']}));self.assertLess(len({u['display_name'] for u in e['entities']['users']}),len(e['entities']['users']))
  self.assertTrue(any('duplicate_of'in o for o in e['observations']));self.assertTrue(any('session'not in o for o in e['observations']))
 def test_independent_oracle_does_not_use_native_or_compiler(self):
  e=generate(EnvironmentSpec(44,1792760000))
  with patch('legionlab.native.NativeClient.execute',side_effect=AssertionError),patch('legionlab.composition.compiler.pipeline',side_effect=AssertionError):
   for name in TASKS:self.assertTrue(reference(e['observations'],name))
 def test_before_after_auth_and_boundary_are_distinct(self):
  e=generate(EnvironmentSpec(44,1792760000));obs=e['observations'];answer=reference(obs,'auth_then_access');accepted={r['entity'] for r in answer}
  users={a['case']:a['principal'] for a in e['activities']};self.assertIn(users[0],accepted);self.assertNotIn(users[4],accepted);self.assertNotIn(users[11],accepted)
 def test_duplicates_do_not_change_cross_source_oracle(self):
  e=generate(EnvironmentSpec(45,1792760000));obs=e['observations']
  for name in TASKS:self.assertEqual(reference(obs,name),reference(obs+copy.deepcopy(obs),name))
 def test_all_sources_are_views_of_observations(self):
  e=generate(EnvironmentSpec(45,1792760000));self.assertEqual(len(e['observations']),sum(s['expected_count'] for s in e['sources']))
  for source in e['sources']:self.assertEqual(source['fixture']['fixture_hash'],digest(source['fixture']['events']))
 def test_all_fictional_and_hybrid_environment_modes(self):
  f=generate(EnvironmentSpec(44,1792760000,mode='fictional'));h=generate(EnvironmentSpec(44,1792760000));self.assertTrue(all(s['sourcetype'].startswith('labforge:') for s in f['sources']));self.assertEqual(3,sum(not s['sourcetype'].startswith('labforge:') for s in h['sources']))
 def test_no_manual_parser_in_reference_or_mutations(self):
  e=generate(EnvironmentSpec(45,1792760000));text=normalize(e['sources'])
  for name in TASKS:
   text+=pipeline(name)+''.join(m['pipeline'] for m in mutations(name));self.assertEqual(2,len(mutations(name)));self.assertTrue(all(m['pipeline']!=pipeline(name) for m in mutations(name)))
  self.assertNotIn('spath',text);self.assertNotIn(' rex ',text)
 def test_environment_ta_is_private_passive_and_collision_checked(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'app';r=generate_ta(p,[]);self.assertEqual(12,len(r['sourcetypes']));self.assertFalse((p/'bin').exists());self.assertFalse((p/'default/inputs.conf').exists());self.assertIn('export = none',(p/'metadata/default.meta').read_text())
   with self.assertRaises(GateError):generate_ta(Path(d)/'collision',['labforge:auth:*'])
 def test_immutable_environment_write_protection(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'env.json';persist(path,{'one':1});persist(path,{'one':1})
   with self.assertRaises(GateError):persist(path,{'one':2})
 def test_aggregate_quota_and_environment_tampering(self):
  root=Path(__file__).resolve().parents[1];c=json.loads((root/'config/lab.v1.json').read_text());e=generate(EnvironmentSpec(44,1792760000));e['spec']['seed']=55
  with self.assertRaises(GateError):validate_environment(e,c)
 def test_real_sources_require_vendor_derived_fields(self):
  e=generate(EnvironmentSpec(44,1792760000));auth=next(s for s in e['sources'] if s['role']=='auth');self.assertIn('action',auth['fixture']['fields']);proc=next(s for s in e['sources'] if s['role']=='process');self.assertIn('process_name',proc['fixture']['fields'])

 def test_every_window_mutation_has_a_constructed_counterexample(self):
  import dataclasses
  e=generate(EnvironmentSpec(44,1792760000))
  for name,contract in list(TASKS.items()):
   expected=reference(e['observations'],name)
   with patch.dict(TASKS,{name:dataclasses.replace(contract,window=1000)}):wrong=reference(e['observations'],name)
   self.assertNotEqual(expected,wrong,name)
 def test_vendor_report_id_is_a_native_integer(self):
  e=generate(EnvironmentSpec(44,1792760000))
  s=next(s for s in e['sources'] if s['role']=='process')
  for event in s['fixture']['events']:self.assertIs(type(json.loads(event['raw'])['properties']['ReportId']),int)
 def test_snapshot_timestamp_contract_does_not_accept_embedded_old_time(self):
  from legionlab.fidelity.timestamps import SnapshotContract,verify_collection
  c=SnapshotContract().to_dict();self.assertTrue(verify_collection([{'legionlab_epoch':'100','legionlab_indextime':'100'}],99,101,c));self.assertFalse(verify_collection([{'legionlab_epoch':'1','legionlab_indextime':'100'}],99,101,c))
 def test_snapshot_contract_rejects_unqualified_temporal_semantics(self):
  from legionlab.fidelity.timestamps import SnapshotContract
  with self.assertRaises(GateError):SnapshotContract(valid_operations=('oldest_embedded_date',)).validate()
 def test_sixteen_operation_raw_bridge_is_deterministic_and_independent(self):
  from legionlab.fidelity.semantics import fixture
  from legionlab.operations import OPERATIONS
  from legionlab.oracle import reference as independent
  for name in OPERATIONS:
   a=fixture(name,777,1792760000);b=fixture(name,777,1792760000);self.assertEqual(canonical(a),canonical(b));self.assertEqual(a['oracle'],independent(a['oracle_events'],a['oracle_environment'],a['operation']))
 def test_native_source_timezone_uses_declared_local_wall_clock(self):
  from legionlab.fidelity.adapters import sysstamp
  self.assertEqual('Oct 23 10:57:35',sysstamp(1792767455))

 def test_untrusted_mapping_cannot_become_a_search_command(self):
  root=Path(__file__).resolve().parents[1];c=json.loads((root/'config/lab.v1.json').read_text());e=generate(EnvironmentSpec(44,1792760000));e['sources'][0]['mapping']['src']='_raw | collect index=main';e['environment_hash']=digest({k:v for k,v in e.items() if k!='environment_hash'})
  with self.assertRaises(GateError):validate_environment(e,c)
 def test_aggregate_environment_event_quota_is_enforced(self):
  import time
  root=Path(__file__).resolve().parents[1];c=json.loads((root/'config/lab.v1.json').read_text());c['limits']['events_per_run']=10;e=generate(EnvironmentSpec(44,int(time.time())-2400))
  with self.assertRaises(GateError):validate_environment(e,c)

 def test_snapshot_clock_calibration_preserves_tight_residual_bounds(self):
  from legionlab.fidelity.timestamps import SnapshotContract,verify_collection
  clocks={'searchhead':{'offset_lower':24.8,'offset_upper':25.2},'pidx1':{'offset_lower':24.8,'offset_upper':25.2}}
  row={'legionlab_epoch':'125','legionlab_indextime':'125','splunk_server':'pidx1'}
  self.assertFalse(verify_collection([row],99,101,SnapshotContract().to_dict()));self.assertTrue(verify_collection([row],99,101,SnapshotContract().to_dict(),clocks));row['legionlab_epoch']='140';self.assertFalse(verify_collection([row],99,101,SnapshotContract().to_dict(),clocks))
 def test_versioned_environment_reproduction_is_byte_identical(self):
  for version in ['environment-composition/1.4','environment-composition/1.5','environment-composition/1.6']:
   a=generate(EnvironmentSpec(45,1792760000),version);b=generate(EnvironmentSpec(45,1792760000),version);self.assertEqual(canonical(a),canonical(b));self.assertEqual(version,a['generator_version'])

 def test_source_factory_dispatches_real_native_adapter(self):
  from legionlab.sources.factory import compile_profile
  from legionlab.sources.registry import load
  root=Path(__file__).resolve().parents[1];p=next(p for p in load(root/'registry/real.v1.json')if p['canonical_sourcetype']=='linux_secure');m=compile_profile(p,777,1792760000);self.assertIn('user',m['fields']);self.assertIn('Accepted publickey',m['events'][0]['raw']);self.assertNotIn('user=',m['events'][0]['raw'])
 def test_known_vendor_metadata_rewrite_is_not_native_approved(self):
  from legionlab.fidelity.adapters import ADAPTERS,compile_fixture
  from legionlab.sources.registry import load
  root=Path(__file__).resolve().parents[1];p=next(p for p in load(root/'registry/real.v1.json')if p['canonical_sourcetype']=='WinEventLog:Security');a=next(a for a in ADAPTERS if a.sourcetype==p['canonical_sourcetype']);self.assertFalse(compile_fixture(a,p,7,1792760000)['safety']['native_approved'])
 def test_snapshot_object_attributes_are_stable_and_reproducible(self):
  from legionlab.fidelity.timestamps import snapshot_fixture
  from legionlab.sources.registry import load
  root=Path(__file__).resolve().parents[1];p=next(p for p in load(root/'registry/real.v1.json')if p['canonical_sourcetype']=='aws:metadata');m=snapshot_fixture(p,7,1792760000);self.assertEqual(canonical(m),canonical(snapshot_fixture(p,7,1792760000)));objects={}
  for e in m['events']:objects.setdefault(e['entity'],set()).add(e['fields']['LaunchTime'])
  self.assertTrue(all(len(values)==1 for values in objects.values()))

 def test_same_timestamp_correlations_have_explicit_left_before_right_order(self):
  e=generate(EnvironmentSpec(44,1792760000));zero=[o for o in e['observations']if o['activity']=='activity-6'];times={o['role']:o['time']for o in zero};self.assertEqual(times['auth'],times['access']);self.assertEqual(times['process'],times['network']);self.assertIn('legionlab_role_order',pipeline('auth_then_access'));self.assertTrue(reference(e['observations'],'auth_then_access'))

 def test_per_event_extraction_cannot_pass_with_swapped_fields(self):
  from legionlab.sources.qualification import fields_match_events,rows_equal
  events=[{'raw':'first','fields':{'actor':'a'}},{'raw':'second','fields':{'actor':'b'}}];rows=[{'_raw':'first','actor':'b'},{'_raw':'second','actor':'a'}];contract={'actor':'string'}
  self.assertTrue(rows_equal([e['fields']for e in events],rows,contract));self.assertFalse(fields_match_events(events,rows,contract))
 def test_identical_raw_events_cannot_have_conflicting_field_contracts(self):
  from legionlab.sources.qualification import fields_match_events
  self.assertFalse(fields_match_events([{'raw':'one','fields':{'x':'a'}},{'raw':'one','fields':{'x':'b'}}],[{'_raw':'one','x':'a'},{'_raw':'one','x':'b'}],{'x':'string'}))

 def test_directory_snapshot_primary_ids_remain_stable_per_object(self):
  from legionlab.fidelity.timestamps import snapshot_fixture
  from legionlab.sources.registry import load
  root=Path(__file__).resolve().parents[1];p=next(p for p in load(root/'registry/real.v1.json')if p['canonical_sourcetype']=='azure:aad:user');m=snapshot_fixture(p,7,1792760000);ids={}
  for e in m['events']:ids.setdefault(e['entity'],set()).add(e['fields']['id'])
  self.assertTrue(all(len(v)==1 for v in ids.values()));self.assertEqual(len(ids),len({next(iter(v))for v in ids.values()}))
