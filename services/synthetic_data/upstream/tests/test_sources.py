import copy,json,tempfile,time,unittest,tarfile,io,hashlib
from pathlib import Path
from unittest.mock import patch
from legionlab.sources.conf import parse
from legionlab.sources.registry import load,collisions,validate
from legionlab.sources.custom import profiles,generate_ta,compile_custom
from legionlab.sources.renderers import RECIPES,compile_real
from legionlab.sources.redaction import redact
from legionlab.sources.packages import compatible_version,inspect,materialize
from legionlab.sources.deployment import rollback_plan
from legionlab.sources.qualification import oracle,rows_equal,field
from legionlab.sources.transport import validate_window,ingest,raw_batches
from legionlab.canonical import canonical
from legionlab.models import GateError,LabError
ROOT=Path(__file__).resolve().parents[1]
class SourceTests(unittest.TestCase):
 def test_catalog_integrity_and_authority(self):
  p=load(ROOT/'registry/real.v1.json');self.assertGreaterEqual(len({x['canonical_sourcetype'] for x in p}),100);self.assertGreaterEqual(len({x['family'] for x in p}),15)
  for row in p:self.assertTrue(row['provenance']['authoritative_sources'])
 def test_no_unproven_ready(self):
  p=load(ROOT/'registry/real.v1.json')[0];p['statuses']['native']='READY';p['statuses']['native_receipt']=None
  with self.assertRaises(LabError):validate(p)
 def test_exact_glob_regex_collision(self):
  self.assertEqual(['cisco:*','cisco:asa'],collisions('cisco:asa',['cisco:*','cisco:asa','default','source::*']))
  self.assertEqual(['custom_[a-z]+'],collisions('custom_auth',['custom_[a-z]+']))
 def test_custom_collision_fails(self):
  with self.assertRaises(GateError):profiles(['acme_payments'],50)
 def test_fifty_custom_names_are_distinct(self):
  ps=profiles([],50);self.assertEqual(50,len({p['canonical_sourcetype'] for p in ps}));self.assertTrue(any(not p['canonical_sourcetype'].startswith('legionbench') for p in ps))
 def test_version_comparison(self):
  self.assertTrue(compatible_version('10.0.1','9.3','10.0.2'));self.assertFalse(compatible_version('9.2','9.3'));self.assertFalse(compatible_version('10.1','9.3','10.0.2'))
 def test_unknown_version_is_not_compatible(self):
  with self.assertRaises(GateError):compatible_version('latest')
 def test_credential_redaction_nested(self):
  s={'token':'secret-value','inputs':{'password':'another-secret'},'other':'token=12345678-1234-1234-1234-123456789abc'};r=json.dumps(redact(s));self.assertNotIn('secret-value',r);self.assertNotIn('another-secret',r);self.assertNotIn('12345678',r)
 def test_multiline_config_continuation(self):
  self.assertEqual('if(a,b,c)',parse('[a]\nEVAL-x = if(a,\\\nb,c)\n')['a']['EVAL-x'])
 def test_deterministic_real_raw_all_recipes(self):
  catalog=load(ROOT/'registry/real.v1.json')
  for recipe in RECIPES:
   p=next(p for p in catalog if p['canonical_sourcetype']==recipe.sourcetype and p['provider']['app_id']==recipe.provider)
   a=compile_real(p,3,1792726000);b=compile_real(p,3,1792726000);self.assertEqual(canonical(a),canonical(b));self.assertEqual(a['oracle'],oracle(a))
 def test_custom_generation_deterministic(self):
  for p in profiles([],50):self.assertEqual(canonical(compile_custom(p,7,1792726000)),canonical(compile_custom(p,7,1792726000)))
 def test_raw_formats_are_distinct_and_valid(self):
  ps=profiles([],50);self.assertEqual(8,len({p['raw_format'] for p in ps}))
  for p in ps:
   m=compile_custom(p,3,1792726000)
   if p['raw_format'] in ['json','nested_json']:json.loads(m['events'][0]['raw'])
   if p['raw_format']=='xml':__import__('xml.etree.ElementTree',fromlist=['fromstring']).fromstring(m['events'][0]['raw'])
 def test_custom_ta_is_passive_and_private(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'ta';r=generate_ta(profiles([],50),path);self.assertEqual(40,r['profiles']);self.assertFalse((path/'bin').exists());self.assertFalse((path/'default/inputs.conf').exists());self.assertIn('export = none',(path/'metadata/default.meta').read_text())
 def test_generated_regex_parses_own_raw_formats(self):
  import re
  ps=profiles([],50)
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'ta';generate_ta(ps,path);transforms=parse((path/'default/transforms.conf').read_text())
   for p in ps:
    key=p['profile_id']+'_extract'
    if key not in transforms:continue
    m=compile_custom(p,3,1792726000)
    for event in m['events']:
     match=re.search(transforms[key]['REGEX'],event['raw']);self.assertIsNotNone(match,(p['raw_format'],event['raw']));self.assertEqual(event['entity'],match.group(1));self.assertEqual(str(event['fields']['record_id']),match.group(5))
 def test_no_custom_ta_overwrite(self):
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaises(GateError):generate_ta(profiles([],50),Path(d))
 def test_field_injection_rejected(self):
  with self.assertRaises(GateError):field('actor | collect index=main')
 def test_raw_oracle_independent_of_native_and_compiler(self):
  m=compile_custom(profiles([],1)[0],3,1792726000)
  with patch('legionlab.native.NativeClient.execute',side_effect=AssertionError),patch('legionlab.compiler.pipeline',side_effect=AssertionError):self.assertEqual(m['oracle'],oracle(m))
 def test_native_precision_and_array_contract(self):
  self.assertTrue(rows_equal([{'x':['a','b'],'n':'2'}],[{'x':['a','b'],'n':'2.0'}],{'x':'array:string','n':'decimal'}));self.assertFalse(rows_equal([{'n':'9007199254740993'}],[{'n':'9007199254740992'}],{'n':'decimal'}))
 def test_raw_timestamp_bounds(self):
  c=json.loads((ROOT/'config/lab.v1.json').read_text());now=int(time.time());m=compile_custom(profiles([],1)[0],3,now-120);validate_window(m,c,now)
  with self.assertRaises(GateError):validate_window(m,c,now-500)
 def test_raw_namespace_guard_even_dry_run(self):
  c=json.loads((ROOT/'config/lab.v1.json').read_text());m=compile_custom(profiles([],1)[0],3,int(time.time())-120);m['index']='main'
  with self.assertRaises(GateError):ingest(c,None,None,m,'x',True)
 def test_rollback_ownership_and_changed_files(self):
  with self.assertRaises(GateError):rollback_plan({'owner':'other'}, {})
  receipt={'owner':'synthetic_splunk_lab_v1','host':'searchhead','app_id':'lab','file_hashes':{'a':'one'}}
  with self.assertRaises(GateError):rollback_plan(receipt,{'a':'two'})
  self.assertTrue(rollback_plan(receipt,{'a':'one'})['no_index_or_bucket_operations'])
 def test_package_hash_cannot_be_bypassed(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'ta.tgz';path.write_bytes(b'not a package')
   with self.assertRaises(GateError):inspect(path,{'sha256':'0'*64},'ta',[])
 def test_inspected_packages_keep_code_and_restart_blocks(self):
  p=json.loads((ROOT/'evidence/sourcetype-expansion/package-plan-TA-jira-cloud-add-on-for-splunk.json').read_text());self.assertFalse(p['eligible']);self.assertIn('DECLARED_RESTART_REQUIRED',p['reason_codes'])
 def test_safe_defender_inspection_has_no_binary(self):
  p=json.loads((ROOT/'evidence/sourcetype-expansion/package-plan-TA-microsoft-365-defender-advanced-hunting-add-on.json').read_text());self.assertTrue(p['eligible']);self.assertEqual([],p['native_binaries']);self.assertEqual([],p['executables'])

 def test_raw_batch_eof_preserves_exact_multiline_content(self):
  events=[{'raw':'first\n detail'}, {'raw':'second'}, {'raw':'third'}]
  batches=raw_batches(events,{'batch_bytes':40,'batch_events':2})
  self.assertEqual([(b'first\n detail\nsecond',2),(b'third',1)],batches)
  self.assertTrue(all(not body.endswith(b'\n') for body,count in batches))
 def test_raw_batch_limits_include_separators(self):
  batches=raw_batches([{'raw':'aaaa'},{'raw':'bbbb'}],{'batch_bytes':8,'batch_events':50})
  self.assertEqual([(b'aaaa',1),(b'bbbb',1)],batches)

 def test_custom_physical_field_cannot_inject_configuration(self):
  ps=profiles([],2);ps[1]['parsing']['physical_fields']['actor']='x\nEVAL-bad = 1'
  with tempfile.TemporaryDirectory() as d:
   with self.assertRaises(GateError):generate_ta(ps,Path(d)/'ta')
 def test_source_cli_requires_positive_bounded_count(self):
  from legionlab.sources.cli import generate_source
  with self.assertRaises(GateError):generate_source(ROOT,ROOT/'state',None,'source',1,1,1)
  with self.assertRaises(GateError):generate_source(ROOT,ROOT/'state',None,'fictional',0,1,1)
 def test_unreviewed_version_blocks_otherwise_passive_package(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/'p.tgz'
   with tarfile.open(path,'w:gz') as a:
    for name,value in {'p/default/app.conf':'[package]\nid = innocent\n[launcher]\nversion = 1.0.0\n','p/LICENSE':'Apache License'}.items():
     raw=value.encode();member=tarfile.TarInfo(name);member.size=len(raw);a.addfile(member,io.BytesIO(raw))
   provenance={'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'url':'https://codeload.github.com/splunk/test/tar.gz/'+'a'*40,'repository':'https://github.com/splunk/test','commit':'a'*40}
   result=inspect(path,provenance,'p',[]);self.assertFalse(result['eligible']);self.assertIn('VERSION_COMPATIBILITY_REVIEW_REQUIRED',result['reason_codes'])
 def test_install_rejects_modified_staged_manifest_before_network(self):
  from legionlab.sources.deployment import install
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);(p/'default').mkdir();(p/'default/app.conf').write_text('[package]\nid = lab\n')
   with patch('legionlab.sources.deployment.admin.api',side_effect=AssertionError):
    with self.assertRaises(GateError):install(p,'lab',{'file_hashes':{'default/app.conf':'different'}},p,True)

 def test_installer_checksum_only_change_is_distinct_from_knowledge_change(self):
  from legionlab.sources.deployment import verify_installer_metadata
  original='[install]\nstate = enabled\n[launcher]\nversion = 1.0.0\n'
  installed='[install]\nstate = enabled\ninstall_source_checksum = '+'a'*40+'\n[launcher]\nversion = 1.0.0\n'
  self.assertTrue(verify_installer_metadata(original,installed)['semantic_configuration_unchanged'])
  with self.assertRaises(GateError):verify_installer_metadata(original,installed.replace('version = 1.0.0','version = 2.0.0'))

 def test_malformed_nested_registry_contract_rejected(self):
  p=profiles([],1)[0];p['provider']='not-an-object'
  with self.assertRaises(LabError):validate(p)
 def test_ta_generation_cli_dry_run_has_no_files(self):
  from legionlab.sources.cli import dispatch
  from argparse import Namespace
  with tempfile.TemporaryDirectory() as d:
   destination=Path(d)/'ta'
   result,code=dispatch(Namespace(command='ta',ta_action='generate',destination=destination,dry_run=True),ROOT,ROOT/'state',{})
   self.assertEqual(0,code);self.assertEqual(0,result['writes']);self.assertFalse(destination.exists())
