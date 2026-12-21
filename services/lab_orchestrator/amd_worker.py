"""Pinned native AMD CPU data checks. Existing model qualification STOP is binding."""
import base64
import hashlib
import json
from pathlib import Path
from . import transport

PINS = {
    'code/runtime_v2.py':'75ac7fd88ad40ad48052e44f6a80c84a08644d33b1b34147180589d381692cc6',
    'code/capacity_smoke.py':'0b8cfbdf0797b19583626682ebc1349600b35f6bd649ea9afd00226b8aac3e0b',
    'code/qualified_training.py':'771fc4710d32a9d500a3c5a2f09ea1d5ebc3ad89bc213965b200794ff6b89c6c',
    'smoke/RECIPE.json':'66a3d939eb054b62b66ce3515688c600c33c47fde2cb53a0d9848dece496308d',
    'evidence/WORKER_RESULT.json':'26140f0a1d11808d07e6d7a461f344edda8bc1a8cd48b1b80cf37df9bbcdc822',
}
ROOT='/home/operator/legionspl-amd-worker'
CHECK = r'''
import ast,base64,hashlib,json,os,platform,sys
from pathlib import Path
p=json.load(sys.stdin);root=Path('/home/operator/legionspl-amd-worker')
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
for name,pin in p['pins'].items():
 assert sha(root/name)==pin,'Worker contract source changed'
manifest_bytes=base64.b64decode(p['manifest'],validate=True);data=base64.b64decode(p['data'],validate=True)
assert hashlib.sha256(manifest_bytes).hexdigest()==p['manifest_sha256'] and hashlib.sha256(data).hexdigest()==p['data_sha256'],'Transfer checksum differs'
m=json.loads(manifest_bytes);assert m['model_config']['id']=='granite42-3b','Exact Granite worker model required'
assert set(m['selection']['splits'].values())=={'train'} and m['protected_answers_in_training'] is False,'Training split boundary differs'
assert hashlib.sha256(data).hexdigest()==m['files']['train.jsonl']
rows=[json.loads(line) for line in data.splitlines() if line];assert [r['id'] for r in rows]==m['selection']['selected_ids']
stage=root/'legion-controller-staging'/p['manifest_sha256'];stage.mkdir(mode=0o700,parents=True,exist_ok=True)
for name,body in [('export.json',manifest_bytes),('train.jsonl',data)]:
 path=stage/name
 try:fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 except FileExistsError:assert not path.is_symlink() and path.read_bytes()==body,'Staged immutable packet differs'
 else:
  with os.fdopen(fd,'wb') as f:f.write(body);f.flush();os.fsync(f.fileno())
assert sha(stage/'train.jsonl')==p['data_sha256']
# Execute only the installed CPU tokenizer; no model-loader, optimizer, CUDA or HIP initialization.
from transformers import AutoTokenizer
revision=m['model_config']['tokenizer_revision'];snapshot=root/'base/models--ibm-granite--granite-4.2-3b/snapshots'/revision
assert snapshot.is_dir(),'Exact installed tokenizer revision absent'
actual_files={}
for name in ['tokenizer.json','tokenizer_config.json','special_tokens_map.json','vocab.json','merges.txt','chat_template.jinja','config.json']:
 path=snapshot/name;actual_files[name]=sha(path);assert actual_files[name]==m['model_config']['tokenizer_files'][name],'Tokenizer source bytes differ'
tok=AutoTokenizer.from_pretrained(str(snapshot),local_files_only=True,trust_remote_code=False)
assert hashlib.sha256(tok.chat_template.encode()).hexdigest()==m['model_config']['chat_template_sha256']
cap=m['sequence_profile']['max_complete_tokens'];kwargs=m['model_config']['template_kwargs'];mask_digests=[];eos=0;json_targets=0
for row in rows:
 text=tok.apply_chat_template(row['messages'],tokenize=False,add_generation_prompt=False,**kwargs)
 ids=tok.apply_chat_template(row['messages'],tokenize=True,add_generation_prompt=False,**kwargs)
 prefix=tok.apply_chat_template(row['messages'][:-1],tokenize=True,add_generation_prompt=True,**kwargs)
 assert text==row['text'] and ids==row['input_ids'] and ids[:len(prefix)]==prefix and len(prefix)==row['completion_start'],'Actual tokenizer/template reconstruction differs'
 assert len(ids)<=cap and len(ids)>len(prefix)>0,'Sequence or boundary differs'
 labels=[-100]*len(prefix)+ids[len(prefix):]
 assert all(v==-100 for v in labels[:len(prefix)]) and labels[len(prefix):]==ids[len(prefix):]
 eos+=int(ids[-1]==tok.eos_token_id)
 mask_digests.append(hashlib.sha256(json.dumps(labels,separators=(',',':')).encode()).hexdigest())
 try:json.loads(row['messages'][-1]['content']);json_targets+=1
 except (ValueError,TypeError):pass
# Run the real installed worker's raw input assertion on this frozen export.
# The smoke module itself is NEVER imported: its top-level body loads a model and trains.
source=(root/'code/capacity_smoke.py').read_text();tree=ast.parse(source)
checks=[n for n in ast.walk(tree) if isinstance(n,ast.Assert) and "row['training_admitted']" in ast.get_source_segment(source,n) and '1029' in ast.get_source_segment(source,n)]
assert len(checks)==1,'Installed worker input assertion changed'
try:
 exec(compile(ast.fix_missing_locations(ast.Module(body=checks,type_ignores=[])),str(root/'code/capacity_smoke.py'),'exec'),{'row':rows[0]})
 loader={'result':'ACCEPTED_RAW_ROW'}
except (KeyError,AssertionError) as error:
 loader={'result':'REJECTED_RAW_ROW','error_type':type(error).__name__,'missing_field':str(error).strip("'") if isinstance(error,KeyError) else None}
torch=sys.modules.get('torch');assert torch is None or not torch.cuda.is_initialized(),'GPU initialization is forbidden in data check'
worker=json.loads((root/'evidence/WORKER_RESULT.json').read_text());recipe=json.loads((root/'smoke/RECIPE.json').read_text())
report={'schema_version':'LEGION_NATIVE_WORKER_DATA_CHECK_V1','checker_sha256':p['checker_sha256'],'worker':'granite-amd','hostname':platform.node(),'account':__import__('getpass').getuser(),
 'actual_worker_staging':str(stage),'manifest_sha256':p['manifest_sha256'],'train_sha256':p['data_sha256'],'transfer_hashes_verified':True,
 'tokenizer_revision':revision,'tokenizer_files':actual_files,'chat_template_sha256':m['model_config']['chat_template_sha256'],
 'actual_tokenizer_examples_checked':len(rows),'sequence_cap':cap,'maximum_complete_tokens':max(len(r['input_ids']) for r in rows),'truncated_examples':0,
 'split':'train','actual_worker_input_assertion':loader,'worker_required_row_fields':['split','training_admitted','input_ids','labels'],
 'missing_native_row_fields':sorted(set(['split','training_admitted','input_ids','labels'])-set(rows[0])),
 'loss_mask_projection_checked':len(rows),'loss_mask_projection_sha256':hashlib.sha256(json.dumps(mask_digests,separators=(',',':')).encode()).hexdigest(),
 'loss_mask_scope':'CPU completion_start projection checked; frozen export has no native labels, so this does not admit a worker training row',
 'eos_supervised_examples':eos,'worker_padding':'microbatch1, packing false, no padding in installed worker batch path',
 'worker_output_contract':recipe['supervision'],'curriculum_json_targets':json_targets,'curriculum_output_contract':m['model_config']['output_contract'],
 'worker_recipe_sequence_ceiling':recipe['max_sequence_length'],'gpu_capacity_qualified':False,'retained_worker_status':worker['result'],
 'retained_worker_eligible_for_training':worker['eligible_for_training'],'contract_pins':p['pins'],
 'python':sys.version.split()[0],'actual_package_versions':{name:__import__('importlib.metadata',fromlist=['version']).version(name) for name in ['torch','transformers','tokenizers','peft','bitsandbytes']},'model_loaded':False,'gpu_initialized':False,'optimizer_steps':0,'training_started':False,
 'outcome':'blocked','code':'WORKER_DATA_LOADER_REJECTS_FROZEN_EXPORT',
 'remaining_gates':['Owner-approved existing worker data-loader mapping for query/clarification/explanation targets and native row fields',
                    'Worker requires supervised terminal EOS; current complete frozen template sequences do not end in its EOS token',
                    'Preserved AMD frozen-NF4 identity STOP; no model reconstruction retry or training readiness claimed'],
 'scope':'REAL native non-WSL worker CPU tokenizer/template/input-assertion check; no model, optimizer, GPU or training; projection is diagnostic only'}
encoded=json.dumps(report,sort_keys=True,indent=2)+'\n';out=stage/('compatibility-'+p['checker_sha256'][:16]+'.json')
if out.exists():assert out.read_text()==encoded,'Immutable worker report differs'
else:out.write_text(encoded)
report['worker_receipt']=str(out);report['worker_receipt_sha256']=sha(out)
print(json.dumps(report))
'''


def legacy_check(packet):
    # Exact model is enforced remotely too; source paths and executable are compiled.
    payload={**packet,'pins':PINS,'checker_sha256':hashlib.sha256(CHECK.encode()).hexdigest()}
    loader=('import sys,json,io; p=json.load(sys.stdin); '
            'sys.stdin=io.StringIO(json.dumps(p["payload"])); '
            'exec(compile(p["code"],"<legion-amd-data-check>","exec"),{"__name__":"__main__"})')
    raw=transport.execute('granite-amd',['timeout','85','env','HF_HUB_OFFLINE=1','TRANSFORMERS_OFFLINE=1','CUDA_VISIBLE_DEVICES=','HIP_VISIBLE_DEVICES=',
                         ROOT+'/venv/bin/python','-c',loader],input_data=json.dumps({'code':CHECK,'payload':payload}).encode(),timeout=90)
    return json.loads(raw)


PROFILE_CHECK = r'''
import base64,hashlib,json,os,platform,re,sys,time
from pathlib import Path
p=json.load(sys.stdin);root=Path('/home/operator/legionspl-amd-worker')
def require(ok,message):
 if not ok:raise ValueError(message)
require(sys.flags.optimize==0,'CPU validation assertions must be enabled')
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def directory(path):
 require(not path.is_symlink(),'Symlink directory refused')
 path.mkdir(mode=0o700,parents=False,exist_ok=True)
 require(path.is_dir() and path.resolve().is_relative_to(root.resolve()),'Unsafe worker directory')
def immutable(path,data):
 try:fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 except FileExistsError:require(not path.is_symlink() and path.read_bytes()==data,'Immutable worker member differs')
 else:
  with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
for name,pin in p['pins'].items():require(sha(root/name)==pin,'Historical worker contract changed')
require(re.fullmatch(r'lab_[a-f0-9]{32}',p['job_id']) is not None,'Attributable controller job required')
require(set(p['profile_files'])=={'loader.py','validate.py','admission.json','profile.json'},'Unregistered profile member')
parent=root/'curriculum_profiles';directory(parent)
profile=parent/'granite42-short512-v1.0.1';directory(profile)
for name,encoded in p['profile_files'].items():
 data=base64.b64decode(encoded,validate=True)
 require(hashlib.sha256(data).hexdigest()==p['profile_files_sha256'][name],'Profile transfer differs')
 immutable(profile/name,data)
profile_manifest=json.loads((profile/'profile.json').read_text())
require(profile_manifest['id']=='legion-granite42-short512-v1.0.1' and profile_manifest['version']=='1.0.1','Profile version differs')
require(profile_manifest['authority_reader_sha256']==p['authority_reader_sha256'],'Authority reader differs')
require(sha(profile/'admission.json')==p['verified_admission_sha256']==profile_manifest['admission_sha256'],'Admission projection differs')
for name,pin in profile_manifest['files'].items():require(name in p['profile_files'] and sha(profile/name)==pin,'Installed profile member differs')
directory(root/'legion-controller-staging')
stage=root/'legion-controller-staging'/p['manifest_sha256'];directory(stage)
for name,key,pin in [('export.json','manifest','manifest_sha256'),('train.jsonl','data','data_sha256')]:
 data=base64.b64decode(p[key],validate=True)
 require(hashlib.sha256(data).hexdigest()==p[pin],'Export transfer differs')
 immutable(stage/name,data)
context={'job_id':p['job_id'],'profile_files_sha256':p['profile_files_sha256'],
         'manifest_sha256':p['manifest_sha256'],'train_sha256':p['data_sha256'],
         'verified_admission_sha256':p['verified_admission_sha256'],'authority_reader_sha256':p['authority_reader_sha256']}
directory(profile/'receipts');out=profile/'receipts'/(p['job_id']+'.json')
if out.exists():
 require(not out.is_symlink(),'Receipt symlink refused')
 report=json.loads(out.read_text());require(report['receipt_context']==context,'Retained receipt context differs')
else:
 start=time.time();sys.path.insert(0,str(profile))
 from validate import verify
 snapshot=root/'base/models--ibm-granite--granite-4.2-3b/snapshots/e459acceac81e5fe67c07d9cfc72329a332e7eb1'
 report=verify(stage,snapshot,profile)
 for name,pin in p['pins'].items():require(sha(root/name)==pin,'Historical contract changed during CPU validation')
 worker=json.loads((root/'evidence/WORKER_RESULT.json').read_text())
 report.update(receipt_context=context,job_id=p['job_id'],hostname=platform.node(),account=__import__('getpass').getuser(),
               profile_source_hashes=p['profile_files_sha256'],actual_worker_staging=str(stage),actual_worker_profile=str(profile),
               contract_pins=p['pins'],retained_worker_status=worker['result'],retained_worker_eligible_for_training=worker['eligible_for_training'],
               python=sys.version.split()[0],actual_package_versions={name:__import__('importlib.metadata',fromlist=['version']).version(name) for name in ['torch','transformers','tokenizers','peft','bitsandbytes']},
               started_at=start,finished_at=time.time())
 immutable(out,(json.dumps(report,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
report['worker_receipt']=str(out);report['worker_receipt_sha256']=sha(out)
print(json.dumps(report,allow_nan=False))
'''


def check(packet, *, job_id=None):
    from . import granite_admission
    if packet['manifest_sha256'] != granite_admission.EXPORT_SHA:
        return legacy_check(packet)
    if not job_id:
        raise ValueError('A controller job must own curriculum compatibility evidence')
    assets = Path(__file__).parent / 'profiles/granite42_short512_v1_0_1'
    files = {name: (assets / name).read_bytes() for name in ('loader.py', 'validate.py', 'admission.json', 'profile.json')}
    manifest = json.loads(files['profile.json'])
    reader = Path(granite_admission.__file__).read_text()
    if hashlib.sha256(reader.encode()).hexdigest() != manifest['authority_reader_sha256']:
        raise ValueError('Controlled admission reader changed; version the profile')
    # This is a live read/hash join over existing evidence, not requalification.
    # No authority scripts from the share are executed and no development
    # answers are transferred to the worker or exposed as training input.
    proof = transport.python('curriculum', reader, timeout=40)
    projection = (granite_admission.canonical(proof) + '\n').encode()
    if projection != files['admission.json']:
        raise ValueError('Authoritative training admission differs from approved profile')
    payload = {**packet, 'job_id': job_id, 'pins': PINS,
               'profile_files': {name: base64.b64encode(raw).decode() for name, raw in files.items()},
               'profile_files_sha256': {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()},
               'verified_admission_sha256': hashlib.sha256(projection).hexdigest(),
               'authority_reader_sha256': manifest['authority_reader_sha256']}
    loader = ('import sys,json,io; p=json.load(sys.stdin); '
              'sys.stdin=io.StringIO(json.dumps(p["payload"])); '
              'exec(compile(p["code"],"<legion-granite-curriculum-v1>","exec"),{"__name__":"__main__"})')
    raw = transport.execute('granite-amd', ['timeout', '105', 'env', 'PYTHONDONTWRITEBYTECODE=1', 'PYTHONOPTIMIZE=0',
                            'HF_HUB_OFFLINE=1', 'TRANSFORMERS_OFFLINE=1', 'CUDA_VISIBLE_DEVICES=', 'HIP_VISIBLE_DEVICES=',
                            ROOT + '/venv/bin/python', '-B', '-c', loader],
                            input_data=json.dumps({'code': PROFILE_CHECK, 'payload': payload}).encode(), timeout=110)
    return json.loads(raw)
