"""Auditable non-restarting, immutable app installation on the parsing/search tier."""
import base64,hashlib,io,json,tarfile,time
from pathlib import Path
from . import admin
from ..canonical import write_json,digest
from ..models import GateError

def archive_app(directory: Path,app_id: str) -> bytes:
 stream=io.BytesIO()
 with tarfile.open(fileobj=stream,mode='w:gz') as archive:
  for file in sorted(directory.rglob('*')):
   if file.is_symlink():raise GateError('App symlinks are forbidden')
   if file.is_file():
    raw=file.read_bytes();member=tarfile.TarInfo(app_id+'/'+str(file.relative_to(directory)));member.size=len(raw);member.mode=0o644;member.mtime=0;archive.addfile(member,io.BytesIO(raw))
 return stream.getvalue()

def install(directory: Path,app_id: str,provenance: dict,receipt_root: Path,dry_run: bool=True) -> dict:
 import re
 if not re.fullmatch(r'[\w.-]+',app_id):raise GateError('Unsafe app identity')
 hashes={str(p.relative_to(directory)):hashlib.sha256(p.read_bytes()).hexdigest() for p in directory.rglob('*') if p.is_file()}
 if not hashes or 'default/app.conf' not in hashes:raise GateError('No prepared app')
 expected=provenance.get('file_hashes') or provenance.get('plan',{}).get('file_hashes')
 if expected is None or expected!=hashes:raise GateError('Staged files differ from inspected/generated ownership manifest')
 if 'eligible' in provenance and not provenance['eligible']:raise GateError('Package is not eligible')
 if any(Path(name).name in ['inputs.conf','commands.conf','server.conf','restmap.conf','outputs.conf','indexes.conf','web.conf'] or name.startswith('bin/') or name.endswith(('.py','.sh','.exe','.so','.dll')) for name in hashes):raise GateError('Installer permits passive knowledge only')
 from .conf import parse
 app=parse((directory/'default/app.conf').read_text())
 if app.get('install',{}).get('state_change_requires_restart','false').lower()=='true':raise GateError('App declares a restart requirement')
 existing=admin.api('searchhead','/services/apps/local?count=0')
 if any(e['name']==app_id for e in existing.get('entry',[])):raise GateError('Existing app cannot be overwritten')
 receipt={'schema_version':'legionlab.ta-installation/1','owner':'synthetic_splunk_lab_v1','app_id':app_id,'host':'searchhead','tier':['parsing','search'],'file_hashes':hashes,'provenance':provenance,'dry_run':dry_run,'changes':0,'created_at':time.time()}
 if dry_run:return dict(receipt,status='DRY_RUN')
 blob=archive_app(directory,app_id);sha=hashlib.sha256(blob).hexdigest()
 stage=admin.remote('searchhead',r'''
import sys,json,pathlib,hashlib,base64
p=json.load(sys.stdin);base=pathlib.Path('/root/splunk-legionlab-source-staging');base.mkdir(mode=0o700,exist_ok=True)
raw=base64.b64decode(p['archive']);assert hashlib.sha256(raw).hexdigest()==p['sha256']
f=base/(p['sha256']+'.tgz')
if f.exists():assert f.read_bytes()==raw
else:f.write_bytes(raw);f.chmod(0o600)
print(json.dumps({'path':str(f)}))
''',{'archive':base64.b64encode(blob).decode(),'sha256':sha})
 result=admin.api('searchhead','/services/apps/local','POST',{'name':stage['path'],'filename':True,'update':False})
 # Inspect the supported app state; no restart is ever issued by this manager.
 state=admin.api('searchhead','/services/apps/local/'+app_id+'?refresh=true')['entry'][0]['content']
 receipt.update(status='INSTALLED_PENDING_NATIVE_VERIFICATION',changes=1,install_archive_sha256=sha,version=state.get('version'),state_change_requires_restart=state.get('state_change_requires_restart'),installed_at=time.time())
 if str(state.get('state_change_requires_restart')).lower() in ('1','true'):receipt['status']='INSTALLED_RESTART_BLOCKED'
 write_json(receipt_root/(app_id+'-'+str(time.time_ns())+'.json'),receipt)
 return receipt

def verify_installer_metadata(original_text: str,installed_text: str):
 """Accept only Splunk's supported installer checksum addition, not app changes."""
 import re
 from .conf import parse
 original=parse(original_text);installed=parse(installed_text)
 checksum=installed.get('install',{}).pop('install_source_checksum',None)
 if checksum is None or not re.fullmatch(r'[0-9a-f]{40}',checksum) or installed!=original:raise GateError('Installed app.conf differs beyond installer metadata')
 return {'managed_key':'install/install_source_checksum','semantic_configuration_unchanged':True}

def rollback_plan(receipt: dict,current_hashes: dict) -> dict:
 if receipt.get('owner')!='synthetic_splunk_lab_v1' or receipt.get('host')!='searchhead':raise GateError('No exact laboratory app ownership')
 if receipt['file_hashes']!=current_hashes:raise GateError('Installed app has changed; rollback requires review')
 return {'status':'DRY_RUN','app_id':receipt['app_id'],'operation':'supported_app_uninstall','requires_restart_review':True,'no_index_or_bucket_operations':True}
