"""TA discovery, inspection and staged compatible-only installation management."""
from pathlib import Path
import json,urllib.request,urllib.error,time,tarfile
from .registry import load
from .packages import acquire_github,inspect,materialize,compatible_version
from .deployment import install
from . import admin
from ..canonical import write_json
from ..models import GateError,LabError

def inventory(root):
 nodes={}
 for path in (root/'evidence/sourcetype-expansion').glob('*-ecosystem.json'):
  data=json.loads(path.read_text());nodes[path.stem.removesuffix('-ecosystem')]={'observed_at':data['observed_at'],'apps':data['apps']}
 additions=[json.loads(p.read_text()) for p in (root/'state/sources/installations').glob('*.json')]
 return {'schema_version':'legionlab.ta-inventory/1','nodes':nodes,'laboratory_installations':additions,'note':'Filesystem inventory distinguishes app/peer-app/master-app/deployment-app locations; installation receipts do not imply native compatibility.'}

def plans(root):return [json.loads(p.read_text()) for p in sorted((root/'evidence/sourcetype-expansion').glob('package-plan-*.json'))]

def resolve(root,sourcetype):
 matches=[p for p in load(root/'registry/real.v1.json') if p['profile_id']==sourcetype or p['canonical_sourcetype']==sourcetype]
 if not matches:raise LabError('Unknown real source profile')
 return {'requested':sourcetype,'candidates':[{'profile_id':p['profile_id'],'sourcetype':p['canonical_sourcetype'],'provider':p['provider'],'compatibility':p['compatibility'],'known_package_plans':[x for x in plans(root) if x['app_id']==p['provider']['app_id']],'reason_code':'INSTALLED_REQUIRES_NATIVE_PROOF' if p['statuses']['installed'] else 'OFFICIAL_PACKAGE_DISCOVERY_REQUIRED'} for p in matches]}

def acquire(root,repository,commit):
 provenance=acquire_github(repository,commit,root/'deployment/packages');path=Path(provenance['path'])
 snapshot=json.loads((root/'evidence/sourcetype-expansion/searchhead-ecosystem.json').read_text())
 with tarfile.open(path) as archive:subdirs=[m.name.removesuffix('/default/app.conf') for m in archive.getmembers() if m.name.endswith('/default/app.conf')]
 results=[]
 for subdir in subdirs:
  result=inspect(path,provenance,subdir,list(snapshot['effective']['props']));write_json(root/'evidence/sourcetype-expansion'/('package-plan-'+result['app_id']+'.json'),result);results.append(result)
 return {'status':'ACQUIRED_INSPECTED','provenance':provenance,'plans':results}

def install_compatible(root,dry_run=True):
 results=[];existing={e['name'] for e in admin.api('searchhead','/services/apps/local?count=0').get('entry',[])}
 for plan in plans(root):
  if not plan['eligible']:
   results.append({'app_id':plan['app_id'],'status':'BLOCKED','reason_codes':plan['reason_codes']});continue
  if plan['app_id'] in existing:
   receipts=[json.loads(p.read_text()) for p in (root/'state/sources/installations').glob('*.json')]
   if not any(r['app_id']==plan['app_id'] for r in receipts):raise GateError('Installed app is not owned; never overwrite')
   results.append({'app_id':plan['app_id'],'status':'ALREADY_INSTALLED_OWNED'});continue
  archive=Path(plan['provenance'].get('path',''))
  if not archive.is_file():
   archive=next((p for p in (root/'deployment/packages').glob('*.tar.gz') if __import__('hashlib').sha256(p.read_bytes()).hexdigest()==plan['provenance']['sha256']),None)
  if archive is None:raise GateError('Pinned package unavailable')
  # Re-inspect against the current discovered source set and pinned bytes.
  current=admin.remote('searchhead',"import subprocess,json; p=subprocess.run(['/opt/splunk/bin/splunk','btool','props','list'],capture_output=True,text=True,check=True); print(json.dumps([line[1:-1] for line in p.stdout.splitlines() if line.startswith('[') and line.endswith(']')]))",{})
  fresh=inspect(archive,plan['provenance'],plan['subdir'],current)
  versions={e['name']:e['content'].get('version','') for e in admin.api('searchhead','/services/apps/local?count=0').get('entry',[])}
  for dep in fresh['dependencies']:
   if dep['app'] not in versions or not compatible_version(versions[dep['app']],dep['minimum']):raise GateError('TA dependency missing or incompatible: '+dep['app'])
  if not fresh['eligible']:raise GateError('Package no longer eligible')
  destination=root/'deployment/staged'/plan['app_id']
  if not destination.exists():materialize(archive,fresh,destination)
  results.append(install(destination,plan['app_id'],fresh,root/'state/sources/installations',dry_run))
 return {'dry_run':dry_run,'results':results}

def probe_splunkbase(root,app_id,release):
 # Never send homelab credentials or infer acceptance of gated download terms.
 url=f'https://splunkbase.splunk.com/app/{int(app_id)}/release/{release}/download'
 result={'url':url,'attempted_at':time.time(),'status':'AUTHENTICATION_OR_TERMS_REQUIRED','package_installed':False}
 try:
  with urllib.request.urlopen(urllib.request.Request(url,method='HEAD'),timeout=30) as response:result.update(http_status=response.status,content_type=response.headers.get('Content-Type'),redirect_url=response.url)
 except urllib.error.HTTPError as e:result['http_status']=e.code
 except OSError:result['status']='RETRIEVAL_UNAVAILABLE'
 write_json(root/'evidence/sourcetype-expansion'/f'splunkbase-{app_id}-{release}.json',result);return result
