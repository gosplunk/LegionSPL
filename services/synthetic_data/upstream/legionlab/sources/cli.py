"""Source factory CLI integration without changing historical scenario contracts."""
import json,sys,time,subprocess
from pathlib import Path
from .registry import load,save
from .renderers import compile_real
from .factory import compile_profile
from .custom import compile_custom,profiles,generate_ta,APP
from .reporting import coverage
from .manager import inventory,plans,resolve,acquire,install_compatible
from .qualification import qualify
from ..canonical import write_json
from ..models import LabError,GateError

def add_commands(sub):
 s=sub.add_parser('sourcetypes',help='Real and fictional source registry and raw native qualification');ss=s.add_subparsers(dest='source_action',required=True)
 ls=ss.add_parser('list');ls.add_argument('--kind',choices=['real','fictional','all'],default='all');ls.add_argument('--profile')
 ss.add_parser('discover');ss.add_parser('coverage')
 reg=ss.add_parser('register');reg.add_argument('--file',type=Path,required=True)
 q=ss.add_parser('qualify');q.add_argument('--profile',required=True);q.add_argument('--seed',type=int,default=None);q.add_argument('--anchor',type=int)
 t=sub.add_parser('ta',help='Inspect, plan and install compatible passive knowledge packages');ts=t.add_subparsers(dest='ta_action',required=True)
 ts.add_parser('inventory');p=ts.add_parser('plan');p.add_argument('--profile')
 g=ts.add_parser('generate',help='Build a passive fictional TA from registered contracts');g.add_argument('--destination',type=Path,required=True);g.add_argument('--dry-run',action='store_true')
 a=ts.add_parser('acquire');a.add_argument('--repository',required=True);a.add_argument('--commit',required=True)
 i=ts.add_parser('install');i.add_argument('--compatible-only',action='store_true',required=True);i.add_argument('--dry-run',action='store_true')
 v=ts.add_parser('verify');v.add_argument('--profile',required=True);v.add_argument('--seed',type=int)

def selection(root,selector):
 entries=[]
 for name in ['real.v1.json','fictional.v1.json']:
  path=root/'registry'/name
  if path.exists():entries.extend((p,path) for p in load(path))
 found=[(p,path) for p,path in entries if p['profile_id']==selector or p['canonical_sourcetype']==selector]
 if len(found)!=1:raise LabError('Profile absent or ambiguous; use exact profile_id')
 return found[0]

def generate_source(root,state,selector,mode,count,seed,anchor):
 if not 1<=count<=100:raise GateError('Source fixture generation count must be 1..100')
 if selector is None and mode not in ['fictional','custom-ta']:raise GateError('Source mode requires --profile')
 candidates=load(root/'registry/fictional.v1.json') if mode in ['fictional','custom-ta'] and selector is None else [selection(root,selector)[0]]
 if mode=='custom-ta':candidates=[p for p in candidates if p['kind']=='CUSTOM_TA']
 if not candidates:raise GateError('No source profiles match the requested mode')
 output=[]
 for n in range(count):
  p=candidates[n%len(candidates)];m=compile_profile(p,seed+n,anchor)
  path=state/'sources/generated'/(m['scenario_id']+'.json');write_json(path,m);output.append({'profile_id':p['profile_id'],'sourcetype':p['canonical_sourcetype'],'fixture':str(path),'fixture_hash':m['fixture_hash']})
 return {'status':'GENERATED_RAW_FIXTURES','count':len(output),'indexed':0,'fixtures':output}

def qualify_profile(root,state,config,selector,seed=None,anchor=None):
 p,path=selection(root,selector);m=compile_profile(p,seed if seed is not None else time.time_ns()%(2**63-10000),anchor if anchor is not None else int(time.time())-180)
 write_json(state/'sources/fixtures'/(m['scenario_id']+'.json'),m);result=qualify(config,state,m,p)
 # Atomic catalog update with immutable receipts retained separately.
 catalog=load(path);entry=next(x for x in catalog if x['profile_id']==p['profile_id']);entry['statuses'].update(native=result['status'],native_receipt=str(state/'sources/receipts'/(result['run']+'.json')),last_verified_at=result['verified_at'],compatible='NATIVE_VERIFIED' if result['status']=='READY' else 'NATIVE_FAILED');save(path,catalog)
 return result

def dispatch(a,root,state,config):
 if a.command=='sourcetypes':
  if a.source_action=='discover':
   result=subprocess.run([sys.executable,str(root/'tools/live/source_inventory.py')],capture_output=True,text=True,timeout=600)
   if result.returncode:raise GateError('Sanitized ecosystem discovery failed; inspect local diagnostic status')
   return {'status':'DISCOVERED','inventory':json.loads(result.stdout)},0
  if a.source_action=='coverage':return coverage(root,state),0
  if a.source_action=='register':
   from .registry import validate,collisions
   p=json.loads(a.file.read_text());validate(p)
   if p['kind']=='REAL':raise GateError('Real profiles require authoritative discovery, not fictional import')
   if p['statuses'].get('native')=='READY':raise GateError('Imported profiles cannot assert native compatibility')
   inv=json.loads((root/'evidence/sourcetype-expansion/searchhead-ecosystem.json').read_text())
   existing=load(root/'registry/fictional.v1.json')
   if collisions(p['canonical_sourcetype'],list(inv['effective']['props'])+[x['canonical_sourcetype'] for x in existing]):raise GateError('Imported sourcetype collides with an existing definition')
   if p['raw_format'] not in ['json','nested_json','kv','pipe','csv','xml','multiline','text']:raise GateError('Imported raw format requires an explicit renderer plugin')
   save(root/'registry/fictional.v1.json',existing+[p]);return {'status':'REGISTERED_UNVERIFIED','profile_id':p['profile_id']},0
  if a.source_action=='qualify':
   r=qualify_profile(root,state,config,a.profile,a.seed,a.anchor);return r,0 if r['status']=='READY' else 4
  if a.source_action=='list':
   rows=[]
   for name in (['real.v1.json'] if a.kind=='real' else ['fictional.v1.json'] if a.kind=='fictional' else ['real.v1.json','fictional.v1.json']):rows+=load(root/'registry'/name)
   if a.profile:rows=[r for r in rows if a.profile in [r['profile_id'],r['canonical_sourcetype']]]
   return {'profiles':rows,'count':len(rows)},0
 if a.command=='ta':
  if a.ta_action=='inventory':return inventory(root),0
  if a.ta_action=='generate':
   registered=load(root/'registry/fictional.v1.json')
   if a.dry_run:return {'status':'DRY_RUN','app_id':APP,'version':'1.0.0','profiles':sum(p['kind']=='CUSTOM_TA' for p in registered),'destination':str(a.destination),'writes':0,'installation':False},0
   return dict(generate_ta(registered,a.destination),status='GENERATED_NOT_INSTALLED'),0
  if a.ta_action=='plan':return resolve(root,a.profile) if a.profile else {'plans':plans(root)},0
  if a.ta_action=='acquire':return acquire(root,a.repository,a.commit),0
  if a.ta_action=='install':return install_compatible(root,a.dry_run),0
  if a.ta_action=='verify':
   r=qualify_profile(root,state,config,a.profile,a.seed);return r,0 if r['status']=='READY' else 4
 raise LabError('Unsupported source factory command')
