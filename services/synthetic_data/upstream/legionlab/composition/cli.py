import json,time
from pathlib import Path
from .models import EnvironmentSpec
from .generator import generate
from .qualification import qualify,persist
from .reporting import coverage
from ..models import GateError

def add_commands(sub):
    p=sub.add_parser('environments',help='Compile and natively qualify coherent customer environments');ss=p.add_subparsers(dest='environment_action',required=True)
    g=ss.add_parser('generate');g.add_argument('--seed',type=int,required=True);g.add_argument('--anchor',type=int);g.add_argument('--count',type=int,default=1);g.add_argument('--mode',choices=['fictional','hybrid'],default='hybrid');g.add_argument('--layout',choices=['nested','pipe','kv'],default='nested')
    q=ss.add_parser('qualify');q.add_argument('--manifest',type=Path,required=True);q.add_argument('--dry-run',action='store_true')
    ss.add_parser('coverage')
    snap=sub.add_parser('snapshots',help='Explicit native collection-time contracts');snap.add_argument('--profile',choices=['aws:metadata','aws:description','azure:aad:user','azure:aad:group'],required=True);snap.add_argument('--seed',type=int,required=True);snap.add_argument('--anchor',type=int);snap.add_argument('--dry-run',action='store_true')
    s=sub.add_parser('raw-semantics',help='Existing typed operations over native raw profiles');s.add_argument('--operation',required=True);s.add_argument('--seed',type=int,required=True);s.add_argument('--anchor',type=int);s.add_argument('--dry-run',action='store_true')

def dispatch(a,root,state,config):
    if a.command=='environments':
        if a.environment_action=='coverage':return coverage(root,state),0
        if a.environment_action=='generate':
            if not 1<=a.count<=10:raise GateError('Environment generation count 1..10')
            results=[];anchor=a.anchor if a.anchor is not None else int(time.time())-2400
            for n in range(a.count):
                env=generate(EnvironmentSpec(a.seed+n,anchor,a.mode,a.layout));path=state/'environments/manifests'/(env['environment_id']+'.json');persist(path,env);results.append({'environment_id':env['environment_id'],'environment_hash':env['environment_hash'],'manifest':str(path),'events':len(env['observations'])})
            return {'status':'GENERATED_NOT_ADMITTED','environments':results},0
        if a.environment_action=='qualify':
            env=json.loads(a.manifest.read_text())
            if a.dry_run:
                from .qualification import validate_environment
                validate_environment(env,config);return {'status':'DRY_RUN','environment':env['environment_id'],'writes':0,'searches':0},0
            r=qualify(env,config,state);return r,0 if r['status']=='ADMITTED' else 4
    if a.command=='snapshots':
        from ..fidelity.timestamps import snapshot_fixture
        from ..sources.cli import selection
        from ..sources.qualification import qualify as qualify_snapshot
        profile,_=selection(root,a.profile);m=snapshot_fixture(profile,a.seed,a.anchor if a.anchor is not None else int(time.time())-3600)
        if a.dry_run:return {'status':'DRY_RUN','scenario_id':m['scenario_id'],'contract':m['timestamp_contract'],'writes':0},0
        persist(state/'fidelity/timestamp-fixtures'/(m['scenario_id']+'.json'),m);r=qualify_snapshot(config,state,m,profile,receipt_subdir='fidelity/timestamp-receipts');return r,0 if r['status']=='READY' else 4
    if a.command=='raw-semantics':
        from ..fidelity.semantics import fixture,qualify_fixture
        from ..operations import OPERATIONS
        if a.operation not in OPERATIONS:raise GateError('Unknown typed operation')
        m=fixture(a.operation,a.seed,a.anchor if a.anchor is not None else int(time.time())-180)
        if a.dry_run:return {'status':'DRY_RUN','scenario_id':m['scenario_id'],'fixture_hash':m['fixture_hash'],'operation':a.operation,'sourcetype':m['sourcetype'],'writes':0},0
        r=qualify_fixture(m,config,state);return r,0 if r['status']=='ADMITTED' else 4
    raise GateError('Unsupported environment command')
