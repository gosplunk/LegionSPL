"""Stable JSON consumer interface, version 1."""
import json,time,dataclasses
from .service import Consumer,coverage
from .engine import Definition,COMPLEXITIES,VERSION
from .selection import population,select
from ..models import GateError

def add_commands(sub):
    f=sub.add_parser('factory',help='Versioned environment factory and consumer API');ss=f.add_subparsers(dest='factory_action',required=True)
    g=ss.add_parser('generate');g.add_argument('--seed',type=int,required=True);g.add_argument('--count',type=int,default=1);g.add_argument('--sources',type=int,default=6);g.add_argument('--complexity',choices=COMPLEXITIES,default='MODERATE');g.add_argument('--use-class',default='DEVELOPMENT');g.add_argument('--task-limit',type=int,default=0);g.add_argument('--variant',type=int,default=0);g.add_argument('--generator-version',choices=['environment-factory/2.0','environment-factory/2.1','environment-factory/2.2'],default=VERSION)
    ls=ss.add_parser('list');ls.add_argument('--limit',type=int,default=100);ls.add_argument('--offset',type=int,default=0);ls.add_argument('--qualified-only',action='store_true')
    for field in ('sourcetype','vendor','format','complexity'):ls.add_argument('--'+field)
    for name in ('inspect','schemas','scenarios','export','receipts','fixture','prepare','regenerate'):
        p=ss.add_parser(name);p.add_argument('--environment',required=True)
        if name in ('prepare','regenerate'):p.add_argument('--dry-run',action='store_true')
        if name=='fixture':p.add_argument('--verify',action='store_true')
    ss.add_parser('coverage');ss.add_parser('contract-status')
    s=ss.add_parser('select');s.add_argument('--count',type=int,default=50);s.add_argument('--population',type=int,default=1000);s.add_argument('--seed',type=int,default=720000)
    r=ss.add_parser('recover');r.add_argument('--execute',action='store_true')
    f.add_argument('--audience',choices=['consumer','training'],default='consumer')

def dispatch(a,root,state,config):
    c=Consumer(state,config,a.audience);action=a.factory_action
    if action=='generate':
        if not 1<=a.count<=10000:raise GateError('Definition count quota 1..10000')
        results=[]
        for n in range(a.count):
            d=Definition(a.seed+n,a.use_class,a.complexity,a.sources,a.variant+n,a.task_limit)
            results.append(c.register(d,version=a.generator_version))
        return {'api_version':'legionlab.consumer/1','status':'DEFINED_NOT_INDEXED','environments':results},0
    if action=='list':return c.list(**{k:getattr(a,k) for k in ('sourcetype','vendor','format','complexity','limit','offset','qualified_only')}),0
    if action in ('inspect','export'):return c.metadata(a.environment),0
    if action=='schemas':return c.schemas(a.environment),0
    if action=='scenarios':return c.qualified(a.environment),0
    if action=='receipts':return c.receipts(a.environment),0
    if action=='fixture':return c.fixture(a.environment,a.verify),0
    if action in ('prepare','regenerate'):
        if a.dry_run:return {'api_version':'legionlab.consumer/1','status':'DRY_RUN','metadata':c.metadata(a.environment),'ingestion':False},0
        r=c.prepare(a.environment,force=action=='regenerate');return r,0 if r['status'] in ('ADMITTED','ELIGIBLE') else 4
    if action=='coverage':return coverage(state),0
    if action=='contract-status':
        from .interop import status
        return {'api_version':'legionlab.consumer/1',**status(root)},0
    if action=='recover':return c.recover(a.execute),0
    if action=='select':
        if not 1<=a.count<=100:raise GateError('Native selection quota 1..100')
        selected=select(population(a.population,a.seed,use_class='TRAINING_GENERATION' if a.audience=='training' else 'DEVELOPMENT'),a.count)
        from .selection import VERSION as selection_version
        return {'api_version':'legionlab.consumer/1','selection_version':selection_version,'status':'SELECTED_NOT_INDEXED','selected':[{'environment_id':s['definition'].public_id(),'parameters':dataclasses.asdict(s['definition']),'novelty_score':s['novelty_score'],'new_features':s['new_features']} for s in selected]},0
    raise GateError('Unsupported factory action')
