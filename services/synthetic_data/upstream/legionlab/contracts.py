"""Local validation plus an optional read-only shared-contract adapter."""
import json
from decimal import Decimal, InvalidOperation
from pathlib import Path
from .canonical import digest
from .families import get, FAMILIES, environment
from .models import LabError, Pool

MISSING=object()
REQUIRED={'scenario_id','generator_version','seed','difficulty','data_family_id','environment','typed_field_contract','request','operation','required_output','fixture_hash','oracle_hash','mutations','provenance','benchmark_use_class','events','oracle','reference_spl','schema_version'}


def validate(s: dict) -> None:
    if set(s)!=REQUIRED:raise LabError('Local adapter fields differ from v1 contract')
    Pool(s['benchmark_use_class'])
    if s['schema_version']!='legionlab.local-adapter/1':raise LabError('Unsupported schema version')
    if s['data_family_id'] not in FAMILIES:raise LabError('Unknown data family')
    if not s['seed'].startswith(s['benchmark_use_class']+':'):raise LabError('Seed pool mismatch')
    if s['fixture_hash']!=digest(s['events']) or s['oracle_hash']!=digest(s['oracle']):raise LabError('Artifact hash mismatch')
    if s['typed_field_contract']!=s['environment']['fields']:raise LabError('Field contracts disagree')
    if s['required_output']!=s['operation']['output']:raise LabError('Output contract mismatch')
    if not 50<=len(s['events'])<=5000:raise LabError('Baseline fixture size outside 50..5000')
    seq={}
    for e in s['events']:
        for key,f in s['typed_field_contract'].items():
            v=get(e['event'],f['path'],MISSING)
            if v is MISSING:
                if not f['optional']:raise LabError(f'Missing required {key}')
                continue
            if v is None:
                if not f['nullable']:raise LabError(f'Unexpected null {key}')
                continue
            values=v if f['multivalue'] else [v]
            if f['multivalue'] and not isinstance(v,list):raise LabError(f'Expected array {key}')
            for value in values:
                kind=f['kind']
                if kind=='string' and not isinstance(value,str):raise LabError(f'Expected string {key}')
                if kind=='boolean' and type(value) is not bool:raise LabError(f'Expected boolean {key}')
                if kind=='integer' and type(value) is not int:raise LabError(f'Expected integer {key}')
                if kind=='decimal':
                    try:
                        if isinstance(value,bool) or not Decimal(str(value)).is_finite():raise LabError(f'Invalid decimal {key}')
                    except InvalidOperation:raise LabError(f'Invalid decimal {key}')
        epoch=get(e['event'],s['environment']['fields']['time']['path'])
        ordinal=get(e['event'],s['environment']['fields']['seq']['path'])
        if epoch!=e['time']:raise LabError('Timestamp disagreement')
        if ordinal in seq and (not s['environment'].get('duplicate_stride') or seq[ordinal]!=digest(e)):raise LabError('Ambiguous duplicate ordering ordinal')
        seq[ordinal]=digest(e)
    from .compiler import mutations,extract,pipeline
    from .operations import operation,OPERATIONS
    env=s['environment']
    rebuilt=environment(env['family'],env['layout'],env['index'],{
        'paths':{k:v['path'] for k,v in env['fields'].items()},'vendor':env['vendor'],
        'sourcetype':env['sourcetype'],'population':env['population'],'timezone':env['timezone'],'time_format':env['time_format'],'duplicate_stride':env.get('duplicate_stride',0)}).to_dict()
    if rebuilt!=env:raise LabError('Environment contract differs from supported compiler')
    from .safety import namespace
    namespace(env['index'])
    expected_op=operation(s['operation']['name'],s['provenance']['anchor_epoch']).__dict__
    if s['operation']!=expected_op:raise LabError('Operation differs from typed semantic registry')
    if s['difficulty']!=OPERATIONS[s['operation']['name']][0]:raise LabError('Difficulty differs from operation complexity')
    if s['mutations']!=mutations(s['operation'],env):raise LabError('Mutation definitions differ from trusted compiler')
    if s['reference_spl']!=extract(env)+' | '+pipeline(s['operation'],env):raise LabError('Reference differs from trusted compiler')
    identity={'version':s['generator_version'],'seed':s['seed'],'anchor':s['provenance']['anchor_epoch'],'environment':env,'operation':s['operation'],'count':len(s['events'])}
    if s['scenario_id']!='ll1_'+digest(identity)[:24]:raise LabError('Scenario identity mismatch')


def shared_status(path: Path) -> dict:
    if not path.is_file():return {'status':'UNAVAILABLE','adapter':'legionlab.local-adapter/1','path':str(path),'shared_validated':False}
    raw=path.read_bytes()
    import hashlib
    return {'status':'AVAILABLE_REQUIRES_MAPPING','path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'shared_validated':False}


def validate_shared(document: dict, schema_path: Path) -> None:
    """The caller must supply SPLJudge's mapped document; never rewrite their schema."""
    try:import jsonschema
    except ImportError:raise LabError('Install contracts extra to validate an available shared contract')
    schema=json.loads(schema_path.read_text())
    jsonschema.validators.validator_for(schema).check_schema(schema)
    # Remote references are forbidden: integration must supply local schemas explicitly.
    def refs(x):
        if isinstance(x,dict):
            if '$ref' in x and not x['$ref'].startswith('#'):raise LabError('External contract references need explicit local resolution')
            for v in x.values():refs(v)
        elif isinstance(x,list):
            for v in x:refs(v)
    refs(schema)
    jsonschema.validate(document,schema)
