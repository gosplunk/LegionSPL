"""Exact typed comparison, native mutations, immutable admission/calibration cache."""
from decimal import Decimal, InvalidOperation
from pathlib import Path
import time
from .canonical import digest, write_json
from .models import LabError, GateError
from .contracts import validate
from .oracle import reference
from .compiler import inline_source, extract, pipeline
from .native import NativeError


class SemanticMismatch(LabError):
    pass


def normalize(rows: list[dict], contract: dict) -> list[dict]:
    out=[]
    for row in rows:
        extras=set(row)-set(contract)
        if extras:raise SemanticMismatch('Unexpected output columns: '+str(sorted(extras)))
        normalized={}
        for key,kind in contract.items():
            value=row.get(key)
            if value is None:
                if not kind.endswith('?'):raise SemanticMismatch('Missing required '+key)
                normalized[key]=None;continue
            kind=kind.rstrip('?')
            if kind=='string':
                if not isinstance(value,str):raise SemanticMismatch('Expected string '+key)
                normalized[key]=value
            elif kind in ('decimal','integer'):
                if isinstance(value,(bool,float,list,dict)):raise SemanticMismatch('Invalid numeric wire type '+key)
                try:v=Decimal(str(value))
                except InvalidOperation:raise SemanticMismatch('Expected numeric '+key)
                if not v.is_finite() or (kind=='integer' and v!=v.to_integral_value()):raise SemanticMismatch('Invalid number '+key)
                normalized[key]=v
            else:raise SemanticMismatch('Unknown output kind '+kind)
        out.append(normalized)
    return out


def equal(expected: list[dict], actual: list[dict], contract: dict, ordered: bool=True) -> bool:
    try:a=normalize(expected,contract);b=normalize(actual,contract)
    except SemanticMismatch:return False
    if not ordered:
        key=lambda r:repr(sorted(r.items()));a=sorted(a,key=key);b=sorted(b,key=key)
    return a==b


def cache_key(s: dict,backend: dict,extraction: str,calibration: str='v1-exact') -> str:
    return digest({'scenario':s,'backend':backend,'extraction':extraction,'calibration':calibration})


class Qualification:
    def __init__(self,client,cache_root: Path,backend: dict):
        self.client=client;self.cache_root=cache_root;self.backend=backend

    def calibrate(self,s: dict) -> dict:
        validate(s)
        independently_recomputed=reference(s['events'],s['environment'],s['operation'])
        if digest(independently_recomputed)!=s['oracle_hash']:raise GateError('Oracle changed or manifest tampered')
        prefix=inline_source(s['events'])+' | '+extract(s['environment'])+' | '
        key=cache_key(s,self.backend,extract(s['environment']))
        cache=self.cache_root/'calibration'/f'{key}.json'
        if cache.exists():
            previous=__import__('json').loads(cache.read_text())
            if previous.get('cache_key')==key:return dict(previous,cache_hit=True)
        started=time.monotonic()
        receipt={'scenario_id':s['scenario_id'],'fixture_hash':s['fixture_hash'],'oracle_hash':s['oracle_hash'],
            'family':s['data_family_id'],'operation':s['operation']['name'],'pool':s['benchmark_use_class'],
            'backend':self.backend,'cache_key':key,'status':'REJECTED','admitted':False,'execution':'INLINE_CALIBRATION',
            'indexed_event_count':0,'mutations':[],'cache_hit':False}
        # Validate extraction separately by returning each typed discriminator.
        extraction_rows=self.client.execute(prefix+'sort 0 +num(seq) | table seq entity amount status partition epoch')
        contract={'seq':'integer','entity':'string','amount':'decimal','status':'string','partition':'string','epoch':'integer'}
        from .families import get
        fields=s['environment']['fields'];expected_extraction=[]
        for e in s['events']:
            row={k:get(e['event'],fields[k]['path']) for k in ('seq','entity','amount','status','partition')}
            row['epoch']=e['time'];expected_extraction.append(row)
        expected_extraction.sort(key=lambda r:r['seq'])
        receipt['extraction_agrees']=equal(expected_extraction,extraction_rows,contract)
        receipt['extraction_hash']=digest(extraction_rows)
        if not receipt['extraction_agrees']:
            receipt['reason']='extraction disagreement'
        else:
            actual=self.client.execute(prefix+pipeline(s['operation'],s['environment']))
            receipt['native_result']=actual
            receipt['reference_agrees']=equal(s['oracle'],actual,s['required_output'],s['operation']['ordered'])
            if not receipt['reference_agrees']:receipt['reason']='oracle/native disagreement'
            else:
                for mutation in s['mutations']:
                    m={'id':mutation['id'],'status':'INCONCLUSIVE','pipeline':mutation['pipeline']}
                    try:
                        wrong=self.client.execute(prefix+mutation['pipeline'])
                        m['status']='SURVIVED' if equal(s['oracle'],wrong,s['required_output'],s['operation']['ordered']) else 'KILLED'
                        m['actual_result']=wrong;m['actual_hash']=digest(wrong)
                    except NativeError as e:m['status']='INVALID';m['reason']=str(e)
                    receipt['mutations'].append(m)
                if receipt['mutations'] and all(m['status']=='KILLED' for m in receipt['mutations']):
                    receipt['status']='CALIBRATED';receipt['reason']='Inline agreement and all mutations killed; ingestion/lifecycle gates still unproven'
                else:receipt['reason']='Fixture failed mutation qualification'
        receipt['elapsed_seconds']=time.monotonic()-started
        # Separate calibration cache: it can never be loaded as an admitted reference.
        write_json(cache,receipt)
        return receipt

    def admit_indexed(self,engine=None,scenario=None,run=None):
        if engine is None or scenario is None or run is None:
            raise GateError('Indexed admission requires a fully gated Admission engine and owned prepared fixture')
        from .admission import Admission
        if not isinstance(engine,Admission):raise GateError('Unsupported admission backend')
        return engine.qualify(scenario,run)


def training_export(s: dict) -> dict:
    if s['benchmark_use_class']!='TRAINING_GENERATION':raise GateError('Private/development fixtures cannot be exported to training')
    return s
