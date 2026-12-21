"""Explicit compatibility payload; only SPLJudge's supplied schema is authoritative."""
from pathlib import Path
import json
from ..models import GateError
from ..contracts import validate_shared
from ..canonical import digest

def adapter(env,task):
    # Internal bridge only. Consumer exports never include witness answers.
    return {'adapter_version':'legionlab.spljudge-bridge/1','scenario_identity':task['scenario_id'],'environment_metadata':{'environment_id':env['environment_id'],'definition_id':env.get('definition_id'),'sources':[{k:s[k]for k in ('role','sourcetype','provider','mapping')}for s in env['sources']]},'field_types':{s['role']:s['fixture']['fields'] for s in env['sources']},'external_extractions':[{'provider':s['provider'],'attribution':s['attribution'],'context':s['knowledge_context']}for s in env['sources']],'semantic_operation_contract':task['operation'],'required_output':task['operation']['output'],'witness_fixture_specification':{'fixture_hash':env['fixture_hash'],'generator_version':env['generator_version'],'parameters':env['spec']},'mutation_specification':['weak_identity_shared_ip','wrong_correlation_window'],'provenance':env['provenance'],'difficulty':env.get('features',{}).get('maximum_dependency_depth',2),'use_class':env['use_class']}

def validate_authoritative(mapped_document,schema_path):
    p=Path(schema_path)
    if not p.is_file():raise GateError('SHARED_SCHEMA_UNAVAILABLE: retrieve read-only from active rpi2 deployment')
    validate_shared(mapped_document,p)
    return {'status':'SHARED_SCHEMA_VALIDATED','schema_sha256':digest(json.loads(p.read_text())),'owner':'SPLJudge','schema_modified':False}

def status(root):
    discovery=Path(root)/'evidence/finalization/rpi2-contract-endpoints.json'
    return {'status':'UNAVAILABLE','authority':'unconfigured','dependency':'Supply a validated scenario contract.','adapter_version':'legionlab.spljudge-bridge/1','shared_validated':False,'evidence':str(discovery)}
