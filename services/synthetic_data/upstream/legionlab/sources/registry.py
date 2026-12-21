"""Versioned data-source catalog. Discovery and native evidence remain separate."""
from dataclasses import dataclass,asdict
from pathlib import Path
import json,re,fnmatch
from ..models import LabError,GateError
from ..canonical import digest,write_json

SCHEMA='legionlab.source-profile/1'
@dataclass(frozen=True)
class SourceProfile:
    profile_id: str
    canonical_sourcetype: str
    kind: str
    vendor: str
    product: str
    family: str
    raw_format: str
    provider: dict
    compatibility: dict
    parsing: dict
    fields: dict
    cim: dict
    provenance: dict
    statuses: dict
    related_sourcetypes: list[str]
    schema_version: str=SCHEMA
    def to_dict(self):return asdict(self)

def load(path: Path) -> list[dict]:
    doc=json.loads(path.read_text())
    if doc['schema_version']!='legionlab.source-registry/1':raise LabError('Unsupported source registry')
    rows=doc['profiles'];ids=set()
    for p in rows:
        validate(p)
        if p['profile_id'] in ids:raise LabError('Duplicate profile identity')
        ids.add(p['profile_id'])
    return rows

def validate(p: dict):
    if not isinstance(p,dict) or set(p)!=set(SourceProfile.__dataclass_fields__):raise LabError('Source profile contract differs')
    for key in ['provider','compatibility','parsing','fields','cim','provenance','statuses']:
        if not isinstance(p[key],dict):raise LabError('Source object required: '+key)
    if not isinstance(p['related_sourcetypes'],list) or any(not isinstance(x,str) for x in p['related_sourcetypes']):raise LabError('Related sourcetypes must be a string list')
    for key in ['profile_id','canonical_sourcetype','kind','schema_version','vendor','product','family','raw_format']:
        if not isinstance(p[key],str):raise LabError('Source string required: '+key)
    if p['schema_version']!=SCHEMA or p['kind'] not in ['REAL','FICTIONAL','CUSTOM_TA']:raise LabError('Unknown source contract')
    if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_./:-]{0,150}',p['canonical_sourcetype']):raise LabError('Unsafe sourcetype name')
    if not re.fullmatch(r'sp1_[0-9a-f]{24}',p['profile_id']):raise LabError('Invalid source identity')
    if p['kind']=='REAL' and not p['provenance'].get('authoritative_sources'):raise LabError('Real source has no authoritative evidence')
    if p['statuses'].get('native')=='READY' and not p['statuses'].get('native_receipt'):raise LabError('READY requires immutable native evidence')

def collisions(name: str,stanzas: list[str]) -> list[str]:
    matches=[]
    for stanza in stanzas:
        if stanza in ('default','[default]') or stanza.startswith(('source::','host::')):continue
        if name==stanza or ('*' in stanza and fnmatch.fnmatchcase(name,stanza)):matches.append(stanza)
        elif any(x in stanza for x in ['(?','\\','[','+','^']):
            try:
                if re.fullmatch(stanza,name):matches.append(stanza)
            except re.error:pass
    return sorted(set(matches))

def save(path: Path,profiles: list[dict]):
    for p in profiles:validate(p)
    write_json(path,{'schema_version':'legionlab.source-registry/1','profiles':sorted(profiles,key=lambda p:p['profile_id'])})

def identity(name,provider,kind):return 'sp1_'+digest({'sourcetype':name,'provider':provider,'kind':kind})[:24]
