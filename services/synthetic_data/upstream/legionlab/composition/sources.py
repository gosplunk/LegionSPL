"""Source-specific views of shared activity observations and passive custom TA."""
import json,datetime as dt,re,hashlib
from pathlib import Path
from .models import ROLES
from ..canonical import digest
from ..models import GateError
from ..sources.registry import collisions
from ..fidelity.adapters import stamp,sysstamp

APP='legionlab_environment_sources_v1'
PHYSICAL={'principal':'actor_key','endpoint':'machine_key','src':'egress_addr','process_id':'pid_key','event_id':'observation_key','decision':'verdict'}
def source_spec(role,mode,layout):
    if mode=='hybrid' and role=='auth':return {'role':role,'sourcetype':'linux_secure','provider':'Splunk_TA_nix','mapping':{'principal':'user','endpoint':'dest','src':'src','process_id':'pid','event_id':'tostring(pid)','decision':'if(action="success","ok","fail")'},'attribution':'VENDOR_TA_REGEX_AND_LOOKUP'}
    if mode=='hybrid' and role=='process':return {'role':role,'sourcetype':'mscs:azure:eventhub:defender:advancedhunting','provider':'TA-microsoft-365-defender-advanced-hunting-add-on','mapping':{'principal':"'properties.AccountName'",'endpoint':'dest','src':"'properties.InitiatingProcessRemoteSessionIP'",'process_id':"'properties.ProcessId'",'event_id':"'properties.ReportId'",'decision':'"ok"'},'attribution':'VENDOR_TA_NORMALIZATION_PLUS_JSON'}
    if mode=='hybrid' and role=='cloud':return {'role':role,'sourcetype':'aws:cloudtrail','provider':'Splunk_TA_aws','mapping':{'principal':'user','endpoint':'userAgent','src':'src','process_id':'"0"','event_id':'eventID','decision':'"ok"'},'attribution':'VENDOR_TA_ALIASES_PLUS_JSON'}
    st=f'labforge:{role}:{layout}:v1'
    if layout=='kv':return {'role':role,'sourcetype':st,'provider':None,'mapping':{**PHYSICAL,'decision':'if(verdict="PERMIT","ok","fail")'},'attribution':'BUILTIN_AUTO_KV'}
    return {'role':role,'sourcetype':st,'provider':APP,'mapping':{k:k for k in PHYSICAL},'attribution':'CUSTOM_TA_ALIAS_REGEX_LOOKUP_CALCULATION'}

def render(spec,observation):
    o=observation;role=spec['role'];st=spec['sourcetype'];time=stamp(o['time'])
    if st=='linux_secure':
        success=o['decision']=='ok';raw=f"{sysstamp(o['time'])} {o['endpoint']} sshd[{o['process_id']}]: "+('Accepted publickey' if success else 'Failed password')+f" for {o['principal']} from {o['src']} port 43000 ssh2"
        expected={'user':o['principal'],'dest':o['endpoint'],'src':o['src'],'action':'success' if success else 'blocked'}
        return raw,expected
    if st.startswith('mscs:azure:eventhub:defender'):
        raw={'time':time,'category':'AdvancedHunting-DeviceProcessEvents','operationName':'Publish','tenantId':'00000000-0000-4000-8000-000000000000','properties':{'Timestamp':time,'DeviceName':o['endpoint'],'DeviceId':digest(o['endpoint'])[:32],'ActionType':'ProcessCreated','AccountName':o['principal'],'ProcessId':o['process_id'],'FileName':'inventory.exe','FolderPath':r'C:\SyntheticLab\inventory.exe','InitiatingProcessRemoteSessionIP':o['src'],'ReportId':o['seq']}}
        return json.dumps(raw,separators=(', ',': ')),{'dest':o['endpoint'],'process_name':'inventory.exe','properties.AccountName':o['principal'],'properties.ProcessId':o['process_id'],'properties.ReportId':o['seq'],'properties.InitiatingProcessRemoteSessionIP':o['src']}
    if st=='aws:cloudtrail':
        raw={'eventTime':time,'eventVersion':'1.09','eventName':'UpdateFunctionConfiguration','eventSource':'lambda.amazonaws.com','awsRegion':'us-east-1','sourceIPAddress':o['src'],'userIdentity':{'type':'IAMUser','userName':o['principal'],'accountId':'000000000000','arn':'arn:aws:iam::000000000000:user/'+o['principal']},'requestParameters':{'functionName':'synthetic-inventory'},'userAgent':o['endpoint'],'eventID':o['event_id'],'eventType':'AwsApiCall','recipientAccountId':'000000000000'}
        return json.dumps(raw,separators=(',',':')),{'user':o['principal'],'src':o['src'],'eventID':o['event_id'],'userAgent':o['endpoint']}
    layout=st.split(':')[2];values={v:(o[k] if k!='decision' else 'PERMIT' if o[k]=='ok' else 'DENY') for k,v in PHYSICAL.items()}
    # Deliberate apparent conflict: raw "user" is a service owner, not the actor.
    if layout=='nested':
        raw={'captured_at':time,'schema_version':o['schema_version'],'facts':values,'risk_code':'1','user':'decoy-service-owner','session':o.get('session'),'transaction':o['transaction'],'event_class':role,'bytes':int(o['amount']),'labels':o['tags'],'zone':o['partition'],'ordinal':o['seq'],'object_id':o['item']}
        if 'nullable'in o:raw['optional_note']=o['nullable']
        raw=json.dumps(raw,separators=(',',':'))
    elif layout=='pipe':raw='|'.join([time]+[str(values[v]) for v in PHYSICAL.values()]+['1'])
    elif layout=='kv':raw=time+' '+' '.join(k+'='+str(v) for k,v in values.items())+' risk_code=1'
    else:raise GateError('Unknown source layout')
    if layout=='kv':expected={v:str(values[v]) for v in PHYSICAL.values()}
    else:expected={k:str(o[k]) for k in PHYSICAL};expected.update(decision=o['decision'],severity_name='medium',vendor_product='LegionLab Customer Environment')
    return raw,expected

def generate_ta(destination:Path,existing):
    if destination.exists():raise GateError('Environment TA destination already exists')
    names=[f'labforge:{role}:{layout}:v1' for role in ROLES for layout in ['nested','pipe']]
    for name in names:
        if collisions(name,existing):raise GateError('Environment sourcetype collision: '+name)
    (destination/'default').mkdir(parents=True);(destination/'metadata').mkdir();(destination/'lookups').mkdir()
    (destination/'default/app.conf').write_text('[install]\nstate_change_requires_restart = false\nis_configured = true\n[launcher]\nversion = 1.0.1\nauthor = LegionSPL\n[package]\nid = '+APP+'\n[ui]\nis_visible = false\n')
    (destination/'metadata/default.meta').write_text('[]\naccess = read : [ admin, legionlab_native_v1 ], write : [ admin ]\nexport = none\n')
    props=[];transforms=['[legionlab_env_severity]\nfilename = severity.csv\n']
    (destination/'lookups/severity.csv').write_text('risk_code,severity_name\n0,low\n1,medium\n2,high\n')
    for role in ROLES:
        for layout in ['nested','pipe']:
            lines=[f'[labforge:{role}:{layout}:v1]','SHOULD_LINEMERGE = false','LINE_BREAKER = ([\\r\\n]+)','TRUNCATE = 16384','TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ','MAX_TIMESTAMP_LOOKAHEAD = 24','TZ = UTC']
            if layout=='nested':lines+=['KV_MODE = json','TIME_PREFIX = "captured_at":"','FIELDALIAS-core = '+' '.join('facts.'+v+' AS '+k for k,v in PHYSICAL.items() if k!='decision'),'FIELDALIAS-verdict = facts.verdict AS verdict']
            else:
                lines+=['KV_MODE = none','TIME_PREFIX = ^','REPORT-core = legionlab_env_pipe']
            lines+=['EVAL-decision = if(verdict="PERMIT","ok","fail")','EVAL-vendor_product = "LegionLab Customer Environment"','LOOKUP-severity = legionlab_env_severity risk_code OUTPUT severity_name']
            props.append('\n'.join(lines))
    transforms+=['[legionlab_env_pipe]\nREGEX = ^[^|]+\\|([^|]+)\\|([^|]+)\\|([^|]+)\\|([^|]+)\\|([^|]+)\\|([^|]+)\\|([^|]+)$\nFORMAT = principal::$1 endpoint::$2 src::$3 process_id::$4 event_id::$5 verdict::$6 risk_code::$7\n']
    (destination/'default/props.conf').write_text('\n\n'.join(props)+'\n');(destination/'default/transforms.conf').write_text('\n'.join(transforms))
    return {'app_id':APP,'version':'1.0.1','owner':'synthetic_splunk_lab_v1','passive':True,'file_hashes':{str(p.relative_to(destination)):hashlib.sha256(p.read_bytes()).hexdigest() for p in destination.rglob('*') if p.is_file()},'sourcetypes':names,'collision_checked':True,'scope':'Private search knowledge; parsing only exact new laboratory source names'}
