"""Pinned, provenance-checked passive TA inspection. No install-by-name guessing."""
import io,json,re,tarfile,hashlib,urllib.request,urllib.parse
from pathlib import Path,PurePosixPath
from .conf import parse
from ..canonical import write_json,digest
from ..models import GateError

MAX_PACKAGE=32*1024*1024;MAX_EXPANDED=128*1024*1024
TRUSTED={'splunk','PaloAltoNetworks','fortinet','F5Networks','zscaler','okta','vmware'}
def compatible_version(version,minimum=None,maximum=None):
    def parts(v):
        if not re.fullmatch(r'\d+(?:\.\d+){1,3}',v):raise GateError('Unknown version syntax')
        return tuple(int(x) for x in v.split('.'))+(0,)*(4-len(v.split('.')))
    v=parts(version)
    return (minimum is None or v>=parts(minimum)) and (maximum is None or v<=parts(maximum))

def acquire_github(repository: str,commit: str,destination: Path) -> dict:
    parts=repository.split('/')
    if len(parts)!=2 or parts[0] not in TRUSTED or not re.fullmatch(r'[\w.-]+',parts[1]) or not re.fullmatch(r'[0-9a-f]{40}',commit):raise GateError('Untrusted repository or unpinned commit')
    url=f'https://codeload.github.com/{repository}/tar.gz/{commit}'
    with urllib.request.urlopen(url,timeout=60) as response:
        if urllib.parse.urlparse(response.url).hostname!='codeload.github.com':raise GateError('Unexpected package redirect')
        data=response.read(MAX_PACKAGE+1)
    if len(data)>MAX_PACKAGE:raise GateError('Package byte quota exceeded')
    sha=hashlib.sha256(data).hexdigest();destination.mkdir(parents=True,exist_ok=True)
    path=destination/(sha+'.tar.gz');path.write_bytes(data)
    provenance={'repository':'https://github.com/'+repository,'commit':commit,'url':url,'sha256':sha,'bytes':len(data),'path':str(path)}
    write_json(path.with_suffix('.provenance.json'),provenance);return provenance

def inspect(path: Path,provenance: dict,subdir: str,existing_stanzas: list[str],target_version='10.0.1',architecture='x86_64') -> dict:
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=provenance['sha256']:raise GateError('Package provenance hash mismatch')
    url=urllib.parse.urlparse(provenance['url']);repo=provenance['repository'].removeprefix('https://github.com/')
    if url.hostname!='codeload.github.com' or repo.split('/')[0] not in TRUSTED or provenance['commit'] not in url.path:raise GateError('Untrusted or unpinned provenance')
    files={};expanded=0
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        members=archive.getmembers()
        if len(members)>20000:raise GateError('Archive member quota exceeded')
        for member in members:
            name=PurePosixPath(member.name)
            if name.is_absolute() or '..' in name.parts or member.issym() or member.islnk() or not (member.isfile() or member.isdir()):raise GateError('Unsafe archive member')
            expanded+=member.size
            if expanded>MAX_EXPANDED:raise GateError('Expanded archive quota exceeded')
            if member.isfile() and member.name.startswith(subdir.rstrip('/')+'/'):
                key=member.name[len(subdir.rstrip('/'))+1:];files[key]=archive.extractfile(member).read()
    if 'default/app.conf' not in files:raise GateError('Package root has no app.conf')
    conf={n:parse(v.decode(errors='strict')) for n,v in files.items() if n.endswith('.conf')}
    app=conf['default/app.conf'];app_id=app.get('package',{}).get('id')
    if not app_id or not re.fullmatch(r'[\w.-]+',app_id):raise GateError('Missing safe app identifier')
    blocked=[];props=conf.get('default/props.conf',{});native=[];executable=[]
    for name,content in files.items():
        if content.startswith((b'\x7fELF',b'MZ',b'\xcf\xfa\xed\xfe')) or name.endswith(('.so','.dll','.exe')):native.append(name)
        if name.startswith(('bin/','linux_','darwin_','windows_')) or name.endswith(('.py','.sh','.bat','.ps1')):executable.append(name)
    if native:blocked.append('NATIVE_BINARY_REQUIRES_PLATFORM_REVIEW')
    if executable:blocked.append('EXECUTABLE_PACKAGE_REQUIRES_COLLECTION_REVIEW')
    if 'default/inputs.conf' in files or 'local/inputs.conf' in files:blocked.append('COLLECTION_CONFIG_PRESENT')
    if any(n in files for n in ['default/commands.conf','default/restmap.conf','default/web.conf','default/server.conf','default/outputs.conf','default/indexes.conf','appserver/controllers/setup.py']):blocked.append('SERVICE_OR_EXECUTION_CONFIG_PRESENT')
    scheduled=[]
    for n,cfg in conf.items():
        if n.endswith('/savedsearches.conf'):
            for stanza,row in cfg.items():
                if row.get('disabled','0').lower() not in ('1','true') and row.get('enableSched','0').lower() in ('1','true'):scheduled.append(stanza)
    if scheduled:blocked.append('ACTIVE_SCHEDULED_SEARCHES')
    if app.get('install',{}).get('state_change_requires_restart','false').lower()=='true':blocked.append('DECLARED_RESTART_REQUIRED')
    overlaps=sorted(set(props)&set(existing_stanzas))
    global_patterns=[x for x in props if x.startswith(('source::','host::')) or '*' in x or x=='default']
    if overlaps or global_patterns:blocked.append('SHARED_PARSING_CONFIGURATION_CONFLICT')
    license_members=[]
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for m in archive.getmembers():
            if m.isfile() and m.name.endswith(('/LICENSE','/LICENSE.txt')) and m.size<30000 and '/bin/' not in m.name:
                text=archive.extractfile(m).read().decode(errors='replace')
                if 'Apache License' in text:license_members.append(m.name)
    if not license_members:blocked.append('LICENSE_REVIEW_REQUIRED')
    # A public repository and passive content do not establish version support.
    reviewed=(repo=='splunk/TA-microsoft-365-defender-advanced-hunting-add-on' and provenance['commit']=='94ba044aa1dbf93bffa9db7602175c93035e908c' and target_version=='10.0.1' and architecture=='x86_64')
    if not reviewed:blocked.append('VERSION_COMPATIBILITY_REVIEW_REQUIRED')
    dependencies=[{'app':'Splunk_TA_microsoft-cloudservices','minimum':'4.3.3'}] if reviewed else []
    transforms=conf.get('default/transforms.conf',{})
    unsafe_transforms=[n for n,r in transforms.items() if r.get('DEST_KEY') in ['_MetaData:Index','queue','_raw'] or r.get('WRITE_META','false').lower()=='true']
    if unsafe_transforms:blocked.append('INDEX_ROUTING_OR_RAW_REWRITE_REVIEW')
    return {'schema_version':'legionlab.package-inspection/1','app_id':app_id,'version':app.get('launcher',{}).get('version'),'target_version':target_version,'architecture':architecture,'platform_status':'PASSIVE_CONFIG_PLATFORM_INDEPENDENT' if not executable else 'UNVERIFIED_EXECUTABLES','eligible':not blocked,'reason_codes':blocked,'provenance':provenance,'subdir':subdir,'file_hashes':{k:hashlib.sha256(v).hexdigest() for k,v in files.items()},'props_stanzas':sorted(props),'executables':executable,'native_binaries':native,'scheduled_searches':scheduled,'configuration_conflicts':overlaps,'global_patterns':global_patterns,'unsafe_transforms':unsafe_transforms,'license_members':license_members,'dependencies':dependencies,'version_compatibility':'NATIVE_VERIFIED_LAB_ONLY' if reviewed else 'UNVERIFIED','support_status':'Community best-effort; official repository does not imply Splunk-supported' if reviewed else 'UNVERIFIED','tier_plan':['searchhead_parsing_and_search'],'requires_peer_bundle':False}

def materialize(path: Path,inspection: dict,destination: Path) -> Path:
    if not inspection['eligible']:raise GateError('Package is ineligible: '+','.join(inspection['reason_codes']))
    if destination.exists():raise GateError('Never overwrite an existing staged app')
    if hashlib.sha256(path.read_bytes()).hexdigest()!=inspection['provenance']['sha256']:raise GateError('Package changed after inspection')
    subdir=inspection['subdir'].rstrip('/')+'/'
    destination.mkdir(parents=True)
    with tarfile.open(path) as archive:
        for m in archive.getmembers():
            if m.isfile() and m.name.startswith(subdir):
                relative=PurePosixPath(m.name[len(subdir):])
                if relative.is_absolute() or '..' in relative.parts or m.issym() or m.islnk():raise GateError('Unsafe archive path')
                f=destination/str(relative);f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(archive.extractfile(m).read());f.chmod(0o644)
    return destination
