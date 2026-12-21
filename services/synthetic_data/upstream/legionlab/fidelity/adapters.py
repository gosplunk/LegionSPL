"""Original vendor-format renderers backed by installed effective knowledge.

Each renderer returns raw content and an independently declared extraction
contract. These are passive observations, never vendor collector inputs.
"""
import collections, datetime as dt, html, json, random
from dataclasses import dataclass,replace
from ..canonical import digest
from ..models import GateError

VERSION='source-fidelity/1.3'
from zoneinfo import ZoneInfo
SOURCE_ZONE=ZoneInfo('America/New_York')
@dataclass(frozen=True)
class Adapter:
    sourcetype: str
    app: str
    family: str
    format: str
    entity: str
    attribution: str
    knowledge: tuple[str,...]

ADAPTERS=[
 Adapter('WinEventLog','Splunk_TA_windows','windows_security','windows_text','ComputerName','VENDOR_TA_CALCULATION_WITH_AUTO_KV_HEADERS',('EVAL-vendor_product',)),
 Adapter('symantec:ep:policy:file','Splunk_TA_symantec-ep','symantec_endpoint','sep_policy_text','user','VENDOR_TA',('REPORT-field_extraction_for_policy','FIELDALIAS-user')),
 Adapter('symantec:ep:admin:file','Splunk_TA_symantec-ep','symantec_endpoint','sep_admin_text','user','VENDOR_TA',('REPORT-field_extraction_for_admin','FIELDALIAS-user')),
 Adapter('symantec:ep:risk:syslog','Splunk_TA_symantec-ep','symantec_endpoint','sep_syslog_kv','dest','VENDOR_TA',('REPORT-field_extraction_for_agt_risk','FIELDALIAS-dest')),
 Adapter('symantec:ep:scan:syslog','Splunk_TA_symantec-ep','symantec_endpoint','sep_syslog_kv','dest','VENDOR_TA',('REPORT-field_extraction_for_agt_scan','EVAL-dest')),
 Adapter('symantec:ep:proactive:syslog','Splunk_TA_symantec-ep','symantec_endpoint','sep_syslog_kv','dest','VENDOR_TA',('REPORT-field_extraction_for_agt_proactive','FIELDALIAS-dest')),
 Adapter('WinEventLog:Security','Splunk_TA_windows','windows_security','windows_text','ComputerName','VENDOR_TA_CALCULATION_WITH_AUTO_KV_HEADERS',('EVAL-vendor_product',)),
 Adapter('WinEventLog:System','Splunk_TA_windows','windows_system','windows_text','ComputerName','VENDOR_TA_CALCULATION_WITH_AUTO_KV_HEADERS',('EVAL-vendor_product',)),
 Adapter('WinEventLog:Application','Splunk_TA_windows','windows_application','windows_text','ComputerName','VENDOR_TA_CALCULATION_WITH_AUTO_KV_HEADERS',('EVAL-vendor_product',)),
 Adapter('symantec:ep:agent:file','Splunk_TA_symantec-ep','symantec_endpoint','sep_dump_text','src','VENDOR_TA',('REPORT-field_extraction_for_agent_act','EVAL-vendor_product')),
 Adapter('symantec:ep:risk:file','Splunk_TA_symantec-ep','symantec_endpoint','sep_dump_kv','dest','VENDOR_TA',('REPORT-field_extraction_for_agt_risk','FIELDALIAS-dest')),
 Adapter('symantec:ep:scan:file','Splunk_TA_symantec-ep','symantec_endpoint','sep_dump_kv','dest','VENDOR_TA',('REPORT-field_extraction_for_agt_scan','EVAL-dest')),
 Adapter('symantec:ep:proactive:file','Splunk_TA_symantec-ep','symantec_endpoint','sep_dump_kv','dest','VENDOR_TA',('REPORT-field_extraction_for_agt_proactive','FIELDALIAS-dest')),
 Adapter('linux_secure','Splunk_TA_nix','linux_auth','syslog','user','VENDOR_TA',('REPORT-0authentication_for_linux_secure','LOOKUP-action_for_linux_secure')),
 Adapter('syslog','Splunk_TA_nix','linux_auth','syslog','user','VENDOR_TA',('REPORT-0authentication_for_syslog',)),
 Adapter('linux_messages_syslog','Splunk_TA_nix','linux_syslog','syslog','process','BUILTIN_EXTRACTION',('REPORT-syslog',)),
 Adapter('linux_audit','Splunk_TA_nix','linux_audit','audit_kv','command','VENDOR_TA',('REPORT-command','FIELDALIAS-dest')),
 Adapter('auditd','Splunk_TA_nix','linux_audit','audit_kv','execve_command','VENDOR_TA',('EXTRACT-execve_command',)),
 Adapter('cisco:asa','Splunk_TA_cisco-asa','cisco','cisco_syslog','src','VENDOR_TA',('REPORT-cisco_asa_field_extractions','EVAL-action')),
 Adapter('cisco:ftd','Splunk_TA_cisco-asa','cisco','cisco_syslog','src','VENDOR_TA',('REPORT-cisco_asa_field_extractions',)),
 Adapter('DhcpSrvLog','Splunk_TA_windows','windows_dhcp','csv','dest_ip','VENDOR_TA',('REPORT-0auto_kv_for_microsoft_dhcp','FIELDALIAS-windows-dhcp')),
 Adapter('dhcpd','Splunk_TA_nix','linux_dhcp','syslog','dest_ip','VENDOR_TA',('REPORT-dhcp_ack_nak_extract_0',)),
 Adapter('XmlWinEventLog','Splunk_TA_windows','windows_security','windows_xml','TargetUserName','VENDOR_TA',('REPORT-0xml_kv_extract','REPORT-EventCode_from_xml')),
 Adapter('XmlWinEventLog:Microsoft-Windows-Sysmon/Operational','Splunk_TA_microsoft_sysmon','sysmon','windows_xml','User','VENDOR_TA',('FIELDALIAS-dest_for_sysmon','REPORT-sysmon')),
 Adapter('stream:dns','SPLUNK_BUILTIN','dns','json','src_ip','BUILTIN_JSON',('AUTO_KV_JSON',)),
 Adapter('_json','SPLUNK_BUILTIN','kubernetes','kubernetes_audit_json','user.username','BUILTIN_INDEXED_JSON',('INDEXED_EXTRACTIONS',)),
]

def stamp(epoch):return dt.datetime.fromtimestamp(epoch,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
def sysstamp(epoch):return dt.datetime.fromtimestamp(epoch,SOURCE_ZONE).strftime('%b %d %H:%M:%S')

def windows_xml(epoch,ordinal,user,sysmon=False):
    event_id=1 if sysmon else 4624
    data={'User':user,'Image':r'C:\SyntheticLab\inventory.exe','ProcessId':str(4000+ordinal),'ProcessGuid':'{00000000-0000-4000-8000-%012d}'%ordinal,'ParentImage':r'C:\Windows\System32\services.exe','UtcTime':stamp(epoch).replace('T',' ').removesuffix('Z')} if sysmon else {'TargetUserName':user,'TargetDomainName':'SYNTHETIC','IpAddress':'192.0.2.'+str(10+ordinal%4),'LogonType':'3','TargetLogonId':hex(ordinal+1000),'SubjectUserName':'SYSTEM'}
    raw="<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='"+('Microsoft-Windows-Sysmon' if sysmon else 'Microsoft-Windows-Security-Auditing')+"'/><EventID>"+str(event_id)+"</EventID><Version>2</Version><Level>0</Level><Task>12544</Task><TimeCreated SystemTime='"+stamp(epoch)+"'/><EventRecordID>"+str(ordinal)+"</EventRecordID><Channel>"+('Microsoft-Windows-Sysmon/Operational' if sysmon else 'Security')+"</Channel><Computer>workstation.synthetic.invalid</Computer><Security/></System><EventData>"+''.join("<Data Name='"+k+"'>"+html.escape(v)+"</Data>" for k,v in data.items())+'</EventData></Event>'
    return raw,({'User':user,'EventCode':event_id,'ProcessId':4000+ordinal} if sysmon else {'TargetUserName':user,'EventCode':event_id,'Computer':'workstation.synthetic.invalid'})

def render(adapter,ordinal,epoch,version=VERSION):
    st=adapter.sourcetype;g=ordinal%4;user='tenant'+str(g)+'.analyst';ip='192.0.2.'+str(10+g)
    if st=='WinEventLog' or st.startswith('WinEventLog:'):
        channel=st.split(':')[1] if ':'in st else 'Security';code={'Security':4624,'System':7036,'Application':1000}[channel];local=dt.datetime.fromtimestamp(epoch,SOURCE_ZONE).strftime('%m/%d/%Y %I:%M:%S %p')
        raw=f'{local}\nLogName={channel}\nEventCode={code}\nEventType=0\nComputerName=workstation{g}.synthetic.invalid\nSourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber={ordinal}\nMessage=Original synthetic {channel} observation.\nAccount Name: {user}'
        return raw,{'EventCode':code,'ComputerName':f'workstation{g}.synthetic.invalid','vendor_product':'Microsoft Windows'}
    if st.startswith('symantec:ep:'):
        if st.endswith(':syslog'):
            raw,expected=render(replace(adapter,sourcetype=st.removesuffix(':syslog')+':file'),ordinal,epoch,version)
            return sysstamp(epoch)+' manager.synthetic.invalid SymantecServer: '+raw.split(',',1)[1],expected
        local=dt.datetime.fromtimestamp(epoch,SOURCE_ZONE).strftime('%Y-%m-%d %H:%M:%S')
        if ':policy:'in st or ':admin:'in st:
            raw=f'{local},Site: Synthetic,Server Name: manager.synthetic.invalid,Domain: SYNTHETIC,Admin: {user},Event Description: Policy has been edited successfully,Inventory Policy {g}'
            return raw,{'user':user,'dest':'manager.synthetic.invalid','vendor_product':'Symantec Endpoint Protection'}
        if ':agent:'in st:
            raw=f'{local},Site: Synthetic,Server Name: manager.synthetic.invalid,Domain: SYNTHETIC,The client has downloaded the policy successfully,workstation{g},{user},SYNTHETIC'
            return raw,{'src':'workstation'+str(g),'dest':'manager.synthetic.invalid','user':user,'object':'policy','vendor_product':'Symantec Endpoint Protection'}
        if ':scan:'in st:
            raw=f'{local},Begin: {local},End: {local},Duration (seconds): 0,Computer: workstation{g},Scan ID: {ordinal},Total files: 100,Infected: 0,User1: {user},Server: manager.synthetic.invalid'
            return raw,{'dest':'workstation'+str(g),'user':user,'vendor_product':'Symantec Endpoint Protection'}
        kind='Potential risk found' if ':proactive:'in st else 'Virus found'
        prefix=(kind+',') if version=='source-fidelity/1.3' else ''
        raw=f'{local},{prefix}Computer name: workstation{g},User: {user},Event time: {local},Risk name: Synthetic.Test.{g},IP Address: {ip},Actual action: Quarantined,Detection type: Synthetic,File path: C:\\SyntheticLab\\sample.bin,Description: Original synthetic fixture'
        return raw,{'dest':'workstation'+str(g),'signature':'Synthetic.Test.'+str(g),'vendor_product':'Symantec Endpoint Protection'}
    if st in ['linux_secure','syslog']:
        raw=f'{sysstamp(epoch)} workstation{g} sshd[{4000+ordinal}]: Accepted publickey for {user} from {ip} port {42000+ordinal} ssh2'
        return raw,{'user':user,'src':ip,'action':'success','app':'ssh'}
    if st=='linux_messages_syslog':return f'{sysstamp(epoch)} workstation{g} labagent{g}[{4000+ordinal}]: inventory refresh completed',{'process':'labagent'+str(g),'pid':str(4000+ordinal)}
    if st=='linux_audit':return f'type=SYSCALL msg=audit({epoch}.000:{ordinal}): arch=c000003e syscall=59 success=yes exit=0 pid={4000+ordinal} uid=1000 exe="/usr/bin/inventory{g}" hostname=workstation{g}',{'command':'inventory'+str(g),'dest':'workstation'+str(g),'syscall':'59'}
    if st=='auditd':return f'type=EXECVE msg=audit({epoch}.000:{ordinal}): argc=1 a0="/usr/bin/inventory{g}"',{'execve_command':'"/usr/bin/inventory'+str(g)+'"','type':'EXECVE'}
    if st in ['cisco:asa','cisco:ftd']:
        product='ASA' if st.endswith('asa') else 'FTD'
        raw=f'{sysstamp(epoch)} gateway %{product}-6-302013: Built outbound TCP connection {1000+ordinal} for inside:{ip}/{42000+ordinal} ({ip}/{42000+ordinal}) to outside:198.51.100.20/443 (198.51.100.20/443)'
        return raw,{'src':ip,'dest':'198.51.100.20','src_port':42000+ordinal,'dest_port':443,'message_id':'302013','transport':'tcp'}
    if st=='DhcpSrvLog':
        d=dt.datetime.fromtimestamp(epoch,SOURCE_ZONE);raw=f'10,{d:%m/%d/%y},{d:%H:%M:%S},Assign,{ip},workstation{g},02000000000{g},{user},{ordinal},0,,,,,,,,,'
        return raw,{'dest_ip':ip,'dest_nt_host':'workstation'+str(g),'signature_id':'10'}
    if st=='dhcpd':return f'{sysstamp(epoch)} dhcp.synthetic dhcpd: DHCPACK on {ip} to 02:00:00:00:00:0{g} (workstation{g}) via eth0',{'dest_ip':ip,'dhcp_type':'DHCPACK'}
    if st.startswith('XmlWinEventLog'):return windows_xml(epoch,ordinal,user,'Sysmon' in st)
    if st=='stream:dns':
        raw={'timestamp':stamp(epoch),'src_ip':ip,'dest_ip':'192.0.2.53','src_port':42000+ordinal,'dest_port':53,'name':['inventory'+str(g)+'.example.invalid'],'query_type':['A'],'reply_code_id':[0],'time_taken':100+ordinal}
        return json.dumps(raw,separators=(',',':')),{'src_ip':ip,'name{}':['inventory'+str(g)+'.example.invalid'],'query_type{}':['A']}
    if st=='_json':
        raw={'requestReceivedTimestamp':stamp(epoch),'kind':'Event','apiVersion':'audit.k8s.io/v1','level':'Metadata','auditID':'synthetic-'+str(ordinal),'stage':'ResponseComplete','verb':'get','user':{'username':user,'groups':['system:authenticated']},'sourceIPs':[ip],'objectRef':{'resource':'pods','namespace':'synthetic-lab','name':'worker-'+str(g)},'responseStatus':{'code':200},'stageTimestamp':stamp(epoch)}
        return json.dumps(raw,separators=(',',':')),{'user.username':user,'verb':'get','objectRef.resource':'pods'}
    raise GateError('No source fidelity renderer')

def compile_fixture(adapter,profile,seed,anchor,count=52,version=VERSION):
    if version not in ["source-fidelity/1","source-fidelity/1.1","source-fidelity/1.2","source-fidelity/1.3"]:raise GateError("Unsupported source fidelity version")
    events=[]
    for i in range(count):
        raw,expected=render(adapter,i,anchor+i%40,version);events.append({'raw':raw,'time':anchor+i%40,'fields':expected,'entity':str(expected[adapter.entity])})
    random.Random(seed).shuffle(events)
    contract={k:'integer' if type(v)is int else 'array:string' if isinstance(v,list) else 'string' for k,v in events[0]['fields'].items()}
    counts=collections.Counter(e['entity'] for e in events);oracle=[{'entity':k,'value':v} for k,v in sorted(counts.items())]
    m={'schema_version':'legionlab.raw-fixture/1','generator_version':version,'profile_id':profile['profile_id'],'seed':seed,'anchor':anchor,'events':events,'fields':contract,'entity_field':adapter.entity,'raw_format':adapter.format,'raw_format_validated':True,'sourcetype':adapter.sourcetype,'index':'legionbench_dev','fixture_hash':digest(events),'oracle':oracle,'oracle_hash':digest(oracle),'cim_expectations':{},'extraction_attribution':{'classification':adapter.attribution,'required_app':adapter.app,'knowledge_objects':adapter.knowledge},'safety':{'native_approved':adapter.sourcetype not in ['WinEventLog:Security','WinEventLog:System','WinEventLog:Application','XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'],'basis':'installed exact source configuration; operational consumers audited with lab index exclusions'}}
    m['scenario_id']='fidelity1_'+digest({k:v for k,v in m.items() if k!='events'})[:24]
    return m
