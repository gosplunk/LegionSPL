"""Original vendor-format fixtures. Expected native fields are declared separately."""
import datetime as dt,json,random,uuid,collections
from dataclasses import dataclass
from ..canonical import digest
from ..models import LabError

@dataclass(frozen=True)
class Recipe:
    sourcetype: str
    family: str
    provider: str
    timestamp_path: str
    entity_field: str
    raw_format: str='json'

# Each entry represents a distinct canonical source type, not an alias/category.
RECIPES=[
 Recipe('aws:cloudwatchlogs:vpcflow','aws_flow','Splunk_TA_aws','start','src','vpc_flow_v2'),
 Recipe('aws:cloudtrail','aws','Splunk_TA_aws','eventTime','user'),
 Recipe('aws:config','aws','Splunk_TA_aws','configurationItemCaptureTime','object'),
 Recipe('aws:config:notification','aws','Splunk_TA_aws','configurationItem.configurationItemCaptureTime','object'),
 Recipe('aws:metadata','aws','Splunk_TA_aws','LaunchTime','instance_id'),
 Recipe('aws:description','aws','Splunk_TA_aws','launch_time','instance_id'),
 Recipe('azure:aad:signin','entra','TA-MS-AAD','createdDateTime','user'),
 Recipe('azure:aad:audit','entra','TA-MS-AAD','activityDateTime','activityDisplayName'),
 Recipe('azure:aad:user','entra','TA-MS-AAD','createdDateTime','user'),
 Recipe('azure:aad:group','entra','TA-MS-AAD','createdDateTime','displayName'),
 Recipe('mscs:azure:audit','azure','Splunk_TA_microsoft-cloudservices','eventTimestamp','dvc'),
 Recipe('azure:monitor:activity','azure','Splunk_TA_microsoft-cloudservices','time','command'),
 Recipe('azure:monitor:aad','azure','Splunk_TA_microsoft-cloudservices','time','command'),
 Recipe('azure:monitor:resource','azure','Splunk_TA_microsoft-cloudservices','time','command'),
 Recipe('mscs:resource:virtualMachine','azure','Splunk_TA_microsoft-cloudservices','properties.timeCreated','name'),
 Recipe('mscs:resource:disk','azure','Splunk_TA_microsoft-cloudservices','properties.timeCreated','mount'),
 Recipe('mscs:resource:resourceGroup','azure','Splunk_TA_microsoft-cloudservices','properties.createdTime','name'),
 Recipe('mscs:resource:subscriptions','azure','Splunk_TA_microsoft-cloudservices','subscriptionPolicies.createdTime','serial'),
 Recipe('mscs:storage:table','azure','Splunk_TA_microsoft-cloudservices','Timestamp','PartitionKey'),
 Recipe('mscs:storage:blob:json','azure','Splunk_TA_microsoft-cloudservices','time','message'),
 Recipe('o365:management:activity','m365','splunk_ta_o365','CreationTime','user'),
 Recipe('o365:reporting:messagetrace','m365','splunk_ta_o365','Received','recipient'),
 Recipe('o365:service:status','m365','splunk_ta_o365','StatusTime','app'),
 Recipe('o365:service:message','m365','splunk_ta_o365','LastUpdatedTime','app'),
 Recipe('o365:service:healthIssue','m365','splunk_ta_o365','lastModifiedDateTime','service'),
 Recipe('o365:graph:api','m365','splunk_ta_o365','createdDateTime','displayName'),
 Recipe('mscs:azure:eventhub:defender:advancedhunting','defender','TA-microsoft-365-defender-advanced-hunting-add-on','properties.Timestamp','process_name'),
 Recipe('access_combined','apache','SPLUNK_BUILTIN','http_date','clientip','apache_combined'),
 Recipe('access_common','apache','SPLUNK_BUILTIN','http_date','clientip','apache_common'),
]

def iso(epoch,millis=False):return dt.datetime.fromtimestamp(epoch,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')+('.000' if millis else '')+'Z'
def recipe(sourcetype):
    try:return next(r for r in RECIPES if r.sourcetype==sourcetype)
    except StopIteration:raise LabError('No implemented source-format renderer for '+sourcetype)

def render(r: Recipe,seed: int,ordinal: int,epoch: int,version="source-factory/1.1"):
    group=ordinal%4;name=f'analyst-{group}';ip=f'192.0.2.{10+group}';uid=str(uuid.uuid5(uuid.NAMESPACE_URL,f'legionlab/{seed}/{ordinal}'));stamp=iso(epoch);expected={};st=r.sourcetype
    if st=='aws:cloudwatchlogs:vpcflow':
        raw=f'2 000000000000 eni-synthetic {ip} 198.51.100.20 {40000+ordinal} 443 6 {10+group} {1000+ordinal} {epoch} {epoch+1} ACCEPT OK'
        return raw,{'src':ip,'dest':'198.51.100.20','dvc':'eni-synthetic'}
    elif st=='aws:cloudtrail':
        raw={'eventTime':stamp,'eventVersion':'1.09','userIdentity':{'type':'IAMUser','principalId':'AIDASYNTHETIC'+str(group),'arn':f'arn:aws:iam::000000000000:user/{name}','accountId':'000000000000','userName':name},'eventSource':'signin.amazonaws.com','eventName':'ConsoleLogin','awsRegion':'us-east-1','sourceIPAddress':ip,'userAgent':'SyntheticLab/1','eventID':uid,'eventType':'AwsConsoleSignIn','recipientAccountId':'000000000000','responseElements':{'ConsoleLogin':'Success'},'additionalEventData':{'MFAUsed':'Yes'}}
        expected={'user':name,'src':ip,'region':'us-east-1','aws_account_id':'000000000000'}
    elif st.startswith('aws:config'):
        item={'configurationItemCaptureTime':iso(epoch,True),'configurationItemVersion':'1.3','configurationItemStatus':'OK','awsAccountId':'000000000000','resourceType':'AWS::EC2::Instance','resourceId':'i-synthetic'+str(group),'ARN':'arn:aws:ec2:us-east-1:000000000000:instance/i-synthetic'+str(group),'awsRegion':'us-east-1','configuration':{'instanceType':'t3.small','state':{'name':'running'}}}
        raw=item if st=='aws:config' else {'messageType':'ConfigurationItemChangeNotification','configurationItem':item,'notificationCreationTime':iso(epoch,True),'recordVersion':'1.3'}
        expected={'object':item['resourceId'],'region':'us-east-1','change_type':'configuration'}
    elif st in ['aws:metadata','aws:description']:
        raw={'LaunchTime':stamp,'launch_time':stamp,'InstanceId':'i-synthetic'+str(group),'instance_id':'i-synthetic'+str(group),'Region':'us-east-1','region':'us-east-1','InstanceType':'t3.small','instance_type':'t3.small','State':{'Name':'running'},'Tags':[{'Key':'Purpose','Value':'synthetic-lab'}]}
        expected={'instance_id':'i-synthetic'+str(group)}
    elif st=='azure:aad:signin':
        raw={'createdDateTime':stamp,'id':uid,'userPrincipalName':name+'@example.invalid','userDisplayName':name,'ipAddress':ip,'appDisplayName':'Synthetic Portal','resourceDisplayName':'Synthetic Resource','processingTimeInMilliseconds':120,'status':{'errorCode':0,'failureReason':''},'authenticationDetails':[{'authenticationMethod':'Password'}]}
        expected={'user':name+'@example.invalid','src':ip,'action':'success','app':'synthetic:portal'}
    elif st=='azure:aad:audit':
        activity=['Add user','Update group','Add application','Update policy'][group]
        raw={'activityDateTime':stamp,'id':uid,'activityDisplayName':activity,'category':'UserManagement','result':'success','initiatedBy':{'user':{'userPrincipalName':name+'@example.invalid','ipAddress':ip}},'targetResources':[{'id':uid,'displayName':'Synthetic Target','type':'User'}]};expected={'activityDisplayName':activity,'activityDate':stamp}
    elif st in ['azure:aad:user','azure:aad:group']:
        raw={'createdDateTime':stamp,'id':uid,'displayName':name,'description':'Original synthetic directory object','accountEnabled':True,'userPrincipalName':name+'@example.invalid','mail':name+'@example.invalid','securityEnabled':True,'groupTypes':[]}
        expected={'user':name,'user_id':name+'@example.invalid'} if st.endswith(':user') else {'displayName':name}
    elif st=='mscs:azure:audit':
        sub='00000000-0000-4000-8000-00000000000'+str(group)
        raw={'eventTimestamp':stamp,'eventDataId':uid,'subscriptionId':sub,'resourceId':f'/subscriptions/{sub}/resourceGroups/lab/providers/Microsoft.Compute/virtualMachines/labvm','operationName':{'value':'Microsoft.Compute/virtualMachines/write','localizedValue':'Update virtual machine'},'status':{'value':'Succeeded'},'claims':{'name':name+'@example.invalid'},'httpRequest':{'clientIpAddress':ip},'properties':{'statusCode':'OK'}}
        expected={'dvc':sub,'src':ip,'vendor_product':'Microsoft Azure','status':'success'}
    elif st in ['azure:monitor:activity','azure:monitor:aad','azure:monitor:resource']:
        action=['Microsoft.Compute/virtualMachines/write','Microsoft.Network/virtualNetworks/write','Microsoft.Storage/storageAccounts/write','Microsoft.Resources/subscriptions/resourceGroups/write'][group]
        raw={'time':stamp,'resourceId':'/SUBSCRIPTIONS/00000000-0000-4000-8000-000000000000/RESOURCEGROUPS/LAB','operationName':action,'category':'Administrative' if st.endswith(':activity') else 'AuditLogs' if st.endswith(':aad') else 'ControlPlaneRequests','tenantId':'00000000-0000-4000-8000-000000000000','callerIpAddress':ip,'resultType':'Success','properties':{'userAgent':'SyntheticLab/1','region':'us-east-1','activityDateTime':stamp,'id':uid},'correlationId':uid}
        expected={'command':action}
    elif st.startswith('mscs:resource:'):
        category=st.rsplit(':',1)[1];sub='00000000-0000-4000-8000-00000000000'+str(group);resource='/subscriptions/'+sub+'/resourceGroups/lab/providers/Microsoft.Compute/'+('disks' if category=='disk' else 'virtualMachines')+'/lab-'+str(group)
        raw={'properties':{'timeCreated':stamp,'createdTime':stamp,'provisioningState':'Succeeded','hardwareProfile':{'vmSize':'Standard_B1s'},'diskSizeGB':32},'subscriptionPolicies':{'createdTime':stamp},'id':resource,'name':'lab-'+str(group),'type':'Microsoft.Compute/'+('disks' if category=='disk' else 'virtualMachines'),'location':'eastus','subscription_id':sub,'subscriptionId':sub,'state':'Enabled','tags':{'purpose':'synthetic-lab'}}
        expected={r.entity_field:resource if category=='disk' else sub if category=='subscriptions' else 'lab-'+str(group)}
        if category=='virtualMachine':expected['vendor_product']='Microsoft Azure Virtual Machine'
        if category=='disk':expected['family']=raw['type']
    elif st=='mscs:storage:table':
        raw={'Timestamp':stamp,'PartitionKey':'lab-partition-'+str(group),'RowKey':str(ordinal),'message':'synthetic inventory observation','count':group*10,'enabled':True};expected={'PartitionKey':raw['PartitionKey'],'RowKey':str(ordinal)}
    elif st=='mscs:storage:blob:json':
        # This sourcetype explicitly accepts customer-defined JSON blob contents.
        raw={'time':stamp,'message':'sensor-'+str(group),'sequence':ordinal,'temperature_c':20+group,'tags':['synthetic','storage-blob']};expected={'message':raw['message'],'sequence':ordinal}
    elif st=='o365:management:activity':
        raw={'CreationTime':stamp[:-1],'Id':uid,'Operation':'UserLoggedIn','RecordType':15,'Workload':'AzureActiveDirectory','UserId':name+'@example.invalid','UserKey':name+'@example.invalid','UserType':0,'ClientIP':ip,'OrganizationId':'00000000-0000-4000-8000-000000000000','ResultStatus':'Success','AzureActiveDirectoryEventType':1,'UserAuthenticationMethod':1}
        expected={'user':name+'@example.invalid','src':ip,'status':'success','command':'UserLoggedIn'}
    elif st=='o365:reporting:messagetrace':
        raw={'Received':iso(epoch,True) if version!='source-factory/1' else stamp,'MessageTraceId':uid,'MessageId':'<'+uid+'@example.invalid>','SenderAddress':'sender@example.invalid','RecipientAddress':name+'@example.invalid','Subject':'Synthetic fixture notification','Status':'Delivered','FromIP':ip,'ToIP':'198.51.100.20','Size':100+ordinal}
        expected={'recipient':raw['RecipientAddress'],'src':ip,'size':100+ordinal,'vendor_product':'Microsoft Office 365 MessageTrace'}
    elif st=='o365:service:status':
        workload=['Exchange','SharePoint','Teams','OneDrive'][group]
        raw={'StatusTime':stamp,'Workload':workload,'Status':'ServiceOperational','StatusDisplayName':'Normal service','IncidentIds':['synthetic-'+str(group)]};expected={'app':workload,'description':'Normal service','severity':'medium'}
    elif st=='o365:service:message':
        workload=['Exchange','SharePoint','Teams','OneDrive'][group]
        raw={'LastUpdatedTime':stamp,'Workload':workload,'Id':uid,'Status':'Published','Severity':'Normal','Title':'Synthetic planned maintenance','ImpactDescription':'Laboratory-only notification'};expected={'app':workload,'severity':'low','type':'event'}
    elif st=='o365:service:healthIssue':
        service=['Exchange Online','Microsoft Teams','SharePoint Online','OneDrive'][group]
        raw={'lastModifiedDateTime':stamp,'id':uid,'service':service,'title':'Synthetic service health issue','status':'serviceRestored','classification':'advisory','impactDescription':'Synthetic laboratory only','isResolved':True};expected={'service':service}
    elif st=='o365:graph:api':
        raw={'createdDateTime':stamp,'id':uid,'displayName':name,'userPrincipalName':name+'@example.invalid','accountEnabled':True};expected={'displayName':name}
    elif st=='mscs:azure:eventhub:defender:advancedhunting':
        executable=['lab-agent.exe','inventory.exe','healthcheck.exe','reporter.exe'][group]
        raw={'time':stamp,'tenantId':'00000000-0000-4000-8000-000000000000','operationName':'Publish','category':'AdvancedHunting-DeviceProcessEvents','properties':{'Timestamp':iso(epoch,True),'DeviceName':'lab-endpoint-'+str(group),'DeviceId':str(uuid.uuid5(uuid.NAMESPACE_URL,'device/'+str(group))).replace('-',''),'ActionType':'ProcessCreated','FileName':executable,'FolderPath':'C:\\SyntheticLab\\'+executable,'ProcessId':1000+ordinal,'ProcessCommandLine':executable+' --inventory','AccountName':name,'AccountDomain':'SYNTHETIC','InitiatingProcessFileName':'lab-launcher.exe','InitiatingProcessId':100,'SHA256':('0'*63)+str(group),'ReportId':ordinal}}
        expected={'process_name':executable,'dest':'lab-endpoint-'+str(group),'action':'created'}
    elif st in ['access_combined','access_common']:
        timestamp=dt.datetime.fromtimestamp(epoch,dt.timezone.utc).strftime('%d/%b/%Y:%H:%M:%S %z')
        raw=f'{ip} - - [{timestamp}] "GET /inventory/item-{ordinal} HTTP/1.1" 200 {100+ordinal}'
        if st=='access_combined':raw+=' "https://portal.example.invalid/" "SyntheticLab/1"'
        expected={'clientip':ip,'method':'GET','status':200}
        return raw,expected
    else:raise LabError('Source format renderer unavailable')
    return json.dumps(raw,ensure_ascii=False,separators=(', ',': ') if st=='mscs:azure:eventhub:defender:advancedhunting' or (st=='o365:reporting:messagetrace' and version!='source-factory/1') else (',',':')),expected

def compile_real(profile: dict,seed: int,anchor: int,count=52,version="source-factory/1.1") -> dict:
    if not 50<=count<=500:raise LabError('Source fixture event range 50..500')
    r=recipe(profile['canonical_sourcetype']);events=[]
    for i in range(count):
        epoch=anchor+i%40;raw,expected=render(r,seed,i,epoch,version)
        events.append({'time':epoch,'raw':raw,'fields':expected,'entity':str(expected[r.entity_field])})
    random.Random(seed).shuffle(events)
    fields={k:'integer' if type(v) is int else 'boolean' if type(v) is bool else 'string' for k,v in events[0]['fields'].items()}
    counts=collections.Counter(e['entity'] for e in events);expected=[{'entity':k,'value':v}for k,v in sorted(counts.items())]
    manifest={'schema_version':'legionlab.raw-fixture/1','generator_version':version,'seed':seed,'anchor':anchor,'profile_id':profile['profile_id'],'sourcetype':r.sourcetype,'index':'legionbench_dev','events':events,'fields':fields,'entity_field':r.entity_field,'fixture_hash':digest(events),'oracle_hash':digest(expected),'oracle':expected,'raw_format_validated':True,'raw_format':r.raw_format,'cim_expectations':{k:v for k,v in fields.items() if k in ['user','src','dest','action','command','vendor_product','app','region']},'safety':{'native_approved':True,'basis':'existing scoped model macros and InfoSec main-only; source safety audit required before campaign'}}
    manifest['scenario_id']='raw1_'+digest({k:v for k,v in manifest.items() if k!='events'})[:24]
    return manifest
