"""Collision-checked fictional schemas and passive, functional Splunk TA packages."""
import csv,io,json,random,datetime as dt,collections,html,re
from pathlib import Path
from .registry import SourceProfile,identity,collisions,save,validate
from ..canonical import digest,write_json
from ..models import GateError
FORMATS=['json','nested_json','kv','pipe','csv','xml','multiline','text']
EXAMPLES=['acme_payments','shopfloor:telemetry','custom_firewall_json','internal_auth_service','warehouse_robot_events','inventory_api_access']
APP='legionlab_custom_sources_v1'

def profiles(existing_stanzas,count=50,seed=41023):
 rng=random.Random(seed);out=[]
 for n in range(count):
  name=EXAMPLES[n] if n<len(EXAMPLES) else rng.choice(['novalane','copperfield','orchard','shiftworks','sensorium'])+rng.choice(['_',':','-'])+rng.choice(['transactions','auth','events','audit','telemetry'])+str(n)
  if collisions(name,existing_stanzas):raise GateError('Fictional sourcetype collides: '+name)
  without=n%5==0;fmt='kv' if without else FORMATS[n%len(FORMATS)];kind='FICTIONAL' if without else 'CUSTOM_TA';provider={'app_id':None if without else APP,'version':None if without else '1.0.0','kind':'NO_TA' if without else 'GENERATED_PASSIVE_TA','installed_tiers':[]}
  physical={'actor':f'subject_x{n}','measurement':f'cost_x{n}','outcome':f'state_x{n}','risk_code':f'risk_x{n}','record_id':f'ordinal_x{n}'}
  if fmt=='nested_json':physical={k:'envelope.'+v for k,v in physical.items()}
  expected={physical['actor']:'string',physical['measurement']:'decimal',physical['record_id']:'integer'} if without else {'actor':'string','measurement':'decimal','record_id':'integer','severity_name':'string','outcome':'string'}
  if fmt in ['json','nested_json']:expected.update({'labels{}':'array:string','enabled':'boolean','schema_version':'integer'})
  optional_cim=n==1
  if optional_cim:expected.update(user='string',action='string',vendor_product='string')
  out.append(SourceProfile(identity(name,provider,kind),name,kind,'Fictional Customer',f'Synthetic factory schema {n}','customer_defined',fmt,provider,{'required_splunk_version':'9.3','architectures':['platform_independent'],'operating_systems':['any'],'required_tiers':['search'] if without else ['search','parsing_exact_new_sourcetype'],'dependencies':[]}, {'timestamp':'ISO8601 explicit UTC offset at native parse time','line_breaker':'ISO8601 frame start' if fmt in ['kv','multiline','text','csv','pipe'] else 'newline-delimited record','physical_fields':physical,'schema_variant':n,'no_ta':without}, {'expected':expected,'types':expected,'schema_evolution':'odd/even classes; optional notes, sparse null/empty values; numeric-looking strings','native_status':'UNVERIFIED'}, {'declared_models':['Authentication'] if optional_cim else [],'native_status':'UNVERIFIED' if optional_cim else 'NOT_APPLICABLE'}, {'authoritative_sources':[],'source':'original synthetic fictional schema','seed':seed,'namespace_collision_checked':True}, {'catalog':'GENERATED','package':'NOT_APPLICABLE' if without else 'GENERATED','installed':False,'compatible':'UNVERIFIED','native':'UNVERIFIED','native_receipt':None,'last_verified_at':None},[]).to_dict())
 return out

def _stamp(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S%z')
def render(profile,seed,ordinal,epoch,version='custom-source-factory/1.1'):
 fmt=profile['raw_format'];p=profile['parsing']['physical_fields'];group=ordinal%4;actor='operator-'+str(group);amount=[2,10,100,10][group];outcome='PERMIT' if group%2 else 'DENY';risk=str(group%3);values={'actor':actor,'measurement':str(amount),'outcome':outcome,'risk_code':risk,'record_id':str(ordinal)};stamp=_stamp(epoch)
 if fmt in ['json','nested_json']:
  payload={'capture_time':stamp,'schema_version':2 if ordinal%2 else 1,'class':'payment' if ordinal%2 else 'inventory','labels':['fictional','tier-'+str(group%2)],'enabled':bool(ordinal%2)}
  if ordinal%4!=0:payload['optional_note']=None if ordinal%4==1 else '' if ordinal%4==2 else 'sparse-present'
  for key,val in values.items():
   if fmt=='nested_json':payload.setdefault('envelope',{})[p[key].split('.')[1]]=val
   else:payload[p[key]]=val
  raw=json.dumps(payload,separators=(',',':'))
 elif fmt=='kv':raw=stamp+' '+ ' '.join(p[k]+'='+val for k,val in values.items())+' event_class='+('payment' if ordinal%2 else 'inventory')
 elif fmt in ['pipe','csv']:
  stream=io.StringIO();writer=csv.writer(stream,delimiter='|' if fmt=='pipe' else ',',lineterminator='');writer.writerow([stamp]+list(values.values()));raw=stream.getvalue()
 elif fmt=='xml':raw='<event timestamp="'+stamp+'">'+''.join('<'+p[k]+'>'+html.escape(v)+'</'+p[k]+'>' for k,v in values.items())+'</event>'
 elif fmt=='multiline':raw=stamp+' ORDER '+actor+' amount='+str(amount)+' outcome='+outcome+' risk='+risk+' id='+str(ordinal)+'\n  detail: class='+('payment' if ordinal%2 else 'inventory')+'; schema=v2; original synthetic content'
 elif fmt=='text':raw=stamp+' Robot '+actor+' measured '+str(amount)+' units; decision '+outcome+'; risk '+risk+'; record '+str(ordinal)
 else:raise GateError('Unsupported fictional format')
 if profile['parsing']['no_ta']:fields={p['actor']:actor,p['measurement']:str(amount),p['record_id']:ordinal}
 else:fields={'actor':actor,'measurement':str(amount),'record_id':ordinal,'severity_name':['low','medium','high'][group%3],'outcome':outcome}
 if version!='custom-source-factory/1' and fmt in ['json','nested_json']:
  fields.update({k:v for k,v in {'labels{}':payload['labels'],'enabled':payload['enabled'],'schema_version':payload['schema_version']}.items() if k in profile['fields']['types']})
 if profile['cim']['declared_models']:fields.update(user=actor,action='success' if outcome=='PERMIT' else 'failure',vendor_product='Fictional Customer')
 return raw,fields,actor

def compile_custom(profile,seed,anchor,count=52,version='custom-source-factory/1.1'):
 if version not in ['custom-source-factory/1','custom-source-factory/1.1']:raise GateError('Unsupported custom generator version')
 if not 50<=count<=500:raise GateError('Fictional fixture event range')
 events=[]
 for n in range(count):
  raw,fields,entity=render(profile,seed,n,anchor+n%40,version);events.append({'raw':raw,'time':anchor+n%40,'fields':fields,'entity':entity})
 random.Random(seed).shuffle(events);counter=collections.Counter(e['entity'] for e in events);oracle=[{'entity':k,'value':v} for k,v in sorted(counter.items())];manifest={'schema_version':'legionlab.raw-fixture/1','generator_version':version,'profile_id':profile['profile_id'],'seed':seed,'anchor':anchor,'events':events,'fields':profile['fields']['types'],'entity_field':profile['parsing']['physical_fields']['actor'] if profile['parsing']['no_ta'] else 'actor','raw_format':profile['raw_format'],'raw_format_validated':True,'sourcetype':profile['canonical_sourcetype'],'index':'legionbench_dev','fixture_hash':digest(events),'oracle':oracle,'oracle_hash':digest(oracle),'cim_expectations':{k:v for k,v in profile['fields']['types'].items() if k in ['user','action','vendor_product']},'safety':{'native_approved':True,'basis':'novel collision-checked sourcetype; generated knowledge is app-private; eventtypes index-scoped'}}
 if version!='custom-source-factory/1' and profile['cim']['declared_models']:manifest['cim_eventtype']=profile['profile_id']+'_auth'
 if not profile['parsing']['no_ta']:manifest['app_context']=APP
 manifest['scenario_id']='raw1_'+digest({k:v for k,v in manifest.items() if k!='events'})[:24];return manifest

def generate_ta(profiles,destination: Path):
 for profile in profiles:
  validate(profile)
  if profile['kind'] not in ['FICTIONAL','CUSTOM_TA']:raise GateError('Custom TA accepts fictional contracts only')
  physical=profile['parsing'].get('physical_fields',{})
  if set(physical)!=set(['actor','measurement','outcome','risk_code','record_id']) or any(not re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',x) for x in physical.values()):raise GateError('Unsafe custom physical field contract')
 if destination.exists():raise GateError('Never overwrite a generated TA directory')
 destination.mkdir(parents=True);(destination/'default').mkdir();(destination/'metadata').mkdir();(destination/'lookups').mkdir()
 (destination/'default/app.conf').write_text('[install]\nstate_change_requires_restart = false\nis_configured = true\n[launcher]\nversion = 1.0.0\nauthor = LegionSPL synthetic laboratory\n[package]\nid = '+APP+'\n[ui]\nis_visible = false\nlabel = LegionSPL fictional source knowledge\n')
 (destination/'metadata/default.meta').write_text('[]\naccess = read : [ admin, legionlab_native_v1 ], write : [ admin ]\nexport = none\n')
 props=[];transforms=['[legionlab_severity_lookup]\nfilename = legionlab_severity.csv\ncase_sensitive_match = true\n'];eventtypes=[];tags=[]
 (destination/'lookups/legionlab_severity.csv').write_text('risk_code,severity_name\n0,low\n1,medium\n2,high\n')
 for profile in profiles:
  if profile['parsing']['no_ta']:continue
  st=profile['canonical_sourcetype'];fmt=profile['raw_format'];physical=profile['parsing']['physical_fields'];identifier=profile['profile_id'];lines=['['+st+']','SHOULD_LINEMERGE = false','TRUNCATE = 16384']
  if fmt in ['json','nested_json']:
   lines+=['KV_MODE = json','TIME_PREFIX = "capture_time":"','TIME_FORMAT = %Y-%m-%dT%H:%M:%S%z','LINE_BREAKER = ([\\r\\n]+)','FIELDALIAS-bind = '+' '.join(source+' AS '+key for key,source in physical.items())]
  else:
   lines+=['KV_MODE = none','TIME_PREFIX = '+('<event timestamp="' if fmt=='xml' else '^'),'TIME_FORMAT = %Y-%m-%dT%H:%M:%S%z','LINE_BREAKER = ([\\r\\n]+)(?=\\d{4}-\\d{2}-\\d{2}T)' if fmt!='xml' else 'LINE_BREAKER = ([\\r\\n]+)','REPORT-bind = '+identifier+'_extract']
   if fmt=='kv':pattern=r'^\S+ '+r'\s+'.join(re.escape(physical[k])+r'=(\S+)' for k in physical)
   elif fmt in ['pipe','csv']:pattern=r'^\S+'+('\\|' if fmt=='pipe' else ',')+('\\|' if fmt=='pipe' else ',').join([r'([^|,]+)']*5)
   elif fmt=='xml':pattern=r'<'+physical['actor']+r'>([^<]+)</'+physical['actor']+r'><'+physical['measurement']+r'>([^<]+)</'+physical['measurement']+r'><'+physical['outcome']+r'>([^<]+)</'+physical['outcome']+r'><'+physical['risk_code']+r'>([^<]+)</'+physical['risk_code']+r'><'+physical['record_id']+r'>([^<]+)</'+physical['record_id']+r'>'
   elif fmt=='multiline':pattern=r'^\S+ ORDER (\S+) amount=(\S+) outcome=(\S+) risk=(\S+) id=(\d+)'
   elif fmt=='text':pattern=r'^\S+ Robot (\S+) measured (\S+) units; decision (\S+); risk (\S+); record (\d+)'
   transforms.append('['+identifier+'_extract]\nREGEX = '+pattern+'\nFORMAT = actor::$1 measurement::$2 outcome::$3 risk_code::$4 record_id::$5\n')
  lines+=['LOOKUP-severity = legionlab_severity_lookup risk_code OUTPUT severity_name']
  if profile['cim']['declared_models']:
   lines+=['EVAL-user = actor','EVAL-action = if(outcome="PERMIT","success","failure")','EVAL-vendor_product = "Fictional Customer"']
   eventtypes.append('['+identifier+'_auth]\nsearch = index=legionbench_dev sourcetype='+st+'\n');tags.append('[eventtype='+identifier+'_auth]\nauthentication = enabled\n')
  props.append('\n'.join(lines)+'\n')
 (destination/'default/props.conf').write_text('\n'.join(props));(destination/'default/transforms.conf').write_text('\n'.join(transforms));(destination/'default/eventtypes.conf').write_text('\n'.join(eventtypes));(destination/'default/tags.conf').write_text('\n'.join(tags))
 return {'app_id':APP,'version':'1.0.0','profiles':sum(not p['parsing']['no_ta'] for p in profiles),'executable_files':0,'enabled_collection':False,'export':'app-only','timestamp_parsing':'exact collision-checked new sourcetypes on .122','file_hashes':{str(p.relative_to(destination)):__import__('hashlib').sha256(p.read_bytes()).hexdigest() for p in destination.rglob('*') if p.is_file()}}
