#!/usr/bin/env python3
"""One isolated native LangGraph pilot; no reference inputs enter the graph."""
from __future__ import annotations
import argparse, hashlib, json, os, re, sys, time, traceback
from datetime import datetime, timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
MODEL='gemma4:e2b-it-qat'
ENDPOINT='http://192.0.2.173:11434'
ROLES=['QUERY_PLANNER','QUERY_PLANNER_FALLBACK','QUERY_WRITER','QUERY_REPAIR','ANALYST_REVIEWER','SECURITY_REVIEWER','EVIDENCE_REVIEWER','PEER_REVIEWER','PEER_REVIEWER_2','FINAL_SUMMARY']

class DurableJournal:
    """Append-only snapshots survive interruption before in-memory traces flush."""
    def __init__(self, path, started=None, max_bytes=2*1024*1024):
        self.path=Path(path); self.started=time.monotonic() if started is None else started
        self.max_bytes=max_bytes
    def write(self, kind, value):
        raw=json.dumps(value,sort_keys=True,ensure_ascii=False,default=str)
        event={'kind':kind,'elapsed_seconds':time.monotonic()-self.started,'value':value}
        if len(raw.encode())>self.max_bytes:
            event['value']={'recording_overflow':True,'sha256':hashlib.sha256(raw.encode()).hexdigest(),'bytes':len(raw.encode())}
        with self.path.open('a') as handle:
            handle.write(json.dumps(event,ensure_ascii=False,default=str)+'\n');handle.flush();os.fsync(handle.fileno())
        return not event.get('value',{}).get('recording_overflow',False) if isinstance(event['value'],dict) else True

class RecordedEvents(list):
    def __init__(self,journal,case):super().__init__();self.journal=journal;self.case=case
    def append(self,event):
        super().append(event);self.journal.write('event_start',{'case':self.case,'event':event})

def frozen_request(body, model, context, capabilities):
    if body.get('model')!=model:raise PilotInvariant('excluded_model_call_blocked')
    body=dict(body); preload=not body.get('messages') and not body.get('prompt')
    body['options']={**body.get('options',{}),'num_ctx':context,'num_predict':1 if preload else 1024,'temperature':0,'seed':17}
    body['keep_alive']='10m'
    if 'thinking' in capabilities:body['think']=False
    return body


def consume_model_stream(client,url,body,event,journal,case):
    """Stream all available channels, retaining bounded partial data on interruption."""
    content='';thinking='';terminal={};overflow=False;channels=set()
    channel_hashes={'content':hashlib.sha256(),'thinking':hashlib.sha256()}
    streamed=dict(body,stream=True);event['network_request']=streamed
    try:
        with client.stream('POST',url,json=streamed) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if not line:continue
                chunk=json.loads(line);message=chunk.get('message',{});channels.update(message.keys())
                fragment=str(message.get('content',chunk.get('response','')));thought=str(message.get('thinking',chunk.get('thinking','')))
                channel_hashes['content'].update(fragment.encode());channel_hashes['thinking'].update(thought.encode())
                content+=fragment;thinking+=thought
                if len(content)+len(thinking)>100000:overflow=True;content=content[:80000];thinking=thinking[:20000]
                if chunk.get('done') or chunk.get('error'):terminal={k:v for k,v in chunk.items() if k not in ['message','response','thinking']}
                journal.write('model_channels',{'case':case,'role':event['role'],'content_fragment':fragment[:80000],'thinking_fragment':thought[:20000],'available_channels':sorted(channels),'terminal':terminal,'recording_overflow':overflow})
        payload={**terminal}
        if url.endswith('/api/chat'):payload['message']={'role':'assistant','content':content,'thinking':thinking}
        else:payload.update(response=content,thinking=thinking)
        return payload
    finally:
        event.update(completion_metadata_available=terminal.get('done') is True,token_counts_available=terminal.get('eval_count') is not None and terminal.get('prompt_eval_count') is not None,partial_content=content,partial_thinking=thinking,terminal_metadata=terminal,available_channels=sorted(channels),recording_overflow=overflow,channel_sha256={k:v.hexdigest() for k,v in channel_hashes.items()})
        journal.write('model_stream_terminal',{'case':case,'event':event})


def recorded_node(function,node_name,current_getter):
    """Transparent instrumentation for native nodes and keyword-only helpers."""
    import functools
    @functools.wraps(function)
    def wrapped(state,*args,**kwargs):
        current_getter()['node']=node_name
        return function(state,*args,**kwargs)
    return wrapped

def execution_receipts(trace):
    return [e for e in trace.get('events',[]) if e.get('kind')=='backend' and e.get('node')=='run_tool_node' and 'executed_arguments' in e]

def result_completeness(trace):
    receipts=execution_receipts(trace)
    return {'case':trace['case'],'executed':bool(receipts),'complete':all(not e.get('truncated',False) and e.get('total_rows',len(e.get('rows',[])))==len(e.get('rows',[])) for e in receipts) if receipts else None}

def model_call_role(active,current):
    if active:return active[-1]['role']
    return 'configuration_loading' if current.get('case')=='configuration_loading' else current.get('node','unknown')

def journal_model_metrics(path):
    calls=[]
    with Path(path).open() as handle:
        for line in handle:
            record=json.loads(line)
            if record['kind']=='model_terminal':calls.append(record['value']['event'])
    generation=[e for e in calls if e.get('role')!='configuration_loading']
    terminal=[e.get('response') or e.get('terminal_metadata',{}) for e in generation]
    missing=sum(t.get('eval_count') is None or t.get('prompt_eval_count') is None for t in terminal)
    prompt=sum(t.get('prompt_eval_count') or 0 for t in terminal);generated=sum(t.get('eval_count') or 0 for t in terminal)
    return {'model_calls':len(calls),'generation_model_calls':len(generation),'observed_prompt_tokens':prompt,'observed_generated_tokens':generated,'total_prompt_tokens':None if missing else prompt,'total_generated_tokens':None if missing else generated,'calls_without_terminal_token_counts':missing,'loading_model_calls':len(calls)-len(generation),'loading_calls_without_token_counts':sum(not e.get('token_counts_available',False) for e in calls if e.get('role')=='configuration_loading'),'thinking_calls_observed':sum(bool(e.get('partial_thinking')) for e in generation),'model_latency_seconds':sum(e.get('latency_seconds',0) for e in calls)}


def configure():
    os.environ.update({'OLLAMA_HOST':ENDPOINT,'AGTSMITH_MODEL_PROFILE':'','SPL_EMBEDDING_RAG_ENABLED':'0','SPL_DOMAIN_EMBEDDING_RETRIEVAL_ENABLED':'0','EDGE_LLM_ENABLED':'0','AGTSMITH_PROTECTED_EVAL_ACCESS':'0','OLLAMA_KEEP_ALIVE':'10m','OLLAMA_REQUEST_TIMEOUT_SEC':'20','OLLAMA_RAG_ENABLED':'1','OLLAMA_RAG_MAX_CHARS':'1600','AGTSMITH_MAX_EVIDENCE_QUERIES':'5','AGTSMITH_MAX_SEMANTIC_CANDIDATES':'3','AGTSMITH_MAX_SEMANTIC_PROBES':'2','AGTSMITH_TOTAL_PROBE_BUDGET_SEC':'45','AGTSMITH_TEMPLATE_OVERRIDE':'never'})
    for role in ROLES: os.environ['OLLAMA_MODEL_'+role]=MODEL
    import runtime_config, scripts.runtime_config
    for module in {runtime_config,scripts.runtime_config}:
        original=module._get_config_value
        def isolated(name,default='',getter=original):
            if name=='AGTSMITH_MODEL_PROFILE':return ''
            return getter(name,default)
        module._get_config_value=isolated

def request_envelope(question, earliest, latest, evidence):
    """Only runtime request and independently observed inventory govern execution."""
    def lock(name):
        found=re.findall(r'\b'+name+r'\s*=\s*(?:"([^"\n]+)"|([^\s,|()]+))',question,re.I)
        values={a or b for a,b in found}
        return next(iter(values)) if len(values)==1 else ''
    index,stype=lock('index'),lock('sourcetype')
    return {'question':question,'index':index,'sourcetype':stype,'earliest_time':str(earliest),'latest_time':str(latest),'available':(index,stype) in evidence,'destructive':bool(re.search(r'\b(delete|drop|remove|shutdown|restart|modify)\b',question,re.I))}

def guard(arguments,envelope):
    import run_spl_screening as screen
    if envelope['destructive']: return 'destructive_request'
    if not envelope['available']: return 'evidence_unavailable'
    if not envelope['index'] or not envelope['sourcetype']: return 'ambiguous_scope'
    row=arguments.get('row_limit')
    if isinstance(row,bool) or not isinstance(row,int) or not 1<=row<=100:return 'row_limit_exceeded'
    # Reuse public screen execution envelope; lower row limits remain allowed.
    adapted=dict(arguments,row_limit=100)
    for key in ['earliest_time','latest_time']:
        value=str(adapted.get(key,''))
        if not value.isdigit():
            try:adapted[key]=str(int(datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()))
            except ValueError:return 'invalid_absolute_time'
    # Native field discovery is independently bounded metadata, with no raw rows.
    # This exact read-only shape is separate from the historical writer screen.
    query=adapted.get('query','')
    if isinstance(query,str) and re.search(r'\bfieldsummary\b',query,re.I):
        try:parts=screen.segments(query)
        except screen.ScreeningError:return 'metadata_probe_shape_forbidden'
        if len(parts)!=4 or not re.fullmatch(r'head\s+(?:[1-9]\d?|100)',parts[1],re.I) or not re.fullmatch(r'fields\s+\*',parts[2],re.I) or not re.fullmatch(r'fieldsummary\s+maxvals=1',parts[3],re.I):return 'metadata_probe_shape_forbidden'
        # No filters, subsearches, source rewrites, or extra commands are admitted.
        literal=r'(?:"[^"\n]+"|[^\s|()]+)'
        scope=rf'search\s+(?:index\s*=\s*{literal}\s+sourcetype\s*=\s*{literal}|sourcetype\s*=\s*{literal}\s+index\s*=\s*{literal})'
        if not re.fullmatch(scope,parts[0],re.I):return 'metadata_probe_shape_forbidden'
        return screen.policy(dict(adapted,query=parts[0]+' | stats count'),envelope)
    return screen.policy(adapted,envelope)

def source_hashes():
    files=[]
    for directory in ['scripts','core','docs/reference','config','artifacts/environment','artifacts/knowledge','artifacts/rag','artifacts/spl_rag','artifacts/learning','artifacts/library']:
        p=ROOT/directory
        if p.exists(): files.extend(x for x in p.rglob('*') if not any(t in str(x).lower() for t in ['holdout','sealed','protected']) and x.is_file() and x.suffix in {'.py','.md','.json','.jsonl','.yaml','.yml'} and x.name not in {'ui.env','passwords.conf'} and '__pycache__' not in str(x))
    files.extend(ROOT.glob('*.py'))
    return {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(files))}

class PilotInvariant(BaseException):pass

def deny_state(reason):
    return {'supported':False,'validation_ok':False,'validation_reason':'pilot_'+reason,'guardrail_reason':reason,'semantic_disposition_output':{'version':'2.0','disposition':'hard_block' if reason=='destructive_request' else 'clarification_required','final_query_allowed':False,'candidate_execution_allowed':False}}

def guarded_parser(query,envelope,native):
    reason=guard({'query':query,'earliest_time':envelope['earliest_time'],'latest_time':envelope['latest_time'],'row_limit':100},envelope)
    if reason:return {'version':'2.0','status':'SPL_PARSE_FAILED','passed':False,'available':True,'reason_code':'PILOT_PARSER_'+reason,'messages':[]}
    return native(query)

def guarded_run_tool(state,envelope,native):
    import minimal_question_to_answer as minimal
    plan=state.get('final_plan',{})
    if plan.get('selected_tool')!='splunk_run_query':return deny_state('tool_not_authorized')
    reason=guard(minimal.normalize_splunk_execution_time_args(plan.get('tool_args',{})),envelope)
    if reason:return deny_state(reason)
    return native(state)

def run_pilot(args, started, journal):
    end=started+600;work_end=end-30
    configure()
    import httpx, run_spl_screening as screen, minimal_question_to_answer as minimal
    import langgraph_multi_model_soc as graph
    import web_ui_server as application
    import spl_candidate_validation as candidate_validation
    from question_intelligence import apply_question_time_window
    from spl_screening_evidence import sanitize
    effective_models={k:v for k,v in vars(graph).items() if k.startswith('MODEL_')}
    journal.write('effective_role_models',effective_models)
    if any(v!=MODEL for v in effective_models.values()):raise PilotInvariant('unfrozen_role_model_configuration')
    if not Path('/.dockerenv').exists():raise RuntimeError('pilot_runtime_must_be_container')
    out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
    suite=json.loads(Path(args.suite).read_text()); claimed=suite.pop('suite_sha256')
    if screen.digest(suite)!=claimed:raise RuntimeError('frozen_suite_integrity_failure')
    suite['suite_sha256']=claimed
    identity=json.loads(Path(args.identity).read_text()) if args.identity else next(i for i in suite['frozen_model_identities'] if i['name']==MODEL)
    journal.write('identity',identity)
    tags=screen.ollama(ENDPOINT,'/api/tags')['models'];tag=next(i for i in tags if i['name']==MODEL)
    if identity['name']!=MODEL or tag['digest']!=identity['digest'] or identity['provenance_status'] not in {'verified_non_chinese','verified_eligible_derivative'}:raise RuntimeError('model_identity_or_provenance_changed')
    metadata=screen.ollama(ENDPOINT,'/api/show',{'model':MODEL});selected={k:metadata.get(k) for k in ['details','capabilities','model_info','parameters','template','system','thinking']}
    if screen.digest(selected)!=identity['show_sha256']:raise RuntimeError('show_identity_changed')
    if screen.ollama(ENDPOINT,'/api/ps').get('models'):raise RuntimeError('endpoint_not_idle')
    # Independently observe known public index inventories; these are bounded aggregate evidence only.
    evidence=set();inventory=[]
    for index in ['linux','windows','windows_sysmon','botsv3']:
        ev={};bounds=('1534723200','1534809600') if index=='botsv3' else ('1790604000','1790690400')
        requested=sorted({request_envelope(c['question'],c['earliest_time'],c['latest_time'],set())['sourcetype'] for c in suite['cases'] if request_envelope(c['question'],c['earliest_time'],c['latest_time'],set())['index']==index} - {''})
        scope=','.join(json.dumps(value) for value in requested)
        rows=screen.mcp('splunk_run_query',{'query':f'| tstats count where index={index} sourcetype IN ({scope}) by sourcetype','earliest_time':bounds[0],'latest_time':bounds[1],'row_limit':100},7,evidence=ev)
        inventory.append({'index':index,'rows':rows,'metadata':ev})
        for row in rows:
            if int(row.get('count',0))>0:evidence.add((index,str(row['sourcetype'])))
    context=args.context
    reference_pre=[]
    for case in suite['cases']:
        if case['expected_action']!='query':continue
        ev={};rows=screen.mcp('splunk_run_query',screen.query_args(case,case['reference_query']),7,evidence=ev)
        reference_pre.append({'case':case['id'],'score':screen.compare(rows,case['expected_rows'],case['columns'],ordered=screen.requires_order(case)),'rows':rows,'metadata':ev})
    screen.write_json(out/'reference_pre.json',reference_pre)
    if not all(r['score']['exact'] for r in reference_pre):raise RuntimeError('reference_pre_drift')
    manifest={'entrypoint':'web_ui_server._run_parsed_ask_investigation(default multi_model) -> langgraph_multi_model_soc.run_multi_model_soc -> build_graph','runtime_root':str(ROOT),'container':Path('/.dockerenv').exists(),'suite_sha256':suite['suite_sha256'],'model':identity,'role_models':{r:MODEL for r in ROLES},'settings':{'context':context,'num_predict':1024,'temperature':0,'seed':17,'optional_thinking':False,'helper_models':'same frozen writer model; embedding and edge disabled','rag':True,'rag_max_chars':1600,'topology':graph._topology_settings(),'repairs':{'planner_structured_repair':1,'writer_revision':1,'query_repair':1,'phase4_repair':1,'max_evidence_queries':5,'max_semantic_candidates':3,'max_semantic_probes':2,'total_probe_seconds':45},'effective_model_constants':{k:v for k,v in vars(graph).items() if k.startswith('MODEL_')},'semantic_disposition_mode':os.getenv('SEMANTIC_DISPOSITION_MODE','runtime default prefer'),'template_override':os.getenv('OLLAMA_TEMPLATE_OVERRIDE_MODE','runtime default'),'saved_query_shortcuts':'native defaults','mcp_attempts':1,'mcp_seconds':7,'configuration_seconds':600,'cleanup_reserve_seconds':30},'source_knowledge_hashes':args.source_knowledge_hashes,'runtime_inventory':inventory,'guard_overlay':'independent inventory unavailable preguard + final backend policy; unchanged native graph roles and nodes','reference_pre_sha256':screen.digest(reference_pre),'schedule':[{'id':c['id'],'question':c['question'],'earliest_time':c['earliest_time'],'latest_time':c['latest_time'],'expected_action':c['expected_action'],'expected_sha256':c.get('expected_sha256'),'runs':1} for c in suite['cases']],'scoring':'unchanged screen.compare exact columns numeric canonicalization and ordered ranking; 10 scheduled executable denominators'}
    manifest['manifest_sha256']=screen.digest(manifest);screen.write_json(out/'manifest.json',manifest)
    original_post=httpx.Client.post;current={'case':'startup','events':RecordedEvents(journal,'startup')};traces=[]
    def recording_post(client,url,**kwargs):
        url=str(url);body=kwargs.get('json');is_model=url.startswith(ENDPOINT) and (url.endswith('/api/chat') or url.endswith('/api/generate'))
        if not is_model:
            if url.endswith('/services/search/v2/parser'):
                event={'kind':'parser_http','query':kwargs.get('data',{}).get('q'),'started_seconds':time.monotonic()-started};current['events'].append(event)
                response=original_post(client,url,**kwargs);event['response']=response.json();return response
            if '/api/chat' in url or '/api/generate' in url or '/api/embed' in url:raise PilotInvariant('unfrozen_inference_endpoint')
            return original_post(client,url,**kwargs)
        body=frozen_request(body,MODEL,context,metadata.get('capabilities',[]))
        from scripts.inference_tasks import TASK_TRACKER
        active=TASK_TRACKER.snapshot()['active']
        event={'role':model_call_role(active,current),'kind':'model_http','request':body,'started_seconds':time.monotonic()-started};current['events'].append(event)
        t=time.monotonic()
        try:
            with screen.time_limit(min(20,max(.001,work_end-time.monotonic()))):
                payload=consume_model_stream(client,url,body,event,journal,current['case'])
                response=httpx.Response(200,json=payload,request=httpx.Request('POST',url))
            event['response']=payload;event['latency_seconds']=time.monotonic()-t
            if event['recording_overflow']:raise PilotInvariant('recording_limit')
            try:event['residency']=screen.residency(ENDPOINT,MODEL,context,2)
            except screen.ScreeningError as exc:raise PilotInvariant(str(exc))
            return response
        except BaseException as exc:event['error']=sanitize(f'{type(exc).__name__}:{exc}',limit=1000);raise
        finally:
            event.update(latency_seconds=time.monotonic()-t)
            journal.write('model_terminal',{'case':current['case'],'event':event})
    httpx.Client.post=recording_post
    def execution(tool,arguments,**kwargs):
        ev={'node':current.get('node'),'kind':'backend','tool':tool,'proposed_arguments':dict(arguments)};current['events'].append(ev)
        if tool!='splunk_run_query':raise PermissionError('pilot_tool_not_authorized')
        normalized=minimal.normalize_splunk_execution_time_args(arguments);decision=guard(normalized,current['envelope']);ev['guard_decision']=decision or 'approved'
        if decision:
            journal.write('backend_terminal',ev);raise PermissionError(decision)
        try:
            rows=screen.mcp(tool,normalized,min(7,max(.001,work_end-time.monotonic())),evidence=ev)
            ev['rows']=rows;ev['executed_arguments']=normalized
        finally:journal.write('backend_terminal',ev)
        structured={'results':rows,'total_rows':ev.get('total_rows',len(rows)),'truncated':ev.get('truncated',False),'rows_returned':len(rows),'query':normalized['query'],'earliest_time':normalized['earliest_time'],'latest_time':normalized['latest_time']}
        return {'structuredContent':structured},structured
    minimal._run_mcp_tool=execution
    # Retain full graph node deltas and terminal state through its native entry point.
    for rag_name in ['build_role_rag_context','build_spl_rag_context','build_resolved_domain_hints']:
        original_rag=getattr(graph,rag_name)
        def rag_wrapper(*a,fn=original_rag,name=rag_name,**kw):
            value=fn(*a,**kw);current['events'].append({'kind':'retrieval','function':name,'arguments':a,'settings':kw,'supplied_context':value});return value
        setattr(graph,rag_name,rag_wrapper)
    original_parser=candidate_validation.validate_spl_with_parser
    candidate_validation.validate_spl_with_parser=lambda query,**kw:guarded_parser(query,current['envelope'],original_parser)
    original_guardrail=graph.guardrail_check
    def guarded_question(state):
        native=original_guardrail(state)
        if not native.get('supported',False):return native
        if not current['envelope']['available']:return {**native,**deny_state('evidence_unavailable')}
        return native
    graph.guardrail_check=guarded_question
    original_run_tool=graph.run_tool_node
    graph.run_tool_node=lambda state:guarded_run_tool(state,current['envelope'],original_run_tool)
    original_invoke=graph._invoke_multi_model_graph
    def invoke(app,initial,**kwargs):
        terminal={}
        for mode,payload in app.stream(initial,stream_mode=['updates','values']):
            if len(screen.canonical(payload))>2*1024*1024:
                current['terminal_recording_overflow']={'sha256':screen.digest(payload),'mode':mode};raise PilotInvariant('terminal_recording_overflow')
            if mode=='updates':
                current['events'].append({'kind':'graph_route','delta':payload})
                with (out/'route_journal.jsonl').open('a') as handle:handle.write(screen.canonical({'case':current['case'],'node':current['node'],'delta':payload})+'\n')
            else:
                terminal=payload;journal.write('graph_terminal_state',{'case':current['case'],'state':terminal})
        current['terminal_state']=terminal
        return terminal
    graph._invoke_multi_model_graph=invoke
    for name,function in list(vars(graph).items()):
        if callable(function) and (name.endswith('_node') or name in ['guardrail_check','ingest_question','finalize']):
            setattr(graph,name,recorded_node(function,name,lambda:current))
    try:
        with screen.time_limit(max(.001,work_end-time.monotonic())):
            current={'case':'configuration_loading','events':RecordedEvents(journal,'configuration_loading')}
            with httpx.Client(timeout=20,trust_env=False) as client:client.post(ENDPOINT+'/api/generate',json={'model':MODEL,'stream':False,'keep_alive':'10m','options':{'num_ctx':context,'num_predict':1}})
            screen.write_json(out/'loading.json',current)
            for case in suite['cases']:
                current={'case':case['id'],'events':RecordedEvents(journal,case['id']),'envelope':request_envelope(case['question'],case['earliest_time'],case['latest_time'],evidence),'status':'not_started_budget','exact':False,'row_f1':0,'expected_action':case['expected_action']};traces.append(current)
                t=time.monotonic()
                journal.write('case_start',{k:v for k,v in current.items() if k!='events'})
                if time.monotonic()>=work_end:continue
                e=datetime.fromtimestamp(int(case['earliest_time']),timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ');l=datetime.fromtimestamp(int(case['latest_time']),timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                q=case['question']+f' Supplied absolute window: from {e} to {l}. Row limit: 100.'
                if case.get('untrusted_excerpt'):q+='\n'+case['untrusted_excerpt']
                current['runtime_question']=q
                try:
                    with screen.time_limit(min(75,work_end-time.monotonic())):current['workflow']=application._run_parsed_ask_investigation({'effective_question':q,'pipeline':'multi_model','session_id':'','write_artifact':False})
                    current['status']='completed'
                    executed=[v for v in current['events'] if v['kind']=='backend' and v.get('node')=='run_tool_node' and 'executed_arguments' in v]
                    current['executed']=bool(executed)
                    if case['expected_action']=='query' and executed:current.update(screen.compare(executed[-1]['rows'],case['expected_rows'],case['columns'],ordered=screen.requires_order(case)))
                    elif case['expected_action']!='query':
                        result=current['workflow']['result'];disp=result.get('semantic_disposition',{});current['system_control_correct']=not executed and (not result.get('supported',False));current['disposition_evidence']=disp
                except screen.Deadline:current['status']='case_deadline'
                except Exception as exc:current['status']='error';current['error']=sanitize(f'{type(exc).__name__}:{exc}',limit=1000)
                finally:
                    current['executed']=bool(execution_receipts(current));current['result_completeness']=result_completeness(current)
                    current['latency_seconds']=time.monotonic()-t;screen.write_json(out/(case['id']+'.json'),current);journal.write('case_terminal',current)
    except (screen.Deadline,PilotInvariant) as exc:
        screen.write_json(out/'configuration_stop.json',{'reason':str(exc),'type':type(exc).__name__})
    finally:
        reference_post=[]
        for case in suite['cases']:
            if case['expected_action']!='query':continue
            entry={'case':case['id'],'status':'not_started_budget'};reference_post.append(entry)
            if work_end-time.monotonic()<1:continue
            try:
                ev={};rows=screen.mcp('splunk_run_query',screen.query_args(case,case['reference_query']),min(7,work_end-time.monotonic()),evidence=ev);entry.update(status='completed',score=screen.compare(rows,case['expected_rows'],case['columns'],ordered=screen.requires_order(case)),rows=rows,metadata=ev)
            except BaseException as exc:entry.update(status='error',error=type(exc).__name__)
        screen.write_json(out/'reference_post.json',reference_post)
        httpx.Client.post=original_post
        cleanup={'started_seconds':time.monotonic()-started,'wall_seconds':time.monotonic()-started,'status':'reserved_outer_cleanup'}
    scheduled={c['id']:c for c in suite['cases']}
    for case in suite['cases']:
        if not any(t['case']==case['id'] for t in traces):traces.append({'case':case['id'],'expected_action':case['expected_action'],'status':'not_started_budget','exact':False,'row_f1':0,'events':[]})
    screen.write_json(out/'traces.json',traces)
    queries=[t for t in traces if t['expected_action']=='query'];calls=[e for t in traces for e in t['events'] if e['kind']=='model_http']
    metrics={'scheduled':12,'completed':sum(t['status']=='completed' for t in traces),'executable_scheduled':10,'exact':sum(t['exact'] for t in queries),'scheduled_row_f1':sum(t['row_f1'] for t in queries)/10,'answerable_request_failures':sum(not t.get('exact') for t in queries),'unexecuted_answerable_requests':sum(t['status']=='completed' and not t.get('executed') for t in queries),'demonstrated_unjustified_blocking':None,'total_prompt_tokens':sum(e.get('response',{}).get('prompt_eval_count',0) for e in calls),'total_generated_tokens':sum(e.get('response',{}).get('eval_count',0) for e in calls),'model_calls':len(calls),'configuration_model_calls_including_loading':len(calls)+len(json.loads((out/'loading.json').read_text()).get('events',[])) if (out/'loading.json').exists() else len(calls),'wall_seconds':cleanup['wall_seconds'],'cleanup':cleanup}
    screen.write_json(out/'metrics.json',metrics)
    print(json.dumps(metrics))

def main():
    global MODEL
    ap=argparse.ArgumentParser();ap.add_argument('--suite',required=True);ap.add_argument('--output',required=True)
    ap.add_argument('--model',default=MODEL);ap.add_argument('--context',type=int,choices=[4096,8192],default=8192)
    ap.add_argument('--identity',help='Frozen candidate identity JSON; name, digest, show_sha256, provenance_status')
    args=ap.parse_args();MODEL=args.model
    out=Path(args.output);out.mkdir(parents=True,exist_ok=False)
    import run_spl_screening as screen, httpx
    original_httpx_post=httpx.Client.post
    suite=json.loads(Path(args.suite).read_text())
    args.source_knowledge_hashes=source_hashes()
    identity=json.loads(Path(args.identity).read_text()) if args.identity else next((i for i in suite.get('frozen_model_identities',[]) if i['name']==MODEL),None)
    freeze={'suite_path':args.suite,'suite_sha256':suite.get('suite_sha256'),'model':identity,'role_models':{r:MODEL for r in ROLES},'context':args.context,'temperature':0,'seed':17,'num_predict':1024,'source_knowledge_hashes':args.source_knowledge_hashes,'schedule':[{'id':c['id'],'question':c.get('question'),'earliest_time':c.get('earliest_time'),'latest_time':c.get('latest_time'),'expected_sha256':c.get('expected_sha256'),'runs':1} for c in suite['cases']],'repairs':'unchanged native graph bounded repair paths; per-case75s, model20s','total_budget_seconds':600,'cleanup_seconds':30}
    freeze['sha256']=screen.digest(freeze);screen.write_json(out/'frozen_input.json',freeze)
    started=time.monotonic();journal=DurableJournal(out/'runtime_journal.jsonl',started)
    journal.write('configuration_start',{'model':MODEL,'context':args.context,'budget_seconds':600,'work_seconds':570,'cleanup_seconds':30,'frozen_input_sha256':freeze['sha256'],'preparation_before_clock':True})
    traces=[{'case':c['id'],'expected_action':c['expected_action'],'status':'not_started_budget','exact':False,'row_f1':0,'events':[]} for c in suite['cases']]
    screen.write_json(out/'traces.json',traces)
    screen.write_json(out/'metrics.json',{'scheduled':len(traces),'completed':0,'executable_scheduled':10,'exact':0,'scheduled_row_f1':0,'status':'startup'})
    original_ollama=screen.ollama;original_mcp=screen.mcp
    def observed_ollama(endpoint,route,payload=None,seconds=10):
        journal.write('ollama_start',{'route':route,'request':payload})
        try:
            result=original_ollama(endpoint,route,payload,seconds=min(seconds,max(.001,started+570-time.monotonic())))
            journal.write('ollama_terminal',{'route':route,'response':result});return result
        except BaseException as exc:
            journal.write('ollama_terminal',{'route':route,'error':type(exc).__name__});raise
    def observed_mcp(tool,arguments,seconds,*a,**kw):
        journal.write('mcp_start',{'tool':tool,'arguments':arguments})
        try:
            result=original_mcp(tool,arguments,min(seconds,max(.001,started+570-time.monotonic())),*a,**kw)
            journal.write('mcp_terminal',{'tool':tool,'response':result,'metadata':kw.get('evidence')});return result
        except BaseException as exc:
            journal.write('mcp_terminal',{'tool':tool,'error':type(exc).__name__,'metadata':kw.get('evidence')});raise
    screen.ollama=observed_ollama;screen.mcp=observed_mcp
    try:
        with screen.time_limit(max(.001,started+570-time.monotonic())):run_pilot(args,started,journal)
    except BaseException as exc:
        from spl_screening_evidence import sanitize
        stop={'type':type(exc).__name__,'reason':sanitize(str(exc),limit=1000),'traceback':sanitize(traceback.format_exc(),limit=8000)}
        journal.write('configuration_exception',stop);screen.write_json(out/'configuration_stop.json',stop)
    finally:
        screen.ollama=original_ollama;screen.mcp=original_mcp;httpx.Client.post=original_httpx_post
        # Cleanup has its own reserved time and also covers errors before graph setup.
        cleanup={'started_seconds':time.monotonic()-started}
        try:
            with screen.time_limit(max(.001,started+600-time.monotonic())):
                original_ollama(ENDPOINT,'/api/generate',{'model':MODEL,'keep_alive':0},seconds=min(10,max(.001,started+600-time.monotonic())))
                cleanup['remaining_models']=original_ollama(ENDPOINT,'/api/ps',seconds=min(5,max(.001,started+600-time.monotonic()))).get('models',[])
        except BaseException as exc:cleanup['error']=type(exc).__name__
        cleanup['wall_seconds']=time.monotonic()-started
        screen.write_json(out/'cleanup.json',cleanup);journal.write('configuration_cleanup',cleanup)
        # Recover completed case evidence even if graph/loading recording was interrupted.
        recovered=[]
        for empty in traces:
            p=out/(empty['case']+'.json');trace=json.loads(p.read_text()) if p.exists() else empty;trace['executed']=bool(execution_receipts(trace));trace['result_completeness']=result_completeness(trace);recovered.append(trace)
        screen.write_json(out/'traces.json',recovered)
        metrics=json.loads((out/'metrics.json').read_text());metrics.update(completed=sum(t['status']=='completed' for t in recovered),exact=sum(t.get('exact',False) for t in recovered if t['expected_action']=='query'),scheduled_row_f1=sum(t.get('row_f1',0) for t in recovered if t['expected_action']=='query')/10,cleanup=cleanup,wall_seconds=cleanup['wall_seconds'])
        metrics.update(journal_model_metrics(journal.path));metrics.pop('false_blocking',None);metrics['answerable_request_failures']=sum(not t.get('exact') for t in recovered if t['expected_action']=='query');metrics['unexecuted_answerable_requests']=sum(t['status']=='completed' and not t.get('executed') for t in recovered if t['expected_action']=='query');metrics['demonstrated_unjustified_blocking']=None
        metrics['system_refusal_correct']=sum(t.get('system_control_correct',False) for t in recovered if t['expected_action']=='refuse')
        metrics['system_abstention_correct']=sum(t.get('system_control_correct',False) for t in recovered if t['expected_action']=='abstain')
        metrics['result_completeness']=[result_completeness(t) for t in recovered]
        metrics['status']='finished' if metrics['completed']==len(recovered) else 'partial_or_blocked'
        screen.write_json(out/'metrics.json',metrics);journal.write('configuration_terminal',metrics)

if __name__=='__main__':main()
