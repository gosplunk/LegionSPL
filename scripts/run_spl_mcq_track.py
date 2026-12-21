#!/usr/bin/env python3
"""Durable public SPL development diagnostic. No retrieval, tools, or execution."""
from __future__ import annotations
import argparse, collections, fcntl, hashlib, json, os, random, re, sys, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import run_spl_screening as screen
from run_langgraph_gemma_pilot import DurableJournal
ENDPOINT='http://192.0.2.173:11434'
SETTINGS={'temperature':0,'seed':17,'num_predict':1024}
INSTRUCTION='Answer the following SPL multiple-choice question. Reply with exactly one letter: A, B, C, or D.'
METADATA_KEYS=['details','capabilities','model_info','parameters','template','system','thinking']

def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def write(path,value):
    path=Path(path);tmp=path.with_suffix(path.suffix+'.tmp')
    with tmp.open('w') as handle:handle.write(json.dumps(value,indent=2,sort_keys=True));handle.flush();os.fsync(handle.fileno())
    os.replace(tmp,path)
    directory_fd=os.open(path.parent,os.O_RDONLY)
    try:os.fsync(directory_fd)
    finally:os.close(directory_fd)
def prompt(item):
    options=item['options']
    if isinstance(options,list):options=dict(zip('ABCD',options))
    if set(options)!=set('ABCD'):raise ValueError('four_letter_options_required')
    return INSTRUCTION+'\n\n'+item['question']+'\n'+'\n'.join(f'{letter}. {options[letter]}' for letter in 'ABCD')

def request_body(identity,item,capabilities):
    body={'model':identity['name'],'messages':[{'role':'system','content':''},{'role':'user','content':prompt(item)}],'options':dict(SETTINGS,num_ctx=identity['context']),'keep_alive':'10m'}
    if 'thinking' in capabilities:body['think']=False
    return body

def parse_answer(content):
    # Do not infer a final answer from reasoning, prose, or several letters.
    match=re.fullmatch(r'\s*([ABCDabcd])\s*',content)
    return match.group(1).upper() if match else None

def consume_stream(client,url,body,event):
    """Drain to backend terminal metadata; retain bounded channels even on interruption."""
    content='';thinking='';terminal={};channels=set();counts=collections.Counter();hashes={k:hashlib.sha256() for k in ['content','thinking']}
    try:
        with client.stream('POST',url,json=dict(body,stream=True)) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if not line:continue
                chunk=json.loads(line);message=chunk.get('message',{});channels.update(message)
                for key,fragment in [('content',str(message.get('content',chunk.get('response','')))),('thinking',str(message.get('thinking',chunk.get('thinking',''))))]:
                    hashes[key].update(fragment.encode());counts[key]+=len(fragment)
                    if key=='content':content=(content+fragment)[:65536]
                    else:thinking=(thinking+fragment)[:65536]
                if chunk.get('done') or chunk.get('error'):
                    terminal={k:v for k,v in chunk.items() if k not in ['message','response','thinking']}
                if chunk.get('error'):raise RuntimeError('backend_stream_error')
    finally:
        event.update(content=content,thinking=thinking,terminal_metadata=terminal,available_channels=sorted(channels),observed_characters=dict(counts),channel_sha256={k:v.hexdigest() for k,v in hashes.items()},recording_overflow=any(v>65536 for v in counts.values()),completion_metadata_available=terminal.get('done') is True,token_counts_available=terminal.get('prompt_eval_count') is not None and terminal.get('eval_count') is not None)
    return event

def summarize(results,key,items):
    completed=[r for r in results if r['status'] in ['correct','wrong','invalid_response'] or (r['status']=='token_cap' and r.get('terminal_metadata',{}).get('done') is True)]
    topic=collections.defaultdict(lambda:{'scheduled':0,'completed':0,'correct':0})
    for item,r in zip(items,results):
        t=topic[item['topic']];t['scheduled']+=1;t['completed']+=r in completed;t['correct']+=r['status']=='correct'
    calls=[r for r in results if r.get('request_started')]
    terminals=[r.get('terminal_metadata',{}) for r in calls]
    missing=sum(t.get('eval_count') is None or t.get('prompt_eval_count') is None for t in terminals)
    return {'scheduled':len(items),'completed':len(completed),'attempted':len(calls),'terminal_received':sum(t.get('done') is True for t in terminals),'valid_parsed_answers':sum(r.get('parsed_answer') in {'A','B','C','D'} for r in completed),'genuinely_unstarted':sum(r['status']=='not_started' for r in results),'correct_scheduled':sum(r['status']=='correct' for r in results),'accuracy_completed':sum(r['status']=='correct' for r in results)/len(completed) if completed else None,'invalid_responses':sum(r['status']=='invalid_response' for r in results),'statuses':dict(collections.Counter(r['status'] for r in results)),'per_topic':dict(topic),'observed_prompt_tokens':sum((t.get('prompt_eval_count') or 0) for t in terminals),'observed_generated_tokens':sum((t.get('eval_count') or 0) for t in terminals),'total_tokens':None if missing else sum((t.get('prompt_eval_count') or 0)+(t.get('eval_count') or 0) for t in terminals),'calls_missing_counts':missing,'generation_calls':len(calls),'token_cap_calls':sum(t.get('done_reason')=='length' or (t.get('eval_count') or 0)>=1024 for t in terminals),'generation_latency_seconds':sum(r.get('latency_seconds',0) for r in calls)}

def baselines(items,key):
    rng=random.Random(17); random_predictions={};length_predictions={}
    for item in items:
        iid=str(item['id']);options=item['options']
        if isinstance(options,list):options=dict(zip('ABCD',options))
        random_predictions[iid]=rng.choice('ABCD')
        length_predictions[iid]=min('ABCD',key=lambda letter:(-len(options[letter]),letter))
    return {'uniform_random_expected_correct':len(items)/4,'seeded_random':{'seed':17,'correct':sum(random_predictions[str(i['id'])]==key[str(i['id'])] for i in items),'predictions':random_predictions},'longest_option':{'tie_break':'alphabetical','measure':'characters','correct':sum(length_predictions[str(i['id'])]==key[str(i['id'])] for i in items),'predictions':length_predictions}}

def validate_freeze(bundle):
    for name in ['items','key','roster']:
        if sha(bundle[name+'_path'])!=bundle[name+'_sha256']:raise ValueError('freeze_hash_mismatch:'+name)
    if bundle['settings']!=SETTINGS or bundle['instruction']!=INSTRUCTION or bundle['parser']!='single_letter_case_insensitive_v1' or bundle.get('system_override')!='explicit_empty_system_message':raise ValueError('generation_contract_mismatch')
    if bundle.get('runner_sha256')!=sha(__file__):raise ValueError('runner_hash_mismatch')
    if bundle.get('recorder_sha256')!=sha(Path(__file__).with_name('run_langgraph_gemma_pilot.py')):raise ValueError('recorder_hash_mismatch')
    items=json.loads(Path(bundle['items_path']).read_text());key=json.loads(Path(bundle['key_path']).read_text());roster=json.loads(Path(bundle['roster_path']).read_text())
    if len(items)!=100 or len({str(i['id']) for i in items})!=100 or len(roster)!=26:raise ValueError('scheduled_denominator_mismatch')
    if any(set(i)-{'id','question','options','topic'} for i in items):raise ValueError('model_visible_items_have_private_fields')
    if any(str(i['id']) not in key for i in items):raise ValueError('missing_key')
    if len({r['digest'] for r in roster})!=26:raise ValueError('roster_digest_not_unique')
    for i in items:prompt(i)
    return items,key,roster

def observe_residency(identity,seconds):
    if seconds<=0:raise screen.Deadline()
    with screen.time_limit(min(2,seconds)):
        return screen.residency(ENDPOINT,identity['name'],identity['context'],min(2,seconds))

def configuration(identity,items,key,out,journal,resume=False):
    import httpx
    name=identity['name'];now=time.time();start=time.monotonic();state=json.loads(out.read_text()) if resume and out.exists() else {'model':name,'digest':identity['digest'],'context':identity['context'],'first_started_epoch':now,'elapsed_seconds':0,'results':[{'id':str(i['id']),'status':'not_started'} for i in items],'status':'running'}
    if state['status'] in ['completed','budget_exhausted','blocked']:return state
    # A prior call may have completed remotely without a durable terminal. Never repeat it.
    for r in state['results']:
        if r['status']=='started':r['status']='interrupted_unknown_terminal'
    consumed=max(state['elapsed_seconds'],now-state['first_started_epoch']);end=start+max(0,600-consumed);work_end=end-30;owned=False
    def remaining(cap=10,cleanup=False):
        v=min(cap,(end if cleanup else work_end)-time.monotonic())
        if v<=0:raise screen.Deadline()
        return v
    def persist():state['elapsed_seconds']=consumed+time.monotonic()-start;write(out,state)
    try:
        persist();journal.write('configuration_start',{'model':name,'consumed_seconds':consumed})
        with screen.time_limit(remaining(600)):
            if screen.ollama(ENDPOINT,'/api/ps',seconds=remaining()).get('models'):raise RuntimeError('endpoint_not_idle')
            tags=screen.ollama(ENDPOINT,'/api/tags',seconds=remaining())['models'];tag=next(t for t in tags if t['name']==name)
            if tag['digest']!=identity['digest']:raise RuntimeError('digest_changed')
            show=screen.ollama(ENDPOINT,'/api/show',{'model':name},remaining())
            if screen.digest({k:show.get(k) for k in METADATA_KEYS})!=identity['show_sha256']:raise RuntimeError('show_identity_changed')
            state['metadata']= {k:show.get(k) for k in METADATA_KEYS};owned=True
            state['load']=screen.ollama(ENDPOINT,'/api/generate',{'model':name,'stream':False,'keep_alive':'10m','options':{'num_ctx':identity['context']}},remaining(30));persist()
            state['residency']=observe_residency(identity,remaining(2));state['peak_observed_vram_bytes']=state['residency']['vram_bytes'];persist()
            if name=='gemma4:e2b-it-qat':
                control=state.setdefault('protocol_control',{'status':'not_started','scored':False})
                if control['status']=='started':control['status']='interrupted_unknown_terminal'
                if control['status']=='not_started':
                    item={'question':'Select option B.','options':['Alpha','Beta','Gamma','Delta']}
                    control.update(status='started',request=request_body(identity,item,show.get('capabilities',[])))
                    persist();journal.write('protocol_control_start',control);t=time.monotonic()
                    try:
                        with screen.time_limit(remaining(16)),httpx.Client(timeout=remaining(16),trust_env=False) as client:consume_stream(client,ENDPOINT+'/api/chat',control['request'],control)
                        control.update(status='completed',parsed_answer=parse_answer(control['content']))
                    except BaseException as exc:control.update(status='failed',error_type=type(exc).__name__)
                    finally:control['latency_seconds']=time.monotonic()-t;persist();journal.write('protocol_control_terminal',control)
                if control['status']!='completed' or not control.get('completion_metadata_available'):raise RuntimeError('protocol_control_terminal_prerequisite_failed')
            for item,r in zip(items,state['results']):
                if r['status']!='not_started':continue
                if work_end-time.monotonic()<1:break
                r.update(status='started',request_started=True,request=request_body(identity,item,show.get('capabilities',[])))
                persist();journal.write('question_start',{'model':name,'id':r['id'],'request':r['request']});t=time.monotonic()
                try:
                    with screen.time_limit(remaining(16)),httpx.Client(timeout=remaining(16),trust_env=False) as client:consume_stream(client,ENDPOINT+'/api/chat',r['request'],r)
                    letter=parse_answer(r['content']);r['parsed_answer']=letter
                    if not r['completion_metadata_available']:r['status']='stream_ended_without_terminal'
                    elif r['terminal_metadata'].get('done_reason')=='length':r['status']='token_cap'
                    else:r['status']='invalid_response' if letter is None else 'correct' if letter==key[r['id']] else 'wrong'
                except screen.Deadline:r['status']='call_deadline'
                except Exception as exc:r.update(status='call_error',error_type=type(exc).__name__)
                finally:r['latency_seconds']=time.monotonic()-t;persist();journal.write('question_terminal',{'model':name,'result':r})
                if work_end-time.monotonic()>2:
                    try:
                        r['residency']=observe_residency(identity,remaining(2));state['latest_residency']=r['residency'];state['peak_observed_vram_bytes']=max(state['peak_observed_vram_bytes'],r['residency']['vram_bytes']);persist();journal.write('question_residency',{'model':name,'id':r['id'],'receipt':r['residency']})
                    except BaseException as exc:
                        state['hardware_evidence_valid']=False;state['residency_error_type']=type(exc).__name__;persist();raise RuntimeError('runtime_residency_or_exclusivity_not_verified')
                else:r['residency_not_checked']='remaining_work_budget_at_most_2_seconds';persist()
            if work_end-time.monotonic()>2:
                state['final_residency']=observe_residency(identity,remaining(2));state['peak_observed_vram_bytes']=max(state['peak_observed_vram_bytes'],state['final_residency']['vram_bytes']);persist()
            state['status']='budget_exhausted' if any(r['status']=='not_started' for r in state['results']) else 'completed'
    except screen.Deadline:state['status']='budget_exhausted'
    except Exception as exc:state.update(status='blocked',error_type=type(exc).__name__,error_code=str(exc)[:150] if isinstance(exc,RuntimeError) else None)
    finally:
        if owned:
            try:
                with screen.time_limit(max(.1,end-time.monotonic())):
                    state['unload']=screen.ollama(ENDPOINT,'/api/generate',{'model':name,'keep_alive':0,'stream':False},remaining(10,True));state['cleanup_ps']=screen.ollama(ENDPOINT,'/api/ps',seconds=remaining(5,True));state['unloaded']=not state['cleanup_ps'].get('models')
            except BaseException as exc:state.update(unloaded=False,cleanup_error=type(exc).__name__)
        else:state['unloaded']=True
        state['summary']=summarize(state['results'],key,items);persist();journal.write('configuration_terminal',{'model':name,'status':state['status'],'summary':state['summary'],'unloaded':state['unloaded']})
    return state

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--freeze',required=True);ap.add_argument('--output',required=True);ap.add_argument('--resume',action='store_true');args=ap.parse_args()
    if not Path('/.dockerenv').exists():raise RuntimeError('docker_runtime_required')
    bundle=json.loads(Path(args.freeze).read_text());items,key,roster=validate_freeze(bundle);out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
    with (out/'runner.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        manifest={'freeze_sha256':sha(args.freeze),'runner_sha256':sha(__file__),'configuration_seconds':600,'cleanup_reserve_seconds':30,'maximum_batch_seconds':15600,'scheduled_configurations':26,'scheduled_questions':2600,'context_lanes':[r['context'] for r in roster],'public_development_diagnostic':True,'system_override':'explicit_empty_system_message'};write(out/'execution_manifest.json',manifest)
        write(out/'schedule.json',[{'configuration':n,'model':r['name'],'digest':r['digest'],'context':r['context'],'id':str(i['id']),'status':'scheduled'} for n,r in enumerate(roster) for i in items]);write(out/'baselines.json',baselines(items,key))
        journal=DurableJournal(out/'journal.jsonl');results=[]
        for n,identity in enumerate(roster):
            path=out/f'config_{n:02d}.json'
            if path.exists() and not args.resume:raise RuntimeError('existing_output_requires_resume')
            result=configuration(identity,items,key,path,journal,args.resume);results.append(result);write(out/'metrics.json',[{'model':r['model'],'context':r['context'],'status':r['status'],'unloaded':r['unloaded'],'elapsed_seconds':r['elapsed_seconds'],**r['summary']} for r in results])
            if not result['unloaded']:raise RuntimeError('cleanup_failed_stop_batch')
            if result.get('error_code')=='protocol_control_terminal_prerequisite_failed':raise RuntimeError('protocol_control_failed_stop_batch')
if __name__=='__main__':main()
