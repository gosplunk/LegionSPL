"""Frozen native evaluator batches; cached evidence and known query errors never replay."""
import copy,json,re,time
from spl_qlora_model_lab.store import digest,Conflict
from .school_campaign_policy import PROGRAM

def known_query_error(row):
    if row.get('status')!='execution_failed':return False
    reason=row.get('reason','');prefix='Native job reported an execution error: '
    try:
        if reason.startswith(prefix):messages=json.loads(reason[len(prefix):])
        elif reason.startswith('Native HTTP 400: '):messages=json.loads(reason[len('Native HTTP 400: '):])['messages']
        else:return False
    except (ValueError,TypeError,KeyError):return False
    patterns=r"(argument .* is invalid|Invalid argument:|expression .*malformed|Unknown function|syntax error)"
    return bool(messages)and all(isinstance(m,dict)and m.get('type')in {'FATAL','ERROR'}and
        re.search(r"^Error in '[A-Za-z]+' command: ",m.get('text',''))and re.search(patterns,m.get('text',''),re.I)for m in messages)

def bundles(payload):
    rows=payload['records']
    if len(rows)!=24 or len({r['question_id']for r in rows})!=12:raise Conflict('Full scorecard membership differs')
    out=[]
    for offset in range(0,24,8):
        records=copy.deepcopy(rows[offset:offset+8])
        if len({r['question_id']for r in records})!=4 or any({r['side']for r in records if r['question_id']==q}!={'before','after'}for q in {r['question_id']for r in records}):raise Conflict('Four-question batch pairing differs')
        value={**copy.deepcopy(payload),'records':records,'questions':4,'response_slots':8,'searches_max':sum(r['status']=='ready'for r in records)}
        if value['searches_max']>8:raise Conflict('Native batch bound exceeded')
        out.append(value)
    if sum(x['searches_max']for x in out)!=payload['searches_max']:raise Conflict('Native search reservation differs')
    return out

def cached(c,item):
    for kind in ('school_native_answer','school_native_execution_error'):
        try:return c.ledger.get(kind,item['cache_id'])
        except KeyError:pass
    return None

def execute(c,task,op):
    from . import school,transport,studio_native_answers as native
    from .school_campaign_course import authority
    s=school.get(c,op['program_id'])
    if op['program_id']!=PROGRAM or not authority(c,s):raise Conflict('Native batching outside authorized Jupiter course')
    chunks=bundles(op['payload']);pins=json.loads((native.ROOT/'config/lab-original-synthetic-source.v1.json').read_text())['files']
    school.record(c,op['id'],{'state':'checking','activity':'Bounded native batches; cached results/query-error witnesses retained, no search replay','observed_at':time.time(),'sequence':time.time_ns(),'process_alive':False,'started_at':time.time()})
    started=time.time();deadline=time.monotonic()+150;results=[];resolved={};searches=0;fatal=False
    for item in op['payload']['records']:
        old=cached(c,item)
        if old:resolved[item['question_id'],item['side']]=old
        elif item['status']=='cached':raise Conflict('Cached native evidence is unavailable')
        elif item['status']!='ready':
            resolved[item['question_id'],item['side']]={k:item[k]for k in ('question_id','side','answer_sha256','completion','status','reason')}
    for index,original in enumerate(chunks):
        if fatal:break
        for attempt in range(4): # At most four new query-error witnesses per four-question group.
            bundle=copy.deepcopy(original)
            for item in bundle['records']:
                if(item['question_id'],item['side'])in resolved:item.update(status='cached',reason='Exact saved-response evidence retained; no query replay')
            bundle['searches_max']=sum(r['status']=='ready'for r in bundle['records'])
            if not bundle['searches_max']:break
            bid='lab_'+digest({'parent_job_id':task['run_id'],'index':index,'attempt':attempt,'bundle_sha256':digest(bundle)})[:32]
            binding={'id':bid,'parent_operation':op['id'],'parent_job_id':task['run_id'],'index':index,'attempt':attempt,'bundle_sha256':digest(bundle),'searches_max':bundle['searches_max'],'scope':'Frozen eight-response safety/oracle/answer contract; existing reservation and finite overall deadline'}
            c.ledger.put('school_native_batch',bid,binding)
            remaining=int(deadline-time.monotonic())
            if remaining<5:raise ValueError('Finite native comparison deadline reached before next batch')
            r=transport.python('rpi3',(native.ASSETS/'safety.py').read_text()+'\n'+native.REMOTE,payload={'job_id':bid,'pins':pins,'bundle':bundle,'bundle_sha256':digest(bundle)},timeout=remaining)
            c.ledger.put('school_native_batch_result',bid,{'id':bid,'binding':binding,'result':r})
            results.append({'id':bid,**r});searches+=r.get('searches',0)
            if searches>op['payload']['searches_max']:raise Conflict('Native comparison exceeded reserved searches')
            items={(x['question_id'],x['side']):x for x in bundle['records']};progress=0;known=0
            for row in r.get('records',[]):
                pair=row['question_id'],row['side'];item=items[pair]
                if row['status']in {'correct','incorrect'}:
                    c.ledger.put('school_native_answer',item['cache_id'],row);resolved[pair]=row;progress+=1
                elif known_query_error(row):
                    evidence={**row,'known_model_query_error':True,'query_sha256':item['query_sha256'],'native_batch_id':bid,'evidence_tier':'inline-native command rejection; semantic UNKNOWN'}
                    c.ledger.put('school_native_execution_error',item['cache_id'],evidence);resolved[pair]=evidence;progress+=1;known+=1
                elif row['status']=='execution_failed':resolved[pair]=row;fatal=True
            if r['state']!='completed'and not known:fatal=True
            if fatal or not progress:break
    records=[]
    for item in op['payload']['records']:
        pair=item['question_id'],item['side']
        records.append(resolved.get(pair,{k:item[k]for k in ('question_id','side','answer_sha256','completion')}|{'status':'not_attempted','reason':'Finite native evaluation stopped; no model correctness inferred'}))
    complete=all(r['status']!='not_attempted'for r in records)and not fatal
    result={'state':'completed'if complete else 'failed','started_at':started,'finished_at':time.time(),'records':records,'batches':results,'searches':searches,'searches_max':op['payload']['searches_max'],'known_query_errors':sum(known_query_error(r)for r in records),'scope':op['payload']['scope']+' Evaluation completeness includes retained command-rejection witnesses; these remain semantic UNKNOWN and never a PASS.'}
    value={'id':task['run_id'],'plan_id':op['id'],'comparison_id':op['payload']['comparison_id'],'bundle_sha256':digest(op['payload']),'result':result}
    c.ledger.put('school_native_comparison_evidence',task['run_id'],value)
    try:native.publish(c,value)
    except (transport.AccessBlocked,OSError,ValueError):pass
    school.record(c,op['id'],{'id':op['id'],'state':result['state'],'result':result,'finished_at':result['finished_at'],'activity':'Bounded native evidence complete'if complete else 'Native dependency/deadline failure retained; no automatic training without feedback'})
    return {'outcome':'completed'if complete else 'needs_reconciliation','operation_id':op['id'],'native_result':result}
