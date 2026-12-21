"""Independent Python semantics. Never calls SPL, generator logic, or an LLM."""
from collections import defaultdict
from decimal import Decimal, localcontext
from typing import Any
from .families import get

MISSING=object()


def reference(events: list[dict[str,Any]], environment: dict, operation: dict) -> list[dict]:
    paths={k:v['path'] for k,v in environment['fields'].items()}
    rows=[]
    for event in events:
        raw=event['event']
        row={k:get(raw,path,MISSING) for k,path in paths.items()}
        row['amount']=Decimal(str(row['amount']))
        row['time']=int(row['time']);row['seq']=int(row['seq'])
        rows.append(row)
    name=operation['name'];p=operation['parameters']
    if name=='mv_counts':
        counts=defaultdict(int)
        for row in rows:
            for tag in row['tags']:counts[tag]+=1
        return [{'tag':k,'value':v} for k,v in sorted(counts.items())]
    if name=='null_counts':
        counts=defaultdict(int)
        for row in rows:
            v=row['nullable'];counts['missing' if v is MISSING else 'null' if v is None else 'empty' if v=='' else 'value']+=1
        return [{'kind':k,'value':v} for k,v in sorted(counts.items())]
    if name in ('cumulative','previous','transitions'):
        state={};out=[];counts=defaultdict(int)
        for row in sorted(rows,key=lambda r:(r['time'],r['seq'])):
            key=(row['entity'],row['partition']);previous=state.get(key)
            if name=='cumulative':
                value=(previous or Decimal(0))+row['amount'];state[key]=value
            elif name=='previous':value=previous;state[key]=row['amount']
            else:
                if previous is not None and previous!=row['status']:counts[row['entity']]+=1
                state[key]=row['status'];continue
            out.append({'seq':row['seq'],'entity':row['entity'],'value':None if value is None else str(value)})
        if name=='transitions':return [{'entity':k,'value':v} for k,v in sorted(counts.items())]
        return out
    groups=defaultdict(list)
    for row in rows:
        if name=='filtered_sum' and (row['status']!='ok' or row['partition']=='zone-b'):continue
        if name=='time_window' and not p['window_start']<=row['time']<p['window_end']:continue
        groups[row['entity']].append(row)
    if name=='eventstats':
        totals={k:sum((r['amount'] for r in rs),Decimal(0)) for k,rs in groups.items()}
        return [{'seq':r['seq'],'entity':r['entity'],'value':str(totals[r['entity']])} for r in sorted(rows,key=lambda r:r['seq'])]
    out=[]
    for entity,rs in sorted(groups.items()):
        if name in ('count_by','time_window','filter_after'):value=len(rs)
        elif name=='distinct_by':value=len({r['item'] for r in rs})
        elif name in ('sum_by','top_numeric','filtered_sum'):value=sum((r['amount'] for r in rs),Decimal(0))
        elif name=='avg_by':
            with localcontext() as ctx:
                ctx.prec=28;value=sum((r['amount'] for r in rs),Decimal(0))/len(rs)
        elif name=='ratio_by':
            denominator=sum(r['status']=='ok' for r in rs)
            with localcontext() as ctx:
                ctx.prec=28;value=Decimal(sum(r['status']=='fail' for r in rs))/denominator if denominator else None
        elif name=='first_last':value=max(rs,key=lambda r:(r['time'],r['seq']))['amount']
        else:raise ValueError(f'Unknown operation {name}')
        if name=='filter_after' and value<p['group_minimum']:continue
        out.append({'entity':entity,'value':str(value) if isinstance(value,Decimal) else value})
    if name=='top_numeric':out=sorted(out,key=lambda r:(-Decimal(r['value']),r['entity']))[:p['top_n']]
    return out
