"""Independent chain oracle and bounded native SPL compilation."""
import json
from collections import defaultdict
from ..composition.oracle import reference as pair_reference
from ..composition.compiler import pipeline as pair_pipeline,mutations as pair_mutations

def reference(observations,task):
    if task['kind']=='PAIR':return pair_reference(observations,task['name'])
    roles=task['roles'];windows=task['windows'];groups={r:[e for e in observations if e['role']==r and (r not in ('auth','idp') or e['decision']=='ok')] for r in roles};matched=defaultdict(set)
    # Recursive existence over actual events, independent of streamstats or SPL.
    def preceding(event,stage):
        if stage<0:return True
        return any(p['principal']==event['principal'] and p['endpoint']==event['endpoint'] and 0<=event['time']-p['time']<windows[stage] and preceding(p,stage-1) for p in groups[roles[stage]])
    for event in groups[roles[-1]]:
        if preceding(event,len(roles)-2):matched[event['principal']].add(event['event_id'])
    return [{'entity':k,'value':len(v)} for k,v in sorted(matched.items())]

def pipeline(task,wrong=None):
    if task['kind']=='PAIR':return pair_pipeline(task['name'],wrong)
    roles=task['roles'];key='src' if wrong=='weak_identity' else 'principal endpoint'
    order=','.join('role='+json.dumps(r)+','+str(i) for i,r in enumerate(roles))
    q='where role IN ('+','.join(json.dumps(r) for r in roles)+') | eval stage_order=case('+order+') | sort 0 +num(epoch) +num(stage_order) +str(event_id)'
    root='role='+json.dumps(roles[0])
    if roles[0] in ('auth','idp'):root+=' AND decision="ok"'
    q+=' | eval chain0=if('+root+',epoch,null())'
    for stage in range(1,len(roles)):
        q+=' | streamstats current=f max(chain'+str(stage-1)+') AS chain_prior'+str(stage)+' by '+key
        window=1000 if wrong=='wrong_window' else task['windows'][stage-1]
        cond='role='+json.dumps(roles[stage])+' AND isnotnull(chain_prior'+str(stage)+') AND epoch>=chain_prior'+str(stage)+' AND epoch-chain_prior'+str(stage)+'<'+str(window)
        if roles[stage] in ('auth','idp'):cond+=' AND decision="ok"'
        q+=' | eval chain'+str(stage)+'=if('+cond+',epoch,null())'
    return q+' | where role='+json.dumps(roles[-1])+' AND isnotnull(chain'+str(len(roles)-1)+') | stats dc(event_id) AS value by principal | rename principal AS entity | sort 0 entity'

def mutations(task):
    if task['kind']=='PAIR':return pair_mutations(task['name'])
    return [{'id':'weak_identity_shared_ip','pipeline':pipeline(task,'weak_identity')},{'id':'wrong_correlation_window','pipeline':pipeline(task,'wrong_window')}]
