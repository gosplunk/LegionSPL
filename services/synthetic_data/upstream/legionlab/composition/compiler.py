"""Trusted SPL over natively extracted canonical fields, with wrong alternatives."""
import json
from .models import TASKS
from ..sources.qualification import field

def normalize(sources):
    # Metadata selects the correct declared physical mapping. No raw parser.
    outputs=['role','principal','endpoint','src','process_id','event_id','decision']
    expressions=[]
    for out in outputs:
        args=[]
        for source in sources:
            mapping=source['mapping'];expression=json.dumps(source['role']) if out=='role' else mapping[out]
            args.extend(['sourcetype='+json.dumps(source['sourcetype']),expression])
        expressions.append(out+'=case('+','.join(args)+')')
    return 'eval '+','.join(expressions)+' | eval epoch=_time, process_id=tostring(process_id)'

def pipeline(operation,wrong=None):
    task=TASKS[operation]
    left=task.left;right=task.right
    auth_condition=' AND decision="ok"' if left=='auth' else ''
    if wrong=='ignore_success':auth_condition=''
    key='endpoint process_id' if operation=='process_network' else 'principal endpoint'
    if wrong=='weak_identity':key='src'
    window=task.window if wrong!='wrong_window' else 1000
    # Sorting is necessary: source ingestion order is deliberately unrelated.
    p=f'where role IN ("{left}","{right}") | eval legionlab_role_order=if(role="{left}",0,1) | sort 0 +num(epoch) +num(legionlab_role_order) +str(event_id) | eval prior_epoch=if(role="{left}"{auth_condition},epoch,null()) | streamstats current=f max(prior_epoch) AS matching_epoch by {key}'
    match=f'isnotnull(matching_epoch) AND epoch>=matching_epoch AND epoch-matching_epoch<{window}'
    if operation=='access_without_auth':match='NOT ('+match+')'
    right_success=' AND decision="ok"' if operation=='auth_then_access' else ''
    p+=f' | where role="{right}"{right_success} AND ({match})'
    counted='principal' if operation=='auth_then_access' else 'event_id'
    return p+f' | stats dc({counted}) AS value by principal | rename principal AS entity | sort 0 entity'

def mutations(operation):
    return [{'id':'weak_identity_shared_ip','pipeline':pipeline(operation,'weak_identity')},{'id':'wrong_correlation_window','pipeline':pipeline(operation,'wrong_window')}]
