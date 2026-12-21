"""Narrow local controls for the already authorized Jupiter campaign."""
from .school_campaign_policy import PROGRAM,POLICY_SHA256

def control(c,credential,body):
    from . import school
    from .outbound_worker import observation
    if not isinstance(body,dict) or set(body)!={'installation_id','program_id','action'}:
        raise ValueError('Invalid campaign control')
    if body['installation_id']!=credential['installation_id'] or body['program_id']!=PROGRAM:
        raise PermissionError('Campaign installation differs')
    if body['action'] not in {'status','pause','resume','stop'}:
        raise ValueError('Only existing campaign controls are supported')
    s=school.get(c,PROGRAM)
    if s['worker']!='jupiter' or not s.get('authorization') or s.get('campaign_selection_policy_sha256')!=POLICY_SHA256:
        raise PermissionError('Campaign grant differs')
    if body['action']!='status':
        school.control(c,{'program_id':PROGRAM,'action':body['action']},'enrolled-jupiter-local-control')
        s=school.get(c,PROGRAM)
    v=observation(c)
    active=[school.operation(c,i)for i in s['active']]
    return {'program_id':PROGRAM,'phase':s['phase'],'intent':s['intent'],'objective_index':s['module_index'],
            'next_action':s['next_action'],'blocker':s.get('blocker')or s.get('waiting'),
            'last_heartbeat':v.get('observed_at'),'connectivity':v.get('connectivity'),
            'best_lineage':s.get('best_lineage')or s['lineage'],'latest_lineage':s.get('candidate_lineage'),
            'cycles_assessed':len(s['history']),
            'active':[{k:x.get(k)for k in ('id','state','kind','updates','examples','responses','checkpoint','supervisor_pid','process_alive','last_progress_at')}for x in active],
            'scope':'Existing campaign only; no new grant, allowance, program, or production promotion.'}
