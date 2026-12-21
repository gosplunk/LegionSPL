"""Independent cross-source reference computation over simulated observations.

No compiler, native client, source extraction implementation or LLM is used.
"""
from collections import defaultdict
from .models import TASKS

def reference(observations,operation):
    task=TASKS[operation];left=[o for o in observations if o['role']==task.left];right=[o for o in observations if o['role']==task.right];matched=defaultdict(set)
    for event in right:
        if operation=='auth_then_access' and event['decision']!='ok':continue
        candidates=[]
        for prior in left:
            if task.left=='auth' and prior['decision']!='ok':continue
            if not 0<=event['time']-prior['time']<task.window:continue
            if event['endpoint']!=prior['endpoint']:continue
            if operation=='process_network':
                if event['process_id']!=prior['process_id']:continue
            elif event['principal']!=prior['principal']:continue
            candidates.append(prior)
        accepted=not candidates if operation=='access_without_auth' else bool(candidates)
        if accepted:
            # Auth-then-access asks distinct users; all others count observations.
            matched[event['principal']].add(event['principal'] if operation=='auth_then_access' else event['event_id'])
    return [{'entity':entity,'value':len(values)} for entity,values in sorted(matched.items())]
