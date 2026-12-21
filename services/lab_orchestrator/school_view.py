"""The same durable program state feeds cards, session metrics and activity rail."""
import hashlib
import time
from .studio_activity import liveness, bounded_logs
from .studio_execution import redact


def attach(state, programs):
    state['programs'] = programs
    activity = state['activity']; now = time.time(); jobs = []; logs = []
    kinds = {'train': 'training', 'baseline': 'evaluation', 'assess': 'evaluation', 'review': 'codex_review', 'plan': 'correction_planning', 'native': 'native_validation'}
    labels = {'train': 'GPU training', 'baseline': 'Original baseline answers', 'assess': 'Assessment answers', 'review': 'Codex review', 'plan': 'Planning lessons', 'native': 'Native answer checks'}
    for program in programs:
        for op in program['operations']:
            machine = 'legion' if op['kind'] in {'review', 'plan'} else 'rpi3' if op['kind'] == 'native' else program['worker']
            phase = {'training': 'running', 'generating': 'comparing', 'planning': 'reviewing', 'queue_paused': 'paused', 'canceled': 'cancelled'}.get(op['state'], op['state'])
            live = liveness(phase, op.get('observed_at'), op.get('last_progress_at'), now=now, process_alive=op.get('process_alive'))
            job = {'id': op['id'], 'machine': machine, 'student_worker': program['worker'], 'program_id': program['id'],
                   'kind': kinds[op['kind']], 'title': program['model'] + ' · ' + labels[op['kind']],
                   'activity': op.get('activity') or labels[op['kind']], **live,
                   'last_confirmed_activity': op.get('activity'), 'process_observed_at': op.get('process_observed_at') or op.get('observed_at'),
                   'last_progress_at': op.get('last_progress_at'), 'last_recorded_at': op.get('finished_at') or op.get('started_at'),
                   'attempt': op.get('attempt'), 'completed': op.get('updates', op.get('responses')), 'total': op.get('total_updates', op.get('total_responses')),
                   'current_response': op.get('current_response'), 'response_total': op.get('total_responses'),
                   'fresh_seconds': 35, 'href': '#program?program=' + program['id'] + '&section=live&job=' + op['id'],
                   'next_action': program['next_action'], 'primary': op['id'] in program['active'], 'notify': True}
            jobs.append(job)
            publication = op.get('publication') or {}
            if not isinstance(publication,dict):
                publication={'verified':False,'notice':'Publication metadata needs reconciliation; execution evidence remains available'}
            if publication or op.get('evidence_pending'):
                verified = publication.get('verified') is True
                pid = op['id'] + '/run/publication'
                jobs.append({'id':pid,'parent_id':op['id'],'program_id':program['id'],'machine':'nas',
                             'kind':'publication','title':program['model']+' · Session archive',
                             'state':'completed' if verified else 'queued','confirmed_alive':False,
                             'activity':'Verified on NAS' if verified else 'Waiting for verified NAS publication',
                             'last_progress_at':publication.get('verified_at'),'last_recorded_at':publication.get('verified_at'),
                             'completed':publication.get('files_verified',publication.get('files')),'total':publication.get('files_total',publication.get('files')),
                             'href':job['href'],'next_action':'View session artifacts','primary':False,'notify':False})
                logs.append({'id':pid,'job_id':pid,'related_job_id':op['id'],'machine':'nas','channel':'transfers',
                             'source':'Verified archive' if verified else 'Artifact publication',
                             'text':redact(str(publication)),'event_at':publication.get('verified_at'),
                             'received_at':op.get('observed_at'),'attempt':op.get('attempt'),'scope':'Session publication'})
            for index, block in enumerate(op.get('logs', [])):
                text = redact(block.get('text', ''))
                if not text:
                    continue
                logs.append({'id': op['id'] + ':' + str(index), 'job_id': op['id'], 'machine': machine,
                             'channel': 'review' if op['kind'] in {'review', 'plan'} else 'trainer', 'source': block['source'],
                             'text': text[-24000:], 'event_at': block.get('event_at'), 'received_at': block.get('received_at'),
                             'attempt': op.get('attempt'), 'scope': 'Saved session' if phase in {'completed','failed','paused','stopped'} else 'Owned program operation',
                             'notice': 'Available output tail; event times are not inferred from collection time.' if block.get('event_at') is None else None})
            for i, event in enumerate(op.get('events', [])[-32:]):
                text = event.get('event', 'Event').replace('_', ' ')
                logs.append({'id': op['id'] + ':event:' + hashlib.sha256(str(event).encode()).hexdigest()[:16], 'job_id': op['id'], 'machine': machine,
                             'channel': 'review' if op['kind'] in {'review', 'plan'} else 'trainer', 'source': labels[op['kind']] + ' events',
                             'text': text, 'event_at': event.get('at'), 'received_at': op.get('observed_at'), 'attempt': op.get('attempt'), 'scope': 'Owned program operation'})
    activity['jobs'] = (activity['jobs'] + jobs)[-128:]
    activity['logs'] = bounded_logs(activity['logs'] + logs)
    active = [x for x in jobs if x['primary'] and x['state'] not in {'completed','failed','stopped','paused','cancelled','blocked'}]
    if active:
        activity['primary_id'] = active[0]['id']
    elif jobs:
        activity['primary_id'] = max(jobs, key=lambda x: x.get('last_recorded_at') or 0)['id']
    activity['counts'] = {'running': sum(x['confirmed_alive'] for x in activity['jobs']), 'queued': sum(x['state'] == 'queued' for x in activity['jobs']),
                          'unknown': sum(x['state'] == 'unknown' for x in activity['jobs']),
                          'attention': sum(p['phase'] in {'Paused','Blocked','Failed'} for p in programs)}
    activity['programs'] = [{**{k: p.get(k) for k in ('id','worker','phase','intent','next_action','your_action')},
                             'headline':p.get('progress',{}).get('headline'),'review_recovery':p.get('review_recovery')} for p in programs]
    return state
