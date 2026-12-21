"""Finite teaching programs owned by the existing fenced ledger and lab worker.

Prepared syllabuses never authorize execution. A browser grant pins the entire
program; durable stage reservations cannot be enlarged by model output.
"""
import copy
import fcntl
import hashlib
import json
import time
from contextlib import contextmanager
from pathlib import Path

from spl_qlora_model_lab.store import Conflict, canonical, digest

VERSION = 'legion-spl-school-v1'
ASSET = Path(__file__).resolve().parents[2] / 'private_workers/school_v1/curriculum.json'
ASSET_SHA = '911317d03fbd092d3c0d46f49c642bf5d7e9125732184b7faabcd2c55fb199de'
TERMINAL = {'completed', 'failed', 'cancelled', 'stopped', 'blocked'}
ROLES = {'A': 'SPL correctness', 'B': 'Learning quality', 'C': 'Teaching direction'}
COUNTERS = ('loads', 'updates', 'exposures', 'responses', 'reviews', 'planners', 'native_searches', 'remediations', 'recoveries')


def curriculum():
    raw = ASSET.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ASSET_SHA:
        raise ValueError('Pinned syllabus authority changed; prepare a new version')
    return json.loads(raw)


@contextmanager
def locked(c):
    with (c.state / 'school-advance.lock').open('a') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def get(c, pid):
    value = c.ledger.get('training_program', pid)
    with c.ledger._connect() as db:
        row = db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_STATE' ORDER BY seq DESC LIMIT 1", (pid,)).fetchone()
    return json.loads(row[0]) if row else value


def save(c, s, **changes):
    value = {**s, **changes}
    if value == s:
        return s
    value['updated_at'] = time.time()
    with c.ledger.transaction() as db:
        c.ledger._event(db, s['id'], 'PROGRAM_STATE', value)
    return value


def usage(c, pid):
    totals = dict.fromkeys(COUNTERS, 0)
    with c.ledger._connect() as db:
        rows = db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_RESERVED'", (pid,)).fetchall()
    for row in rows:
        for key, count in json.loads(row[0])['cost'].items():
            totals[key] += count
    return totals


def prepare(c, worker, token_evidence, actor):
    """CPU preparation, immutable exact selections. No operation is queued here."""
    if worker not in {'granite-amd', 'jupiter'}:
        raise ValueError('Unknown student')
    a = curriculum()
    from .school_policy import build_syllabus
    syllabus = build_syllabus(worker, a, token_evidence)
    sid = 'syllabus_' + digest(syllabus)[:32]
    c.ledger.put('training_syllabus', sid, {**syllabus, 'id': sid})
    pid = 'lab_' + digest({'syllabus': sid, 'schema': VERSION})[:32]
    try:
        return get(c, pid)
    except KeyError:
        pass
    state = {'id': pid, 'schema': VERSION, 'canonical_milestone': 'MAPPING_PENDING',
             'syllabus_id': sid, 'syllabus_sha256': digest(syllabus), 'worker': worker,
             'model': 'Granite' if worker == 'granite-amd' else 'Ornith',
             'phase': 'Prepared', 'intent': 'stopped', 'actor': actor, 'module_index': 0,
             'boundary': 0, 'remediation': None, 'lineage': {'kind': 'original', 'identity': syllabus['initial_model']},
             'best_lineage': None, 'baseline_id': None, 'active': [], 'history': [],
             'plateau': 0, 'blocker': None, 'created_at': time.time(), 'updated_at': time.time(),
             'next_action': 'Review and start this training program', 'authorization': None}
    c.ledger.put('training_program', pid, state)
    return state


def syllabus(c, s):
    v = c.ledger.get('training_syllabus', s['syllabus_id'])
    if digest({k: x for k, x in v.items() if k != 'id'}) != s['syllabus_sha256']:
        raise Conflict('Syllabus identity changed')
    from .school_amendments import effective
    from .school_campaign_course import effective as campaign_effective
    return campaign_effective(c,s,effective(c,s,v))


def controls(s):
    terminal = s['phase'] in {'Completed', 'Stopped', 'Failed'}
    return {'start': s['phase'] == 'Prepared',
            'pause': not terminal and s['phase'] not in {'Prepared', 'Paused'} and s['intent'] == 'run',
            'resume': s['phase'] == 'Paused' and not s.get('blocker'),
            'stop': not terminal and s['phase'] != 'Prepared' and s['intent'] != 'stop'}


def retained_start(c, s):
    """Validate saved acceptance; never infer acceptance from a browser request."""
    try:
        grant = c.ledger.get('training_program_authorization', s['id'])
    except KeyError:
        if s.get('authorization'):
            raise Conflict('The saved program authorization is unavailable; do not submit another launch')
        return None
    plan = syllabus(c,s)
    if (grant.get('id') != s['id'] or grant.get('syllabus_sha256') != s['syllabus_sha256']
            or grant.get('envelope') != plan.get('original_envelope',plan['envelope'])
            or not grant.get('actor') or (s.get('authorization') and digest(grant) != s['authorization'])):
        raise Conflict('The retained program authorization differs from its review; no new launch is permitted')
    return grant


def launch_status(c, pid):
    """Serialized read reconciles ambiguous HTTP acceptance, without dispatch."""
    from .contracts import JOB_ID
    if not isinstance(pid,str) or not JOB_ID.fullmatch(pid):
        raise ValueError('Choose the saved training program before checking its launch')
    with locked(c):
        s=get(c,pid);grant=retained_start(c,s)
        return {'program_id':pid,'accepted':grant is not None,'reconciling':bool(grant and not s.get('authorization')),
                'checked_at':time.time(),'program':project_one(c,s)}


def recover_accepted_start(c, s):
    """A crash between grant/state commits reuses the same immutable acceptance."""
    if s['phase']!='Prepared' or s.get('authorization') or s['intent'] in {'pause','stop'}:
        return s
    grant=retained_start(c,s)
    if grant is None:
        return s
    restored=save(c,s,authorization=digest(grant),actor=grant['actor'],intent='run',phase='Baseline',
                  next_action='Continue the saved launch; establish the matching original baseline')
    with c.ledger.transaction() as db:
        c.ledger._event(db,s['id'],'PROGRAM_START_RECONCILED',{'authorization':digest(grant),'at':time.time(),'new_authorization':False})
    return restored


def control(c, body, actor):
    if not isinstance(body, dict) or set(body) - {'program_id', 'action', 'syllabus_sha256', 'recovery_plan_id', 'amendment_id','recovery_policy_sha256'}:
        raise ValueError('Choose a program control')
    action = body.get('action')
    if action not in {'start', 'pause', 'resume', 'stop', 'authorize-review-retry','authorize-assessment-repair'}:
        raise ValueError('Unsupported program control')
    with locked(c):
        s = get(c, body['program_id'])
        if action == 'authorize-assessment-repair':
            from .school_amendments import authorize
            s=authorize(c,s,body,actor)
        elif action == 'authorize-review-retry':
            from .school_review_recovery import authorize
            s = authorize(c, s, body, actor)
        elif action == 'start':
            if body.get('syllabus_sha256') != s['syllabus_sha256']:
                raise ValueError('The program review changed. Reopen its exact summary before starting.')
            if s['authorization']:
                return project_one(c, s)  # Ambiguous acceptance/double clicks recover the same grant.
            if s['phase'] != 'Prepared':
                raise ValueError('This program cannot be started again')
            plan = syllabus(c, s)
            if body.get('recovery_policy_sha256')!=plan['proposed_recovery_policy_sha256']:
                raise ValueError('Reopen the program review to approve its current finite recovery policy.')
            grant = {'id': s['id'], 'syllabus_sha256': s['syllabus_sha256'], 'actor': actor,
                     'authorized_at': time.time(), 'envelope': plan['envelope'],
                     'scope': 'One complete finite training program; no automatic extension or promotion',
                     'recovery_policy':__import__('services.lab_orchestrator.school_amendments',fromlist=['RECOVERY_POLICY']).RECOVERY_POLICY}
            try:
                grant = c.ledger.get('training_program_authorization', s['id'])
                if grant['syllabus_sha256'] != s['syllabus_sha256'] or grant['envelope'] != plan['envelope']:
                    raise Conflict('Retained grant differs')
            except KeyError:
                c.ledger.put('training_program_authorization', s['id'], grant)
            s = save(c, s, authorization=digest(grant), actor=actor, intent='run', phase='Baseline',
                     next_action='Establish the matching original baseline, then train module 1')
        elif action == 'resume':
            if s['intent'] == 'run' and s['phase'] != 'Paused':
                return project_one(c, s)
            if not controls(s)['resume']:
                raise ValueError(s.get('blocker') or 'Only a safely paused program can resume')
            for oid in s['active']:
                owned = operation(c, oid)
                if c.inspect(owned['job_id'])['state'] == 'paused':
                    c.control(owned['job_id'], 'resume', actor)
            s = save(c, s, intent='run', phase=s['resume_phase'], next_action='Continue from preserved program state')
        elif action in {'pause', 'stop'}:
            if not controls(s)[action]:
                return project_one(c, s)
            s = save(c, s, intent=action, control_revision=s.get('control_revision',0)+1, next_action='Reach the current safe boundary; no subsequent stage will dispatch')
        with c.ledger.transaction() as db:
            c.ledger._event(db, s['id'], 'PROGRAM_CONTROL', {'action': action, 'actor': actor, 'at': time.time()})
        if action in {'pause','stop'}:
            from .school_campaign_execute import queue_owned_controls
            queue_owned_controls(c,s)
        if action=='start':
            # The ordinary controller owns the first dependency too. Queue it
            # before responding, or return its concrete resource wait. This
            # only reserves/enqueues; no model runs in the HTTP handler.
            try:
                s=advance(c,s)
            except (Conflict,ValueError,KeyError,TypeError) as exc:
                s=save(c,get(c,s['id']),phase='Blocked',blocker='Program authorized; initial stage blocked: '+str(exc)[:240],
                       next_action='Review the launch problem shown here; no duplicate operation is submitted')
        return project_one(c, s)


def reserve(c, s, key, kind, payload, cost):
    """Reserve once before queueing, including model loads and remote invocations."""
    plan = syllabus(c, s)
    grant = c.ledger.get('training_program_authorization', s['id'])
    if digest(grant) != s['authorization'] or grant['envelope'] != plan.get('original_envelope',plan['envelope']):
        raise Conflict('Program authorization differs from reviewed syllabus')
    if get(c, s['id'])['intent'] != 'run':
        raise Conflict('Program pause/stop prevents new dispatch')
    from .school_review_recovery import assert_retry
    assert_retry(c,s,payload,key)
    oid = 'lab_' + digest({'program': s['id'], 'key': key})[:32]
    request = 'school-' + oid[4:]
    jid = 'lab_' + hashlib.sha256((s['actor'] + '\0' + request).encode()).hexdigest()[:32]
    operation = {'id': oid, 'program_id': s['id'], 'worker': s['worker'], 'kind': kind,
                 'key': key, 'payload': payload, 'cost': cost, 'job_id': jid,
                 'syllabus_sha256': s['syllabus_sha256'], 'authorization_sha256': s['authorization']}
    with c.ledger.transaction() as db:
        rows = [json.loads(r[0]) for r in db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_RESERVED'", (s['id'],))]
        old = next((x for x in rows if x['id'] == oid), None)
        if old:
            if old != operation:
                raise Conflict('Reserved program operation differs; reconciliation required')
        else:
            for k, v in cost.items():
                if k not in COUNTERS or type(v) is not int or v < 0 or sum(r['cost'].get(k, 0) for r in rows) + v > plan['envelope'][k]:
                    raise Conflict('Program allowance exhausted: ' + k)
            c.ledger._event(db, s['id'], 'PROGRAM_RESERVED', operation)
    c.ledger.put('school_operation', oid, operation)
    job = c.queue('school_execute', {'operation_id': oid}, s['actor'], request)
    assert job['id'] == jid
    return oid


def operation(c, oid):
    op = c.ledger.get('school_operation', oid)
    try:delivery=c.ledger.get('school_delivery_reconciliation',oid)
    except KeyError:delivery=None
    if delivery:
        op={**op,'original_job_id':op['job_id'],'job_id':delivery['job_id'],'delivery_reconciliation':delivery}
    try:
        r = c.ledger.get('school_result', oid)
        from .school_campaign_recovery import projection
        r=projection(c,oid,r)
        try:r = {**r, 'publication': c.ledger.get('school_publication', oid + ':' + str(r.get('attempt', 1)))}
        except KeyError:pass
        from .school_review_recovery import decorate
        return decorate(c, {**op, **r})
    except KeyError:
        pass
    with c.ledger._connect() as db:
        row = db.execute("SELECT body FROM events WHERE run_id=? AND event='SCHOOL_OBSERVATION' ORDER BY seq DESC LIMIT 1", (oid,)).fetchone()
    observed = json.loads(row[0]) if row else {}
    # Use the existing enrolled heartbeat as current owned-process evidence.
    # The slower archive/Granite collector must not age a fresh Jupiter job into
    # Unknown. Terminal full results still come only from verified publication.
    if op['worker']=='jupiter':
        from .outbound_worker import observation as native_observation
        live=native_observation(c)
        if live.get('connectivity')=='online' and not live.get('stale'):
            runtime=(live.get('runtime') or {}).get('school') or {}
            from .school_campaign_execute import select_observed_runs
            rows=select_observed_runs(c,live)
            current=next((r for r in rows if isinstance(r,dict) and r.get('id')==oid),None)
            if current and current.get('state') not in TERMINAL|{'paused','prepared'} and type(current.get('sequence')) is int and type(observed.get('sequence',0)) is int and type(current.get('observed_at')) in (int,float) and current['sequence']>observed.get('sequence',0):
                resources={ (r.get('at'),r.get('attempt')):r for r in [*(observed.get('resources') or []),*(current.get('resources') or [])] if isinstance(r,dict) }
                if current.get('attempt')!=observed.get('attempt'):
                    observed.pop('publication',None)  # Prior-attempt durability cannot cover a resumed checkpoint.
                observed={**observed,**current,'resources':list(resources.values())[-720:]}
    try:job = c.inspect(op['job_id'])
    except KeyError:
        if delivery:
            intent=get(c,op['program_id'])['intent']
            return {**op,'state':'paused' if intent=='pause' else 'cancelled' if intent=='stop' else 'queued','activity':'Restoring the reconciled delivery queue'}
        raise
    if job['state'] == 'paused' and not observed:
        return {**op, 'state': 'queue_paused'}
    if job['state'] in {'failed', 'blocked', 'needs_reconciliation', 'canceled'} and not observed:
        return {**op, 'state': 'unknown' if job['state'] == 'needs_reconciliation' else job['state'], 'error': (job['receipts'][0]['result'] if job['receipts'] else {}).get('code', job['state'])}
    value = {**op, 'state': 'unknown' if job['state'] in {'completed','needs_reconciliation'} else 'queued', **observed}
    if value['state'] not in TERMINAL | {'queued', 'prepared', 'paused'}:
        at = value.get('observed_at', 0)
        if time.time() - at > 35:
            value.update(last_confirmed_state=value['state'], state='unknown')
    return value


def record(c, oid, value):
    """Append bounded observations; a terminal result is immutable across reconnect."""
    c.ledger.get('school_operation', oid)
    if value.get('id', oid) != oid:
        raise ValueError('Observed operation identity mismatch')
    value = {**value, 'id': oid}
    if isinstance(value.get('publication'),dict) and value['publication'].get('verified'):
        key = oid + ':' + str(value.get('attempt', value['publication'].get('attempt', 1)))
        try:c.ledger.get('school_publication', key)
        except KeyError:c.ledger.put('school_publication',key,value['publication'])
    if value['state'] in TERMINAL and not value.get('evidence_pending'):
        from .school_campaign_recovery import record as recovered_result
        if recovered_result(c,oid,value):return
        try:
            prior = c.ledger.get('school_result', oid)
            if prior['state'] != value['state']:
                raise Conflict('Terminal result cannot change')
            return
        except KeyError:
            c.ledger.put('school_result', oid, value)
    else:
        with c.ledger.transaction() as db:
            prior = db.execute("SELECT body FROM events WHERE run_id=? AND event='SCHOOL_OBSERVATION' ORDER BY seq DESC LIMIT 1", (oid,)).fetchone()
            if prior and json.loads(prior[0]).get('sequence', -1) >= value.get('sequence', 0):
                return
            c.ledger._event(db, oid, 'SCHOOL_OBSERVATION', value)


def assert_dispatch(c, oid, jid):
    op = c.ledger.get('school_operation', oid)
    s = get(c, op['program_id'])
    grant = c.ledger.get('training_program_authorization', s['id'])
    try:delivery=c.ledger.get('school_delivery_reconciliation',oid)
    except KeyError:delivery=None
    if delivery and (delivery['original_job_id']!=op['job_id'] or delivery['program_id']!=s['id'] or delivery['authorization_sha256']!=op['authorization_sha256']):
        raise Conflict('Delivery reconciliation identity differs')
    expected_jid=delivery['job_id'] if delivery else op['job_id']
    if expected_jid != jid or digest(grant) != op['authorization_sha256'] or get(c, s['id'])['intent'] != 'run':
        raise Conflict('Owned program dispatch is not authorized or is paused/stopped')
    with c.ledger._connect() as db:
        row = db.execute("SELECT body FROM events WHERE run_id=? AND event='PROGRAM_RESERVED' AND json_extract(body,'$.id')=?", (s['id'], oid)).fetchone()
    if not row or json.loads(row[0]) != op:
        raise Conflict('Program reservation missing')
    from .school_review_recovery import assert_retry
    assert_retry(c,s,op['payload'],op['key'])
    return op


def reviewer_capacity(c, needed, program_id=None, key_prefix=None):
    occupied = sum(operation(c,x['id'])['state'] not in TERMINAL | {'canceled'} for x in c.ledger.list('school_operation') if x['kind'] in {'review','plan'} and not (x['program_id']==program_id and x['key'].startswith(key_prefix or '\0')))
    return occupied + needed <= 3


def boundary(c, s):
    return save(c, s, phase='Stopped' if s['intent'] == 'stop' else 'Paused', resume_phase=s['phase'],
                active=[], next_action='No further work will start' if s['intent'] == 'stop' else 'Resume the remaining program',
                blocker=None, waiting=None)


def advance(c, s):
    s=recover_accepted_start(c,s)
    if s['phase'] in {'Prepared', 'Paused', 'Completed', 'Stopped', 'Failed'}:
        return s
    plan = syllabus(c, s)
    from .school_native import ensure_delivery_queue
    ensure_delivery_queue(c,s)
    active = [operation(c, oid) for oid in s['active']]
    if s['intent'] != 'run':
        # Pause permits an already accepted bounded assessment/review to finish;
        # Stop cancels every owned operation. Neither intent dispatches later stages.
        for op in active:
            if op['state'] in {'queued', 'queue_paused'}:
                if op['state'] == 'queued' or s['intent'] == 'stop':
                    c.control(op['job_id'], 'cancel' if s['intent'] == 'stop' else 'pause', s['actor'])
            elif op['state'] not in TERMINAL | {'paused','queue_paused'} and (s['intent'] == 'stop' or op['kind'] == 'train'):
                c.queue('school_control', {'operation_id': op['id'], 'action': s['intent']}, s['actor'], 'school-' + s['intent'] + '-' + op['id'][4:] + '-' + str(s.get('control_revision',0)))
        unresolved = [op for op in active if op['state'] not in TERMINAL | {'paused', 'canceled', 'queued', 'queue_paused'}]
        from .school_campaign_execute import unresolved_owned_controls
        if unresolved or unresolved_owned_controls(c,s):
            return s
        # Completed operations still need exactly-once consumption on Resume.
        return save(c, s, phase='Stopped' if s['intent'] == 'stop' else 'Paused', resume_phase=s['phase'],
                    next_action='Saved evidence retained; no continuation' if s['intent'] == 'stop' else 'Resume from the saved stage', blocker=None, waiting=None)
    from .school_review_recovery import advance as recover_reviews
    recovery = recover_reviews(c, s, active)
    if recovery is not None:
        return recovery
    if s['phase']=='Blocked' and (s.get('decision') or {}).get('veto'):
        from .school_teaching_recovery import reconcile
        return reconcile(c,s)
    if s['phase'] in {'Blocked', 'Review recovery'}:
        if active and all(x['kind']=='review' and x['state']=='completed' for x in active):
            s = save(c,s,phase='Reviewing',blocker=None,review_recovery=None,next_action='Adjudicate the three accepted findings')
        elif (s.get('blocked_operation_id') and s.get('blocked_from_phase') in {'Baseline','Training','Assessing'}
              and len(active)==1 and active[0]['id']==s['blocked_operation_id']
              and active[0]['kind'] in {'baseline','train','assess'}
              and ((active[0]['state'] not in TERMINAL | {'unknown','queued','queue_paused','paused'}
                    and active[0].get('process_alive') is True)
                   or (active[0]['state']=='completed'
                       and isinstance(active[0].get('publication'),dict)
                       and active[0]['publication'].get('verified') is True))):
            # A late native acknowledgement can supersede the controller's
            # transport failure. Reattach the SAME owned operation; never
            # redispatch or spend another model load on reconnect.
            s = save(c,s,phase=s['blocked_from_phase'],blocker=None,
                     blocked_operation_id=None,blocked_from_phase=None,
                     next_action='Following the existing owned session after connection recovery')
        else:
            return s
    failed = next((x for x in active if x['state'] in {'failed', 'blocked', 'cancelled', 'stopped', 'canceled'}), None)
    if failed and any(x['state'] not in TERMINAL | {'canceled'} for x in active):
        return save(c, s, next_action='Finish or reconcile already accepted sibling operations; completed reviewers will not run again')
    if failed:
        return save(c, s, phase='Blocked', blocked_from_phase=s['phase'],blocked_operation_id=failed['id'],
                    blocker=failed.get('error') or 'An owned operation did not complete. Its attempt is preserved; no automatic retry.',
                    next_action='Reconcile the same owned operation automatically; a confirmed failure will not be relaunched')
    if any(x['state'] == 'unknown' for x in active):
        from .school_native import reconcile_predispatch
        reconciled=reconcile_predispatch(c,s,active)
        if reconciled is not None:return reconciled
        return save(c, s, next_action='Reconcile the existing owned operation; no duplicate will be dispatched')
    if any(x['state'] == 'paused' for x in active):
        from .school_native import resume_operation
        op = next(x for x in active if x['state'] == 'paused')
        return resume_operation(c, s, op)
    if any(x.get('evidence_pending') for x in active):
        return save(c,s,next_action='Execution ended. Retrieve and verify its retained evidence before the next stage.')
    if active and not all(x['state'] == 'completed' for x in active):
        return s
    phase = s['phase']
    prefix = 'boundary-' + str(s['boundary'])
    if phase in {'Baseline','Training','Assessing'} and not active:
        from .school_native import readiness,record_readiness
        ready = readiness(c, s)
        record_readiness(c,s,ready)
        if not ready['ready']:
            return save(c, s, waiting=ready, next_action=(ready.get('reason') or 'Waiting for worker readiness')+' Rechecking automatically; the other student can continue.')
        if s.get('waiting'):
            s = save(c, s, waiting=None)
    if phase == 'Baseline':
        if not active:
            oid = reserve(c, s, 'baseline-'+str(s['boundary']) if s.get('measurement_repair') else 'baseline', 'baseline', {'question_ids': plan['baseline_question_ids'], 'lineage': {'kind':'original','identity':plan['initial_model']} if s.get('measurement_repair') else s['lineage']}, {'loads': 1, 'responses': len(plan['baseline_question_ids'])})
            return save(c, s, active=[oid], next_action='Save the original baseline, then train the first module')
        if not active[0].get('answers'):
            return save(c, s, phase='Blocked', blocker='No baseline answers were saved; training has not begun')
        if s.get('measurement_repair'):
            return save(c,s,baseline_id=active[0]['id'],phase='Assessing',active=[],candidate_lineage=s['measurement_repair']['candidate_lineage'],next_action='Assess the saved module checkpoint under the same repaired conditions')
        return save(c, s, baseline_id=active[0]['id'], phase='Training', active=[], next_action='Train module 1 from the original model')
    if phase == 'Training':
        module = copy.deepcopy(plan['modules'][s['module_index']])
        if s.get('remediation'):
            module.update(record_ids=s['remediation']['record_ids'], name=module['name'] + ' · remedial practice')
        if not active:
            oid = reserve(c, s, prefix + '-train', 'train', {'module': module, 'lineage': s['lineage']},
                          {'loads': 1, 'updates': module['updates'], 'exposures': len(module['record_ids']), **({'remediations': 1} if s.get('remediation') else {})})
            return save(c, s, active=[oid], waiting=None, next_action='Save the adapter and training state, then assess retained skills')
        r = active[0]
        if not r.get('checkpoint') or not (r.get('publication') or {}).get('verified'):
            return save(c, s, next_action='Verify checkpoint publication before assessment')
        return save(c, s, active=[], training_id=r['id'], candidate_lineage=r['checkpoint'], phase='Assessing', next_action='Generate the module and retention answers with unchanged assessment settings')
    if phase == 'Assessing':
        if not active:
            questions = plan['modules'][s['module_index']]['assessment_ids']
            oid = reserve(c, s, prefix + '-assess', 'assess', {'question_ids': questions, 'lineage': s['candidate_lineage']}, {'loads': 1, 'responses': len(questions)})
            return save(c, s, active=[oid])
        return save(c, s, assessment_id=active[0]['id'], phase='Native check', active=[], next_action='Check executable saved answers against the pinned lab fixtures')
    if phase == 'Native check':
        if not active:
            from .school_assessment import native_plan
            payload = native_plan(c, s)
            if not payload['searches_max']:
                return save(c, s, native_id=None, phase='Reviewing', active=[], next_action='Record first-output failures and unsupported semantics through the native-only policy' if s.get('campaign_no_subagents') else 'Three Codex perspectives review the saved answers; native execution was unavailable')
            oid = reserve(c, s, prefix + '-native', 'native', payload, {'native_searches': payload['searches_max']})
            return save(c, s, active=[oid])
        return save(c, s, native_id=active[0]['id'], phase='Reviewing', active=[], next_action='Record the deterministic native-evidence decision' if s.get('campaign_no_subagents') else 'Run three separate Codex perspectives')
    if phase == 'Reviewing':
        if s.get('campaign_no_subagents'):
            from .school_campaign_policy import native_decision
            did=s['id']+':'+str(s['boundary'])
            try:decision=c.ledger.get('school_decision',did)
            except KeyError:
                decision=native_decision(c,s);c.ledger.put('school_decision',did,decision)
            return save(c,s,phase='Teaching',active=[],review_ids=[],decision=decision,next_action=decision['headline'])
        if not active:
            existing={o['key'] for o in c.ledger.list('school_operation') if o['program_id']==s['id']}
            needed=sum(prefix+'-review-'+role not in existing for role in ROLES)
            if usage(c,s['id'])['reviews']+needed>plan['envelope']['reviews']:
                return save(c,s,phase='Blocked',blocker='The remaining review allowance cannot cover the complete three-perspective panel.',next_action='Review a bounded allowance extension; no partial panel will dispatch')
            from .school_reviews import panel
            if not reviewer_capacity(c,3,s['id'],prefix+'-review-'):
                return save(c,s,next_action='Waiting for the three-reviewer capacity; completed work is preserved')
            panel_id = s['id'] + ':' + str(s['boundary'])
            try: inputs = c.ledger.get('school_panel', panel_id)
            except KeyError:
                inputs = panel(c, s)
                c.ledger.put('school_panel', panel_id, inputs)
            ids = [reserve(c, s, prefix + '-review-' + role, 'review', {'role': role, 'input': inputs[role]}, {'reviews': 1}) for role in ROLES]
            return save(c, s, active=ids, review_ids=ids, next_action='Adjudicate all three findings and validate the next teaching step')
        from .school_policy import adjudicate
        did = s['id'] + ':' + str(s['boundary'])
        try:decision = c.ledger.get('school_decision', did)
        except KeyError:
            decision = adjudicate(c, s, active)
            c.ledger.put('school_decision', did, decision)
        return save(c, s, phase='Teaching', active=[], decision=decision, next_action=decision['headline'])
    if phase == 'Teaching':
        from .school_policy import teaching
        return teaching(c, s, active)
    raise ValueError('Unknown program stage: ' + phase)


def tick(c):
    with locked(c):
        for original in c.ledger.list('training_program'):
            s = get(c, original['id'])
            try:
                advance(c, s)
            except Conflict as exc:
                save(c, s, phase='Blocked', blocker=str(exc), next_action='Review the recorded limit or ownership conflict; no automatic retry')
            except (ValueError, KeyError, TypeError) as exc:
                save(c, s, phase='Blocked', blocker='Program contract needs attention: ' + str(exc)[:240], next_action='Inspect the retained stage; completed work is preserved')

    from .school_campaign_status import update as update_campaign_status
    try:update_campaign_status(c)
    except (OSError,ValueError,KeyError,TypeError):pass


def project_one(c, s):
    plan = syllabus(c, s)
    used = usage(c, s['id'])
    ops = [operation(c, x['id']) for x in c.ledger.list('school_operation') if x['program_id'] == s['id']]
    from .studio_execution import redact
    ops = [{**o,'logs':[{**b,'text':redact(b.get('text',''))} for b in o.get('logs',[])]} for o in ops]
    active = [x for x in ops if x['id'] in s['active']]
    state = 'Pausing' if s['intent'] == 'pause' and s['phase'] != 'Paused' else 'Stopping' if s['intent'] == 'stop' and s['phase'] not in {'Stopped', 'Prepared'} else 'Status unknown' if any(x['state'] == 'unknown' for x in active) else 'Waiting for resources' if s.get('waiting') and s['phase'] not in {'Prepared','Paused','Stopped','Completed','Blocked','Failed'} else s['phase']
    from .school_assessment import report_card
    from .school_progress import project as progress
    orientation = progress(c,s,plan,ops)
    from .school_amendments import proposal as amendment_proposal
    repair_proposal=amendment_proposal(c,s)
    if repair_proposal:orientation.update(headline='Needs your decision · Assessment repair',your_action='Review the bounded assessment repair')
    from .school_teaching_recovery import diagnose
    from .school_readiness import project as readiness_project
    return {**s, 'travel_readiness':readiness_project(c,s), 'assessment_repair_proposal':repair_proposal, 'teaching_recovery':diagnose(c,s), 'display_state': state, 'syllabus': plan, 'used': used,
            'remaining': {k: plan['envelope'][k] - used[k] for k in COUNTERS},
            'controls': controls(s), 'operations': ops, 'active_operations': active,
            'report': report_card(c, s), 'progress':orientation,
            'your_action': orientation['your_action'],
            'reviewers': [o for o in ops if o['id'] in s.get('review_ids', []) and o['key'].startswith('boundary-'+str(s['boundary'])+'-review-')],
            'current_decision':s.get('decision') if (s.get('decision') or {}).get('id')==s['id']+':'+str(s['boundary']) else None}


def project(c):
    out = []
    for s in c.ledger.list('training_program'):
        try:out.append(project_one(c, get(c, s['id'])))
        except (ValueError,KeyError,TypeError,AttributeError) as exc:
            out.append({**s,'display_state':'Status unknown','projection_error':str(exc)[:200],'controls':{},'operations':[],'active_operations':[],'next_action':'The Studio owner must reconcile this program record; no execution is retried'})
    return out
