"""Finite review recovery in the existing program ledger, never an execution retry loop."""
import copy
import time
from spl_qlora_model_lab.store import digest
from private_workers.school_v1.review_protocol import VERSION, MODEL, validate, sha as review_sha
from private_workers.school_v1.review_evidence import manifest
from . import school


def optional(c, kind, oid):
    try:return c.ledger.get(kind, oid)
    except KeyError:return None


def retain(c, op, observed):
    """Keep original terminal records; append an audited interpretation separately."""
    diagnostic = observed.get('retained_review')
    if not diagnostic or not diagnostic.get('finished'):
        return
    if diagnostic['input_sha256'] != review_sha(op['payload']['input']):
        raise ValueError('Retained review input does not match the reserved operation')
    key = op['id'] + ':' + digest(diagnostic)
    if not optional(c, 'school_review_diagnostic', key):
        c.ledger.put('school_review_diagnostic', key, {'id':key,'operation_id':op['id'],**diagnostic})
    rec = observed.get('reconciliation')
    if rec:
        if not rec.get('accepted') or rec.get('run_id') != op['id'] or rec['input_sha256'] != review_sha(op['payload']['input']):
            raise ValueError('Review reconciliation ownership differs')
        validate(op['payload']['input'], rec['assessment'], reconcile_legacy=bool(rec.get('legacy_citation_audit')))
        if review_sha(rec['assessment']) != rec['assessment_sha256']:
            raise ValueError('Reconciled assessment hash differs')
        if not optional(c, 'school_review_reconciliation', op['id']):
            c.ledger.put('school_review_reconciliation', op['id'], rec)
            with c.ledger.transaction() as db:
                c.ledger._event(db, op['program_id'], 'REVIEW_RECONCILED', {'operation_id':op['id'],'role':op['payload']['role'],'at':rec['reconciled_at'],'invocations':0})
        archive = next((x.get('nas') for x in observed.get('checkpoints',[]) if x.get('id')=='review-reconciliation-v1'), None)
        if archive and not optional(c,'school_review_publication',op['id']):
            c.ledger.put('school_review_publication',op['id'],archive)


def decorate(c, op):
    if op['kind'] != 'review':return op
    diagnostics=[x for x in c.ledger.list('school_review_diagnostic') if x['operation_id']==op['id']]
    diagnostic=diagnostics[-1] if diagnostics else None
    if not diagnostic and op.get('before_launch') and op.get('invocations')==0:
        diagnostic={'accepted':False,'failure_class':'authentication_or_cli_setup','retryable':False,
                    'reason':op.get('error') or 'Existing Codex sign-in or reviewed CLI is unavailable. Restore access on Legion.',
                    'input_sha256':review_sha(op['payload']['input']),'finished':{'invocations':0},'provider_events':[]}
    rec=optional(c,'school_review_reconciliation',op['id'])
    value={**op,'review_diagnostic':diagnostic,'reconciliation':rec}
    if diagnostic:
        from .studio_execution import redact
        from spl_qlora_model_lab.store import canonical
        value['logs']=[*op.get('logs',[]),{'source':'Retained Codex provider events · original attempt',
                        'text':redact('\n'.join(canonical(e) for e in diagnostic.get('provider_events',[])))[-24000:],
                        'event_at':None,'received_at':(diagnostic.get('finished') or {}).get('finished_at'),'historical':True}]
    if rec:
        # No mutation of school_result, provider output, failure event or original archive.
        value.update(original_state=op['state'],state='completed',result=rec['assessment'],
                     activity='Retained review accepted after local citation verification',error=None,
                     reconciled_at=rec['reconciled_at'],reconciliation_publication=optional(c,'school_review_publication',op['id']),
                     provenance={**(op.get('provenance') or {}),'input_sha256':rec['input_sha256'],
                                 'reviewer_model':MODEL,'rubric_version':op['payload']['input']['version'],
                                 'reconciliation_version':rec['version'],'assessment_sha256':rec['assessment_sha256']})
        value['logs'].append({'source':'Local review reconciliation','text':rec['reason']+'\nOriginal finding: '+rec['assessment']['finding']+'\nRecommendation: '+rec['assessment']['recommendation'],
                              'event_at':rec['reconciled_at'],'received_at':rec['reconciled_at'],'historical':True})
        original_publication=op.get('publication') or {}
        if not isinstance(original_publication,dict):original_publication={}
        archive=value['reconciliation_publication']
        value['publication']={**original_publication,'verified':bool(original_publication.get('verified') and archive),
                              'original_archive_verified':original_publication.get('verified') is True,
                              'reconciliation_pending':archive is None,
                              'archives':original_publication.get('archives',[])+([archive] if archive else []),
                              'verified_at':max(original_publication.get('verified_at') or 0,(archive or {}).get('verified_at') or 0) or None}
    return value


def proposal(c, s, op):
    diagnostic=op.get('review_diagnostic') or {}
    if op['state'] not in {'failed','blocked'} or not diagnostic.get('retryable') or diagnostic.get('accepted'):
        return None
    plan=school.syllabus(c,s)
    reserved_retry=next((x for x in c.ledger.list('school_operation') if x['program_id']==s['id'] and x['payload'].get('retry_of')==op['id']),None)
    if school.usage(c,s['id'])['reviews'] >= plan['envelope']['reviews'] and not reserved_retry:return None
    payload=copy.deepcopy(op['payload']['input'])
    payload.update(version=VERSION)
    payload['evidence_manifest']=manifest(payload)
    value={'program_id':s['id'],'failed_operation_id':op['id'],'role':op['payload']['role'],
           'original_input_sha256':review_sha(op['payload']['input']),'input':payload,'input_sha256':review_sha(payload),
           'reviewer_model':MODEL,'reason':diagnostic['reason'],'maximum_invocations':1,
           'deadline_seconds':plan['limits']['review_seconds'],'cost':{'reviews':1},
           'scope':'Retry only this failed perspective using the same saved answers and questions. No training or answer generation. Other accepted perspectives are reused. Existing total review limit is unchanged.'}
    value['id']='review-retry_'+digest(value)[:32]
    return value


def authorize(c, s, body, actor):
    """One exact prospective browser grant; the durable tick performs dispatch."""
    pid=body.get('recovery_plan_id')
    prior=optional(c,'school_review_retry_authorization',pid or '')
    if prior:
        if prior['program_id']!=s['id']:raise ValueError('Review recovery belongs to another student')
        return s
    if not s.get('authorization') or s['intent']!='run' or s['phase'] in {'Prepared','Stopped','Completed','Paused'}:
        raise ValueError('Resume the existing program before authorizing a review retry')
    proposals=[proposal(c,s,school.operation(c,oid)) for oid in s.get('review_ids',[]) if oid in s['active']]
    plan=next((x for x in proposals if x and x['id']==pid),None)
    if not plan:raise ValueError('The review recovery plan changed. Reopen its current summary.')
    grant={**plan,'actor':actor,'authorized_at':time.time(),'authority':'One explicit browser-authorized failed-perspective retry; no allowance expansion'}
    c.ledger.put('school_review_retry_authorization',pid,grant)
    with c.ledger.transaction() as db:
        c.ledger._event(db,s['id'],'REVIEW_RETRY_AUTHORIZED',{'at':grant['authorized_at'],'role':plan['role'],'failed_operation_id':plan['failed_operation_id'],'plan_id':pid})
    return school.save(c,s,phase='Reviewing',blocker=None,next_action='Retry the authorized failed perspective; reuse accepted reviews')


def assert_retry(c, s, payload, key):
    if not payload.get('retry_of'):return
    old=school.operation(c,payload['retry_of'])
    if old['program_id']!=s['id'] or old['kind']!='review' or key!=old['key']+'-retry':
        raise ValueError('Review retry lineage differs')
    plan=proposal(c,s,old)
    if not plan or payload['input']!=plan['input'] or payload['role']!=plan['role']:
        raise ValueError('Review retry input differs from the reviewed recovery plan')
    grant=optional(c,'school_review_retry_authorization',payload['retry_authority'])
    if grant:
        if grant['id']!=plan['id'] or grant['program_id']!=s['id'] or grant['input_sha256']!=plan['input_sha256']:
            raise ValueError('Scoped reviewer retry authorization differs')
    else:
        others=[x for x in c.ledger.list('school_operation') if x['program_id']==s['id'] and x['payload'].get('retry_of') and x['key']!=key]
        if payload['retry_authority']!=s['authorization'] or len(others)>=school.syllabus(c,s)['limits'].get('automatic_execution_retries',0):
            raise ValueError('No remaining authority for this reviewer retry')


def advance(c, s, active):
    """Return a handled state while failed reviews need reconciliation/authority."""
    if not active or not all(x['kind']=='review' for x in active):return None
    failed=[x for x in active if x['state'] in {'failed','blocked'}]
    if not failed:
        return None
    plan=school.syllabus(c,s)
    retries=[x for x in c.ledger.list('school_operation') if x['program_id']==s['id'] and x['payload'].get('retry_of')]
    if any(x['state'] not in school.TERMINAL | {'canceled'} for x in active):
        return school.save(c,s,next_action='Finish or reconcile already accepted reviewer processes; accepted results will be reused')
    for op in failed:
        d=op.get('review_diagnostic') or {}
        if not d:
            return school.save(c,s,phase='Review recovery',blocker=None,next_action='Reconcile retained reviewer output on Legion before considering a retry')
        if d.get('accepted'):
            return school.save(c,s,phase='Review recovery',blocker=None,next_action='Verify and retain the existing reviewer result locally; no new invocation')
        proposed=proposal(c,s,op)
        granted=optional(c,'school_review_retry_authorization',proposed['id']) if proposed else None
        reserved=next((x for x in retries if x['payload'].get('retry_of')==op['id']),None)
        auto_allowed=bool(proposed) and (len(retries)<plan['limits'].get('automatic_execution_retries',0) or bool(reserved and reserved['payload']['retry_authority']==s['authorization']))
        if not granted and not auto_allowed:
            reason=d['reason']
            action='Authorize one retry for reviewer '+op['payload']['role'] if proposed else 'Resolve the recorded reviewer access or allowance requirement'
            if d['failure_class']=='approval_required':action='Inspect the saved Codex approval request; no approval was granted'
            elif d['failure_class']=='authentication':action='Restore Codex sign-in as Linux root on Legion, then reconcile this review'
            return school.save(c,s,phase='Blocked',blocker=reason,next_action=action,
                               review_recovery={'state':'authorization_required' if proposed else 'exhausted_or_external',
                                                'operation_id':op['id'],'failure_class':d['failure_class'],'plan_id':proposed['id'] if proposed else None})
        # Backoff only when an actual automatic retry is authorized. No speculative countdown.
        due=(d.get('finished') or {}).get('finished_at',0)+60
        if auto_allowed and not granted and time.time()<due:
            return school.save(c,s,phase='Review recovery',blocker=None,next_action='Retry the failed perspective after the recorded provider backoff',
                               review_recovery={'state':'backoff','operation_id':op['id'],'retry_at':due})
        if not school.reviewer_capacity(c,1):
            return school.save(c,s,phase='Review recovery',blocker=None,next_action='Wait for a reviewer slot, then retry only the failed perspective')
        payload={'role':op['payload']['role'],'input':proposed['input'],'retry_of':op['id'],
                 'retry_authority':proposed['id'] if granted else s['authorization']}
        oid=school.reserve(c,s,op['key']+'-retry','review',payload,{'reviews':1})
        ids=[oid if x==op['id'] else x for x in s['active']]
        reviews=[oid if x==op['id'] else x for x in s['review_ids']]
        return school.save(c,s,phase='Reviewing',active=ids,review_ids=reviews,blocker=None,
                           review_recovery={'state':'retrying','operation_id':oid,'retry_of':op['id']},
                           next_action='Accept the remaining perspective, then adjudicate all three findings')
    return None
