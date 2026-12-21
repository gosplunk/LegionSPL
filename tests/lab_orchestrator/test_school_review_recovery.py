"""Retained incident replay plus isolated durable recovery. No provider calls."""
import copy
import json
import time
from pathlib import Path
from unittest.mock import patch
import pytest
from private_workers.school_v1 import review_outcome as outcome
from private_workers.school_v1.review_protocol import validate,sha
from private_workers.school_v1.review_evidence import manifest
from services.lab_orchestrator import school,school_policy,school_review_recovery as recovery
from services.lab_orchestrator.controller import Controller
from test_school import system,start,until,cycle
from spl_qlora_model_lab.store import digest

FIX=Path(__file__).resolve().parents[1]/'fixtures/school_review_recovery'
def retained(role):return json.loads((FIX/(role+'.json')).read_text())
def inspect(f,**override):
    v={**f,**override}
    return outcome.inspect(v['input'],v['result'],v['events'],v['finished'],input_sha256=sha(v['input']),raw_sha256=v.get('hashes',{}).get('raw-result.json'),provider_sha256=v.get('hashes',{}).get('provider-events.jsonl'))


def test_actual_capacity_failure_has_no_result_not_authentication():
    f=retained('A');v=inspect(f)
    assert f['finished']['exit_code']==1 and f['result'] is None
    assert v['failure_class']=='provider_capacity' and v['retryable'] and not v['accepted']

@pytest.mark.parametrize('role',['B','C'])
def test_exact_retained_prose_citations_locally_reconciled_without_rewrite(role):
    f=retained(role);original=copy.deepcopy(f)
    assert f['finished']['exit_code']==0
    with pytest.raises(ValueError,match='unavailable evidence'):validate(f['input'],f['result'])
    v=inspect(f)
    assert v['accepted'] and v['legacy_citation_audit'] and v['assessment']==original['result']
    assert v['assessment']['material_objection'] is True and f==original
    bad=copy.deepcopy(f);bad['result']['evidence'][0]+=' invented support'
    assert not inspect(bad)['accepted']
    bad=copy.deepcopy(f);bad['input']['items'][0]['response']='changed retained answer';bad['result']['input_sha256']=sha(bad['input'])
    assert not inspect(bad)['accepted']


def test_nonzero_exit_with_complete_usable_result_is_local_recovery():
    f=retained('B');v=inspect(f,finished={**f['finished'],'exit_code':1})
    assert v['accepted'] and v['nonzero_exit_retained']
    assert not inspect(f,events=[{'type':'turn.failed','error':{'message':'transport failed'}}])['accepted']
    assert not inspect(f,finished=None)['accepted']
    assert not inspect(f,events=[{'type':'item.completed','item':{'type':'command_execution'}},{'type':'turn.completed'}])['accepted']


@pytest.mark.parametrize('role',['A','B','C'])
def test_actual_utf8_review_hashes_cross_controller_boundary_unchanged(system,role):
    c,states,e=system;f=retained(role);diagnostic=inspect(f)
    # The ledger's escaped-ASCII object digest is deliberately not the provider
    # review protocol's UTF-8 hash. Real questions contain non-ASCII characters.
    assert digest(f['input']) != sha(f['input'])
    op={'id':'isolated-retained-'+role,'program_id':states[0]['id'],'kind':'review',
        'key':'boundary-0-review-'+role,'payload':{'role':role,'input':f['input']},'state':'failed'}
    c.ledger.put('school_operation',op['id'],op)
    observed={'retained_review':diagnostic}
    if diagnostic['accepted']:observed['reconciliation']={**diagnostic,'run_id':op['id'],'reconciled_at':time.time()}
    recovery.retain(c,op,observed)
    value=recovery.decorate(c,op)
    assert value['review_diagnostic']['input_sha256']==sha(f['input'])
    if role=='A':
        proposed=recovery.proposal(c,states[0],value)
        assert proposed['original_input_sha256']==sha(f['input'])
        assert proposed['input_sha256']==sha(proposed['input'])
    else:
        assert value['state']=='completed' and value['original_state']=='failed'
        assert value['result']==f['result'] and value['reconciliation']['assessment_sha256']==sha(f['result'])


def reviewing(system):
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing')
    school.tick(c)
    # Generate valid isolated outputs once; retain them to simulate a local validator failure.
    cycle(c,e)
    return c,school.get(c,s['id']),e


def fixture_result(payload,role):
    refs=payload['evidence_manifest'];scope=next(x for x in refs if x['scope']=={'field':'settings'})
    result={'role':role,'input_sha256':sha(payload),'validity':'valid_with_limits','material_objection':False,'confidence':'medium','uncertainty':'Isolated fixture only','finding':'Fixture saved responses assessed','recommendation':'Advance to the next module','next_action':'advance','limitations':['No live quality proof'],'evidence':[{'evidence_id':scope['id'],'quote':scope['content']}],'missing_evidence':[],'assessments':[]}
    if role=='A':
        for item in payload['items']:
            source=next(x for x in refs if x['scope'].get('response_id')==item['response_id'] and x['scope']['field']=='response')
            result['assessments'].append({'response_id':item['response_id'],'verdict':'correct' if 'FIXTURE correct' in item['response'] else 'incorrect','explanation':'Isolated test label','evidence':[{'evidence_id':source['id'],'quote':source['content']},next({'evidence_id':x['id'],'quote':x['content']} for x in refs if x['scope'].get('response_id')==item['response_id'] and x['scope']['field']=='question')],'uncertainty':'Fixture only','findings':{x:'Fixture only' for x in ['syntax','schema','filtering','aggregation','ordering','output_contract']}})
    return result


def faulted(system):
    c,states,e=system;s=states[0]
    from services.lab_orchestrator import school_amendments as am
    with patch.object(am,'RECOVERY_POLICY',{**am.RECOVERY_POLICY,'maximum_review_retries':0}):start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Reviewing');school.tick(c);s=school.get(c,s['id'])
    from services.lab_orchestrator import worker
    for _ in range(3):worker.run_once(c,execute=e.execute)
    for oid in s['active']:
        op=school.operation(c,oid);role=op['payload']['role'];raw=fixture_result(op['payload']['input'],role);at=time.time()-100
        school.record(c,oid,{'state':'failed','error':'Original isolated failure','finished_at':at,'started_at':at-10,'process_alive':False})
        diagnostic=outcome.inspect(op['payload']['input'],None if role=='A' else raw,[{'type':'turn.failed','error':{'message':'Selected model is at capacity'}}] if role=='A' else [{'type':'turn.completed'}],{'exit_code':1 if role=='A' else 0,'finished_at':at,'invocations':1},input_sha256=sha(op['payload']['input']))
        observed={'retained_review':diagnostic}
        if role!='A':observed['reconciliation']={**diagnostic,'run_id':oid,'reconciled_at':at+1}
        recovery.retain(c,op,observed)
    school.tick(c)
    return c,school.get(c,s['id']),e


def test_zero_retry_preserved_and_only_failed_role_browser_granted(system):
    c,s,e=faulted(system);p=school.project_one(c,s)
    assert s['phase']=='Blocked' and p['progress']['accepted_reviews']=='2/3 finished'
    assert p['progress']['updates_completed']==3 and p['progress']['updates_planned']==18
    assert school.usage(c,s['id'])['reviews']==3 and len(p['progress']['recovery_plans'])==1
    assert all(c.ledger.get('school_result',rid)['state']=='failed' for rid in s['review_ids'])
    for _ in range(3):school.tick(c)
    assert school.usage(c,s['id'])['reviews']==3
    plan=p['progress']['recovery_plans'][0];body={'program_id':s['id'],'action':'authorize-review-retry','recovery_plan_id':plan['id']}
    school.control(c,body,'fixture-operator');school.control(c,body,'fixture-operator')
    school.tick(c);s=school.get(c,s['id']);assert len(s['active'])==3 and school.usage(c,s['id'])['reviews']==4
    retry=next(school.operation(c,x) for x in s['active'] if school.operation(c,x)['payload'].get('retry_of'))
    assert retry['payload']['role']=='A' and retry['payload']['input']['items']==plan['input']['items']
    assert school.get(Controller(c.ledger.path,c.registry_path),s['id'])['active']==s['active']
    for _ in range(3):school.tick(c)
    assert school.usage(c,s['id'])['reviews']==4
    # Resolve using the isolated executor, never native/provider execution.
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Teaching')
    assert len(c.ledger.list('school_decision'))==1 and school.usage(c,s['id'])['reviews']==4


def test_pause_stop_prevent_recovery_dispatch_and_preserve_grant(system):
    c,s,e=faulted(system);p=school.project_one(c,s);body={'program_id':s['id'],'action':'authorize-review-retry','recovery_plan_id':p['progress']['recovery_plans'][0]['id']}
    school.control(c,body,'fixture-operator');school.control(c,{'program_id':s['id'],'action':'pause'},'fixture-operator');school.tick(c)
    assert school.get(c,s['id'])['phase']=='Paused' and school.usage(c,s['id'])['reviews']==3
    school.control(c,{'program_id':s['id'],'action':'resume'},'fixture-operator');school.tick(c)
    assert school.usage(c,s['id'])['reviews']==4
    school.control(c,{'program_id':s['id'],'action':'stop'},'fixture-operator');school.tick(c)
    assert school.get(c,s['id'])['phase']=='Stopped'
    for _ in range(3):school.tick(c)
    assert school.usage(c,s['id'])['reviews']==4


def test_v2_ids_quotes_support_scope_missing_evidence_and_serialization(system):
    c,s,e=faulted(system);payload=school.operation(c,s['active'][0])['payload']['input'];v=fixture_result(payload,payload['role'])
    assert manifest(json.loads(json.dumps(payload,sort_keys=True)))==payload['evidence_manifest']
    validate(payload,v)
    bad=copy.deepcopy(v);bad['evidence'][0]['evidence_id']='ev_invented'
    with pytest.raises(ValueError,match='Unavailable'):validate(payload,bad)
    bad=copy.deepcopy(v);bad['assessments'][0]['evidence']=bad['assessments'][1]['evidence']
    with pytest.raises(ValueError,match='different saved response'):validate(payload,bad)
    bad=copy.deepcopy(v);bad['evidence'][0]['quote']='invented content'
    with pytest.raises(ValueError,match='not present'):validate(payload,bad)
    bad=copy.deepcopy(v);bad['missing_evidence']=['Native execution results']
    with pytest.raises(ValueError,match='uncertainty'):validate(payload,bad)
    bad.update(validity='uncertain',material_objection=True,evidence=[]);validate(payload,bad)


def test_material_objections_never_greenlight_training(system):
    c,s,e=faulted(system)
    # All three perspective records here are isolated effective copies for policy input.
    records=[school.operation(c,x) for x in s['review_ids']]
    for r in records:r['result']=fixture_result(r['payload']['input'],r['payload']['role']);r.pop('reconciliation',None)
    records[1]['result']['material_objection']=True
    d=school_policy.adjudicate(c,s,records)
    assert d['veto'] and d['action']=='stop' and d['checkpoint_retained']==s['lineage']


def test_baseline_is_twelve_unique_answers_not_twentyfour_new_questions(system):
    c,s,e=faulted(system);r=school.project_one(c,s)['report']
    assert r['unique_baseline_questions']==12 and r['module_question_assignments']==24
    assert r['baseline_coverage']['saved']==12 and sum(x['planned'] for x in r['subject_baselines'])==12

@pytest.mark.parametrize('message,kind,retryable',[('401 token expired','authentication',False),('stream disconnected','transport',True),('usage limit exceeded','provider_limit',False),('Unexpected local launcher error','invocation_failed',False)])
def test_demonstrated_provider_failures_classified_without_guessing(message,kind,retryable):
    f=retained('A');v=inspect(f,events=[{'type':'turn.failed','error':{'message':message}}])
    assert v['failure_class']==kind and v['retryable']==retryable


def test_crash_after_retry_reservation_recovers_same_job(system):
    c,s,e=faulted(system);p=school.project_one(c,s)['progress']['recovery_plans'][0]
    school.control(c,{'program_id':s['id'],'action':'authorize-review-retry','recovery_plan_id':p['id']},'fixture-operator')
    save=school.save
    def crash(c,s,**changes):
        if changes.get('review_recovery',{}).get('state')=='retrying':raise OSError('Isolated crash after durable reservation')
        return save(c,s,**changes)
    with patch.object(school,'save',crash),pytest.raises(OSError):school.tick(c)
    assert school.usage(c,s['id'])['reviews']==4
    school.tick(c);school.tick(c)
    assert school.usage(c,s['id'])['reviews']==4 and len([x for x in c.ledger.list('school_operation') if x['payload'].get('retry_of')])==1


def test_retry_failure_does_not_reuse_consumed_single_grant(system):
    c,s,e=faulted(system);p=school.project_one(c,s)['progress']['recovery_plans'][0]
    body={'program_id':s['id'],'action':'authorize-review-retry','recovery_plan_id':p['id']}
    school.control(c,body,'fixture-operator');school.tick(c);s=school.get(c,s['id'])
    op=next(school.operation(c,x) for x in s['active'] if school.operation(c,x)['payload'].get('retry_of'))
    school.record(c,op['id'],{'state':'failed','error':'Second capacity failure','finished_at':time.time()})
    diag=outcome.inspect(op['payload']['input'],None,[{'type':'turn.failed','error':{'message':'Selected model is at capacity'}}],{'exit_code':1,'finished_at':time.time(),'invocations':1},input_sha256=sha(op['payload']['input']))
    recovery.retain(c,op,{'retained_review':diag});school.tick(c);school.control(c,body,'fixture-operator')
    for _ in range(3):school.tick(c)
    assert school.get(c,s['id'])['phase']=='Blocked' and school.usage(c,s['id'])['reviews']==4
    assert school.project_one(c,school.get(c,s['id']))['progress']['recovery_plans'][0]['id']!=p['id']


def test_automatic_retry_respects_finite_signed_policy_and_backoff(tmp_path):
    from services.lab_orchestrator import school_native
    from school_fixtures import prepare,Executors,ROOT
    original=school_policy.build_syllabus
    def policy(*a,**kw):
        p=original(*a,**kw);p['limits']['automatic_execution_retries']=1;return p
    c=Controller(tmp_path/'auto.db',ROOT/'config/lab-registry.v1.json')
    with patch.object(school_policy,'build_syllabus',policy):states=prepare(c)
    e=Executors(c)
    with patch.object(school_native,'readiness',e.ready):
        c,s,e=faulted((c,states,e))
        # The retained failure is over 60s old; exactly one policy-authorized retry is reserved.
        assert school.usage(c,s['id'])['reviews']==4 and s['phase']=='Reviewing'
        assert not c.ledger.list('school_review_retry_authorization')
        for _ in range(4):school.tick(c)
        assert school.usage(c,s['id'])['reviews']==4


def test_completed_training_waits_for_verified_publication(system):
    from services.lab_orchestrator import worker
    c,states,e=system;s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['phase']=='Training');school.tick(c);s=school.get(c,s['id']);oid=s['active'][0]
    worker.run_once(c,execute=e.execute)
    school.record(c,oid,{'state':'completed','updates':3,'total_updates':3,'examples':12,'checkpoint':{'kind':'adapter','id':'fixture'},'finished_at':time.time(),'publication':None})
    school.tick(c);s=school.get(c,s['id']);p=school.project_one(c,s)
    assert s['phase']=='Training' and p['progress']['headline']=='Verifying checkpoint'
    assert p['progress']['current_track'][1]['state']=='waiting' and not any(x['kind']=='assess' for x in c.ledger.list('school_operation'))
    school.record(c,oid,{'state':'completed','publication':{'verified':True,'verified_at':time.time()}});school.tick(c);school.tick(c)
    assert school.get(c,s['id'])['phase']=='Assessing'
    assert len([x for x in c.ledger.list('school_operation') if x['kind']=='assess'])==1


def test_prior_module_reviews_do_not_appear_as_current_team(system):
    c,states,e=system;e.scenario='advance';s=states[0];start(c,s)
    until(c,e,lambda:school.get(c,s['id'])['module_index']==1)
    p=school.project_one(c,school.get(c,s['id']))
    assert p['reviewers']==[] and p['current_decision'] is None
    assert p['progress']['modules'][0]['review']['count']=='3/3 finished'
    assert p['progress']['modules'][1]['review']['count']=='0/3 finished'


def test_reconciliation_archive_does_not_relabel_old_publication(system):
    c,s,e=faulted(system);oid=s['review_ids'][1]
    school.record(c,oid,{'state':'failed','publication':{'verified':True,'archives':[{'path':'fixture://original'}],'verified_at':123}})
    value=school.operation(c,oid)
    assert value['state']=='completed' and value['publication']['original_archive_verified']
    assert value['publication']['reconciliation_pending'] and not value['publication']['verified']
    c.ledger.put('school_review_publication',oid,{'path':'fixture://reconciliation','verified_at':456})
    value=school.operation(c,oid)
    assert value['publication']['verified'] and len(value['publication']['archives'])==2
    assert c.ledger.get('school_publication',oid+':1')['verified_at']==123


def test_required_approval_is_a_precise_blocker_not_a_retry_grant(system):
    c,s,e=faulted(system)
    op=next(school.operation(c,x) for x in s['active'] if school.operation(c,x)['payload']['role']=='A')
    diagnostic=outcome.inspect(op['payload']['input'],None,[{'type':'error','failure_class':'approval_required','message':'Approval required. No request was granted.'}],{'exit_code':4,'finished_at':time.time(),'invocations':1},input_sha256=sha(op['payload']['input']))
    recovery.retain(c,op,{'retained_review':diagnostic})
    school.tick(c);s=school.get(c,s['id']);v=school.project_one(c,s)
    assert s['phase']=='Blocked' and s['review_recovery']['failure_class']=='approval_required'
    assert s['next_action'].startswith('Inspect the saved Codex approval request')
    assert v['progress']['headline']=='Codex approval required'
    assert v['progress']['your_action']=='Inspect the saved approval request'
    assert not v['progress']['recovery_plans']
    for _ in range(3):school.tick(c)
    assert school.usage(c,s['id'])['reviews']==3
