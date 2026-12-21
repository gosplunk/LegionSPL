import base64
import copy
import json
import multiprocessing
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
import pytest
from conftest import ALICE,BOB,ADMIN,ALL,publication,configuration,base
from legion_companion import contracts as c
from legion_companion.api import route
from legion_companion.service import Companion,Principal
from legion_companion.storage import SQLiteObjects,ProtectedFiles


def test_roundtrip_preserves_originals_and_duplicate_rows(saved,tmp_path):
 from integrations.legion_companion.exchange import Exchange
 service,bundle,key=saved
 note=base(service,key,text='  original analyst note\n\tline two  ')
 service.note(ALICE,key,note);snap=service.detail(ALICE,key)
 def verify(principal,key,execute,snapshot):
  assert principal=='legion-alice'
  assert snapshot['evidence']==bundle['evidence']
  return dict(allowed=True,manifest_sha256=snapshot['manifest_sha256'],published_at=service.detail(ALICE,key).get('published_at'))
 exchange=Exchange(tmp_path/'exchange.db',dict(workspace_id='isolated-lab',origin_instance_id=bundle['manifest']['origin_instance_id'],principal_mappings={'alice':'legion-alice'}),verify)
 op=str(uuid.uuid4());result=exchange.import_snapshot('alice',snap,op)
 reopened=exchange.open('legion-alice',result['locator'])
 assert reopened['manifest']==bundle['manifest']
 assert reopened['evidence']==bundle['evidence']
 assert reopened['history']==bundle['history']
 assert reopened['activities'][0]['content']['text']==note['text']
 assert reopened['activities'][0]['actor']['subject']=='alice'
 assert reopened['activities'][0]['origin']=='splunk:isolated-lab'
 assert len({r['record_id'] for r in reopened['evidence'][0]['records']})==6
 assert exchange.import_snapshot('alice',snap,op)==result
 assert exchange.import_snapshot('alice',snap,str(uuid.uuid4()))['locator']==result['locator']
 with exchange.db() as db:assert db.execute('SELECT count(*) FROM activities').fetchone()[0]==1
 assert reopened['execution']=='not_dispatched'


def test_two_principals_and_every_resource(saved):
 service,bundle,key=saved
 note=base(service,key,text='private')
 service.note(ALICE,key,note)
 opkey=service._opkey(ALICE,'analyst_note',note['operation_id'])
 assert service.list_cases(BOB)['total']==0
 assert service.recent_activity(BOB)['activities']==[]
 attempts=[lambda:service.detail(BOB,key),lambda:service.note(BOB,key,note),lambda:service.attachment(BOB,key,'missing'),
  lambda:service.operation(BOB,opkey),lambda:route(service,BOB,'GET','/cases/'+key+'/export',{},{}),
  lambda:service.preview_job(BOB,key,'unknown'),lambda:service.continue_case(BOB,key,base(service,key)),
  lambda:service.execute(BOB,key,base(service,key,kind='review_case',selected_evidence_refs=['record:original-0'],limits=dict(max_records=1,max_context_tokens=100,max_output_tokens=100)))]
 for call in attempts:
  with pytest.raises(c.Error) as exc:call()
  assert exc.value.status==404
 with pytest.raises(c.Error) as exc:service.list_cases(Principal('no-capability'))
 assert exc.value.status==403


def test_revision_conflicts_and_semantic_idempotency(saved):
 service,bundle,key=saved
 assert service.publish(ALICE,copy.deepcopy(bundle))['revision']==1
 changed=copy.deepcopy(bundle);changed['manifest']['title']='Changed'
 with pytest.raises(c.Error) as exc:service.publish(ALICE,changed)
 assert exc.value.code=='idempotency_conflict'
 next_bundle=publication(revision=2);next_bundle['policy']=bundle['policy'];next_bundle['evidence']=bundle['evidence']
 results=[]
 def publish(item):
  try:return service.publish(ALICE,item)
  except c.Error as exc:return exc.code
 competing=copy.deepcopy(next_bundle);competing['operation_id']=str(uuid.uuid4());competing['manifest']['title']='Competing title'
 with ThreadPoolExecutor(2) as pool:results=list(pool.map(publish,[next_bundle,competing]))
 assert sum(isinstance(r,dict) for r in results)==1
 assert 'revision_conflict' in results
 assert service.detail(ALICE,key)['manifest']['revision']==2


def test_note_lost_ack_duplicate_and_old_revision_retry(saved):
 service,bundle,key=saved;payload=base(service,key,text='one note')
 service.fault=lambda k: (_ for _ in ()).throw(c.Error('crash','simulated lost acknowledgment',503)) if k.startswith('activity-') else None
 with pytest.raises(c.Error):service.note(ALICE,key,payload)
 service.fault=lambda _:None
 first=service.note(ALICE,key,payload)
 assert service.note(ALICE,key,payload)==first
 newer=publication(revision=2);newer['evidence']=bundle['evidence'];service.publish(ALICE,newer)
 assert service.note(ALICE,key,payload)==first
 assert len(service.detail(ALICE,key)['activities'])==1
 changed=dict(payload,text='new meaning')
 with pytest.raises(c.Error) as exc:service.note(ALICE,key,changed)
 assert exc.value.code=='idempotency_conflict'


def _crash_publish(db,root,payload,after):
 s=Companion(SQLiteObjects(db),ProtectedFiles(root),configuration(),fault=lambda key:os._exit(77) if key.startswith(after) else None)
 s.publish(ALICE,payload)


@pytest.mark.parametrize('stage',['request-','policy-','evidence-','history-','manifest-','receipt-'])
def test_process_death_publication_visibility_and_recovery(tmp_path,stage):
 db=tmp_path/'store.db';root=tmp_path/'protected';SQLiteObjects(db);ProtectedFiles(root)
 payload=publication();key=c.case_key(payload['manifest'])
 proc=multiprocessing.get_context('fork').Process(target=_crash_publish,args=(db,root,payload,stage));proc.start();proc.join(10)
 assert proc.exitcode==77
 service=Companion(SQLiteObjects(db),ProtectedFiles(root),configuration())
 if stage in ['manifest-','receipt-']:assert service.detail(ALICE,key)['evidence']==payload['evidence']
 else:assert service.list_cases(ALICE)['total']==0
 assert service.publish(ALICE,payload)['state']=='committed'
 assert service.list_cases(ALICE)['total']==1
 assert len(service._scan('cases',key,'manifest'))==1


def test_missing_or_tampered_dependency_never_partial(saved):
 service,bundle,key=saved
 entry=service._head(key);service.store.delete('evidence',entry['dependencies'][0]['key'])
 with pytest.raises(c.Error) as exc:service.detail(ALICE,key)
 assert exc.value.code=='integrity_unavailable'


def test_policy_revocation_archive_and_purge(env):
 s,store,files=env;bundle=publication(shared=True);key=s.publish(ALICE,bundle)['case_key']
 note=base(s,key,text='bob note');s.note(BOB,key,note)
 opkey=s._opkey(BOB,'analyst_note',note['operation_id'])
 assert s.detail(BOB,key)
 policy=copy.deepcopy(bundle['policy']);policy.update(readers=[],annotators=[],executors=[])
 s.set_policy(ADMIN,key,dict(operation_id=str(uuid.uuid4()),expected_policy_version=1,policy=policy,archived=False))
 for call in [lambda:s.detail(BOB,key),lambda:s.operation(BOB,opkey)]:
  with pytest.raises(c.Error) as exc:call()
  assert exc.value.status==404
 s.set_policy(ADMIN,key,dict(operation_id=str(uuid.uuid4()),expected_policy_version=2,policy=policy,archived=True))
 with pytest.raises(c.Error) as exc:s.note(ALICE,key,base(s,key,text='blocked'))
 assert exc.value.code=='case_archived'
 assert s.detail(ALICE,key)
 assert s.purge(ADMIN,key)['state']=='purged'
 assert not list(store.scan('activity',{'case_key':key}))
 assert not list(store.scan('evidence',{'case_key':key}))
 with pytest.raises(c.Error) as exc:s.publish(ALICE,bundle)
 assert exc.value.code=='case_purged'


def test_expiry_hides_case_activity_operation_and_attachment(saved):
 s,bundle,key=saved;note=base(s,key,text='expires');s.note(ALICE,key,note)
 s.clock=lambda:'2099-01-01T00:00:00Z'
 assert s.list_cases(ALICE)['total']==0
 assert s.recent_activity(ALICE)['activities']==[]
 for call in [lambda:s.detail(ALICE,key),lambda:s.operation(ALICE,s._opkey(ALICE,'analyst_note',note['operation_id'])),lambda:s.attachment(ALICE,key,'missing')]:
  with pytest.raises(c.Error) as exc:call()
  assert exc.value.status==404


def test_offline_note_durable_after_restart(saved):
 s,bundle,key=saved;s.note(ALICE,key,base(s,key,text='Offline durable'))
 fresh=Companion(SQLiteObjects(s.store.path),ProtectedFiles(s.files.root),configuration())
 assert fresh.detail(ALICE,key)['activities'][0]['content']['text']=='Offline durable'
 payload=base(fresh,key,kind='review_case',selected_evidence_refs=['record:original-0'],limits=dict(max_records=1,max_context_tokens=100,max_output_tokens=100))
 result=fresh.execute(ALICE,key,payload)
 assert result['state']=='unavailable' and result['executed'] is False
 assert fresh.execute(ALICE,key,payload)==result
 assert not fresh._scan('activity',key,'dispatch')


def test_forged_actor_unknown_fields_limits_and_absolute_search_link(saved):
 s,bundle,key=saved
 with pytest.raises(c.Error):s.note(ALICE,key,dict(base(s,key,text='x'),actor='bob'))
 with pytest.raises(c.Error):c.parse(b'{"x":1,"x":2}')
 with pytest.raises(c.Error):c.parse(b'{"x":NaN}')
 with pytest.raises(c.Error):c.parse(json.dumps({'x':[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]}))
 with pytest.raises(c.Error) as exc:s.note(ALICE,key,dict(operation_id=str(uuid.uuid4()),text='x'))
 assert exc.value.status==428
 search=bundle['evidence'][0]['executed_search'];url=c.search_url(search)
 from urllib.parse import parse_qs,urlsplit
 query=parse_qs(urlsplit(url).query)
 assert query['q']==[search['spl']] and query['earliest']==[str(search['earliest'])] and query['latest']==[str(search['latest'])] and 'auto_run' not in query
 with pytest.raises(c.Error):c.search_url(dict(search,earliest=None))


def test_configured_sharing_policy_is_required(env):
 s,_,_=env;payload=publication();payload['policy']['readers']=['mallory']
 with pytest.raises(c.Error) as exc:s.publish(ALICE,payload)
 assert exc.value.status==403
 assert s.list_cases(ALICE)['total']==0


def test_original_evidence_expiry_cannot_be_extended(env):
 s,_,_=env;payload=publication();payload['evidence'][0]['expires_at']='2026-10-26T00:00:00Z'
 with pytest.raises(c.Error):s.publish(ALICE,payload)
 assert s.list_cases(ALICE)['total']==0


def test_live_capability_revocation_before_manifest_hides_staged_publication(env):
 service,store,files=env
 bundle=publication('revoked-before-commit')
 permitted=[True]
 service.principal_resolver=lambda subject:Principal(subject,ALL if permitted[0] else set())
 def revoke(key):
  if key.startswith('evidence-'):permitted[0]=False
 service.fault=revoke
 with pytest.raises(c.Error) as error:service.publish(ALICE,bundle)
 assert error.value.status==403
 assert service.list_cases(ALICE)['total']==0
 permitted[0]=True;service.fault=lambda key:None
 assert service.publish(ALICE,bundle)['state']=='committed'
 assert service.list_cases(ALICE)['total']==1
