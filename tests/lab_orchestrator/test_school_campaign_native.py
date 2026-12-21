"""Batching must preserve frozen queries/oracles and the qualified eight-response bound."""
import copy
import pytest
from services.lab_orchestrator.school_campaign_native import bundles

def payload():
 rows=[]
 for n in range(12):
  for side in ('before','after'):
   rows.append({'question_id':'ISOLATED_FIXTURE_'+str(n),'side':side,'answer_sha256':'ISOLATED_FIXTURE_SHA','completion':'completed','reason':'ISOLATED SOFTWARE TEST','raw_answer':'UNCHANGED_RAW_'+str(n),'expected':[{'fixture_oracle':n}],
                'status':'incomplete'if side=='before'else 'ready','query':'FIXTURE_ONLY_NOT_EXECUTED_'+str(n),'query_sha256':'fixture','cache_id':str(n)+side})
 return {'records':rows,'searches_max':12,'questions':12,'response_slots':24,'scope':'ISOLATED SOFTWARE TEST ONLY'}
def test_three_qualified_batches_do_not_change_query_or_oracle():
 original=payload();before=copy.deepcopy(original);parts=bundles(original)
 assert original==before and len(parts)==3
 assert all(len(b['records'])==8 and b['questions']==4 and b['response_slots']==8 and b['searches_max']==4 for b in parts)
 assert [r for b in parts for r in b['records']]==original['records']
 assert sum(b['searches_max']for b in parts)==original['searches_max']
@pytest.mark.parametrize('mutation',['missing_record','unpaired','wrong_reservation'])
def test_membership_and_existing_search_reservation_remain_fenced(mutation):
 p=payload()
 if mutation=='missing_record':p['records'].pop()
 elif mutation=='unpaired':p['records'][0]['side']='after'
 else:p['searches_max']=13
 with pytest.raises(Exception):bundles(p)

def error_row():
 import json
 text="Error in 'streamstats' command: The argument 'pct_change(count)' is invalid."
 return {'status':'execution_failed','reason':'Native job reported an execution error: '+json.dumps([{'type':'FATAL','text':text},{'type':'ERROR','text':text}])}
def test_only_independent_native_command_rejection_is_known_query_error():
 from services.lab_orchestrator.school_campaign_native import known_query_error
 assert known_query_error(error_row())
 assert not known_query_error({'status':'execution_failed','reason':'Native API timeout'})
 assert not known_query_error({'status':'execution_failed','reason':'Native job reported an execution error: [{"type":"FATAL","text":"Out of memory"}]'})
 assert not known_query_error({'status':'correct','reason':error_row()['reason']})
def test_query_rejection_remains_unknown_and_cannot_promote():
 from services.lab_orchestrator.school_campaign_policy import grade
 g=grade({'state':'completed','answer':'index=fixture | streamstats pct_change(count)','native':error_row()})
 assert g=={'overall':'needs_review','semantic':'UNKNOWN','contract':'UNKNOWN','basis':'Completed output has no supported native judgment; never infer PASS'}

def test_retained_evidence_means_only_five_unattempted_queries_execute():
 from unittest.mock import patch
 from services.lab_orchestrator import school_campaign_native as module
 from services.lab_orchestrator.school_campaign_policy import PROGRAM
 p=payload();p['comparison_id']='ISOLATED_FIXTURE_COMPARISON';p['searches_max']=5
 class Ledger:
  def __init__(self):self.rows={}
  def get(self,k,i):return self.rows[k,i]
  def put(self,k,i,v):
   if(k,i)in self.rows:assert self.rows[k,i]==v
   self.rows[k,i]=v
 class C:ledger=Ledger()
 c=C();queried=[]
 for n in range(7):
  item=p['records'][2*n+1];item['status']='cached'
  row={k:item.get(k)for k in ('question_id','side','answer_sha256','completion')}
  if n<6:row['status']='incorrect';c.ledger.put('school_native_answer',item['cache_id'],row)
  else:row.update(error_row());c.ledger.put('school_native_execution_error',item['cache_id'],row)
 def remote(target,code,*,payload,timeout):
  b=payload['bundle'];assert len(b['records'])==8 and b['searches_max']<=8 and timeout<=150
  records=[]
  for item in b['records']:
   r={k:item.get(k)for k in ('question_id','side','answer_sha256','completion','status','reason')}
   if item['status']=='ready':queried.append(item['question_id']);r['status']='incorrect'
   records.append(r)
  return {'state':'completed','records':records,'searches':b['searches_max']}
 op={'id':'ISOLATED_OPERATION','program_id':PROGRAM,'payload':p};task={'run_id':'ISOLATED_PARENT_JOB'}
 with patch('services.lab_orchestrator.school.get',return_value={'id':PROGRAM}),patch('services.lab_orchestrator.school.record'),patch('services.lab_orchestrator.school_campaign_course.authority',return_value={'fixture':True}),patch('services.lab_orchestrator.transport.python',side_effect=remote),patch('services.lab_orchestrator.studio_native_answers.publish'):
  result=module.execute(c,task,op)['native_result']
 assert result['state']=='completed'and result['searches']==5 and result['known_query_errors']==1
 assert queried==['ISOLATED_FIXTURE_'+str(n)for n in range(7,12)]and len(result['records'])==24
 assert result['records'][13]['status']=='execution_failed'

def test_http_400_command_rejection_is_unknown_without_masking_resource_errors():
 import json
 from services.lab_orchestrator.school_campaign_native import known_query_error
 from services.lab_orchestrator.school_campaign_policy import grade
 row={'status':'execution_failed','reason':'Native HTTP 400: '+json.dumps({'messages':[{'type':'FATAL','text':"Error in 'join' command: Invalid argument: 'index=fixture'"}]})}
 assert known_query_error(row)
 assert grade({'state':'completed','answer':'index=fixture | join index=fixture','native':row})['semantic']=='UNKNOWN'
 memory={'status':'execution_failed','reason':'Native HTTP 400: '+json.dumps({'messages':[{'type':'FATAL','text':"Error in 'streamstats' command: memory limit exceeded"}]})}
 assert not known_query_error(memory)
 assert not known_query_error({**row,'reason':row['reason'].replace('HTTP 400','HTTP 403')})
