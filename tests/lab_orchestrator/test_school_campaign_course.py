"""No model/provider/GPU: admitted schedules and changed-hypothesis boundaries."""
import copy
from unittest.mock import patch
import pytest
from services.lab_orchestrator import school_campaign_course as course
from services.lab_orchestrator.school_campaign_policy import PROGRAM
class Ledger:
 def __init__(self):self.rows={}
 def get(self,k,i):return self.rows[k,i]
 def put(self,k,i,v):assert(k,i)not in self.rows;self.rows[k,i]=v
 def list(self,k):return []
class C:
 def __init__(self):self.ledger=Ledger()
def state(c):
 s={'id':PROGRAM,'authorization':'fixture-authority','syllabus_sha256':'fixture-syllabus','campaign_course_sha256':course.COURSE_SHA,'history':[],'decision':{'questions':[{'subject':'fields','after':'incorrect'},{'subject':'extraction','after':'correct'}]}}
 c.ledger.put('training_program_campaign_course',PROGRAM,{'protocol_sha256':course.COURSE_SHA,'original_authorization':s['authorization'],'original_syllabus_sha256':s['syllabus_sha256'],'delta':course.DELTA})
 return s
@pytest.mark.parametrize('index',range(6))
def test_every_schedule_is_training_only_bounded_and_exposure_accounted(index):
 c=C();s=state(c);v=course.selection(c,s,index);m=course.asset()['training_metadata']
 assert len(v['record_ids'])==course.STAGES[index]['examples']
 assert sum(v['exposure_in_segment'].values())==len(v['record_ids'])
 assert set(v['record_ids'])<=set(m)and all(m[i]['split']=='train'for i in v['record_ids'])
 assert v['objective']=='fields'
 if index in (0,1,2):assert len(set(v['record_ids']))==126
def test_no_course_without_same_program_authority():
 c=C();s=state(c);s['authorization']='changed'
 with pytest.raises(Exception,match='authority differs'):course.authority(c,s)
def test_profile_and_lower_rate_pause_before_long_remainder():
 c=C();s=state(c);recipe={'learning_rate':.0001,'sequence_length':768}
 with patch('services.lab_orchestrator.school_native.worker_config',return_value={'qualified_recipe':recipe}):
  for index in (0,2):
   params=course.native_parameters(c,s,{'payload':{'module':{'course':{'index':index,'protocol_sha256':course.COURSE_SHA,**course.STAGES[index]}}}})
   assert params['qualification_pause_after_update']==1
   assert params['effective_recipe']['learning_rate']==course.STAGES[index]['rate']
def test_two_failed_exposure_hypotheses_change_learning_rate_then_data():
 assert course.STAGES[0]['rate']==course.STAGES[1]['rate']and course.STAGES[0]['examples']!=course.STAGES[1]['examples']
 assert course.STAGES[2]['rate']!=course.STAGES[1]['rate']and course.STAGES[2]['examples']==course.STAGES[1]['examples']
 assert course.STAGES[3]['mode']!=course.STAGES[2]['mode']
