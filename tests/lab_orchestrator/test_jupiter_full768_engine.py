"""CPU-only optimizer/cursor tests of the added bounded-dose profiles."""
import json
from pathlib import Path
import pytest
from private_workers.jupiter_school_1_3 import engine
from private_workers.jupiter_school_1_3.common import atomic,read
from private_workers.jupiter.managed_v1.backends import ReferenceFixture
RECIPE={'seed':61,'clip_grad_norm':1.,'learning_rate':.00002}
def spec(n):return {'worker':'ISOLATED_CPU_TEST','record_ids':['fixture-'+str(i%12)for i in range(n)],'checkpoint_bytes':1048576,'limits':{'minimum_free_disk_bytes':0},'lineage':{'kind':'original'},'runtime_identity':'CPU_REFERENCE_ONLY'}
def factory(s,root):
 rows=[{'id':i,'input_ids':[1,2,3,5+int(i.split('-')[1])],'completion_start':2}for i in s['record_ids']]
 class B(ReferenceFixture):
  def update(self):
   super().update()
   if s.get('pause_after')==self.step:atomic(root/'control.json',{'action':'pause'})
 return rows,B({'recipe':RECIPE},rows)
@pytest.mark.parametrize('n',[12,128,256])
def test_bounded_schedule_keeps_every_complete_exposure(tmp_path,n):
 s=spec(n);r=engine.training(tmp_path,s,factory)
 assert r['updates']==n//4 and r['examples']==n
 assert read(tmp_path/('checkpoint-%06d'%(n//4))/'progress.json')['record_trace']==s['record_ids']
 assert len(list(tmp_path.glob('checkpoint-*')))==(3 if n==12 else n//16)
def test_pause_between_periodic_checkpoints_restores_full_same_run(tmp_path):
 a=tmp_path/'whole';a.mkdir();s=spec(128);engine.training(a,s,factory)
 b=tmp_path/'paused';b.mkdir();s['pause_after']=5
 result=engine.training(b,s,factory);assert result['state']=='paused'and result['checkpoint']=='checkpoint-000005'and result['examples']==20
 (b/'control.json').unlink();atomic(b/'current-attempt.json',{'number':2})
 def resumed_factory(spec,root):
  clean=dict(spec);clean.pop('pause_after');return factory(clean,root)
 result=engine.training(b,s,resumed_factory,'checkpoint-000005')
 assert result['updates']==32 and result['examples']==128
 assert read(a/'checkpoint-000032/state.json')==read(b/'checkpoint-000032/state.json')
 events=[json.loads(x)for x in (b/'events.jsonl').read_text().splitlines()]
 assert any(e['event']=='checkpoint_restored'and e['cursor']==20 and e['updates']==5 for e in events)
def test_unbounded_schedule_is_rejected(tmp_path):
 with pytest.raises(ValueError):engine.training(tmp_path,spec(132),factory)

def test_profile_qualification_pauses_once_then_resumes_same_schedule(tmp_path):
 s={**spec(128),'qualification_pause_after_update':1,'qualification_reason':'ISOLATED_CPU_PROFILE_CHECK'}
 r=engine.training(tmp_path,s,factory);assert r['state']=='paused'and r['updates']==1 and r['checkpoint']=='checkpoint-000001'
 (tmp_path/'control.json').unlink();atomic(tmp_path/'current-attempt.json',{'number':2})
 r=engine.training(tmp_path,s,factory,'checkpoint-000001');assert r['state']=='completed'and r['updates']==32
