"""CPU-only module engine tests. No Torch, model, GPU, provider or remote execution."""
import copy,json
from pathlib import Path
import pytest
from private_workers.school_v1 import engine
from private_workers.school_v1.common import atomic,read,checkpoint,digest
from private_workers.jupiter.managed_v1.backends import ReferenceFixture

ROWS=[{'id':'fixture-lesson-'+str(i),'input_ids':[1,2,3,i+5],'completion_start':2} for i in range(12)]
RECIPE={'seed':61,'clip_grad_norm':1.0,'learning_rate':.00002}
def spec():return {'worker':'ISOLATED_CPU_TEST','record_ids':[r['id'] for r in ROWS],'checkpoint_bytes':1024*1024,'lineage':{'kind':'original'},'runtime_identity':'CPU_REFERENCE_ONLY'}
def factory(s,root):
 class Backend(ReferenceFixture):
  def restore_parent(self,lineage):
   prior=read(Path(lineage['path'])/'state.json');self.adapter=prior['adapter'][:]
  def update(self):
   super().update()
   if s.get('pause_after')==self.step:atomic(root/'control.json',{'action':'pause'})
 b=Backend({'recipe':RECIPE},ROWS)
 return ROWS,b

def test_complete_checkpoint_cursor_and_exact_cpu_recovery(tmp_path):
 a=tmp_path/'whole';a.mkdir();s=spec();full=engine.training(a,s,factory)
 assert full['updates']==3 and full['examples']==12
 folder,m=checkpoint(a,'checkpoint-000002');assert m['cursor']==8 and m['runtime_identity']=='CPU_REFERENCE_ONLY'
 # Copy only an immutable boundary into a fresh isolated process-equivalent backend.
 b=tmp_path/'recover';b.mkdir();__import__('shutil').copytree(folder,b/folder.name)
 atomic(b/'current-attempt.json',{'number':2})
 recovered=engine.training(b,s,factory,'checkpoint-000002')
 assert recovered['updates']==3 and recovered['examples']==12
 assert read(a/'checkpoint-000003/state.json')==read(b/'checkpoint-000003/state.json')
 assert read(b/'checkpoint-000003/progress.json')['record_trace']==s['record_ids']
 fullsamples=[json.loads(x) for x in (a/'metrics.jsonl').read_text().splitlines()];new=[json.loads(x) for x in (b/'metrics.jsonl').read_text().splitlines()]
 assert len(new)==1 and new[0]['training_loss']==fullsamples[-1]['training_loss'] and new[0]['attempt']==2

def test_next_module_carries_adapter_with_explicit_optimizer_reset(tmp_path):
 a=tmp_path/'first';a.mkdir();engine.training(a,spec(),factory)
 s=spec();s['lineage']={'kind':'adapter','path':str(a/'checkpoint-000003')}
 b=tmp_path/'next';b.mkdir();engine.training(b,s,factory)
 old=read(a/'checkpoint-000003/state.json');new=read(b/'checkpoint-000003/state.json')
 assert old['adapter']!=new['adapter'] and new['optimizer']['step']==3
 events=[json.loads(x) for x in (b/'events.jsonl').read_text().splitlines()]
 assert any(x['event']=='parent_adapter_restored' and x['optimizer_reset'] and x['cursor']==0 for x in events)

def test_pause_boundary_and_stop_before_update(tmp_path):
 a=tmp_path/'pause';a.mkdir();s=spec();s['pause_after']=1
 r=engine.training(a,s,factory);assert r['state']=='paused' and r['updates']==1 and r['checkpoint']=='checkpoint-000001'
 b=tmp_path/'stop';b.mkdir();atomic(b/'control.json',{'action':'stop'})
 r=engine.training(b,spec(),factory);assert r['state']=='stopped' and r['updates']==0 and not list(b.glob('checkpoint-*'))

def test_checkpoint_mutation_and_changed_configuration_rejected(tmp_path):
 s=spec();engine.training(tmp_path,s,factory)
 with pytest.raises(ValueError):engine.training(tmp_path,{**s,'runtime_identity':'different'},factory,'checkpoint-000001')
 (tmp_path/'checkpoint-000001/state.json').write_text('modified')
 with pytest.raises(ValueError):checkpoint(tmp_path,'checkpoint-000001')

def test_generation_saves_partial_and_does_not_attempt_after_failure(tmp_path):
 class Fake:
  def __init__(self):self.calls=[]
  def generate(self,q,root):
   self.calls.append(q['id']);return {'answer':'retained raw text','state':'output_limit' if len(self.calls)==1 else 'execution_failed'}
 b=Fake();s={'kind':'assess','questions':[{'id':str(i)} for i in range(4)]}
 r=engine.assessment(tmp_path,s,lambda *_:b)
 assert r['state']=='failed' and b.calls==['0','1']
 answers=[json.loads(x) for x in (tmp_path/'answers.jsonl').read_text().splitlines()]
 assert [x['state'] for x in answers]==['output_limit','execution_failed'] and all(x['answer']=='retained raw text' for x in answers)
