"""Read-only classification fixtures; never construct models or contact workers."""
import copy,time
import pytest
from private_workers.school_v1 import desktop_availability as a
from private_workers.jupiter.qualification_v1.availability_tests import samples
from services.lab_orchestrator import school,school_native
from test_school import system,start,cycle

def remote():
 r=samples()
 for s in r:
  s['compute_processes'].append(['13828','remoting_desktop.exe'])
  s['process_inventory'].append({'pid':13828,'name':'remoting_desktop','path':a.REMOTE_PATH,'created_at':r[0]['at']-3600,'created_after_at':r[0]['at']-3600,'identity_observed_at':s['at']-1,'identity_source':'NtQuerySystemInformation:ProcessIdInformation','signature_status':'Valid','publisher':'Google LLC','sha256':a.REMOTE_SHA256})
  s['engines'].append({'name':'pid_13828_luid_0x1_phys_0_eng_0_engtype_VideoEncode','utilization':12})
 return r

def test_verified_render_encode_with_headroom():
 v=a.evaluate(remote());assert v['status']=='pass' and v['remote_desktop_recognized'] and v['policy']=='WINDOWS_DESKTOP_V1_2_0'

@pytest.mark.parametrize('change',[{'path':r'E:\fake\remoting_desktop.exe'},{'signature_status':'NotSigned'},{'publisher':'Other'},{'sha256':'f'*64},{'created_at':None},{'created_after_at':1},{'identity_observed_at':1},{'identity_source':'basename'}, {'path':None}])
def test_identity_fail_closed(change):
 r=remote();r[2]['process_inventory'][-1].update(change);assert a.evaluate(r)['code']=='OTHER_COMPUTE_PROCESS_PRESENT'

def test_compute_not_excused_by_valid_identity():
 r=remote();r[2]['engines'][-1]['name']='pid_13828_luid_0x1_phys_0_eng_0_engtype_Compute';assert a.evaluate(r)['code']=='ACTIVE_COMPUTE_ENGINE'

def test_low_vram():
 r=remote();r[2]['free_bytes']=18*2**30;assert a.evaluate(r)['code']=='INSUFFICIENT_GPU_HEADROOM'

def test_stale_window():
 r=remote();assert a.evaluate(r,now=time.time()+90)['code']=='DESKTOP_OBSERVATION_STALE'

def test_missing_inventory():
 r=remote();r[2]['process_inventory']=[];assert a.evaluate(r)['status']=='blocked'

def test_controller_allocation_and_source(system):
 c,ss,e=system;g={'uuid':a.GPU_UUID,'vram_bytes':24*2**30,'used_bytes':2*2**30};v=a.evaluate(remote());w={'gpus':[g]}
 school_native.school_availability(c,w,v)
 c.ledger.put('lab_inference_allocation','fixture',{'worker':'jupiter','expires_at':time.time()+60})
 with pytest.raises(RuntimeError,match='CONFLICTING_INFERENCE_ALLOCATION'):school_native.school_availability(c,w,v)

def test_accepted_waiting_transitions_once(system):
 c,ss,e=system;s=ss[1];e.waiting.add('jupiter');r=start(c,s);grant=r['authorization'];assert not r['active_operations'] and grant
 e.waiting.clear()
 for _ in range(3):school.tick(c)
 r=school.get(c,s['id']);assert len(r['active'])==1 and r['authorization']==grant
 assert len(c.ledger.list('school_operation'))==1 and school.usage(c,s['id'])['loads']==1

@pytest.mark.parametrize('action',['pause','stop'])
def test_new_user_intent_blocks_dispatch(system,action):
 c,ss,e=system;s=ss[1];e.waiting.add('jupiter');start(c,s);school.control(c,{'program_id':s['id'],'action':action},'fixture-operator');e.waiting.clear()
 for _ in range(3):school.tick(c)
 assert not c.ledger.list('school_operation') and school.usage(c,s['id'])['loads']==0

def test_pid_reuse_in_window_is_not_a_permanent_exception():
 r=remote();r[3]['process_inventory'][-1].update(created_at=r[3]['at']-1,created_after_at=r[3]['at']-1)
 assert a.evaluate(r)['code']=='GPU_PROCESS_IDENTITY_CHANGED'

def test_policy_source_mismatch_rejected(system):
 c,ss,e=system;v=a.evaluate(remote());v['source_sha256']='0'*64
 with pytest.raises(RuntimeError,match='DESKTOP_OBSERVATION_REQUIRED'):
  school_native.school_availability(c,{'gpus':[{'uuid':a.GPU_UUID,'vram_bytes':24*2**30,'used_bytes':2*2**30}]},v)

def test_waiting_projection_has_readiness_event_not_training_progress(system):
 c,ss,e=system;s=ss[1];e.waiting.add('jupiter');r=start(c,s)
 assert 'Program accepted' in r['progress']['headline']
 assert any(x['kind']=='readiness' for x in r['progress']['timeline'])
 assert r['progress']['last_progress_at'] is None


def test_exact_logitech_rendering_context():
 r=remote()
 for row in r:
  p=copy.deepcopy(row['process_inventory'][-1]);path,sha,publisher=a.VERIFIED['lghub_agent'];p.update(pid=29708,name='lghub_agent',path=path,sha256=sha,publisher=publisher)
  row['process_inventory'].append(p);row['compute_processes'].append(['29708','lghub_agent.exe']);row['engines'].append({'name':'pid_29708_luid_0x1_phys_0_eng_0_engtype_3D','utilization':2})
 assert a.evaluate(r)['status']=='pass'
 r[2]['process_inventory'][-1]['path']=r'C:\Program Files\LGHUB\other.exe'
 assert a.evaluate(r)['status']=='blocked'


def kernel_window():
 r=remote()
 for row in r:
  p=copy.deepcopy(row['process_inventory'][-1]);path,sha,publisher=a.VERIFIED['system'];p.update(pid=4,name='System',path=path,sha256=sha,publisher=publisher,identity_source='NtQuerySystemInformation:SystemModuleInformation+Win32_Process:PID4')
  row['process_inventory'].append(p);row['compute_processes'].append(['4','System']);row['engines'].append({'name':'pid_4_luid_0x1_phys_0_eng_0_engtype_Copy','utilization':5})
 return r

def test_verified_kernel_copy_is_narrow():
 r=kernel_window();assert a.evaluate(r)['status']=='pass'
 r[2]['engines'][-1]['utilization']=11;assert a.evaluate(r)['code']=='SYSTEM_GPU_ACTIVITY_OUTSIDE_PROFILE'
 r=kernel_window();r[2]['engines'][-1]['name']='pid_4_luid_0x1_phys_0_eng_0_engtype_3D';assert a.evaluate(r)['code']=='SYSTEM_GPU_ACTIVITY_OUTSIDE_PROFILE'

@pytest.mark.parametrize('change',[{'pid':44},{'sha256':'0'*64},{'identity_source':'basename'},{'signature_status':'NotSigned'},{'publisher':'Other'},{'created_after_at':1}])
def test_kernel_identity_rejects_spoofs(change):
 r=kernel_window();r[2]['process_inventory'][-1].update(change);assert a.evaluate(r)['status']=='blocked'

def test_temperature_gate_before_new_load():
 r=remote();r[2]['temperature_c']=80;assert a.evaluate(r)['code']=='GPU_TEMPERATURE_MARGIN'
