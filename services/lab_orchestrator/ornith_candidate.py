"""One same-checkpoint prompt A/B experiment over the original outbound contracts."""
import hashlib,json
from pathlib import Path
from private_workers.jupiter.candidate_v1.candidate_contract import build_spec,validate_shape
from private_workers.jupiter.trial_v1.common import digest,require
from . import ornith_comparison,ornith_trial
SOURCE=Path(__file__).resolve().parents[2]/'private_workers/jupiter/candidate_v1'
def package():
 files={n:(SOURCE/n).read_bytes() for n in ['comparison.py','comparison_supervisor.py','candidate_contract.py']}
 manifest=json.dumps({n:hashlib.sha256(v).hexdigest() for n,v in files.items()},sort_keys=True,separators=(',',':')).encode()
 return files,manifest,hashlib.sha256(manifest).hexdigest()
def prepare(c,task,op,s):
 candidate=s['candidate'];require(candidate['valid'] and candidate['comparison_kind']=='same_checkpoint_prompt_ab','VALIDATED_PROMPT_CANDIDATE_REQUIRED')
 prior=ornith_comparison.plan(c,candidate['source_comparison']);require(prior is not None,'SOURCE_COMPARISON_REQUIRED')
 cfg,w,_=ornith_trial.live(c,ornith_trial.plan(c,prior['trial_id']))
 spec=build_spec(task['run_id'],prior['config'],candidate['system_instruction'],s['id'],candidate['candidate_sha256'],package()[2]);validate_shape(spec,prior['config'],package()[2])
 p={'id':task['run_id'],'trial_id':prior['trial_id'],'config':spec,'configuration_sha256':digest(spec),'initial':{'run_id':task['run_id'],'state':'prepared','activity':'Same saved checkpoint; current versus candidate prompt','completed_answers':0}}
 c.ledger.put(ornith_comparison.KIND,p['id'],p)
 return ornith_comparison.send(c,task,'ornith_comparison_prepare',{'spec':spec,'configuration_sha256':p['configuration_sha256']},cfg)
