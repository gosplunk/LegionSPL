import copy
import pytest
from spl_qlora_model_lab.store import digest
from services.lab_orchestrator import school_amendments as am,school_preparation
from private_workers.school_v1.agent import validate

def test_only_enrolled_answer_format_variant_passes_native_guards():
 v=am.contract();cfg=school_preparation.worker_configuration('granite-amd',{})
 profiles={x['id']:x for x in v['token_evidence']['questions']}
 questions=[{'id':q['id'],'model':{k:w for k,w in q.items() if k!='target'},'profile':profiles[q['id']]} for q in v['questions']]
 cfg['assessment_variants']={q['id']:[digest(q)] for q in questions}
 spec={k:cfg[k] for k in ['worker','runs_root','allocation_lock','qualified_recipe','model_config','settings','runtime_identity','limits','checkpoint_bytes']}
 spec.update(id='lab_'+'1'*32,program_id='lab_'+'2'*32,kind='baseline',authorization_sha256='a'*64,lineage={'kind':'original'},questions=questions,wall_seconds=2400,response_seconds=180)
 assert validate(spec,cfg)==spec
 bad=copy.deepcopy(spec);bad['questions'][0]['model']['input']['request']='Changed question'
 with pytest.raises(ValueError,match='Pinned full question'):validate(bad,cfg)
 bad=copy.deepcopy(spec);bad['questions'][0]['model']['target']='leaked answer'
 with pytest.raises(ValueError,match='reference answers'):validate(bad,cfg)
 bad=copy.deepcopy(spec);bad['qualified_recipe']['steps_max']=20
 with pytest.raises(ValueError,match='Pinned native setting'):validate(bad,cfg)
