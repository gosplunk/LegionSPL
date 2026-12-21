"""Non-executing course/source preparation. No provider or native model calls."""
import copy
import json
from pathlib import Path
from spl_qlora_model_lab.store import digest
from . import school, school_policy

SOURCE = Path(__file__).resolve().parents[2] / 'private_workers/school_v1'


def token_evidence(worker):
    name = 'granite' if worker == 'granite-amd' else 'jupiter'
    return json.loads((SOURCE / ('token-' + name + '.json')).read_text())


def worker_configuration(worker, settings):
    authority=school.curriculum();plan=school_policy.build_syllabus(worker,authority,token_evidence(worker));g=worker=='granite-amd'
    if g:
        recipe=json.loads((SOURCE.parent/'granite/recipe.json').read_text());root='/home/operator/legionspl-amd-worker/managed-training/school-runs';allocation='/home/operator/legionspl-amd-worker/smoke/worker.lock';python='/home/operator/legionspl-amd-worker/venv/bin/python'
    else:
        from private_workers.jupiter.trial_v1.contract import build_spec
        recipe=build_spec('lab_'+'0'*32,'ornith_nf4',settings)['recipe'];root=str(__import__('pathlib').PureWindowsPath(settings['workspace'])/'school-runs');allocation=str(__import__('pathlib').PureWindowsPath(settings['workspace'])/'allocations/jupiter-gpu-0.lock');python=settings['python']
    pool={q['id']:q for q in authority['assessment_pool']}
    questions={qid:{'id':qid,'model':{k:v for k,v in pool[qid]['model'].items() if k!='target'},'profile':plan['assessment_profile'][qid]} for qid in plan['baseline_question_ids']}
    return {'worker':worker,'runs_root':root,'allocation_lock':allocation,'python':python,'settings':settings,
            'qualified_recipe':recipe,'model_config':authority['exports'][worker]['model_config'],
            'admitted_ids':sorted(authority['training_metadata']), 'assessment_ids':sorted(questions),
            'assessment_hashes':{qid:digest(q) for qid,q in questions.items()},
            'runtime_identity':{'adapter_source':digest({p.name:__import__('hashlib').sha256(p.read_bytes()).hexdigest() for p in SOURCE.glob('*.py')}), 'qualified_recipe':digest(recipe), 'model_config':digest(authority['exports'][worker]['model_config'])},
            'checkpoint_bytes':64*1024**2 if g else 1024**3,
            'limits':{**plan['limits'],'minimum_free_disk_bytes':plan['limits']['minimum_free_disk_gib']*1024**3}}


def prepare_programs(c,actor):
    # Saving these entities is not a grant and never queues an execution job.
    return [school.prepare(c,w,token_evidence(w),actor) for w in ('granite-amd','jupiter')]
