"""Read-only admission projection from the existing frozen curriculum authority.

Executed as trusted controller code over strict SSH on piai1. The projection
contains only selected training metadata/hashes, never development answers.
It is a reproducible receipt of existing decisions, not a second READY ledger.
"""
import hashlib
import json
from pathlib import Path

RELEASE = 'curriculum-0.3.2-20261026'
EXPORT = 'granite42-3b-mixed-skills-short512'
RELEASE_SHA = '60c64edb215ab8f1de5db5b011656800dc2a3826f6557ed6d210c119e8b6d47c'
EXPORT_SHA = 'ecd0b83a95d9532a9b8078fb04b822dc0e70a47020403b2730619ca803c9e812'
DATA_SHA = 'ada0407dfa815249867483cb409a5d135fac1a4fdb0c608270463adc280f1a57'
BASE = Path('/srv/ai-storage/data/legionspl/curriculum')


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def project(release_root=None, export_root=None):
    root = Path(release_root or BASE / 'releases' / RELEASE)
    out = Path(export_root or BASE / 'exports' / RELEASE / EXPORT)

    def read_bytes(path):
        require(not path.is_symlink() and path.is_file(), 'Authority member missing or symlinked')
        return path.read_bytes()

    def sha(path):
        return hashlib.sha256(read_bytes(path)).hexdigest()

    def member(name, expected):
        path = root / name
        require(path.resolve().is_relative_to(root.resolve()), 'Authority path escapes release')
        require(sha(path) == expected, 'Frozen authority member changed')

    require(sha(root / 'release.json') == RELEASE_SHA, 'Release identity differs')
    release = json.loads(read_bytes(root / 'release.json'))
    require(release['id'] == RELEASE and release['validation_status'] == 'DECLARED_SCOPE_PASS', 'Release is unverified')
    for name in ('records/catalog.jsonl', 'records/model.jsonl', 'evidence/validation.json',
                 'tooling/curriculum/cli.py', 'tooling/curriculum/configs/granite42-3b.json'):
        member(name, release['files'][name])
    validation = json.loads(read_bytes(root / 'evidence/validation.json'))
    require(not validation['leakage']['errors'], 'Curriculum leakage gate failed')
    # Reuse the existing evidence; verify its bound inputs/policy without any
    # native execution, requalification or promotion.
    for name, pin in validation['input_hashes'].items():
        member(name, pin)
    for name, pin in validation['policy_hashes'].items():
        member('tooling/curriculum/' + name, pin)
    require(validation['catalog_sha256'] == sha(root / 'records/catalog.jsonl') and
            validation['models_sha256'] == sha(root / 'records/model.jsonl'), 'Validation population differs')
    require(sha(out / 'export.json') == EXPORT_SHA and sha(out / 'train.jsonl') == DATA_SHA, 'Selected export changed')
    manifest = json.loads(read_bytes(out / 'export.json'))
    require(manifest['release_manifest_sha256'] == RELEASE_SHA and manifest['release_id'] == RELEASE and
            manifest['source_commit'] == release['source_commit'], 'Export origin differs')
    require(manifest['selection']['validation_sha256'] == sha(root / 'evidence/validation.json'), 'Admission report differs')
    require(manifest['protected_answers_in_training'] is False, 'Protected-answer boundary differs')
    require(manifest['files']['train.jsonl'] == DATA_SHA, 'Export data pin differs')
    require(manifest['sequence_profile']['id'] == 'short512' and
            manifest['sequence_profile']['max_complete_tokens'] == 512, 'Sequence profile differs')

    def indexed(items):
        require(len(items) == len({x['id'] for x in items}), 'Duplicate authority ID')
        return {x['id']: x for x in items}

    catalog = indexed([json.loads(x) for x in read_bytes(root / 'records/catalog.jsonl').splitlines()])
    models = indexed([json.loads(x) for x in read_bytes(root / 'records/model.jsonl').splitlines()])
    states = indexed(validation['records'])
    exported = indexed(manifest['records'])
    rows = [json.loads(x) for x in read_bytes(out / 'train.jsonl').splitlines()]
    ids = [x['id'] for x in rows]
    require(len(ids) == len(set(ids)) == 118 and ids == manifest['selection']['selected_ids'] and
            ids == [x['id'] for x in manifest['records']], 'Exact 118-record selection required')
    require(set(manifest['selection']['splits']) == set(ids), 'Split membership differs')
    evidence = []
    for row in rows:
        rid = row['id']; cat = catalog[rid]; state = states[rid]; model = models[rid]
        require(cat['split'] == manifest['selection']['splits'][rid] == exported[rid]['split'] == 'train', 'Nontraining or conflicting split')
        require(cat['source_use_class'] == 'TRAINING_GENERATION' and
                cat['provenance']['eligibility'] == 'INTERNAL_AUTHORIZED', 'Unverified training provenance')
        require(state['status'] == 'READY' and state['failures'] == [], 'Record is not admitted by existing validation')
        require(digest(model) == cat['model_sha256'] == state['model_sha256'] == exported[rid]['model_sha256'], 'Validated content changed')
        expected = [{'role': 'system', 'content': manifest['model_config']['system_prompt']},
                    {'role': 'user', 'content': canonical(model['input'])},
                    {'role': 'assistant', 'content': model['target']}]
        require(row['messages'] == expected, 'Model-visible answer or messages changed')
        evidence.append({'id': rid, 'split': cat['split'], 'source_use_class': cat['source_use_class'],
                         'eligibility': cat['provenance']['eligibility'], 'validation_status': state['status'],
                         'validation_failures': state['failures'], 'model_sha256': cat['model_sha256'],
                         'catalog_record_sha256': digest(cat), 'validation_record_sha256': digest(state),
                         'task_type': cat['task_type'],
                         'evidence_scope': state['checks'].get('evidence_class', state['checks'].get('execution', 'UNKNOWN'))})
    return {'schema_version': 'LEGION_CURRICULUM_ADMISSION_PROJECTION_V1',
            'authority': '192.0.2.49:' + str(BASE / 'releases' / RELEASE),
            'release_id': RELEASE, 'release_manifest_sha256': RELEASE_SHA,
            'export_id': EXPORT, 'export_manifest_sha256': EXPORT_SHA, 'train_sha256': DATA_SHA,
            'source_commit': release['source_commit'],
            'authority_files': {name: sha(root / name) for name in
                                ('records/catalog.jsonl', 'records/model.jsonl', 'evidence/validation.json')},
            'selected_ids': ids, 'records': evidence,
            'scope': 'Existing READY training-data admission only; not worker/GPU qualification or permission to train'}


if __name__ == '__main__':
    print(canonical(project()))
