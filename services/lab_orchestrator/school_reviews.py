"""Scoped review inputs and existing authenticated Codex executor integration."""
import copy
from spl_qlora_model_lab.store import digest
from private_workers.school_v1.review_protocol import VERSION, MODEL, validate
from private_workers.school_v1.review_evidence import manifest
from . import school


def panel(c, s):
    from .school_assessment import comparison_rows
    rows = comparison_rows(c, s)
    items = []
    bindings = {}
    for row in rows:
        for side in ('before', 'after'):
            answer = row[side]
            items.append({'response_id': answer['response_id'], 'question_id': row['question_id'],
                          'question': row['model']['input'], 'expected_answer': row['model']['target'],
                          'grading_contract': row['grading_contract'], 'response': answer['answer'],
                          'raw_output': answer.get('raw_output', answer['answer']),
                          'generation_status': answer['state'], 'native': answer.get('native')})
            bindings[answer['response_id']] = {'side': side, 'lineage': answer.get('lineage')}
    # Stable blind order is independent of the side/chronology. No sibling verdicts.
    items.sort(key=lambda x: digest({'program': s['id'], 'response': x['response_id']}))
    plan = school.syllabus(c, s)
    result = {}
    for role in school.ROLES:
        payload = {'version': VERSION, 'role': role, 'items': copy.deepcopy(items),
                   'settings': plan['assessment_settings'], 'benchmark_version': plan['benchmark_version'],
                   'scope': 'Four diagnostic questions, not protected evaluation or broad capability',
                   'training_boundary': {'split': 'train only', 'release': plan['release'],
                                         'development_excluded': True, 'protected_excluded': True}}
        if role == 'B':
            payload['provenance'] = bindings
            payload['generation_profiles'] = {qid: plan['assessment_profile'][qid] for qid in plan['modules'][s['module_index']]['assessment_ids']}
        if role == 'C':
            payload['module'] = plan['modules'][s['module_index']]
            payload['prior_decisions'] = [{k: h[k] for k in ('module_index', 'conclusion', 'counts', 'action') if k in h} for h in s['history']]
            payload['remaining'] = {k: v - school.usage(c, s['id'])[k] for k, v in plan['envelope'].items()}
        payload['evidence_manifest']=manifest(payload)
        result[role] = payload
    return result


def teaching_input(c, s):
    plan = school.syllabus(c, s); module = plan['modules'][s['module_index']]
    records = [r for r in school.curriculum()['training_metadata'].values() if r['pack'] in module['subjects']]
    return {'version': VERSION, 'role': 'teacher', 'module': module,
            'allowed_training_records': records, 'decision': s['decision'],
            'review_findings': [school.operation(c, rid)['result'] for rid in s['review_ids']],
            'scope': 'Select already admitted training records. No protected data, new records, prompt changes or additional authority.',
            'remaining_remediations': plan['envelope']['remediations'] - school.usage(c, s['id'])['remediations']}
