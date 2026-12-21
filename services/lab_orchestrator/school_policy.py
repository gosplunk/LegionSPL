"""Deterministic syllabus admission and teaching decisions; no model can expand authority."""
import copy
import time
from spl_qlora_model_lab.store import digest
from . import school


def build_syllabus(worker, authority, token_evidence):
    if token_evidence.get('worker') != worker or token_evidence.get('curriculum_sha256') != school.ASSET_SHA or token_evidence.get('model_loaded') is not False:
        raise ValueError('Matching CPU-only tokenizer preparation is required')
    admitted = authority['training_metadata']
    modules = copy.deepcopy(authority['modules'])
    tokens = {x['id']: x for x in token_evidence['questions']}
    pool = {x['id']: x for x in authority['assessment_pool']}
    selected = []
    for module in modules:
        candidates = [q for q in pool.values() if q['record']['pack'] in module['subjects'] and q['id'] not in selected]
        # Prefer actual executable tasks; ties are stable. No rewriting or truncation.
        candidates.sort(key=lambda q: (tokens.get(q['id'], {}).get('prompt_tokens', 9999), q['id']))
        eligible = [q for q in candidates if tokens.get(q['id'], {}).get('valid') is True]
        if len(eligible) < 2:
            raise ValueError('Two complete, context-compatible assessment questions are required for ' + module['name'])
        module['new_assessment_ids'] = [q['id'] for q in eligible[:2]]
        selected += module['new_assessment_ids']
        if len(module['record_ids']) != 12 or len(set(module['record_ids'])) != 12:
            raise ValueError('A module must have twelve unique admitted records')
        for rid in module['record_ids']:
            if rid not in admitted or admitted[rid]['split'] != 'train':
                raise ValueError('Development or unadmitted record in teaching material')
    for i, module in enumerate(modules):
        retention = modules[i - 1]['new_assessment_ids'] if i else modules[1]['new_assessment_ids']
        module['assessment_ids'] = module['new_assessment_ids'] + retention
        module['assessment_purpose'] = 'Two module questions and two retained-skill questions' if i else 'Two foundation questions and two diagnostic transfer questions'
    if set(selected) & {r for m in modules for r in m['record_ids']}:
        raise ValueError('Training/evaluation boundary crossed')
    g = worker == 'granite-amd'
    return {'version': 'spl-school-foundations-1.0.0', 'name': 'SPL foundations · six-module diagnostic course',
            'worker': worker, 'release': authority['release'], 'release_sha256': authority['release_sha256'],
            'curriculum_sha256': school.ASSET_SHA, 'modules': modules,
            'planned': {'modules': 6, 'unique_training_records': 72, 'exposures': 72, 'updates': 18,
                        'baseline_responses': 12, 'module_responses': 24, 'reviewer_jobs': 18},
            'envelope': {'loads': 19, 'updates': 24, 'exposures': 96, 'responses': 44,
                         'reviews': 24, 'planners': 2, 'native_searches': 44, 'remediations': 2, 'recoveries': 2},
            'baseline_question_ids': selected, 'assessment_profile': {qid: tokens[qid] for qid in selected},
            'benchmark_version': 'spl-school-diagnostic-v1-' + digest({'worker': worker, 'questions': selected, 'profiles': {qid: tokens[qid] for qid in selected}})[:16],
            'assessment_settings': {'do_sample': False, 'num_beams': 1, 'maximum_context_tokens': 512,
                                    'generation_rule': 'Per-question maximum: min(256, 512 minus full prompt tokens), at least 192 and at least target tokens plus 32. No truncation. Same conditions at every checkpoint.',
                                    'response_seconds': 180, 'baseline_operation_seconds': 2400 if g else 3000,
                                    'module_assessment_seconds': 900 if g else 1500},
            'initial_model': {'model': 'Granite 4.2 3B' if g else 'Ornith 1.5 9B',
                              'revision': authority['exports'][worker]['model_config']['revision'],
                              'parent': 'original parent1121' if g else 'original pinned Ornith weights',
                              'scope': 'Historical adapter trials did not demonstrate improvement; no automatic promotion'},
            'continuation': {'between_modules': 'Carry the selected saved adapter into the next stage. Reset optimizer, scheduler and RNG explicitly at each module boundary; module data cursor starts at zero.',
                             'within_module': 'Restore the complete checkpoint state at a confirmed optimizer boundary, within the two additional-load recovery allowance. No automatic replay after failure or timeout.',
                             'rollback': 'Reject a regressing candidate and retain the prior supported adapter; immutable artifacts are never overwritten.'},
            'recipe': {'sequence_length': 512, 'microbatch': 1, 'gradient_accumulation': 4,
                       'updates_per_module': 3, 'records_per_module': 12, 'epochs_over_selected': 1,
                       'numerical_recipe': 'Existing qualified pinned-v2 NF4 parent1121' if g else 'Existing qualified native Windows Ornith NF4 recipe'},
            'limits': {'training_operation_seconds': 180 if g else 1800,
                       'load_seconds': 180 if g else 600, 'update_seconds': 180,
                       'checkpoint_seconds': 120, 'review_seconds': 480,
                       'maximum_parallel_reviewers': 3, 'minimum_free_disk_gib': 4 if g else 8,
                       'minimum_free_vram_gib': None if g else 19,
                       'rss_bytes': 12 * 1024**3 if g else 32 * 1024**3,
                       'pending_nas_bytes': 512 * 1024**2 if g else 8 * 1024**3,
                       'maximum_course_archive_gib': 2 if g else 12,
                       'logs_bytes_per_operation': 4 * 1024**2, 'automatic_execution_retries': 0},
            'resource_basis': 'Three-update modules stay below the accepted four-update/16-record per-run bound. Granite retained four updates in 70.670s; Ornith retained load 149.891s, update 14.125s and checkpoint 38.718s in qualification. These are planning evidence, not a new longer-course qualification.',
            'stop_conditions': ['All scheduled modules assessed', 'Two successive assessed stages without measured improvement: plateau',
                                'Invalid assessment, material unresolved objection, operational failure or uncertain execution',
                                'Material regression without an admitted remedial plan', 'Any program resource/attempt allowance exhausted', 'User Stop'],
            'remediation': {'maximum_batches': 2, 'records_per_batch': 12, 'updates_per_batch': 3,
                            'allowed': 'Select only existing admitted training IDs for the current weak subject; no evaluation content, prompt edits, recipe changes or new records',
                            'planner_calls_max': 2, 'return_point': 'Reassess the same module and retention questions, then resume the syllabus or stop'},
            'protected_exam': authority['protected_exam'], 'token_evidence_sha256': digest(token_evidence),
            'coverage_gaps': authority['exports'][worker]['excluded'],
            'baseline_reuse': 'Earlier saved responses use different question/generation identities; they remain historical and are not reused as this baseline.',
            'native_scope': 'Admitted read-only operator checks on pinned synthetic lab fixtures, when the unchanged saved answer can be safely executed. Otherwise explicitly unmeasured.',
            'authorization': 'Prepared only. Start training program authorizes this exact complete envelope. Historical experiment allowances remain separate.'}


def validate_selection(syllabus, module, proposal):
    allowed = school.curriculum()['training_metadata']
    if not isinstance(proposal, dict) or set(proposal) != {'record_ids', 'reason', 'hypothesis'}:
        raise ValueError('A teaching proposal must select admitted records and explain its hypothesis')
    ids = proposal['record_ids']
    if not isinstance(ids, list) or len(ids) != 12 or len(set(ids)) != 12:
        raise ValueError('Remediation requires twelve distinct admitted records')
    for rid in ids:
        if rid not in allowed or allowed[rid]['split'] != 'train' or allowed[rid]['pack'] not in module['subjects']:
            raise ValueError('Remediation includes an unadmitted, unrelated or evaluation record')
    if not all(isinstance(proposal[k], str) and 10 <= len(proposal[k]) <= 1000 for k in ('reason', 'hypothesis')):
        raise ValueError('A bounded evidence-based teaching rationale is required')
    return {**proposal, 'parent_syllabus': syllabus['id'], 'module_id': module['id'],
            'validation': 'Existing READY admission, train split, short512 compatibility, subject and unique-ID checks passed',
            'version': 'overlay_' + digest({'proposal':proposal,'syllabus':syllabus['id'],'module':module['id']})[:24], 'quality_improvement': 'Not measured; validation is not a learning result'}


def adjudicate(c, s, records):
    from .school_reviews import validate
    from .school_assessment import comparison_rows
    by_role = {r['payload']['role']: r for r in records}
    if set(by_role) != set(school.ROLES):
        raise ValueError('Three separate reviewer results are required')
    for r in records:
        validate(r['payload']['input'], r['result'], reconcile_legacy=bool((r.get('reconciliation') or {}).get('legacy_citation_audit')))
    a = by_role['A']['result']; rows = comparison_rows(c, s)
    mapped = {x['response_id']: x for x in a['assessments']}
    counts = dict.fromkeys(('improved', 'regressed', 'stayed_correct', 'stayed_incorrect', 'incomplete', 'uncertain'), 0)
    scored = []
    for row in rows:
        verdicts = []
        for side in ('before', 'after'):
            answer = row[side]; v = mapped[answer['response_id']]['verdict']
            if answer['state'] != 'completed':
                v = 'incomplete'
            native = answer.get('native')
            if native and native['status'] in {'correct', 'incorrect'}:
                v = native['status']  # Native failure cannot be outvoted.
            verdicts.append(v)
        x, y = verdicts
        kind = 'incomplete' if 'incomplete' in verdicts else 'uncertain' if 'needs_review' in verdicts else 'improved' if x == 'incorrect' and y == 'correct' else 'regressed' if x == 'correct' and y == 'incorrect' else 'stayed_correct' if x == y == 'correct' else 'stayed_incorrect'
        counts[kind] += 1
        scored.append({'question_id': row['question_id'], 'subject': row['subject'], 'before': x, 'after': y, 'change': kind,
                       'native_before': row['before'].get('native'), 'native_after': row['after'].get('native')})
    findings = [x['result'] for x in records]
    veto = any(x['validity'] in {'invalid', 'uncertain'} or x['material_objection'] for x in findings)
    comparable = sum(counts[k] for k in ('improved', 'regressed', 'stayed_correct', 'stayed_incorrect'))
    conclusion = 'Insufficient evidence' if veto or not comparable else 'Mixed results' if counts['improved'] and counts['regressed'] else 'Improvement demonstrated on these questions' if counts['improved'] else 'No improvement demonstrated'
    recommendation = by_role['C']['result']['next_action']
    action = 'stop' if veto or recommendation == 'stop' else 'remediate' if counts['regressed'] or recommendation == 'remediate' else 'advance'
    recoverable_skill_gap=all(x['validity'] in {'valid','valid_with_limits'} for x in findings) and not counts['incomplete'] and not counts['uncertain'] and recommendation=='remediate'
    decision = {'classification':'skill_gap' if recoverable_skill_gap else 'assessment_defect' if counts['incomplete'] else 'uncertainty' if veto else 'uncertainty' if counts['improved'] else 'skill_gap', 'recovery_action':'remediate' if recoverable_skill_gap else None, 'id': s['id'] + ':' + str(s['boundary']), 'at': time.time(), 'module_index': s['module_index'],
            'benchmark_version':school.syllabus(c,s)['benchmark_version'],'training_id': s['training_id'], 'assessment_id': s['assessment_id'], 'review_ids': s['review_ids'],
            'conclusion': conclusion, 'counts': counts, 'comparable': comparable, 'planned': len(rows), 'questions': scored,
            'before_correct': sum(x['before'] == 'correct' for x in scored), 'after_correct': sum(x['after'] == 'correct' for x in scored),
            'action': action, 'veto': veto, 'recommendation': by_role['C']['result']['recommendation'],
            'headline': 'Assessment needs attention; preserve the prior checkpoint' if veto else 'Choose admitted remedial lessons' if action == 'remediate' else 'Advance to the next scheduled module',
            'checkpoint_retained': s['lineage'] if veto or counts['regressed'] else s['candidate_lineage'],
            'scope': 'Diagnostic questions only. Codex perspectives are advisory; native correctness is reported separately. No live promotion.'}

    from .school_campaign_policy import apply
    return apply(s, decision, rows)


def teaching(c, s, active):
    if s.get('campaign_no_subagents'):
        from .school_campaign_policy import teaching as native_teaching
        return native_teaching(c,s,active)
    plan = school.syllabus(c, s); d = s['decision']; module = plan['modules'][s['module_index']]
    if d['veto'] and d.get('recovery_action')!='remediate':
        return school.save(c, s, phase='Blocked', blocker='The reviewers found invalid or materially uncertain assessment evidence. The prior adapter is retained.', next_action='Review the specific objection and bounded diagnostic requirement', active=[])
    if d.get('recovery_action')=='remediate':d={**d,'action':'remediate'}
    if d['action'] == 'stop':
        return school.save(c,s,phase='Completed',active=[],history=s['history']+[d],lineage=d['checkpoint_retained'],next_action=d['recommendation'],blocker=None)
    if not d['counts']['improved'] and s['plateau'] >= 1:
        return school.save(c,s,phase='Completed',active=[],history=s['history']+[d],lineage=d['checkpoint_retained'],next_action='Progress plateau: two successive assessments showed no measured improvement. Review the report before any extension.',blocker=None)
    if d['action'] == 'remediate':
        if not active:
            used = school.usage(c, s['id'])
            if used['remediations'] >= plan['envelope']['remediations'] or used['planners'] >= plan['envelope']['planners']:
                return school.save(c, s, phase='Completed', blocker=None, next_action='Remediation allowance reached. Review the report before authorizing an extension.')
            from .school_reviews import teaching_input
            if not school.reviewer_capacity(c,1,s['id'],'boundary-'+str(s['boundary'])+'-teacher'):
                return school.save(c,s,next_action='Waiting for the teaching planner capacity')
            oid = school.reserve(c, s, 'boundary-' + str(s['boundary']) + '-teacher', 'plan', {'input': teaching_input(c, s)}, {'planners': 1})
            return school.save(c, s, active=[oid], next_action='Codex selects admitted lessons; deterministic admission runs before training')
        try:
            overlay = validate_selection(plan, module, active[0]['result'])
        except ValueError as exc:
            return school.save(c, s, phase='Blocked', blocker=str(exc), next_action='Rejected teaching proposal preserved; no training dispatched')
        c.ledger.put('school_teaching_overlay', overlay['version'], overlay)
        history = s['history'] + [{**d, 'overlay': overlay, 'executed': False}]
        return school.save(c, s, phase='Training', active=[], boundary=s['boundary'] + 1,
                          plateau=0 if d['counts']['improved'] else s['plateau']+1, remediation=overlay, history=history, lineage=d['checkpoint_retained'],
                          next_action='Train the admitted remedial batch automatically, then reassess this module')
    plateau = 0 if d['counts']['improved'] else s['plateau'] + 1
    history = s['history'] + [d]
    next_index = s['module_index'] + 1
    complete = next_index >= len(plan['modules']) or plateau >= 2
    reason = 'Program finished. Review the student report.' if next_index >= len(plan['modules']) else 'Progress plateau: two assessed stages showed no measured improvement. No further model work will run.' if plateau >= 2 else 'Train the next syllabus module automatically'
    return school.save(c, s, phase='Completed' if complete else 'Training', active=[], history=history,
                      module_index=min(next_index, len(plan['modules']) - 1), boundary=s['boundary'] + 1,
                      plateau=plateau, remediation=None, lineage=d['checkpoint_retained'],
                      best_lineage=d['checkpoint_retained'] if d['counts']['improved'] else s['best_lineage'],
                      next_action=reason, blocker=None)
