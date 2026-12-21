"""Frozen diagnostic conditions, native admission and versioned student report cards."""
import hashlib
from spl_qlora_model_lab.store import digest
from . import school


def answer_id(program, operation, qid):
    return 'answer_' + digest({'program': program, 'operation': operation, 'question': qid})[:24]


def comparison_rows(c, s):
    plan = school.syllabus(c, s)
    original = school.operation(c, s['baseline_id'])
    candidate = school.operation(c, s['assessment_id'])
    pool = {q['id']: q for q in school.curriculum()['assessment_pool']}
    if plan.get('assessment_contract_sha256'):
        from .school_amendments import contract
        for q in contract()['questions']:pool[q['id']]={**pool[q['id']],'model':q}
    baseline = {x['question_id']: {**x, 'operation_id': original['id'], 'lineage': original['payload']['lineage']} for x in original['answers']}
    # Retention compares against the latest supported checkpoint answer when saved
    # under exactly these benchmark conditions; the original remains in the report.
    for decision in s['history']:
        if s.get('campaign_no_subagents') and not decision.get('candidate_accepted'):
            continue  # Rejected experiments never replace the supported-best comparison.
        if plan.get('assessment_contract_sha256') and decision.get('benchmark_version')!=plan['benchmark_version']:continue
        if decision.get('counts', {}).get('regressed') or decision.get('veto'):
            continue
        old = school.operation(c, decision['assessment_id'])
        baseline.update({x['question_id']: {**x, 'operation_id': old['id'], 'lineage': old['payload']['lineage']} for x in old.get('answers', []) if x['state'] == 'completed'})
    after = {x['question_id']: {**x, 'operation_id': candidate['id'], 'lineage': candidate['payload']['lineage']} for x in candidate['answers']}
    rows = []
    for qid in plan['modules'][s['module_index']]['assessment_ids']:
        q = pool[qid]; row = {'question_id': qid, 'subject': q['record']['pack'], 'model': q['model'],
                             'grading_contract': {k: q['key'].get(k) for k in ('expected', 'contract', 'ordered', 'criteria', 'intent_review')}}
        for side, answers in [('before', baseline), ('after', after)]:
            answer = answers.get(qid, {'question_id': qid, 'answer': '', 'state': 'not_attempted', 'operation_id': original['id'] if side == 'before' else candidate['id']})
            answer = {**answer, 'response_id': answer_id(s['id'], answer['operation_id'], qid)}
            key = native_identity(plan, qid, answer)
            try:
                answer['native'] = c.ledger.get('school_native_answer', key)
            except KeyError:
                try:answer['native']=c.ledger.get('school_native_execution_error',key)
                except KeyError:pass
            row[side] = answer
        rows.append(row)
    return rows


def native_identity(plan, qid, answer):
    return digest({'benchmark': plan['benchmark_version'], 'question': qid, 'answer': answer['answer'], 'state': answer['state']})


def native_plan(c, s):
    from .studio_native_answers import prepare
    plan = school.syllabus(c, s)
    rows = comparison_rows(c, s)
    pool = {q['id']: q for q in school.curriculum()['assessment_pool']}
    source = {'rows': [], 'questions': [pool[r['question_id']] for r in rows], 'comparison_id': s['assessment_id'],
              'configuration_sha256': s['syllabus_sha256'], 'worker': s['worker'], 'campaign_id': s['id']}
    for row in rows:
        r = {'id': row['question_id']}
        for side in ('before', 'after'):
            a = row[side]; r[side] = {**a, 'answer_sha256': hashlib.sha256(a['answer'].encode()).hexdigest()}
        source['rows'].append(r)
    bundle = prepare(source)
    bundle.update(questions=len(rows),response_slots=len(bundle['records']))
    for item in bundle['records']:
        answer = next(r for r in rows if r['question_id'] == item['question_id'])[item['side']]
        item['cache_id'] = native_identity(plan, item['question_id'], answer)
        if answer.get('native'):
            item.update(status='cached', reason='Exact saved answer and benchmark conditions already checked')
    bundle['searches_max'] = sum(r['status'] == 'ready' for r in bundle['records'])
    return bundle


def report_card(c, s):
    plan = school.syllabus(c, s)
    history = list(s['history'])
    if s.get('decision') and not any(x['id'] == s['decision']['id'] for x in history):
        history.append(s['decision'])
    other_conditions=[d for d in history if plan.get('assessment_contract_sha256') and d.get('benchmark_version')!=plan['benchmark_version']]
    history=[d for d in history if d not in other_conditions]
    subjects = {}
    for decision in history:
        for row in decision.get('questions', []):
            subjects.setdefault(row['subject'], {})[row['question_id']] = row
    scores = []
    for h in history:
        scores.append({k: h.get(k) for k in ('id', 'at', 'module_index', 'before_correct', 'after_correct', 'planned', 'comparable', 'counts', 'conclusion', 'assessment_id', 'training_id')})
    # Each boundary's four-question set is its own comparison series. Never join
    # differing module scores or call a tiny diagnostic score general SPL ability.
    original_grades = {}
    original = school.operation(c,s['baseline_id']) if s['baseline_id'] else None
    if original:
        original_ids = {answer_id(s['id'], original['id'], q):q for q in plan['baseline_question_ids']}
        for op in c.ledger.list('school_operation'):
            if op['program_id'] != s['id'] or op['kind'] != 'review' or op['payload']['role'] != 'A': continue
            for a in (school.operation(c,op['id']).get('result') or {}).get('assessments',[]):
                qid = original_ids.get(a['response_id'])
                if qid:
                    old = original_grades.get(qid)
                    original_grades[qid] = a['verdict'] if old in (None,a['verdict']) else 'needs_review'
        for a in original.get('answers',[]):
            if a['state'] != 'completed': original_grades[a['question_id']] = 'incomplete'
            try:
                native = c.ledger.get('school_native_answer', native_identity(plan,a['question_id'],a))
                if native['status'] in {'correct','incorrect'}: original_grades[a['question_id']] = native['status']
            except KeyError: pass
    series = []
    for module in plan['modules']:
        rows = [x for x in scores if x['module_index'] == module['index']]
        series.append({'module_id': module['id'], 'name': module['name'], 'question_ids': module['assessment_ids'],
                       'baseline': sum(original_grades.get(q)=='correct' for q in module['assessment_ids']) if any(original_grades.get(q) in {'correct','incorrect'} for q in module['assessment_ids']) else None,
                       'baseline_assessed': sum(q in original_grades for q in module['assessment_ids']), 'baseline_planned': len(module['assessment_ids']),
                       'baseline_graded':sum(original_grades.get(q) in {'correct','incorrect'} for q in module['assessment_ids']),
                       'baseline_incomplete':sum(original_grades.get(q)=='incomplete' for q in module['assessment_ids']),
                       'latest': rows[-1] if rows else None,
                       'best': max((x for x in rows if not x['counts']['regressed'] and x['comparable'] == x['planned']), key=lambda x: x['after_correct'], default=None),
                       'history': rows})
    pool={x['id']:x for x in school.curriculum()['assessment_pool']}
    answers=(original or {}).get('answers',[])
    completion={key:sum(a['state'] in states for a in answers) for key,states in [('complete',{'completed'}),('incomplete',{'output_limit','incomplete'}),('execution_failed',{'failed','execution_failed'}),('not_attempted',{'not_attempted'})]}
    completion.update(saved=len(answers),planned=len(plan['baseline_question_ids']),unclassified=sum(a['state'] not in {'completed','output_limit','incomplete','failed','execution_failed','not_attempted'} for a in answers))
    subjects_all=[]
    for subject in dict.fromkeys(pool[q]['record']['pack'] for q in plan['baseline_question_ids']):
        ids=[q for q in plan['baseline_question_ids'] if pool[q]['record']['pack']==subject]
        latest=subjects.get(subject,{})
        subjects_all.append({'subject':subject,'question_ids':ids,'planned':len(ids),
                             'baseline_correct':sum(original_grades.get(q)=='correct' for q in ids) if any(original_grades.get(q) in {'correct','incorrect'} for q in ids) else None,
                             'baseline_graded':sum(original_grades.get(q) in {'correct','incorrect'} for q in ids),
                             'baseline_incomplete':sum(original_grades.get(q)=='incomplete' for q in ids),
                             'latest_correct':sum(r['after']=='correct' for r in latest.values()) if latest and any(r['after'] in {'correct','incorrect'} for r in latest.values()) else None,
                             'latest_planned':len(latest),'latest_incomplete':sum(r['after']=='incomplete' for r in latest.values()),
                             'native_checked':sum(bool(r.get('native_after')) for r in latest.values())})
    return {'benchmark_version': plan['benchmark_version'], 'baseline_status': 'Saved' if s['baseline_id'] else 'Will be established after launch',
            'baseline_coverage':completion,'unique_baseline_questions':len(set(plan['baseline_question_ids'])),
            'module_question_assignments':sum(len(m['assessment_ids']) for m in plan['modules']),
            'coverage_explanation':'Each module checks two subject questions and two retained-skill/transfer questions. The same baseline answer can support several module comparisons; these are assignments, not additional unique questions.',
            'subject_baselines':subjects_all,
            'series': series, 'subjects': [{'subject': k, 'correct': sum(r['after'] == 'correct' for r in v.values()),
                                          'planned': len(v), 'incomplete': sum(r['after'] == 'incomplete' for r in v.values()),
                                          'regressed': sum(r['change'] == 'regressed' for r in v.values()),
                                          'native_checked': sum(bool(r.get('native_after')) for r in v.values())} for k, v in subjects.items()],
            'other_conditions_history':other_conditions,'history': scores, 'scope': 'Diagnostic module and retention checks. Unlike question sets stay separate; no admitted protected final exam or broad promotion claim.'}
