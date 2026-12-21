"""Plain-language read model over existing training and Model Lab evidence."""

def results(rows):
    """Paired answer outcomes. Missing/failed/ungraded answers never become incorrect grades."""
    counts={k:0 for k in ['improved','regressed','unchanged_correct','unchanged_incorrect','failed','ungraded']}
    for row in rows:
        left,right=row.get('before',{}),row.get('after',{})
        if any(x.get('state') in {'failed','execution_failed'} for x in [left,right]):counts['failed']+=1
        elif row.get('comparable') is False or any(x.get('state') in {'output_limit','not_attempted','pending','generating'} for x in [left,right]):counts['ungraded']+=1
        elif type(left.get('correct')) is not bool or type(right.get('correct')) is not bool:counts['ungraded']+=1
        elif left['correct'] and right['correct']:counts['unchanged_correct']+=1
        elif not left['correct'] and not right['correct']:counts['unchanged_incorrect']+=1
        elif right['correct']:counts['improved']+=1
        else:counts['regressed']+=1
    evaluated=sum(counts[k] for k in ['improved','regressed','unchanged_correct','unchanged_incorrect'])
    # This is a descriptive result on this question set, never a significance claim.
    verdict='Insufficient evidence' if not evaluated or counts['failed'] or counts['ungraded'] else 'Mixed' if counts['improved'] and counts['regressed'] else 'Improved' if counts['improved'] else 'No measured improvement'
    next_action=('Review the failed answers and recorded error before preparing another comparison.' if counts['failed'] else 'Finish grading the ungraded questions before deciding.' if counts['ungraded'] or not evaluated else 'Review the answers that got worse before considering another trial.' if counts['regressed'] else 'Review the remaining incorrect answers to choose the next lessons.' if counts['unchanged_incorrect'] else 'Review these answers before deciding whether to test a broader question set.')
    return {'verdict':verdict,'counts':counts,'evaluated':evaluated,'total':len(rows),'before_correct':counts['unchanged_correct']+counts['regressed'],'after_correct':counts['unchanged_correct']+counts['improved'],'next_action':next_action,'rows':rows}


def project(c,state):
    trials=[r for r in state['runs'] if not r.get('historical') and not r.get('recovery') and r.get('worker','granite-amd')=='granite-amd']
    trial=trials[-1] if trials else None
    completed=bool(trial and trial['state']=='completed')
    recovered=state.get('recovery_qualification',{}).get('verdict')=='PASS_SINGLE_BOUNDARY_GPU_RECOVERY'
    saved=bool(trial and trial.get('checkpoints') and all(x.get('nas') for x in trial['checkpoints']))
    # Existing Model Lab is the evaluation authority. No plan, admission, inference or
    # campaign is manufactured by this UI projection.
    campaigns=c.ledger.list('campaign');checkpoints=c.ledger.list('checkpoint')
    comparison={'state':'not_prepared','ready':False,'question_count':None,'rows':[],
      'requirement':'The reviewed answer-comparison job and its development-question selection still need to be connected to Studio.',
      'reason':'No reviewed Granite answer-comparison plan is registered in the existing evaluation controller.',
      'before':'Granite before this training trial',
      'after':'Granite after this training trial',
      'advanced':{'registered_campaigns':len(campaigns),'registered_checkpoints':len(checkpoints),'existing_evaluation_runs':state['evaluations'],'training_run':trial['run_id'] if trial else None,'before_parent':'original parent1121','after_checkpoint':'checkpoint-000004','evaluation_authority':'Existing Model Lab controller; no inference is authorized by opening Studio'}}
    from .ornith_comparison import resolve as current
    comparison=current(c,state.get('workers',[]),state.get('selected_comparison')) or comparison
    return {'trial_complete':completed,'training_run':trial['run_id'] if trial else None,'before_parent':'original parent1121','after_checkpoint':'checkpoint-000004','lessons':len(trial.get('selected_ids',[])) if trial else None,'results_saved':saved,'recovery_tested':recovered,'stage':'compare' if completed else 'train' if trial else 'lessons','comparison':comparison}


def start(c,body,actor="operator"):
    from . import ornith_comparison
    if ornith_comparison.plan(c,body.get('plan_id')):return ornith_comparison.start(c,body,actor)
    if not c.ledger.list("granite_comparison_plan"):raise ValueError("Comparison setup is incomplete: prepare the reviewed plan first.")
    from .granite_comparison import start as start_comparison
    return start_comparison(c,body,actor)
