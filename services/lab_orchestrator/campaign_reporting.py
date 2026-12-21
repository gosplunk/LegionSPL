"""Versioned report cards in the existing ledger. No execution or mutable grades."""
import time
from collections import defaultdict
from spl_qlora_model_lab.store import digest
from . import campaign_review, codex_review
VERSION='legion-student-report-v1'


def panel_entry(c, campaign, item, comparison):
    panel=c.ledger.get('campaign_panel',item['panel_id'])
    result=campaign_review.effective_result(c,'lab_'+digest({'panel':panel['id'],'role':'A'})[:32])['result']
    assessed={x['response_id']:x for x in result['assessment']['assessments']}
    rows=defaultdict(dict)
    for alias,binding in panel['mapping'].items():
        rows[binding['question_id']][binding['side']]=assessed[alias]['verdict']
    cfg=comparison['advanced']['config']; subjects={q['id']:q.get('subject','Unclassified') for q in cfg['questions']}
    comparable=sorted(qid for qid,sides in rows.items() if set(sides)=={'before','after'} and all(v in {'correct','incorrect'} for v in sides.values()))
    counts=defaultdict(int); by_subject=defaultdict(lambda:dict(questions=0,comparable=0,before_correct=0,after_correct=0,regressed=0,incomplete=0,uncertain=0))
    for qid,sides in rows.items():
        v=by_subject[subjects[qid]];v['questions']+=1
        if qid in comparable:
            v['comparable']+=1;v['before_correct']+=sides['before']=='correct';v['after_correct']+=sides['after']=='correct'
            k=('stayed_correct' if sides['before']=='correct' else 'stayed_incorrect') if sides['before']==sides['after'] else 'improved' if sides['after']=='correct' else 'regressed'
            v['regressed']+=k=='regressed'
        else:
            k='incomplete' if 'incomplete' in sides.values() else 'uncertain';v[k]+=1
        counts[k]+=1
    conditions={'questions':[{k:q[k] for k in ('id','model_sha256','split')} for q in cfg['questions']],
                'generation':codex_review.build_bundle(comparison)['generation_settings'],
                'parent':cfg['parent_sha256'],'review_rubric':panel['rubric_version'],
                'reviewer_model':result.get('reviewer_model'),'comparable_question_ids':comparable}
    effect='prompt' if cfg.get('comparison_kind')=='same_checkpoint_prompt_ab' or cfg.get('candidate_sha256') else 'training'
    return {'comparison_id':comparison['plan_id'],'panel_id':panel['id'],'cycle':item['cycle'],
            'effect':effect,'label':'Prompt experiment' if effect=='prompt' else 'Training trial',
            'at':result['finished_at'],'conditions_sha256':digest(conditions),'conditions':conditions,
            'input_sha256':panel['bundle_sha256'],'questions':len(rows),'comparable':len(comparable),
            'before_correct_planned':sum(x.get('before')=='correct' for x in rows.values()),'after_correct_planned':sum(x.get('after')=='correct' for x in rows.values()),
            'before_correct':sum(rows[q]['before']=='correct' for q in comparable),
            'after_correct':sum(rows[q]['after']=='correct' for q in comparable),
            'counts':{k:counts[k] for k in ['improved','regressed','stayed_correct','stayed_incorrect','incomplete','uncertain']},
            'subjects':[{'subject':k,**v} for k,v in sorted(by_subject.items())],
            'coverage':comparison['coverage'],'quality':item['decision']['quality'],
            'valid_for_ranking':not item['decision'].get('invalid_comparison') and not item['decision'].get('unresolved_validity'),
            'native_results':[x for x in c.ledger.list('studio_native_answer_result') if x['comparison_id']==comparison['plan_id']],
            'native_validation':'Not measured for these generated answers','review_type':'Three independent Codex contexts; advisory text assessment'}


def build(c,s,resolve):
    history=[];missing=[]
    for item in s.get('history',[]):
        try:history.append(panel_entry(c,s,item,resolve(item['comparison_id'])))
        except (KeyError,ValueError,AssertionError,TypeError) as exc:missing.append({'comparison_id':item['comparison_id'],'reason':'Retained review evidence incomplete: '+type(exc).__name__})
    latest=history[-1] if history else None
    # Different prompts, question coverage, generation or review conditions form separate series.
    peers=[h for h in history if latest and h['conditions_sha256']==latest['conditions_sha256'] and h['valid_for_ranking'] and h['comparable']]
    best=max(peers,key=lambda h:(h['after_correct']/h['comparable'],-h['at'])) if peers else None
    original=history[0] if history else None; single=None
    if original and s.get('retained_single_review'):
        old=codex_review.current(c,resolve(original['comparison_id']))
        if old.get('id')==s['retained_single_review'] and old.get('codex_summary'):
            single={'review_id':old['id'],'summary':old['codex_summary'],'label':'Original single-review assessment; preserved separately from the newer panel'}
    return {'schema':VERSION,'campaign_id':s['id'],'worker':s['worker'],'model':s['model'],
            'original_baseline':original,'original_single_review':single,'latest':latest,'best_comparable':best,
            'latest_training':next((h for h in reversed(history) if h['effect']=='training'),None),
            'history':history,'missing_evidence':missing,'scope':'Frozen diagnostic development questions only. Prompt experiments are separate from training effects. Codex agreement does not establish native SPL correctness.',
            'protected_status':'Protected evaluation not executed; no general promotion claim.'}


def record(c,s):
    from .campaigns import comparison
    value=build(c,s,lambda cid:comparison(c,{**s,'comparison_id':cid}));key='report_'+digest(value)
    try:return c.ledger.get('campaign_report_card',key)
    except KeyError:
        value={**value,'id':key,'recorded_at':time.time()};c.ledger.put('campaign_report_card',key,value);return value


def latest(c,cid):
    rows=[x for x in c.ledger.list('campaign_report_card') if x['campaign_id']==cid]
    return max(rows,key=lambda x:x['recorded_at']) if rows else None
