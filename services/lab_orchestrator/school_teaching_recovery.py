"""Evidence-first teaching diagnosis over the existing program ledger.

A changed measurement contract is a prospective authority boundary. It must not
be mistaken for another training stage or silently replace accepted results.
"""
import time
from spl_qlora_model_lab.store import digest
from . import school

VERSION='school-teaching-recovery-v1'

def diagnose(c,s):
    if not s.get('decision') or not s.get('baseline_id') or not s.get('assessment_id'):
        return None
    plan=school.syllabus(c,s)
    baseline=school.operation(c,s['baseline_id']);candidate=school.operation(c,s['assessment_id'])
    qids=plan['modules'][s['module_index']]['assessment_ids']
    answers=[a for o in (baseline,candidate) for a in o.get('answers',[]) if a['question_id'] in qids]
    limited=[a for a in answers if a['state']=='output_limit']
    if len(answers)!=2*len(qids) or not limited:return None
    exhausted=all(a.get('generated_tokens')==a.get('max_new_tokens') and not a.get('timed_out') for a in limited)
    profiles={qid:{k:plan['assessment_profile'][qid][k] for k in ['prompt_tokens','target_tokens','max_new_tokens','prompt_sha256']} for qid in qids}
    value={'version':VERSION,'program_id':s['id'],'decision_id':s['decision']['id'],
           'classification':'assessment_defect','observed_problem':f'{len(limited)} of {len(answers)} compared responses reached their output limit.',
           'evidence':{'baseline':baseline['id'],'assessment':candidate['id'],'review_ids':s['review_ids'],'profiles':profiles,
                       'output_budget_exhausted':exhausted,'timed_out':sum(bool(a.get('timed_out')) for a in answers)},
           'finding':'The full prompt fits, but the recorded output budget is exhausted by prose and unfinished answers. EOS-only extraction preserves that output; no completed answer may be manufactured from it.',
           'selected_action':'prepare_comparable_assessment_contract',
           'proposed_change':'Validate a concise answer-only instruction with the pinned tokenizer, preserving full questions/schema and the qualified 512-token context. Keep the current token ceiling until CPU validation establishes fit.',
           'fixed':['question identities and context','original parent1121 and saved module checkpoint','curriculum and training recipe','grading criteria','raw historical answers'],
           'preconditions':['CPU tokenizer and completion-boundary validation','Explicit versioned assessment-contract amendment; current grant fixes assessment settings','Fresh worker readiness before model loading'],
           'expected_result':'Complete answers under matched baseline/candidate conditions, or a bounded, explicit assessment failure. A measurement repair is not learning.',
           'work':{'baseline_answers':len(plan['baseline_question_ids']),'candidate_answers':len(qids),'model_loads':2,'review_jobs':3,'training_updates':0,'planner_calls':0},
           'success':'All planned answers complete; unchanged semantic grading and native checks where admitted; three validated perspectives then select advance/remediation.',
           'failure':'Do not repeat unchanged truncation, relax scoring or advance on incomplete evidence.',
           'return_point':{'module_index':s['module_index'],'stage':'Peer review → validated teaching → syllabus'},
           'authority':'Existing authorization freezes the assessment contract. No changed generation is dispatched until the concrete amendment is validated and approved.',
           'owner':'Teaching coordinator','state':'preparation_required'}
    value['id']='teaching_'+digest(value)[:32]
    return value

def reconcile(c,s):
    diagnosis=diagnose(c,s)
    if not diagnosis:return s
    try:c.ledger.get('school_teaching_diagnosis',diagnosis['id'])
    except KeyError:c.ledger.put('school_teaching_diagnosis',diagnosis['id'],{**diagnosis,'at':time.time()})
    if any(a['program_id']==s['id'] for a in c.ledger.list('training_program_amendment')):
        return school.save(c,s,teaching_recovery_id=diagnosis['id'],blocker='The one approved assessment repair still produced incomplete evidence. Its answers and reviews are retained; no unchanged regeneration will run.',next_action='Review the failed repair and choose a different bounded hypothesis before any additional measurement.')
    return school.save(c,s,teaching_recovery_id=diagnosis['id'],next_action='Review and authorize the bounded assessment repair; module training and completed reviews are preserved',blocker=diagnosis['authority'])
