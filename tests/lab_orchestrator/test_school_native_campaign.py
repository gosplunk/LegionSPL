"""Same persistent ledger progression with provider jobs forbidden."""
from services.lab_orchestrator import school
from services.lab_orchestrator.school_campaign_policy import POLICY_SHA256
from test_school import system,start,cycle
from services.lab_orchestrator.school_assessment import native_identity

def test_native_only_campaign_assesses_and_advances_without_model_agents(system):
    c,states,e=system
    s=school.save(c,states[1],campaign_selection_policy_sha256=POLICY_SHA256,campaign_no_subagents=True)
    start(c,s)
    for _ in range(35):
        cycle(c,e)
        current=school.get(c,s['id']);plan=school.syllabus(c,current)
        # Explicit isolated oracle fixtures; never labels actual model answers.
        for op in c.ledger.list('school_operation'):
            if op['program_id']!=s['id']or op['kind']not in {'baseline','assess'}:continue
            for a in school.operation(c,op['id']).get('answers',[]):
                key=native_identity(plan,a['question_id'],a)
                try:c.ledger.get('school_native_answer',key)
                except KeyError:c.ledger.put('school_native_answer',key,{'status':'correct'if 'FIXTURE correct'in a['answer']else 'incorrect','scope':'ISOLATED software oracle fixture only'})
        if current['history']:break
    else:raise AssertionError('Native-only transition did not complete')
    current=school.get(c,s['id'])
    ops=[o for o in c.ledger.list('school_operation')if o['program_id']==s['id']]
    assert any(o['kind']=='train'for o in ops)
    assert any(o['kind']=='assess'for o in ops)
    assert all(o['kind']not in {'review','plan'}for o in ops)
    assert current['history'][0]['native_evidence_only']is True
    assert current['history'][0]['review_ids']==[]
    assert school.usage(c,s['id'])['reviews']==school.usage(c,s['id'])['planners']==0
    assert current['phase']=='Training'and current['module_index']==1
