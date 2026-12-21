"""Focused regressions for the three places a named population used to disappear."""
import pytest

from clarification_composer import clarification_spec, resume_clarification
from langgraph_multi_model_soc import guardrail_check, ingest_question
from public_result_projection import project_public_result


ROOT = 'Show me the highest-risk accounts in the last hour.'
PROMPT = 'Which account population should I rank?'


def test_guardrail_grants_assisted_planner_a_turn_before_requesting_a_source():
    state = {'question': ROOT, 'clarification_context': {'environment_aware': True}}
    state.update(ingest_question(state))
    update = guardrail_check(state)
    assert update['supported'] and update['environment_planning']


def test_projection_preserves_checked_question_and_composer_accepts_free_text():
    q = ROOT + '\n\nAnalyst clarification: Risk means at least three failed logins.'
    public = project_public_result({'question': q, 'execution_status': 'not_executed', 'supported': False,
        'results_complete': False, 'graph_checkpoint': {'version': '1.0', 'persistent': True, 'request_anchor_epoch': 1796140647},
        'environment_interpretation': {'version': 1, 'action': 'choose_sources', 'measure': {'minimum': 3}},
        'semantic_disposition': {'disposition': 'clarification_required','guardrail_disposition':'clarification_required'},
        'semantic_clarification': {'required': True, 'prompt': PROMPT, 'label': 'Population',
                                  'choices': [{'id': 'src1', 'label': 'Directory sign-ins'}, {'id':'src2','label':'Meter access'}]}})
    assert public['semantic_clarification']['prompt'] == PROMPT
    spec = clarification_spec(public)
    reply = 'Use the sign-in logs for directory accounts.'
    resumed = resume_clarification(spec, q, reply)
    assert resumed['effective_question'] == q + '\n\nAnalyst clarification: ' + reply
    assert resumed['clarification_context']['environment_decisions']['measure'] == {'minimum': 3}
    assert resumed['clarification_context']['execution_time']['request_anchor_epoch'] == 1796140647
    assert 'effective_question' not in resume_clarification(spec, q, reply, 'invented')
