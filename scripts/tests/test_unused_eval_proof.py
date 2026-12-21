"""Unused values can be ignored only after complete pure syntax and use proof."""
from copy import deepcopy
from unittest.mock import patch
import pytest
from spl_unused_eval import unused_eval_before_stats
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent


BASE='search index=sample | eval scratch=coalesce(object.id,object.other,"fallback") | stats dc(object.id) as scratch by action | sort scratch action | head 4'
QUESTION='In index=sample find the four actions with the fewest distinct object.id values. Return exactly these columns: action scratch. Sort by scratch ascending then action ascending.'


def test_unused_coalesce_proof_preserves_query_and_alias_case():
    stages=BASE.split(' | ')
    proof=unused_eval_before_stats(stages,1)
    assert proof and proof['output']=='scratch'
    assert proof['aggregate_inputs']==['action','object.id']
    assert stages[1]=='eval scratch=coalesce(object.id,object.other,"fallback")'
    assert unused_eval_before_stats(['search index=sample','eval scratch=coalesce(a,b)','stats count by host'],1)
    assert unused_eval_before_stats(['search index=sample','eval Scratch=coalesce(a,b)','stats count(scratch) as events'],1)


@pytest.mark.parametrize('query',[
    BASE.replace('dc(object.id)','dc(scratch)'),
    BASE.replace('dc(object.id)','dc("scratch")'),
    BASE.replace('dc(object.id)','dc( scratch )'),
    BASE.replace('by action','by scratch'),
    BASE.replace(' | stats',' | where scratch="keep" | stats'),
    BASE.replace('coalesce(object.id,object.other,"fallback")','unknown_function(object.id)'),
    BASE.replace('coalesce(object.id,object.other,"fallback")','coalesce(object.id,object.other,"fallback"'),
    BASE.replace('eval scratch=','eval scratch=x, another='),
    BASE.replace('eval scratch=','eval _time='),
    BASE.replace('stats dc(object.id)','stats dc(*)'),
    BASE.replace('stats dc(object.id)','stats dc(eval(scratch))'),
    BASE.replace('coalesce(object.id,object.other,"fallback")','coalesce(object.id,`macro`)'),
])
def test_read_used_ambiguous_impure_or_open_forms_are_not_ignored(query):
    assert unused_eval_before_stats(query.split(' | '),1) is None


def test_native_writer_validation_does_not_repair_correct_unused_eval():
    import langgraph_multi_model_soc as graph
    # Explicit aggregate/source requirement remains the same with or without an
    # irrelevant temporary field. Source/time/population controls remain live.
    question='In index=sample count distinct object.id values by host over the last 7 days.'
    query='search index=sample | eval scratch=coalesce(object.id,object.other) | stats dc(object.id) by host'
    args={'query':query,'earliest_time':'-7d','latest_time':'now','row_limit':100}
    contract=build_analyst_requirement_contract(question)
    assert evaluate_candidate_intent(contract,args)['passed']
    candidate={'selected_tool':'splunk_run_query','tool_args':args,'intent':'analyze'}
    profile={'indexes':[{'index':'sample','sourcetypes':[]}],'sourcetype_to_indexes':{}}
    with patch('environment_profile.load_environment_profile',return_value=profile), patch.object(
        graph,'attempt_query_repair_once',side_effect=AssertionError('unnecessary repair')):
        actual=graph._revise_writer_if_invalid(question,deepcopy(candidate))
    assert actual==candidate
    for wrong in [query.replace('index=sample','index=other'), query.replace('dc(object.id)','count(object.id)'),
                  query.replace('dc(object.id)','dc(scratch)')]:
        assert not evaluate_candidate_intent(contract,{**args,'query':wrong})['passed']
    assert not evaluate_candidate_intent(contract,{**args,'earliest_time':'-1h'})['passed']
