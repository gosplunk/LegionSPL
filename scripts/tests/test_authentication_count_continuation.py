"""Saved measure replies execute through real parser, discovery, compiler and graph.

Only profile/provider/transport boundaries are fixtures. Expected counts come
from independent native records; no semantic approval or final answer is mocked.
"""
from copy import deepcopy
from datetime import datetime, timedelta
import json
import re
from unittest.mock import patch
import pytest
import langgraph_multi_model_soc as graph
from analyst_requirements import build_analyst_requirement_contract
from public_result_projection import project_public_result
from request_time_contract import request_time_bounds
from scripts.tests.test_investigation_acceptance_oracle import AbsoluteOracle, NOW

QUESTION = 'How many failed logons have I had in the last 24 hours?'
REPLY = 'Count matching log records'


class AuthenticationCountOracle(AbsoluteOracle):
    def __init__(self, zero=False, multiple=False):
        super().__init__('supported_zero' if zero else 'rare_failure_after_initial_sample', hours=24, multiple=multiple)
        self.bounds = {'earliest_time': '-24h', 'latest_time': 'now'}
        self.args.update(self.bounds)
        # Invalid writer output must not substitute for the proven scalar plan.
        self.args['query'] += ' | stats count(events) as events'

    def in_window(self, row, args):
        assert {k:args[k] for k in self.bounds} == self.bounds
        stamp=datetime.fromisoformat(row['_time'].replace('Z','+00:00'))
        return NOW-timedelta(hours=24) <= stamp < NOW

    def evaluate(self, args):
        stages=args['query'].strip().removeprefix('search ').split('|')
        rows=[deepcopy(r) for r in self.records if self.in_window(r,args) and self.selected(r,stages[0])]
        self.returned_ids=[r['record_id'] for r in rows]
        for stage in stages[1:]:
            count=re.fullmatch(r'\s*stats\s+count(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*',stage,re.I)
            fields=re.fullmatch(r'\s*fields\s+([A-Za-z_][A-Za-z0-9_]*)\s*',stage,re.I)
            head=re.fullmatch(r'\s*head\s+(\d+)\s*',stage,re.I)
            assert count or fields or head, 'Unsupported independent count transport: '+stage
            if count:rows=[{count[1] or 'count':len(rows)}]
            elif fields:rows=[{fields[1]:r[fields[1]]} for r in rows]
            else:rows=rows[:int(head[1])]
        self.searches.append(deepcopy(args))
        return {'structured':{'results':rows,'total_rows':len(rows),'truncated':False}}


def parent_and_reply(oracle, response=REPLY):
    initial=oracle.run(QUESTION)
    assert initial['semantic_clarification']['required']
    assert not oracle.calls and not oracle.probes and not oracle.searches
    parent=project_public_result(initial['output'])
    parent.update(question=QUESTION,request_id='auth-parent-request',investigation_id='auth-parent-investigation',
        graph_checkpoint={'version':'1.0','request_anchor_epoch':int(NOW.timestamp()),'persistent':True},
        semantic_clarification=initial['semantic_clarification'],
        case_context={'case_id':'auth-case','node_id':'auth-pending'},
        request_context={'mode':'live','pipeline':'multi_model','write_artifact':False,'request_time_bounds':oracle.bounds})
    import web_ui_server as web
    with patch.object(web,'load_case_node',return_value=parent),patch.object(web,'load_case',return_value={'timeline':[{'node_id':'auth-pending'}]}):
        parsed,error=web._parse_ask_request_data({'question':response,'clarification_response':response,
            'clarification_request_id':parent['request_id'],'clarification_investigation_id':parent['investigation_id'],
            'case_id':'auth-case','parent_node_id':'auth-pending','write_artifact':False})
    assert error is None
    return parsed


def invoke(oracle, parsed):
    with oracle.patched_services(),request_time_bounds(parsed['request_time_bounds']):
        return graph.build_graph().invoke({'question':parsed['effective_question'],
            'request_time_bounds':parsed['request_time_bounds'],
            'clarification_context':parsed['clarification_context']},{'recursion_limit':75})


@pytest.fixture(autouse=True)
def private_cache(tmp_path,monkeypatch):
    monkeypatch.setenv('AGTSMITH_AUTHENTICATION_SEMANTIC_CACHE_PATH',str(tmp_path/'semantics.json'))


@pytest.mark.parametrize('zero,multiple,expected',[(False,False,1),(True,False,0),(False,True,2)])
def test_plain_saved_measure_reply_counts_supported_population(zero,multiple,expected):
    oracle=AuthenticationCountOracle(zero,multiple)
    parsed=parent_and_reply(oracle)
    state=invoke(oracle,parsed)
    assert state['output']['execution_status']=='complete', (state.get('validation_reason'),state.get('coverage_authority'),state.get('writer_output'))
    public=project_public_result(state['output'])
    assert public['spl_results_preview']==[{'events':expected}]
    assert f'{expected} matching event record' in public['summary']
    assert state['analyst_requirement_contract']['coverage_request']['measure_unit']=='records'
    assert not state['coverage_authority']['completeness_proven']
    assert len(oracle.searches)==1 and len(oracle.searches)+len(oracle.probes)<=5
    assert len(oracle.returned_ids)==expected
    assert not any(c['call_role'] in {'writer','query_repair'} for c in oracle.calls)
    if multiple:
        q=oracle.searches[0]['query']
        assert 'USER_AUTH' in q and 'Verdict' in q and 'denied' in q
    if zero:
        assert public['investigation']['analysis']['status']=='not_needed'


@pytest.mark.parametrize('response',['unique authentication attempts','Count matching log records excluding service accounts',
    'Count matching log records in the last 7 days','Count matching log records or unique users'])
def test_other_measure_or_unconsumed_scope_never_becomes_record_count(response):
    oracle=AuthenticationCountOracle()
    parsed=parent_and_reply(oracle,response)
    state=invoke(oracle,parsed)
    assert not oracle.searches
    assert state['analyst_requirement_contract'].get('coverage_request',{}).get('measure_unit')!='records'


def test_marker_or_unverified_context_cannot_resolve_measure():
    text=QUESTION+'\n\nAnalyst clarification: '+REPLY
    for context in [None,{'original_question':QUESTION,'response':REPLY,'interpretation':'combined_analyst_reply'}]:
        c=build_analyst_requirement_contract(text,clarification_context=context)
        assert dict(c.coverage_request).get('measure_unit')!='records'


def test_source_specific_count_proof_rejects_dropped_context_swapped_outcomes_and_late_filters():
    from analyst_requirements import parse_analyst_requirement_contract, source_authentication_query_proof, source_authentication_plan_proof
    from coverage_runtime import coverage_scalar_plan, resolve_coverage
    from spl_plan_compiler import analytical_plan_to_tool_args
    oracle=AuthenticationCountOracle(multiple=True)
    state=invoke(oracle,parent_and_reply(oracle))
    contract=parse_analyst_requirement_contract(state['analyst_requirement_contract'])
    strategy=state['field_strategy_output']
    with oracle.patched_services():
        plan=coverage_scalar_plan(contract,resolve_coverage(contract,field_strategy=strategy))
        query=analytical_plan_to_tool_args(plan)['tool_args']['query']
        required=contract.predicates[0]
        assert source_authentication_query_proof(query,required,strategy,contract)
        assert source_authentication_plan_proof(plan,required,strategy,contract)
        broken=deepcopy(plan)
        broken['datasets'][0]['filters']=[p for p in broken['datasets'][0]['filters'] if p['field']!='type']
        assert not source_authentication_plan_proof(broken,required,strategy,contract)
        for candidate in [query.replace('type="USER_AUTH"',''),query.replace('res="failed"','res="denied"'),
                          query.replace('Verdict','verdict'),query.replace('stats count as','stats count(events) as'),
                          query+' | search res=failed']:
            assert candidate != query
            assert not source_authentication_query_proof(candidate,required,strategy,contract),candidate
