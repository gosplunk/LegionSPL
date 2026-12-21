"""Native verified literal sources reach writer without invented role authority."""
from copy import deepcopy
from unittest.mock import patch
import langgraph_multi_model_soc as graph
import spl_field_strategy as fields
from spl_writer_prompt import build_writer_user_payload
from scripts.tests.test_native_analyst_contract import CASES


def native_payload(observed, *, question=None, profile=None):
    fields.clear_field_verification_cache()
    case=next(c for c in CASES if 'top_protocol' in c['id'])
    question=question or case['question']
    state=graph.ingest_question({'question':question})
    state.update(planner_output={'intent':'windows_sysmon_network_activity','tool_args':{'row_limit':6}},
        field_bind_output={'intent':'windows_sysmon_network_activity','sourcetype':'XmlWinEventLog','indexes':['windows_sysmon'],'index_expr':'index=windows_sysmon'})
    calls=[]
    def backend(args,**kw):
        calls.append((deepcopy(args),kw))
        if kw.get('intent')=='field_strategy_verification':
            return {'structured':{'results':[{'field':name} for name in observed], 'truncated':False,'total_rows':len(observed)}}
        return {'structured':{'results':[], 'truncated':False,'total_rows':0}}
    with patch('minimal_question_to_answer.run_splunk_query_args',side_effect=backend),patch.object(fields,'load_environment_profile',return_value=profile or {}):
        state.update(graph.field_strategy_node(state))
    payload=build_writer_user_payload(question=question,planner_output=state['planner_output'],field_strategy_output=state['field_strategy_output'],analyst_requirement_contract=state['analyst_requirement_contract'],compact=True,allow_template_fallback=False)
    return state,payload,calls


def test_observed_literal_sources_survive_real_graph_to_writer_packet():
    state,payload,calls=native_payload(['Protocol','DestinationPort','SourceIp','EventCode','sources'])
    strategy=payload['field_strategy']
    assert {'Protocol','DestinationPort','SourceIp','EventCode'} <= set(strategy['trusted_native_fields'])
    assert 'sources' not in strategy['literal_source_evidence']['observed_fields'] # output alias is not source
    assert 'dest_port' not in strategy['semantic_bindings']
    assert 'dest_port' not in strategy['trusted_role_mappings'] # existence grants no direction meaning
    assert strategy['literal_source_evidence']['domains']==[{'index':'windows_sysmon','sourcetype':'XmlWinEventLog'}]
    assert strategy['literal_source_evidence']['earliest_time']=='2026-09-28T14:00:00Z'
    assert len(calls)==1 and calls[0][0]['row_limit']==200


def test_wrong_case_and_stale_profile_names_do_not_become_verified_literals():
    state,payload,calls=native_payload(['Protocol','destinationport','sourceip','EventCode'],profile={'sourcetype_field_inventory':{'XmlWinEventLog':{'fields':[{'field':'DestinationPort','count':100}]}}})
    evidence=payload['field_strategy']['literal_source_evidence']
    assert {'DestinationPort','SourceIp'} <= set(evidence['unverified_fields'])
    assert 'DestinationPort' not in payload['field_strategy']['trusted_native_fields']
    assert 'SourceIp' not in payload['field_strategy']['trusted_native_fields']


def test_conceptual_measure_still_requires_direction_proof():
    case=next(c for c in CASES if 'distinct_destination' in c['id'])
    state,payload,calls=native_payload(['DestinationIp','SourceIp','Protocol','EventCode'],question=case['question'])
    role=payload['field_strategy']['semantic_bindings']['dest_ip']
    assert role['binding_status']=='unresolved'
    assert 'dest_ip' not in payload['field_strategy']['trusted_role_mappings']
    assert any(c[1]['intent']=='semantic_binding_dest_ip' for c in calls)
