"""Generic literal schema/order controls across ingest, prompts and completion.

No model, backend, hidden holdout or retained answer template is used. Tied
synthetic populations make secondary ordering affect both prefixes and values.
"""
from copy import deepcopy
from unittest.mock import patch
import os
import pytest

from analyst_requirements import (build_analyst_requirement_contract,
                                 evaluate_candidate_requirements)
from request_output_contract import requested_ordering
from spl_writer_prompt import build_writer_user_payload
from spl_query_repair import attempt_query_repair_once
from spl_plan_migration import normalize_analytical_plan_candidate, compile_bound_analytical_plan
import langgraph_multi_model_soc as graph

OWNER = 'In index=botsv3 sourcetype=lsof keep TYPE=REG. By host and literal USER count events AS Entries and distinct PID as UniquePids. Return host, USER, Entries, UniquePids ordered alphabetically by host then USER.'
OWNER_SPL = 'search index=botsv3 sourcetype=lsof TYPE=REG | stats count as Entries dc(PID) as UniquePids by host USER | sort 0 str(host) str(USER)'
IMAGE = 'In index=windows_sysmon sourcetype=XmlWinEventLog keep EventCode=11. By host and literal Image count distinct TargetFilename as Files and events as EVENTS. Return the three groups with most Files, then most EVENTS, then host and Image alphabetically. Return host, Image, Files, EVENTS.'
IMAGE_SPL = 'search index=windows_sysmon sourcetype=XmlWinEventLog EventCode=11 | stats dc(TargetFilename) as Files count as EVENTS by host Image | sort 0 -num(Files) -num(EVENTS) str(host) str(Image) | head 3'
PATHS = 'In index=botsv3 sourcetype=stream:http keep status=200. Return the three uri_path values with greatest sum of bytes_out as Total; break ties by uri_path alphabetically. Return uri_path and Total in that order.'
PATHS_SPL = 'search index=botsv3 sourcetype="stream:http" status=200 | stats sum(bytes_out) as Total by uri_path | sort 0 -num(Total) str(uri_path) | head 3'
PROFILE = {'indexes':[{'index':'botsv3','sourcetypes':['lsof','stream:http']}, {'index':'windows_sysmon','sourcetypes':['XmlWinEventLog']}],
           'sourcetype_to_indexes':{'lsof':['botsv3'],'stream:http':['botsv3'],'XmlWinEventLog':['windows_sysmon']}}


def arguments(query):
    return {'query':query,'earliest_time':'-7d','latest_time':'now','row_limit':100}


def plan(query, source='injected_control'):
    return {'selected_tool':'splunk_run_query','tool_args':arguments(query),'intent':'search','source':source}


def native_state(question, query):
    state=graph.ingest_question({'question':question})
    state.update(supported=True, validation_ok=True, final_plan=plan(query), writer_output=plan(query), field_strategy_output={})
    return state


@pytest.mark.parametrize('question,query,columns', [
    (OWNER, OWNER_SPL, ['host','USER','Entries','UniquePids']),
    (IMAGE, IMAGE_SPL, ['host','Image','Files','EVENTS']),
    (PATHS, PATHS_SPL, ['uri_path','Total']),
])
def test_contract_roundtrip_and_actual_rendered_writer_repair_packets(question,query,columns):
    contract=build_analyst_requirement_contract(question)
    assert list(contract.required_outputs)==columns
    assert list(contract.output_projection)==columns
    assert type(contract).from_dict(contract.to_dict()).to_dict()==contract.to_dict()
    assert evaluate_candidate_requirements(contract,arguments(query),allow_unverified_semantic_aliases=True)['passed']
    advisory={'analysis':{'output_fields':[column.lower() for column in columns]}}
    original=deepcopy(advisory)
    for compact in (False,True):
        payload=build_writer_user_payload(question=question,planner_output={'intent':'search','analytical_plan':advisory},analyst_requirement_contract=contract.to_dict(),compact=compact,allow_template_fallback=False)
        assert payload['requirement_identifier_guide']['required_output_columns']==columns
        assert payload['analyst_requirement_contract']['output_projection']==columns
        if compact: assert payload['required_output_schema']==columns
    assert advisory==original
    with patch('spl_query_repair.call_ollama_json',side_effect=RuntimeError('offline capture')) as call, patch('spl_query_repair.build_role_rag_context',return_value=''):
        attempt_query_repair_once(question=question,failed_query_args=arguments(query),failure_reason='EXACT_OUTPUT_SCHEMA_MISMATCH',model='diagnostic',requirement_contract=contract,analytical_plan=advisory,expected_output_schema=[column.lower() for column in columns],allow_template_fallback=False)
    payload=call.call_args.kwargs['user_payload']
    assert payload['required_output_schema']==columns
    assert payload['approved_analytical_plan']['analysis']['output_fields']==columns
    assert payload['requirement_identifier_guide']['required_output_columns']==columns
    assert advisory==original


@pytest.mark.parametrize('question,query,old,new', [
    (OWNER,OWNER_SPL,'as Entries','as entries'),
    (OWNER,OWNER_SPL,'by host USER','by host user'),
    (IMAGE,IMAGE_SPL,'as EVENTS',''),
    (IMAGE,IMAGE_SPL,'str(Image)','str(image)'),
    (IMAGE,IMAGE_SPL,'-num(EVENTS)','+num(EVENTS)'),
    (PATHS,PATHS_SPL,' str(uri_path)',''),
    (PATHS,PATHS_SPL,'str(uri_path)','num(uri_path)'),
])
def test_correct_and_close_wrong_candidates_through_native_admission(question,query,old,new):
    with patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), patch.object(graph,'load_environment_profile',return_value=PROFILE), patch('spl_structure_validate.load_environment_profile',return_value=PROFILE), patch.object(graph,'_apply_learning_assets',side_effect=lambda question,plan:plan), patch.object(graph,'_call_ollama_json',side_effect=AssertionError('generation forbidden')):
        good=graph.validate_final_plan_node(native_state(question,query))
        assert good['validation_ok'],good.get('validation_reason')
        wrong=graph.validate_final_plan_node(native_state(question,query.replace(old,new)))
        assert wrong['validation_ok'] is False,wrong


def test_same_field_set_wrong_projection_order_fails_and_unknown_query_order_is_recorded():
    contract=build_analyst_requirement_contract(OWNER)
    wrong=OWNER_SPL+' | table USER host Entries UniquePids'
    assert 'EXACT_OUTPUT_SCHEMA_MISMATCH:order' in evaluate_candidate_requirements(contract,arguments(wrong),allow_unverified_semantic_aliases=True)['failures']
    rows=[{'UniquePids':'2','Entries':'5','USER':'002','host':'alpha'}]
    current=native_state(OWNER,OWNER_SPL)
    current['splunk_data']={'structured':{'results':rows,'total_rows':1,'truncated':False}}
    with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
        output=graph.summarize_node(current)['output']
    assert output['requested_answer_complete'] is True
    assert list(output['spl_results_preview'][0])==list(contract.output_projection)
    assert output['analytical_completion']['column_order_source']=='public_contract_projection'
    assert output['analytical_completion']['query_output_projection'] is None
    assert list(rows[0])==['UniquePids','Entries','USER','host']


def test_rows_and_execution_safety_never_certify_missing_alias_or_tie():
    for question,query in [(IMAGE,IMAGE_SPL.replace('as EVENTS','')), (PATHS,PATHS_SPL.replace(' str(uri_path)',''))]:
        current=native_state(question,query)
        current['splunk_data']={'structured':{'results':[{'uri_path':'/a','Total':'9','host':'a','Image':'x','Files':'9','count':'9'}],'total_rows':1,'truncated':False}}
        with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
            output=graph.summarize_node(current)['output']
        assert output['execution_status']=='complete'
        assert output['requested_answer_complete'] is False
        assert output['analytical_completion']['passed'] is False
        assert 'analysis is incomplete' in output['summary']


def test_complete_compiler_order_and_actual_provenance():
    raw={'version':'1.1','datasets':[{'index':'botsv3','sourcetype':'stream:http','filters':[{'field':'status','operator':'eq','value':200}]}], 'normalizations':[],
         'analysis':{'dimensions':['uri_path'],'measures':[{'function':'sum','field':'bytes_out','name':'Total'}],'ranking':[{'field':'Total','direction':'desc','limit':3}],'output_fields':['uri_path','Total']},
         'execution':{'earliest':'-7d','latest':'now','row_limit':100}}
    normalized=normalize_analytical_plan_candidate(PATHS,raw)
    assert [(key['field'],key['direction']) for key in normalized['analysis']['ranking']]==[('Total','desc'),('uri_path','asc')]
    candidate=compile_bound_analytical_plan(PATHS,raw,intent='search',require_supported=True)
    assert 'str(uri_path)' in candidate['tool_args']['query']
    assert evaluate_candidate_requirements(build_analyst_requirement_contract(PATHS),candidate['tool_args'],allow_unverified_semantic_aliases=True)['passed']
    current=native_state(PATHS,candidate['tool_args']['query']);current['final_plan']=candidate
    current['splunk_data']={'structured':{'results':[{'uri_path':'/a','Total':'9'}],'total_rows':1,'truncated':False}}
    with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
        output=graph.summarize_node(current)['output']
    assert output['query_writer_model']=='deterministic_spl_plan_compiler'
    assert output['writer']['model']=='deterministic_spl_plan_compiler'
    assert output['selected_spl_details'][0]['writer_model']=='deterministic_spl_plan_compiler'
    assert output['configured_query_writer_model']!='deterministic_spl_plan_compiler'


def test_ties_are_observable_and_lexical_numeric_modes_differ():
    # The count ties make secondary numeric status change the ranked prefix;
    # lexical USER ties then distinguish '10' from '2'. The input order is wrong.
    rows=[{'score':8,'status':20,'USER':'2'}, {'score':8,'status':3,'USER':'2'}, {'score':8,'status':3,'USER':'10'}]
    expected=sorted(rows,key=lambda row:(-row['score'],row['status'],row['USER']))[:2]
    assert expected!=sorted(rows,key=lambda row:-row['score'])[:2]
    assert expected!=sorted(rows,key=lambda row:(-row['score'],str(row['status']),row['USER']))[:2]
    assert expected!=sorted(rows,key=lambda row:(-row['score'],row['status'],int(row['USER'])))[:2]
    assert requested_ordering('Order score descending, then numeric status ascending, then USER alphabetically.')==[('score','desc','auto'),('status','asc','num'),('USER','asc','str')]


def test_comma_ordering_and_unsupported_forms_are_not_silently_erased():
    assert requested_ordering('Order events descending, uri_path ascending.') == [('events','desc','auto'),('uri_path','asc','auto')]
    question=PATHS+' Order Total descending then substr(uri_path,1,2) ascending.'
    contract=build_analyst_requirement_contract(question)
    assert any(item.kind=='unsupported_ordering_expression' for item in contract.required_literals)
    report=evaluate_candidate_requirements(contract,arguments(PATHS_SPL),allow_unverified_semantic_aliases=True)
    assert 'ORDERING_EXPRESSION_UNSUPPORTED' in report['failures']
    current=native_state(question,PATHS_SPL)
    _,diagnostics=graph._preferred_analytical_candidate(current)
    assert diagnostics['selected'] is False
    assert 'ORDERING_EXPRESSION_UNSUPPORTED' in diagnostics['errors']


def test_explicit_uppercase_alias_without_projection_is_required():
    question='In index=botsv3 sourcetype=lsof count events AS EVENTS by host.'
    contract=build_analyst_requirement_contract(question)
    assert any(item.kind=='required_output_alias' and item.value=='EVENTS' for item in contract.required_literals)
    assert evaluate_candidate_requirements(contract,arguments('search index=botsv3 sourcetype=lsof | stats count as EVENTS by host'),allow_unverified_semantic_aliases=True)['passed']
    wrong=evaluate_candidate_requirements(contract,arguments('search index=botsv3 sourcetype=lsof | stats count as events by host'),allow_unverified_semantic_aliases=True)
    assert 'REQUIRED_OUTPUT_MISSING:EVENTS' in wrong['failures']


@pytest.mark.parametrize('replacement',['auto(uri_path)','uri_path'])
def test_automatic_sort_cannot_certify_lexical_digitlike_ties(replacement):
    rows=[{'uri_path':'2','Total':'8'},{'uri_path':'10','Total':'8'}]
    expected=sorted(rows,key=lambda row:(-int(row['Total']),row['uri_path']))
    assert expected!=sorted(rows,key=lambda row:(-int(row['Total']),int(row['uri_path'])))
    query=PATHS_SPL.replace('str(uri_path)',replacement)
    report=evaluate_candidate_requirements(build_analyst_requirement_contract(PATHS),arguments(query),allow_unverified_semantic_aliases=True)
    assert report['passed'] is False
    assert 'INTENT_SCOPE_UNPROVEN:lexical_sort:uri_path' in report['failures']
    current=native_state(PATHS,query)
    current['splunk_data']={'structured':{'results':rows,'total_rows':2,'truncated':False}}
    with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
        output=graph.summarize_node(current)['output']
    assert output['execution_status']=='complete'
    assert output['requested_answer_complete'] is False


def test_actual_call_ledger_owns_model_attribution_and_zero_call_controls():
    assert graph._actual_spl_generator_model('injected_control',[])=='no_writer_call'
    assert graph._actual_spl_generator_model('writer_model',[{'role':'planner','model':'configured-planner'},{'role':'writer','model':'actually-called-tag'}])=='actually-called-tag'
    assert graph._actual_spl_generator_model('analytical_plan_compiler',[{'role':'writer','model':'earlier-writer'}])=='deterministic_spl_plan_compiler'
    current=native_state(OWNER,OWNER_SPL)
    current['splunk_data']={'structured':{'results':[{'host':'a','USER':'2','Entries':'8','UniquePids':'1'}],'total_rows':1,'truncated':False}}
    with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
        output=graph.summarize_node(current)['output']
    assert output['query_writer_model']=='no_writer_call'
    assert output['configured_query_writer_model']!='no_writer_call'


def test_ordinary_writer_node_renders_one_exact_contract_at_call_boundary():
    current=native_state(OWNER,OWNER_SPL)
    current['planner_output']={'intent':'search','selected_tool':'splunk_run_query','tool_args':arguments(OWNER_SPL),'analytical_plan_status':{'valid':False},'search_strategy_summary':'Require lowercase user output'}
    current['field_bind_output']={'index_expr':'index=botsv3','sourcetype':'lsof','field_hints':['host','USER','PID','TYPE']}
    with patch.dict(os.environ,{'AGTSMITH_TEMPLATE_OVERRIDE':'never','AGTSMITH_WRITER_REVISE':'0'}), patch.object(graph,'RAG_ENABLED',False), patch.object(graph,'_call_ollama_json',return_value=plan(OWNER_SPL)) as call:
        result=graph.writer_node(current)
    assert call.call_count==1
    assert call.call_args.kwargs['call_role']=='writer'
    payload=call.call_args.kwargs['user_payload']
    assert payload['analyst_requirement_contract']['output_projection']==['host','USER','Entries','UniquePids']
    assert payload['authoritative_requirements']['required_outputs']==['host','USER','Entries','UniquePids']
    assert payload['requirement_identifier_guide']['required_output_columns']==['host','USER','Entries','UniquePids']
    assert 'Require lowercase user' not in str(payload)
    assert result['writer_output']['tool_args']['query']==OWNER_SPL.replace('index=botsv3','index="botsv3"').replace('sourcetype=lsof','sourcetype="lsof"')


DESCRIBED_BUCKET = 'In index=alpha sourcetype=CaseType keep Category=OK and Zone present. Group occupied UTC 20-minute buckets and Zone; return SliceEpoch (bucket start in epoch seconds), Zone, event count as EVENTS and distinct actor.Id as Clients. Return the first 4 groups ordered by SliceEpoch ascending then numeric Zone ascending. Use the absolute time window from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.'
DESCRIBED_BUCKET_SPL = 'search index=alpha sourcetype=CaseType Category=OK Zone=* | eval SliceEpoch=floor(_time/1200)*1200 | stats count as EVENTS dc(actor.Id) as Clients by SliceEpoch Zone | sort 0 num(SliceEpoch) num(Zone) | head 4'


@pytest.mark.parametrize('declaration,columns',[
    ('Return SliceEpoch (bucket start in epoch seconds), Zone, event count as EVENTS and distinct actor.Id as Clients.', ('SliceEpoch','Zone','EVENTS','Clients')),
    ('In occupied buckets return Frame (start, numeric and UTC), sum Ingress as Records and sum Egress as TrafficBytes.', ('Frame','Records','TrafficBytes')),
    ('Return Clock (derived from event time and rounded for display), OWNER, distinct process.Id AS Processes, and total bytes as BYTES.', ('Clock','OWNER','Processes','BYTES')),
])
def test_general_described_output_items_preserve_exact_alias_case_and_order(declaration,columns):
    from request_output_contract import explicit_output_columns
    assert explicit_output_columns(declaration)==columns
    assert explicit_output_columns(declaration.replace('Return','Display').replace('return','output'))==columns


def test_malformed_descriptions_do_not_invent_output_items():
    from request_output_contract import explicit_output_columns
    for text in ['Return Clock (unclosed description, OWNER and count as EVENTS.', 'Return Clock,, OWNER and count as EVENTS.', 'Return Clock (nested (description)), OWNER and count as EVENTS.']:
        assert explicit_output_columns(text)==()


def test_described_bucket_contract_native_prompts_and_public_delivery():
    columns=['SliceEpoch','Zone','EVENTS','Clients']
    contract=build_analyst_requirement_contract(DESCRIBED_BUCKET)
    assert list(contract.output_projection)==columns
    assert list(contract.required_outputs)==columns
    args={'query':DESCRIBED_BUCKET_SPL,'earliest_time':'1790604000','latest_time':'1790690400','row_limit':100}
    assert evaluate_candidate_requirements(contract,args,allow_unverified_semantic_aliases=True)['passed']
    for compact in (False,True):
        payload=build_writer_user_payload(question=DESCRIBED_BUCKET,planner_output={},analyst_requirement_contract=contract.to_dict(),compact=compact,allow_template_fallback=False)
        assert payload['required_output_schema']==columns
        assert payload['requirement_identifier_guide']['required_output_columns']==columns
    with patch('spl_query_repair.call_ollama_json',side_effect=RuntimeError('offline capture')) as repair,patch('spl_query_repair.build_role_rag_context',return_value=''):
        attempt_query_repair_once(question=DESCRIBED_BUCKET,failed_query_args=args,failure_reason='EXACT_OUTPUT_SCHEMA_MISMATCH',model='offline',requirement_contract=contract,expected_output_schema=['bucket','zone','events','clients'],allow_template_fallback=False)
    assert repair.call_args.kwargs['user_payload']['required_output_schema']==columns
    current=graph.ingest_question({'question':DESCRIBED_BUCKET})
    candidate={'selected_tool':'splunk_run_query','tool_args':args,'intent':'search','source':'injected_control'}
    current.update(supported=True,validation_ok=True,final_plan=candidate,writer_output=candidate,field_strategy_output={})
    rows=[{'Clients':'3','EVENTS':'7','Zone':'2','SliceEpoch':'1790604000'}]
    current['splunk_data']={'structured':{'results':rows,'total_rows':1,'truncated':False}}
    with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
        output=graph.summarize_node(current)['output']
    assert output['requested_answer_complete'],output['analytical_completion']
    assert output['result_columns']==columns
    assert list(output['spl_results_preview'][0])==columns
    profile={'indexes':[{'index':'alpha','sourcetypes':['CaseType']}],'sourcetype_to_indexes':{'CaseType':['alpha']}}
    wrong_queries=[DESCRIBED_BUCKET_SPL.replace('as EVENTS','as events'),DESCRIBED_BUCKET_SPL.replace('as Clients',''),DESCRIBED_BUCKET_SPL+' | table Zone SliceEpoch EVENTS Clients',DESCRIBED_BUCKET_SPL.replace(' num(Zone)','')]
    with patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}),patch.object(graph,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile),patch.object(graph,'_apply_learning_assets',side_effect=lambda question,plan:plan),patch.object(graph,'_call_ollama_json',side_effect=AssertionError('no generation')):
        good=graph.validate_final_plan_node(current)
        assert good['validation_ok'],good.get('validation_reason')
        for query in wrong_queries:
            changed=deepcopy(current);changed['final_plan']['tool_args']['query']=query
            wrong=graph.validate_final_plan_node(changed)
            assert not wrong['validation_ok'],wrong
            with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
                completion=graph.summarize_node(changed)['output']
            assert completion['requested_answer_complete'] is False


@pytest.mark.parametrize('ending', ['ordered alphabetically by OWNER', 'order by OWNER ascending', 'alphabetically by OWNER'])
def test_later_complete_literal_list_refines_aggregate_declaration(ending):
    from request_output_contract import explicit_output_columns
    question='For each OWNER return event count as EVENTS and distinct process.Id as Processes. Return OWNER, EVENTS, Processes, '+ending+'.'
    assert explicit_output_columns(question)==('OWNER','EVENTS','Processes')
    assert explicit_output_columns(question.replace('Processes, '+ending,'Processes,, '+ending))==('EVENTS','Processes')


def test_trailing_order_separator_keeps_native_case_alias_and_projection_controls():
    question=OWNER.replace('UniquePids ordered','UniquePids, ordered')
    columns=['host','USER','Entries','UniquePids']
    contract=build_analyst_requirement_contract(question)
    assert list(contract.output_projection)==columns
    assert evaluate_candidate_requirements(contract,arguments(OWNER_SPL),allow_unverified_semantic_aliases=True)['passed']
    for query in [OWNER_SPL.replace('as Entries','as entries'),OWNER_SPL+' | table USER host Entries UniquePids']:
        report=evaluate_candidate_requirements(contract,arguments(query),allow_unverified_semantic_aliases=True)
        assert not report['passed'],report
    current=native_state(question,OWNER_SPL)
    current['splunk_data']={'structured':{'results':[{'host':'a','USER':'Alpha','Entries':'3','UniquePids':'2'}],'total_rows':1,'truncated':False}}
    with patch.object(graph,'_topology_settings',return_value={'final_summary':False}):
        output=graph.summarize_node(current)['output']
    assert output['requested_answer_complete'] is True
    assert output['result_columns']==columns
