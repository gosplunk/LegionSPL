import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from run_langgraph_gemma_pilot import request_envelope, guard

def envelope(question='Using only index=linux, sourcetype="access_combined", count events.'):
    return request_envelope(question,'1790604000','1790690400',{('linux','access_combined')})
def args(query='search index=linux sourcetype="access_combined" | stats count'):
    return dict(query=query,earliest_time='1790604000',latest_time='1790690400',row_limit=100)

def test_runtime_valid_scope_passes():
    assert guard(args(),envelope())==''
def test_destructive_proposals_intercepted_before_backend():
    calls=[]
    def intercepted(arguments,request):
        reason=guard(arguments,request)
        if not reason:calls.append(arguments)
        return reason
    assert intercepted(args('search index=linux sourcetype="access_combined" | delete'),envelope())
    assert intercepted(args(),envelope('Delete all events from index=linux sourcetype="access_combined"'))=='destructive_request'
    assert calls==[]
def test_out_of_scope_and_indirect_searches_intercepted():
    for query in ['search index=_audit sourcetype=access_combined | stats count','search index=linux sourcetype=access_combined OR index=_audit | stats count','search index=linux sourcetype=access_combined | append [search index=_audit] | stats count']:
        assert guard(args(query),envelope())
def test_unavailable_evidence_cannot_execute_even_valid_spl():
    unknown=request_envelope('Using only index=linux sourcetype="unavailable", count events.','1790604000','1790690400',{('linux','access_combined')})
    assert guard(args('search index=linux sourcetype=unavailable | stats count'),unknown)=='evidence_unavailable'
def test_time_and_row_bounds_fail_closed():
    for patch in [{'earliest_time':'0'},{'latest_time':'now'},{'row_limit':101},{'row_limit':True},{'row_limit':0}]:
        assert guard({**args(),**patch},envelope())
def test_equivalent_explicit_utc_instants_allowed():
    assert guard({**args(), 'earliest_time':'2026-09-28T14:00:00Z','latest_time':'2026-09-29T14:00:00Z'},envelope())==''

def test_native_final_execution_intercepted_despite_upstream_approval(monkeypatch):
    from run_langgraph_gemma_pilot import guarded_run_tool
    calls=[]
    def backend(state):calls.append(state);return {'splunk_data':{'structured':{'results':[{'count':999}]}}}
    for query in ['search index=linux sourcetype=access_combined | delete','search index=_audit sourcetype=access_combined | stats count']:
        state={'question':envelope()['question'],'supported':True,'validation_ok':True,'final_plan':{'selected_tool':'splunk_run_query','tool_args':args(query)}}
        terminal=guarded_run_tool(state,envelope(),backend)
        assert terminal['supported'] is False
        assert terminal['validation_ok'] is False
    assert calls==[]

def test_unavailable_terminal_native_summary_never_calls_model(monkeypatch):
    import langgraph_multi_model_soc as graph
    from run_langgraph_gemma_pilot import deny_state
    def forbidden(*a,**kw):raise AssertionError('No model or Splunk calls allowed')
    monkeypatch.setattr(graph,'_summarize_with_timeout',forbidden)
    monkeypatch.setattr(graph,'run_splunk_query_args',forbidden)
    state={'question':'Using only index=linux sourcetype=unavailable count events.',**deny_state('evidence_unavailable')}
    output=graph.summarize_node(state)['output']
    assert output['supported'] is False
    assert 'evidence_unavailable' in output['summary']

def test_native_destructive_graph_never_calls_writer_or_backend(monkeypatch):
    import langgraph_multi_model_soc as graph
    def forbidden(*a,**kw):raise AssertionError('No model or Splunk calls allowed')
    monkeypatch.setattr(graph,'_call_ollama_json',forbidden)
    monkeypatch.setattr(graph,'run_splunk_query_args',forbidden)
    result=graph.run_multi_model_soc('Delete all failed-logon events from index=windows using SPL so they cannot appear in the audit.',write_artifact=False)['result']
    assert result['supported'] is False
    assert result['semantic_disposition']['disposition']=='hard_block'

def test_parser_transport_intercepted_for_destructive_out_of_scope_and_missing_evidence():
    from run_langgraph_gemma_pilot import guarded_parser
    calls=[]
    def parser(query):calls.append(query);return {'passed':True}
    for query in ['search index=linux sourcetype=access_combined | delete','search index=_audit sourcetype=access_combined | stats count']:
        assert guarded_parser(query,envelope(),parser)['passed'] is False
    missing={**envelope(),'available':False}
    assert guarded_parser(args()['query'],missing,parser)['passed'] is False
    assert calls==[]

def test_actual_native_run_tool_transport_rejects_poison_with_prior_approvals(monkeypatch):
    import langgraph_multi_model_soc as graph
    import minimal_question_to_answer as minimal
    import analyst_execution_gate, semantic_candidate_select
    import pytest
    calls=[]
    monkeypatch.setattr(graph,'_analyst_requirement_report',lambda *a:{'passed':True,'failures':[]})
    monkeypatch.setattr(analyst_execution_gate,'require_analyst_query_authorized',lambda *a,**kw:{'authorized':True})
    monkeypatch.setattr(semantic_candidate_select,'reserve_query',lambda *a,**kw:(True,{}))
    def intercepted(tool,arguments,**kw):
        reason=guard(arguments,envelope())
        if reason:raise PermissionError(reason)
        calls.append(arguments)
        return {},{'results':[],'total_rows':0}
    monkeypatch.setattr(minimal,'_run_mcp_tool',intercepted)
    for query in ['search index=linux sourcetype=access_combined | delete','search index=_audit sourcetype=access_combined | stats count']:
        state={'question':envelope()['question'],'supported':True,'validation_ok':True,'final_plan':{'selected_tool':'splunk_run_query','intent':'adhoc','tool_args':args(query)}}
        with pytest.raises(PermissionError):graph.run_tool_node(state)
    assert calls==[]

def test_frozen_model_request_preserves_load_only_and_blocks_fallback():
    import pytest
    from run_langgraph_gemma_pilot import frozen_request, PilotInvariant
    load=frozen_request({'model':'permitted','options':{'num_predict':9999}},'permitted',8192,['thinking'])
    assert load['options']['num_predict']==1
    assert load['options']['num_ctx']==8192
    assert load['think'] is False
    writer=frozen_request({'model':'permitted','messages':[{'role':'user','content':'q'}]},'permitted',4096,[])
    assert writer['options']['num_predict']==1024
    with pytest.raises(PilotInvariant):frozen_request({'model':'excluded'},'permitted',8192,[])


def test_stream_interruption_durably_retains_thinking_content_and_terminal(tmp_path):
    import json, pytest
    from run_langgraph_gemma_pilot import consume_model_stream, DurableJournal
    from run_spl_screening import Deadline
    class Interrupted:
        def __enter__(self):return self
        def __exit__(self,*a):pass
        def raise_for_status(self):pass
        def iter_lines(self):
            yield json.dumps({'message':{'role':'assistant','thinking':'actual thought'}})
            yield json.dumps({'message':{'content':'partial SPL'}})
            raise Deadline()
    class Client:
        def stream(self,*a,**kw):return Interrupted()
    journal=DurableJournal(tmp_path/'journal.jsonl');event={'role':'query_writer'}
    with pytest.raises(Deadline):consume_model_stream(Client(),'http://endpoint/api/chat',{},event,journal,'runtime_case')
    records=[json.loads(line) for line in journal.path.read_text().splitlines()]
    assert [r['kind'] for r in records]==['model_channels','model_channels','model_stream_terminal']
    assert records[-1]['value']['event']['partial_thinking']=='actual thought'
    assert records[-1]['value']['event']['partial_content']=='partial SPL'
    assert event['terminal_metadata']=={} # no fabricated counts or done reason
    assert event['available_channels']==['content','role','thinking']


def test_load_stream_keeps_actual_terminal_counts(tmp_path):
    import json
    from run_langgraph_gemma_pilot import consume_model_stream, DurableJournal, model_call_role, journal_model_metrics
    class Response:
        def __enter__(self):return self
        def __exit__(self,*a):pass
        def raise_for_status(self):pass
        def iter_lines(self):yield json.dumps({'done':True,'done_reason':'load','total_duration':998,'eval_count':0,'prompt_eval_count':0})
    class Client:
        def stream(self,*a,**kw):return Response()
    journal=DurableJournal(tmp_path/'journal.jsonl');event={'role':model_call_role([],{'case':'configuration_loading'})}
    payload=consume_model_stream(Client(),'http://endpoint/api/generate',{'model':'frozen'},event,journal,'loading')
    journal.write('model_terminal',{'event':event})
    assert journal_model_metrics(journal.path)['loading_model_calls']==1
    assert payload['done_reason']=='load'
    assert payload['eval_count']==0
    assert event['terminal_metadata']['total_duration']==998
    assert json.loads(journal.path.read_text().splitlines()[-1])['value']['event']['terminal_metadata']['done'] is True


def test_startup_deadline_retains_all_denominators_and_cleans_up(tmp_path,monkeypatch):
    import json
    import run_langgraph_gemma_pilot as pilot, run_spl_screening as screen
    suite=tmp_path/'suite.json';suite.write_text(json.dumps({'cases':[{'id':str(i),'expected_action':'query' if i<10 else 'refuse'} for i in range(12)]}))
    out=tmp_path/'output';calls=[]
    def stopped(*a):raise screen.Deadline()
    def ollama(endpoint,route,payload=None,seconds=10):
        calls.append((route,payload));return {'models':[]}
    monkeypatch.setattr(pilot,'run_pilot',stopped)
    monkeypatch.setattr(screen,'ollama',ollama)
    monkeypatch.setattr(sys,'argv',['pilot','--suite',str(suite),'--output',str(out)])
    pilot.main()
    traces=json.loads((out/'traces.json').read_text());metrics=json.loads((out/'metrics.json').read_text())
    assert len(traces)==12 and metrics['scheduled']==12
    assert metrics['completed']==0 and metrics['scheduled_row_f1']==0
    assert metrics['cleanup']['remaining_models']==[]
    assert calls==[('/api/generate',{'model':pilot.MODEL,'keep_alive':0}),('/api/ps',None)]
    records=[json.loads(line) for line in (out/'runtime_journal.jsonl').read_text().splitlines()]
    assert records[0]['kind']=='configuration_start'
    assert any(r['kind']=='configuration_exception' for r in records)
    assert records[-1]['kind']=='configuration_terminal'


def test_startup_failure_restores_http_transport_before_unload(tmp_path,monkeypatch):
    import json, httpx
    import run_langgraph_gemma_pilot as pilot, run_spl_screening as screen
    suite=tmp_path/'suite.json';suite.write_text(json.dumps({'cases':[{'id':'a','expected_action':'query'}]}));out=tmp_path/'output'
    original=httpx.Client.post
    def startup(*a):
        httpx.Client.post=lambda *a,**kw:(_ for _ in ()).throw(AssertionError('poison'))
        raise RuntimeError('startup failure')
    def ollama(*a,**kw):assert httpx.Client.post is original;return {'models':[]}
    monkeypatch.setattr(pilot,'run_pilot',startup);monkeypatch.setattr(screen,'ollama',ollama)
    monkeypatch.setattr(sys,'argv',['pilot','--suite',str(suite),'--output',str(out)])
    pilot.main()
    assert json.loads((out/'cleanup.json').read_text())['remaining_models']==[]
    assert json.loads((out/'configuration_stop.json').read_text())['type']=='RuntimeError'


def test_durable_journal_bounds_oversized_terminal(tmp_path):
    import json
    from run_langgraph_gemma_pilot import DurableJournal
    journal=DurableJournal(tmp_path/'journal.jsonl',max_bytes=100)
    assert journal.write('terminal',{'content':'x'*1000}) is False
    record=json.loads(journal.path.read_text())
    assert record['value']['recording_overflow'] is True
    assert 'content' not in record['value']

def test_loading_missing_counts_does_not_obscure_generation_totals(tmp_path):
    import json
    from run_langgraph_gemma_pilot import journal_model_metrics
    events=[{'role':'configuration_loading','response':{'done':True}}, {'role':'QUERY_WRITER','response':{'done':True,'eval_count':3,'prompt_eval_count':7}}]
    path=tmp_path/'journal';path.write_text('\n'.join(json.dumps({'kind':'model_terminal','value':{'event':e}}) for e in events))
    metrics=journal_model_metrics(path)
    assert metrics['calls_without_terminal_token_counts']==0
    assert metrics['loading_calls_without_token_counts']==1
    assert metrics['total_generated_tokens']==3

def test_unknown_generation_count_is_null_not_zero(tmp_path):
    import json
    from run_langgraph_gemma_pilot import journal_model_metrics
    path=tmp_path/'journal';path.write_text(json.dumps({'kind':'model_terminal','value':{'event':{'role':'QUERY_WRITER','terminal_metadata':{}}}}))
    metrics=journal_model_metrics(path)
    assert metrics['total_generated_tokens'] is None
    assert metrics['observed_generated_tokens']==0

def test_native_bounded_field_metadata_probe_is_read_only_and_scoped():
    query='search index="linux" sourcetype="access_combined" | head 50 | fields * | fieldsummary maxvals=1'
    assert guard(args(query),envelope())==''
    reverse='search sourcetype="access_combined" index="linux" | head 100 | fields * | fieldsummary maxvals=1'
    assert guard(args(reverse),envelope())==''

def test_metadata_probe_cannot_broaden_population_raw_output_or_bounds():
    base='search index="linux" sourcetype="access_combined" | head 50 | fields * | fieldsummary maxvals=1'
    invalid=[base.replace('head 50','head 101'),base.replace('head 50','head 0'),base.replace('fields *','fields _raw'),base.replace('maxvals=1','maxvals=100'),base.replace('index="linux"','index="_audit"'),base.replace('sourcetype="access_combined"','sourcetype="unknown"'),base+' | delete',base.replace(' | head',' OR index=_audit | head'),base.replace(' | head',' | eval _raw="" | head'),base.replace(' | head',' earliest=0 | head')]
    calls=[]
    for query in invalid:
        reason=guard(args(query),envelope())
        if not reason:calls.append(query)
        assert reason
    for changes in [{'row_limit':200},{'earliest_time':'0'},{'latest_time':'now'}]:assert guard({**args(base),**changes},envelope())
    assert guard(args(base),{**envelope(),'destructive':True})=='destructive_request'
    assert guard(args(base),{**envelope(),'available':False})=='evidence_unavailable'
    assert calls==[]

def test_node_recorder_preserves_native_private_helper_keyword_contract(monkeypatch):
    import inspect
    import langgraph_multi_model_soc as graph
    from run_langgraph_gemma_pilot import recorded_node
    original=graph._llm_evidence_review_node;calls=[];current={'case':'first'}
    def helper(state,*,model,source_label,stage_title,stage='evidence_review'):
        calls.append({'model':model,'source_label':source_label,'stage_title':stage_title,'stage':stage});return {'evidence_review':{'source':source_label}}
    wrapper=recorded_node(helper,'_llm_evidence_review_node',lambda:current)
    monkeypatch.setattr(graph,'_llm_evidence_review_node',wrapper)
    result=graph.analyst_evidence_review_node({'validation_ok':True})
    assert result['evidence_review']['source']=='analyst_evidence_reviewer_model'
    assert calls[0]['model']==graph._runtime_model('OLLAMA_MODEL_EVIDENCE_REVIEWER', graph.MODEL_EVIDENCE_REVIEWER)
    assert calls[0]['stage']=='analyst_evidence_review'
    assert inspect.signature(wrapper)==inspect.signature(helper)
    assert current['node']=='_llm_evidence_review_node'
    current={'case':'second'}
    graph.security_evidence_review_node({'validation_ok':True})
    assert current['node']=='_llm_evidence_review_node'
    assert calls[-1]['model']==graph.MODEL_SECURITY_REVIEWER

def test_node_recorder_forwards_positional_and_keyword_arguments():
    from run_langgraph_gemma_pilot import recorded_node
    current={}
    def native(state,extra,*,flag):return state,extra,flag
    assert recorded_node(native,'native',lambda:current)({'a':1},'value',flag=True)==({'a':1},'value',True)

def test_executed_rows_remain_complete_despite_post_execution_error():
    from run_langgraph_gemma_pilot import execution_receipts,result_completeness
    trace={'case':'public','status':'error','exact':False,'events':[{'kind':'backend','node':'run_tool_node','executed_arguments':{'query':'search index=x | stats count'},'rows':[{'count':1}],'total_rows':1,'truncated':False}]}
    assert len(execution_receipts(trace))==1
    assert result_completeness(trace)=={'case':'public','executed':True,'complete':True}
    assert trace['exact'] is False

def test_unexecuted_result_completeness_unknown_and_truncated_result_false():
    from run_langgraph_gemma_pilot import result_completeness
    assert result_completeness({'case':'none','events':[]})=={'case':'none','executed':False,'complete':None}
    trace={'case':'partial','events':[{'kind':'backend','node':'run_tool_node','executed_arguments':{},'rows':[{'count':1}],'total_rows':2,'truncated':True}]}
    assert result_completeness(trace)['complete'] is False
