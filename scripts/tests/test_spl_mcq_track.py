import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from run_spl_mcq_track import consume_stream,parse_answer,prompt,summarize
import pytest
class Response:
    def __init__(self,chunks,error=None):self.chunks=chunks;self.error=error
    def __enter__(self):return self
    def __exit__(self,*a):pass
    def raise_for_status(self):pass
    def iter_lines(self):
        for c in self.chunks:yield json.dumps(c)
        if self.error:raise self.error
class Client:
    def __init__(self,chunks,error=None):self.chunks=chunks;self.error=error
    def stream(self,*a,**k):return Response(self.chunks,self.error)
@pytest.mark.parametrize('text,expected',[('A','A'),(' \nD\t','D'),('Answer: B',None),('B.',None),('A or C',None),('<think>A</think>B',None),('a','A'),('',None)])
def test_strict_parser(text,expected):assert parse_answer(text)==expected

def test_terminal_drained_after_letter_and_reasoning_separated():
    e={};consume_stream(Client([{'message':{'thinking':'B reasoning','content':''}},{'message':{'content':'A'}},{'done':True,'eval_count':12,'prompt_eval_count':30}]),'u',{},e)
    assert parse_answer(e['content'])=='A';assert e['thinking']=='B reasoning';assert e['token_counts_available'];assert e['terminal_metadata']['eval_count']==12

def test_interrupted_preserves_partial_unknown_counts():
    e={}
    with pytest.raises(TimeoutError):consume_stream(Client([{'message':{'content':'B'}}],TimeoutError()),'u',{},e)
    assert e['content']=='B';assert not e['completion_metadata_available'];assert not e['token_counts_available'];assert 'eval_count' not in e['terminal_metadata']

def test_eof_without_terminal_not_success():
    e={};consume_stream(Client([{'message':{'content':'C'}}]),'u',{},e)
    assert not e['completion_metadata_available'];assert not e['token_counts_available']

def test_bounded_storage_does_not_end_metadata_drain():
    e={};consume_stream(Client([{'message':{'content':'A'*70000}},{'done':True,'eval_count':1024,'prompt_eval_count':99}]),'u',{},e)
    assert len(e['content'])==65536;assert e['recording_overflow'];assert e['terminal_metadata']['eval_count']==1024

def test_prompt_has_no_private_key_or_context():
    i={'id':'1','question':'Which command counts?','options':['stats','where','rex','sort'],'topic':'aggregation','key':'A','explanation':'private'}
    p=prompt(i);assert 'private' not in p;assert 'aggregation' not in p;assert 'key' not in p;assert 'stats' in p

def test_scheduled_coverage_and_unknown_tokens_separate():
    items=[{'id':'1','topic':'time'},{'id':'2','topic':'time'}]
    results=[{'status':'correct','request_started':True,'terminal_metadata':{'eval_count':2,'prompt_eval_count':3}},{'status':'call_deadline','request_started':True,'terminal_metadata':{}}]
    s=summarize(results,{'1':'A','2':'B'},items);assert s['correct_scheduled']==1;assert s['completed']==1;assert s['accuracy_completed']==1;assert s['total_tokens'] is None;assert s['observed_generated_tokens']==2;assert s['calls_missing_counts']==1

def test_length_baseline_tie_is_alphabetical_and_seeded_random_repeatable():
    from run_spl_mcq_track import baselines
    items=[{'id':'1','options':['xxx','xxx','x','xx']}];key={'1':'A'}
    a=baselines(items,key);assert a==baselines(items,key);assert a['longest_option']['correct']==1;assert a['uniform_random_expected_correct']==.25

def test_resume_never_repeats_started_unknown_call_or_resets_budget(tmp_path,monkeypatch):
    import time
    import run_spl_mcq_track as runner
    from run_langgraph_gemma_pilot import DurableJournal
    path=tmp_path/'config.json';path.write_text(json.dumps({'model':'m','digest':'d','context':4096,'status':'running','first_started_epoch':time.time()-601,'elapsed_seconds':2,'results':[{'id':'1','status':'started','request_started':True}]}))
    def forbidden(*a,**kw):raise AssertionError('No remote repeat or fresh budget')
    monkeypatch.setattr(runner.screen,'ollama',forbidden)
    result=runner.configuration({'name':'m','digest':'d','context':4096},[{'id':'1','topic':'time'}],{'1':'A'},path,DurableJournal(tmp_path/'journal'),True)
    assert result['results'][0]['status']=='interrupted_unknown_terminal';assert result['status']=='budget_exhausted';assert result['elapsed_seconds']>=601

def test_completed_configuration_resume_has_no_remote_calls(tmp_path,monkeypatch):
    import run_spl_mcq_track as runner
    from run_langgraph_gemma_pilot import DurableJournal
    path=tmp_path/'config.json';path.write_text(json.dumps({'status':'completed'}))
    def forbidden(*a,**kw):raise AssertionError('Completed configuration cannot repeat')
    monkeypatch.setattr(runner.screen,'ollama',forbidden)
    assert runner.configuration({'name':'m','digest':'d','context':4096},[],{},path,DurableJournal(tmp_path/'journal'),True)=={'status':'completed'}

def test_explicit_null_backend_counts_remain_unknown():
    results=[{'status':'correct','request_started':True,'terminal_metadata':{'done':True,'eval_count':None,'prompt_eval_count':None}}]
    s=summarize(results,{'1':'A'},[{'id':'1','topic':'time'}])
    assert s['calls_missing_counts']==1;assert s['total_tokens'] is None;assert s['observed_generated_tokens']==0

def test_runtime_residency_requires_exclusive_model_and_bounds_request(monkeypatch):
    import run_spl_mcq_track as runner
    calls=[]
    def fake_ollama(endpoint,route,payload=None,seconds=10):
        calls.append(seconds);return {'models':[{'name':'m','size':100,'size_vram':100,'context_length':4096},{'name':'other','size':100,'size_vram':100,'context_length':4096}]}
    monkeypatch.setattr(runner.screen,'ollama',fake_ollama)
    with pytest.raises(runner.screen.ScreeningError,match='exclusive_model_residency_not_verified'):runner.observe_residency({'name':'m','context':4096},20)
    assert calls==[2]

def test_runtime_residency_has_no_call_when_budget_expires(monkeypatch):
    import run_spl_mcq_track as runner
    def forbidden(*a,**kw):raise AssertionError('No out-of-budget call')
    monkeypatch.setattr(runner.screen,'residency',forbidden)
    with pytest.raises(runner.screen.Deadline):runner.observe_residency({'name':'m','context':4096},0)

def test_uniform_empty_system_replaces_stored_personas_without_inference_context():
    from run_spl_mcq_track import request_body
    item={'id':'1','question':'Q?','options':['One','Two','Three','Four'],'topic':'ordering','key':'C','explanation':'private explanation','source':'private source'}
    body=request_body({'name':'m','context':4096},item,[])
    assert body['messages'][0]=={'role':'system','content':''}
    assert len(body['messages'])==2 and body['messages'][1]['role']=='user'
    assert 'private' not in body['messages'][1]['content']
    assert body['options']=={'temperature':0,'seed':17,'num_predict':1024,'num_ctx':4096}

def test_empty_system_and_single_user_apply_to_nonscored_control_too():
    from run_spl_mcq_track import request_body
    body=request_body({'name':'gemma4:e2b-it-qat','context':8192},{'question':'Select option B.','options':['Alpha','Beta','Gamma','Delta']},['thinking'])
    assert body['messages'][0]['content']==''
    assert [m['role'] for m in body['messages']]==['system','user']
    assert body['think'] is False

def test_one_hundred_terminal_caps_are_completed_failures_not_incomplete_coverage():
    items=[{'id':str(n),'topic':'Boolean'} for n in range(100)];key={i['id']:'A' for i in items}
    results=[{'status':'token_cap','request_started':True,'terminal_metadata':{'done':True,'done_reason':'length','eval_count':1024,'prompt_eval_count':3}} for _ in items]
    s=summarize(results,key,items)
    assert s['scheduled']==100 and s['completed']==100 and s['attempted']==100
    assert s['correct_scheduled']==0 and s['accuracy_completed']==0
    assert s['per_topic']['Boolean']['completed']==100
    assert s['valid_parsed_answers']==0 and s['genuinely_unstarted']==0
