"""Persistence, budget and immutable-action regressions; no live model/search."""
import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import pytest
import case_store
import case_workspace_store as store
from scripts.case_operation_budget import operation_budget, CaseOperationBudgetExceeded
from scripts.investigation_search_budget import investigation_search_budget, authorized_answer_dispatch, claim_search_dispatch

@pytest.fixture
def database(tmp_path, monkeypatch):
    monkeypatch.delenv('AGTSMITH_CASE_DB_DSN', raising=False)
    monkeypatch.delenv('AGTSMITH_CASE_DB_HOST', raising=False)
    monkeypatch.delenv('AGTSMITH_CASE_BACKEND', raising=False)
    monkeypatch.setattr(case_store, 'CASE_ROOT', tmp_path)
    monkeypatch.setattr(case_store, 'SQLITE_CASE_DB_PATH', tmp_path/'case.sqlite3')
    return tmp_path


def node(cid=None, parent=None):
    result = {'question': 'Observed records?', 'supported': True, 'execution_status': 'complete',
        'rows_returned': 0, 'recorded_actor': 'analyst', 'request_id': 'request_' + str(parent or 'root')}
    context = case_store.persist_case_result(session_id='', question=result['question'], result_body=result,
        graph_case_state={}, case_id=cid, parent_node_id=parent, node_type='investigation')
    return context


def test_lifecycle_and_revision_reads_do_not_write_or_close(database):
    root = node(); cid=root['case_id']
    before=store.load_workspace(cid)
    assert before['status']=='open' and before['owner']=='analyst'
    changed=store.update_metadata(cid, expected_revision=before['revision'], changes={'notes':'Keep source uncertainty visible','status':'investigating'}, actor='analyst')
    assert store.load_workspace(cid, before['revision'])['notes']==''
    assert store.load_workspace(cid)==changed
    child=node(cid,root['node_id'])
    doc=store.load_workspace(cid)
    assert doc['status']=='investigating' and doc['notes']==changed['notes']
    assert len(doc['nodes'])==2 and doc['nodes'][1]['parent_node_id']==root['node_id']
    count=doc['revision']
    for _ in range(3): assert store.load_workspace(cid)['revision']==count


def test_legacy_reads_leave_original_nodes_and_unknown_authorship(database):
    c=case_store._connect();c.execute('INSERT INTO cases VALUES(?,?,?,?,?,?)',('legacy','','Original','complete',1,1));c.commit();c.close()
    original=store.load_workspace('legacy')
    assert original['revision']==0 and original['legacy'] and original['owner']==''
    assert original['status']=='open'
    store.update_metadata('legacy', expected_revision=0, changes={'title':'Analyst title'}, actor='analyst')
    assert store.load_workspace('legacy',0)==original
    assert case_store.load_case('legacy')['root_question']=='Original'


def test_concurrent_note_edit_conflicts_instead_of_losing_work(database):
    cid=node()['case_id']; rev=store.load_workspace(cid)['revision']
    def edit(value):
        try: return store.update_metadata(cid, expected_revision=rev, changes={'notes':value}, actor='analyst')['notes']
        except store.WorkspaceConflict: return 'conflict'
    with ThreadPoolExecutor(2) as pool: results=list(pool.map(edit,['first','second']))
    assert results.count('conflict')==1
    assert store.load_workspace(cid)['notes'] in {'first','second'}


def test_duplicate_submission_and_cross_payload_fencing(database):
    cid=node()['case_id']; revision=store.load_workspace(cid)['revision']
    args=dict(kind='collection',actor='analyst',submission_id='unique_submission_1234',expected_revision=revision,payload={'check':'a'},plan={'checks':[]})
    first,fresh=store.create_operation(cid,**args);again,repeated=store.create_operation(cid,**args)
    assert fresh and not repeated and first==again
    assert len(store.list_operations(cid))==1
    with pytest.raises(store.WorkspaceConflict): store.create_operation(cid,**{**args,'payload':{'check':'b'}})
    assert store.load_workspace(cid,revision)['revision']==revision


def test_completed_node_receipt_is_idempotent(database):
    root=node(); saved=case_store.load_case_node(root['case_id'],root['node_id']); before=store.load_workspace(root['case_id'])
    store.record_node(root['case_id'],root['node_id'],saved)
    assert store.load_workspace(root['case_id'])==before


def test_collection_budget_shared_across_graphs_and_durable_before_dispatch():
    receipts=[]
    limits={'searches':2,'models':1,'seconds':600}
    import time
    with operation_budget(limits,{},started_at=time.time(),persist=lambda r:receipts.append(r)):
        for _ in range(2):
            with investigation_search_budget(), authorized_answer_dispatch(): claim_search_dispatch('splunk_run_query')
        with investigation_search_budget(), authorized_answer_dispatch(), pytest.raises(CaseOperationBudgetExceeded): claim_search_dispatch('splunk_run_query')
    assert [r['searches'] for r in receipts]==[1,2]
    with operation_budget(limits,receipts[-1],started_at=time.time(),persist=lambda r:None):
        with pytest.raises(CaseOperationBudgetExceeded): claim_search_dispatch('splunk_run_query')


def test_review_budget_prohibits_search_even_without_inner_graph():
    import time
    with operation_budget({'searches':0,'models':2,'seconds':600},{},started_at=time.time(),persist=lambda r:None):
        with pytest.raises(CaseOperationBudgetExceeded): claim_search_dispatch('splunk_run_query')


def branch_saved_result(*, partial=False):
    from copy import deepcopy
    bounds = {'earliest_time': '1700000000', 'latest_time': '1700003600'}
    branches = [{'dataset': {'index': index, 'sourcetype': 'custom'},
        'status': 'failed' if partial and index == 'second' else 'complete',
        'query_args': {'query': 'search index=' + index + ' sourcetype=custom | head 100',
            **bounds, 'row_limit': 100}} for index in ['first', 'second']]
    packet = {'packet_id': 'packet:branch-fixture',
        'query': {'id': 'query:branch-plan', 'executed': True, 'answer_supported': not partial,
            'execution_status': 'incomplete' if partial else 'complete',
            'scope': [b['dataset'] for b in branches], 'effective_time': bounds},
        'records': [{'id': 'record:' + b['dataset']['index'], 'fields': {**b['dataset'], 'host': 'host-a'}}
            for b in branches if b['status'] == 'complete'], 'facts': []}
    # Fixture receipt admission only; matching wire hashes and exact time are
    # independently exercised by test_executed_search_projection.
    return {'request_id': 'request:branches', 'investigation': {'evidence': packet, 'pivots': []},
        'source_execution': {'version': 'source-execution/1', 'completed': True,
            'partial_sources': partial, 'branches': branches},
        'execution_reproduction': {'status': 'source_branches_available', 'source_queries': deepcopy(branches)}}


def test_complete_branch_receipts_allow_collection_plan_without_fabricating_parent_query(database, monkeypatch):
    import case_workspace as actions
    root = node()
    saved = branch_saved_result()
    monkeypatch.setattr(actions, '_saved', lambda *_: saved)
    plan = actions.collection_plan(root['case_id'], root['node_id'])
    assert plan['sources'] == [{'index': 'first', 'sourcetype': 'custom'}, {'index': 'second', 'sourcetype': 'custom'}]
    assert plan['time'] == {'earliest_time': '1700000000', 'latest_time': '1700003600'}
    assert plan['seed_evidence_refs'] == ['query:branch-plan']
    assert 'executed_query_args' not in saved


def test_partial_branch_records_remain_in_review_but_cannot_seed_complete_collection(database, monkeypatch):
    import case_workspace as actions
    root = node()
    saved = branch_saved_result(partial=True)
    monkeypatch.setattr(actions, '_saved', lambda *_: saved)
    with pytest.raises(ValueError, match='verified execution receipts'):
        actions.collection_plan(root['case_id'], root['node_id'])
    revision = store.load_workspace(root['case_id'])['revision']
    _, packet, included, omitted = actions._review_snapshot(root['case_id'], revision)
    assert len(included) == 1 and not omitted
    assert [r['id'] for r in packet['records']] == ['record:first']
    assert packet['queries'][0]['answer_supported'] is False
    assert any('failed sources are not evidence of zero' in text for text in packet['limitations'])


@pytest.mark.parametrize('defect', ['missing_receipt', 'changed_query', 'wrong_time', 'foreign_record'])
def test_branch_case_actions_reject_unverified_successful_evidence(defect):
    import case_workspace as actions
    saved = branch_saved_result()
    if defect == 'missing_receipt': saved['execution_reproduction']['source_queries'].pop()
    elif defect == 'changed_query': saved['execution_reproduction']['source_queries'][0]['query_args']['query'] += ' host=other'
    elif defect == 'wrong_time': saved['execution_reproduction']['source_queries'][0]['query_args']['latest_time'] = '1700007200'
    else: saved['investigation']['evidence']['records'][0]['fields']['index'] = 'unverified'
    assert not actions._has_saved_search_evidence(saved)


def test_failed_budget_receipt_prevents_dispatch():
    import time
    def unavailable(_): raise OSError('store unavailable')
    with operation_budget({'searches':1,'models':2,'seconds':600},{},started_at=time.time(),persist=unavailable):
        with pytest.raises(OSError): claim_search_dispatch('splunk_run_query')


def test_collection_preserves_completed_check_when_another_fails_and_resume_skips_it(database, monkeypatch):
    import case_workspace as actions
    from types import SimpleNamespace
    root=node(); cid=root['case_id']; revision=store.load_workspace(cid)['revision']
    plan={'parent_node_id':root['node_id'],'selected_check_ids':['a','b','c'],
          'checks':[{'id':x,'title':x,'question':x,'signature':x} for x in 'abc']}
    op,_=store.create_operation(cid,kind='collection',actor='analyst',submission_id='collect_unique_submission',expected_revision=revision,payload={},plan=plan)
    monkeypatch.setattr(actions,'_saved',lambda *args:{'request_context':{'mode':'live'}})
    dispatches=[]
    def execute(parsed,user):
        dispatches.append(parsed['question'])
        if parsed['question']=='b': raise RuntimeError('controlled check failure')
        return {'result':{'request_id':'req_'+parsed['question'],'case_context':{'node_id':parsed['question']},'execution_status':'complete','supported':True}}
    service=SimpleNamespace(_parse_ask_request_data=lambda data,**kwargs:(data,None),_execute_ask_request=execute,
        _investigation_result_outcome=lambda r:{'success':r.get('supported') is True})
    assert actions._collect(service,{'username':'analyst'},op)=='partial'
    saved=store.load_operation(cid,op['id'])
    assert [c['status'] for c in saved['checks']]==['complete','failed','complete']
    assert actions._collect(service,{'username':'analyst'},saved)=='partial'
    assert dispatches==list('abc')


def test_cancellation_keeps_finished_checks_and_resume_runs_only_remaining(database, monkeypatch):
    import case_workspace as actions
    from types import SimpleNamespace
    from threading import Event
    from scripts.investigation_context import CANCEL, InvestigationCancelled
    root=node();cid=root['case_id'];rev=store.load_workspace(cid)['revision']
    plan={'parent_node_id':root['node_id'],'selected_check_ids':['a','b'],
        'checks':[{'id':x,'title':x,'question':x,'signature':x} for x in 'ab']}
    op,_=store.create_operation(cid,kind='collection',actor='analyst',submission_id='cancel_unique_submission',expected_revision=rev,payload={},plan=plan)
    monkeypatch.setattr(actions,'_saved',lambda *args:{})
    event=Event();dispatches=[]
    def execute(data,user):
        dispatches.append(data['question']);event.set()
        return {'result':{'request_id':'req_'+data['question'],'case_context':{'node_id':data['question']},'supported':True}}
    service=SimpleNamespace(_parse_ask_request_data=lambda data,**kw:(data,None),_execute_ask_request=execute,_investigation_result_outcome=lambda r:{'success':True})
    token=CANCEL.set(event)
    try:
        with pytest.raises(InvestigationCancelled):actions._collect(service,{'username':'analyst'},op)
        saved=store.load_operation(cid,op['id']);assert saved['checks'][0]['status']=='complete'
        assert len(saved['checks'])==1
        event.clear();assert actions._collect(service,{'username':'analyst'},saved)=='complete'
    finally:CANCEL.reset(token)
    assert dispatches==['a','b']


def test_collection_branch_uses_normal_graph_without_post_search_inference():
    from scripts.tests.test_investigation_system_graph_integration import CorpusGraph, assert_executed
    import time
    scenario=CorpusGraph()
    with operation_budget({'searches':5,'models':12,'seconds':600},{},started_at=time.time(),persist=lambda _:None):
        state=scenario.run()
    assert scenario.searches
    assert state['investigation_analysis']['reason']=='evidence_collection_separate_case_review'
    assert not any(c.get('call_role') in {'security_reviewer','evidence_reviewer'} and (c.get('context_manifest') or {}).get('purpose','').endswith('_evidence_analysis') for c in scenario.calls if isinstance(c,dict))


def test_collection_model_allowance_shared_across_task_scopes():
    from scripts.inference_tasks import InferenceTaskTracker, tracked_investigation
    import time
    tracker=InferenceTaskTracker()
    with operation_budget({'searches':5,'models':1,'seconds':600},{},started_at=time.time(),persist=lambda _:None):
        with tracked_investigation('first'):
            task=tracker.begin(role='writer',model='fixture',node_id='fixture');tracker.finish(task,success=True)
        with tracked_investigation('second'),pytest.raises(CaseOperationBudgetExceeded):tracker.begin(role='writer',model='fixture',node_id='fixture')


def test_saved_revision_review_uses_existing_typed_security_node_without_searches(database, monkeypatch):
    import case_workspace as actions
    import langgraph_multi_model_soc as graph
    from scripts.tests.test_investigation_system_graph_integration import CorpusGraph
    from public_result_projection import project_public_result
    from types import SimpleNamespace
    scenario=CorpusGraph()
    state=scenario.run(); saved=state['output']
    # Fixture receipt admission is isolated here; graph execution/receipt
    # qualification is exercised separately by the actual graph oracle suite.
    saved['execution_reproduction']={'status':'available'}
    root=node();cid=root['case_id'];rev=store.load_workspace(cid)['revision']
    monkeypatch.setattr(actions,'_saved',lambda case,nid:saved if nid==root['node_id'] else pytest.fail('Review read a later revision'))
    with scenario.patched_services():
        plan=actions.review_plan(cid,rev)
        assert plan['available'] and plan['selected_units']
        op,_=store.create_operation(cid,kind='review',actor='analyst',submission_id='saved_revision_review_123',expected_revision=rev,payload={},plan=plan)
        node(cid,root['node_id'])  # A later case revision must not enter review.
        before=len(scenario.searches)
        monkeypatch.setattr(graph,'run_multi_model_soc',lambda *a,**k:pytest.fail('Case review entered a search graph'))
        service=SimpleNamespace(project_public_result=project_public_result)
        status=actions._review(service,op)
        assert status in {'complete','partial'}
        assert len(scenario.searches)==before
        result=store.load_operation(cid,op['id'])['result']
        assert result['searches_dispatched']==0 and result['input_revision']==rev
        assert result['assessment']['role']=='security_reviewer'
        assert result['assessment']['model']=='fixture-configured-security-specialist'
        selected={u['record_id'] for u in plan['selected_units']}
        assert {u['record_id'] for u in result['assessment']['review_units']}==selected
        assert result['assessment']['review_coverage']['unreviewed_records']==len(result['evidence']['records'])-len(selected)


def test_surrounding_plan_adds_explicit_record_bound_without_source_or_time_expansion(database, monkeypatch):
    import case_workspace as actions
    import investigation_pivots
    root=node(); cid=root['case_id']
    question='Show records where host="alpha" in index="fixture" sourcetype="events"'
    time={'earliest_time':'1700000000','latest_time':'1700003600'}
    source=[{'index':'fixture','sourcetype':'events'}]
    candidate={'id':'pivot1','signature':'signature','version':'2.0','pivot_kind':'related_events',
        'title':'Surrounding records','next_question':question,'reason':'Context',
        'evidence_refs':['f1'],'target_values':['alpha'],'required_data':source,'effective_time':time,
        'scope_change':{'broadens':True,'description':'Removes event filter only.'}}
    packet={'packet_id':'packet1','query':{'id':'q1','answer_supported':True,'scope':source,'effective_time':time},
        'facts':[{'id':'f1','kind':'entity','field':'host','value':'alpha','source_refs':['r1']}],
        'records':[{'id':'r1','fields':{'host':'alpha'}}]}
    monkeypatch.setattr(actions,'_saved',lambda *_:{'execution_reproduction':{'status':'available'},'investigation':{'evidence':packet,'pivots':[candidate]}})
    monkeypatch.setattr(investigation_pivots,'resolve_investigation_pivot',lambda *_:{'question':question})
    plan=actions.collection_plan(cid,root['node_id'],['r1'])
    check=plan['checks'][0]
    assert check['question']=='Show up to 100 records where host="alpha" in index="fixture" sourcetype="events"'
    from analyst_requirements import build_analyst_requirement_contract
    contract=build_analyst_requirement_contract(check['question'])
    assert any(l.kind=='record_limit' and l.value=='100' for l in contract.required_literals)
    assert check['original_question']==question and check['record_preview_limit']==100
    assert check['sources']==source and check['time']==time
    assert 'not a total activity count' in check['scope_change']['description']
    assert candidate['next_question']==question  # Immutable historical signed suggestion.
    plan['selected_check_ids']=['pivot1']
    op,_=store.create_operation(cid,kind='collection',actor='analyst',submission_id='bounded_preview_submission',expected_revision=plan['input_revision'],payload={},plan=plan)
    from types import SimpleNamespace
    admitted=[]
    def parse(payload,**_):
        admitted.append(payload)
        return payload,None
    service=SimpleNamespace(_parse_ask_request_data=parse,_execute_ask_request=lambda p,u:{'result':{'supported':True,'rows_returned':100}},_investigation_result_outcome=lambda r:{'success':True})
    assert actions._collect(service,{'username':'analyst'},op)=='complete'
    request=admitted[0]
    assert request['question']==check['question'] and request['result_row_limit']==100
    assert {k:request[k] for k in time}==time
    assert request['parent_node_id']==root['node_id'] and request['case_id']==cid
    assert 'pivot_candidate' not in request  # Bounded native follow-up, never altered signed content.
    assert store.load_operation(cid,op['id'])['checks'][0]['rows_returned']==100


def test_review_provider_failure_preserves_saved_evidence_and_sanitizes_failure(database, monkeypatch):
    import case_workspace as actions
    from contextlib import nullcontext
    from threading import Event
    from types import SimpleNamespace
    root=node();cid=root['case_id'];revision=store.load_workspace(cid)['revision']
    before=case_store.load_case_node(cid,root['node_id'])
    plan={'limits':{'searches':0,'models':2,'seconds':600,'checks':1}}
    op,_=store.create_operation(cid,kind='review',actor='analyst',submission_id='provider_failure_review_123',expected_revision=revision,payload={},plan=plan)
    def fail(*args):raise RuntimeError('private endpoint or credential must not enter the operation')
    monkeypatch.setattr(actions,'_review',fail)
    actions._worker(SimpleNamespace(investigation_model_assignments=nullcontext),{'username':'analyst'},op,Event())
    saved=store.load_operation(cid,op['id'])
    assert saved['status']=='failed' and saved['input_revision']==revision
    assert case_store.load_case_node(cid,root['node_id'])==before
    assert store.load_workspace(cid,revision)['nodes'][0]['node_id']==root['node_id']
    assert 'RuntimeError' in saved['limitations'][0]
    assert 'private endpoint' not in json.dumps(saved)


def test_record_seed_keeps_source_choice_when_entity_fact_spans_sources(database, monkeypatch):
    import case_workspace as actions
    from investigation_pivots import build_investigation_pivots
    root = node(); saved = branch_saved_result()
    saved['question'] = 'Show network connection activity in the last hour'
    packet = saved['investigation']['evidence']
    packet['facts'] = [{'id': 'fact:shared-host', 'kind': 'entity', 'field': 'host',
        'value': 'host-a', 'source_refs': ['record:first', 'record:second'], 'returned_record_count': 2}]
    saved['query_args'] = {'query': 'search (index="first" sourcetype="custom") OR (index="second" sourcetype="custom")',
        **packet['query']['effective_time'], 'row_limit': 100}
    inventory = {'indexes': [{'index': index, 'sourcetypes': ['custom']} for index in ['first', 'second']],
        'inventory_receipt': {'version': 'source-inventory/2'}}
    saved['investigation']['pivots'] = build_investigation_pivots(saved['question'], packet, {},
        parent_query=saved['query_args'], inventory=inventory)
    monkeypatch.setattr(actions, '_saved', lambda *_: saved)
    monkeypatch.setattr(case_store, 'load_case_node', lambda *_: saved)
    plan = actions.collection_plan(root['case_id'], root['node_id'], ['record:second'])
    assert plan['checks']
    assert all(check['sources'] == [{'index': 'second', 'sourcetype': 'custom'}] for check in plan['checks'])
    assert all(check['availability']['status'] == 'available' for check in plan['checks'])
