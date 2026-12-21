"""Offline receipt safety and real LangGraph executor context propagation."""
import asyncio
import json
import math
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from typing import TypedDict
from playbook_observation import (call_observed_node, observe_progress, observe_route, public_receipt,
                                 capture_execution_journal)

class ObserverTests(unittest.TestCase):
    def test_durable_journal_without_callback_is_bounded_and_does_not_replay_work(self):
        calls = []
        @observe_progress
        def run(progress_cb=None):
            return call_observed_node('security_evidence_review',
                lambda s: calls.append(s) or {'investigation_analysis': {'status': 'unavailable',
                    'secret': 'never retained'}}, {})
        with capture_execution_journal() as journal:
            run()
        self.assertEqual(len(calls), 1)
        self.assertEqual(journal['events'][-1]['output_excerpt'], {'analysis_status': 'unavailable'})
        self.assertNotIn('never retained', json.dumps(journal))
        saved = json.loads(json.dumps(journal))
        self.assertEqual(saved, journal)
        with capture_execution_journal() as limited:
            for _ in range(260):
                run()
        self.assertEqual(len(limited['events']), 512)
        self.assertTrue(limited['truncated'])
        self.assertEqual(len(journal['events']), 2)

    def capture(self):
        rows=[]
        def callback(*args): rows.append(args)
        callback.playbook_observer=True
        return callback, rows

    def test_unobserved_and_legacy_calls_preserve_exact_identity(self):
        output={'secret':'must never copy'}; calls=[]
        def node(state): calls.append(state); return output
        @observe_progress
        def run(progress_cb=None): return call_observed_node('writer',node,output)
        def seven(a,b,c,d,e,f,g): self.fail('legacy consumer must not receive receipts')
        self.assertIs(run(progress_cb=seven),output)
        self.assertEqual(calls,[output])

    def test_opt_in_identity_data_minimization_and_reset(self):
        callback,rows=self.capture(); value={'supported':True,'validation_ok':False,'reason_code':'FIELD_BLOCKED','total_rows':math.inf,'password':'private','reasoning':'private','query':'private'}
        @observe_progress
        def run(progress_cb=None): return call_observed_node('writer',lambda state:state,value)
        self.assertIs(run(progress_cb=callback),value)
        self.assertEqual(len(rows),2); self.assertEqual(rows[1][7]['output_excerpt'],{'supported':True,'validation_ok':False,'reason_code':'FIELD_BLOCKED'})
        self.assertNotIn('private',json.dumps(rows)); self.assertGreaterEqual(rows[1][7]['duration_ms'],0)
        call_observed_node('writer',lambda s:s,value); self.assertEqual(len(rows),2)

    def test_exception_identity_and_type_only(self):
        callback,rows=self.capture(); error=ValueError('password=private')
        @observe_progress
        def run(progress_cb=None):
            def node(_): raise error
            return call_observed_node('run_tool',node,{})
        with self.assertRaises(ValueError) as context:run(progress_cb=callback)
        self.assertIs(context.exception,error);self.assertEqual(rows[-1][7]['phase'],'failed')
        self.assertEqual(rows[-1][7]['error_type'],'ValueError');self.assertNotIn('private',json.dumps(rows))

    def test_writer_controller_facts_are_explicit_and_strictly_allowlisted(self):
        base={'node':'writer','kind':'node','phase':'complete','confirmed':True}
        for disposition in ('deferred','blocked'):
            facts={'writer_inference_dispatched':False,'writer_controller_disposition':disposition}
            self.assertEqual(public_receipt({**base,'output_excerpt':facts})['output_excerpt'],facts)
        for facts in ({'writer_controller_disposition':'deferred'},
                      {'writer_inference_dispatched':True,'writer_controller_disposition':'deferred'},
                      {'writer_inference_dispatched':False,'writer_controller_disposition':'private detail'}):
            projected=public_receipt({**base,'output_excerpt':facts})['output_excerpt']
            self.assertNotIn('writer_controller_disposition',projected)
            self.assertNotIn('private',json.dumps(projected))

    def test_unusual_successful_returns_cannot_fail_observation(self):
        class UnusualDict(dict):
            def get(self, *_):raise RuntimeError('custom dict')
        for value in ({'rows_returned':10**1000}, UnusualDict()):
            callback,rows=self.capture()
            @observe_progress
            def run(progress_cb=None):return call_observed_node('writer',lambda _:value,{})
            self.assertIs(run(progress_cb=callback),value)
            self.assertEqual(rows[-1][7]['output_excerpt'],{})

    def test_sink_errors_cannot_change_node_or_router(self):
        def callback(*_):raise RuntimeError('sink failed')
        callback.playbook_observer=True; calls=[]; value={}
        @observe_route
        def route_after_writer(state):calls.append(state);return 'run_tool'
        @observe_progress
        def run(progress_cb=None):
            self.assertIs(call_observed_node('writer',lambda _:value,{}),value)
            return route_after_writer(value)
        self.assertEqual(run(progress_cb=callback),'run_tool');self.assertEqual(calls,[value])

    def test_cancellation_is_not_success(self):
        callback,rows=self.capture()
        @observe_progress
        def run(progress_cb=None):
            def node(_):raise asyncio.CancelledError()
            call_observed_node('run_tool',node,{})
        with self.assertRaises(asyncio.CancelledError):run(progress_cb=callback)
        self.assertEqual(rows[-1][7]['phase'],'cancelled')

    def test_actual_langgraph_workers_copy_context_and_actual_routes(self):
        from langgraph.graph import StateGraph, START, END
        class State(TypedDict):value:int
        callback,rows=self.capture()
        @observe_route
        def route_after_writer(state):return 'finalize' if state['value']==2 else 'writer'
        graph=StateGraph(State)
        graph.add_node('writer',lambda state:call_observed_node('writer',lambda s:{'value':s['value']+1},state))
        graph.add_node('finalize',lambda state:call_observed_node('finalize',lambda s:s,state))
        graph.add_edge(START,'writer');graph.add_conditional_edges('writer',route_after_writer);graph.add_edge('finalize',END)
        compiled=graph.compile()
        @observe_progress
        def run(progress_cb=None):return compiled.invoke({'value':0})
        self.assertEqual(run(progress_cb=callback),{'value':2})
        receipts=[r[7]for r in rows];self.assertEqual([r['target']for r in receipts if r['kind']=='route'],['writer','finalize'])
        writers=[r for r in receipts if r['node']=='writer' and r['phase']=='enter']
        self.assertEqual(len(writers),2);self.assertNotEqual(writers[0]['attempt_id'],writers[1]['attempt_id'])
        self.assertEqual([r['attempt_number']for r in writers],[1,2])
        self.assertEqual(len(set(r['run_id']for r in receipts)),1)
        self.assertEqual([r['sequence']for r in receipts],list(range(1,len(receipts)+1)))

    def test_enter_elapsed_and_final_duration_use_same_monotonic_start(self):
        callback,rows=self.capture();value={};calls=[]
        @observe_progress
        def run(progress_cb=None):
            def node(state):calls.append(state);return value
            return call_observed_node('writer',node,value)
        with patch('playbook_observation.perf_counter',side_effect=[10,10.0025,10.25]):
            self.assertIs(run(progress_cb=callback),value)
        enter,complete=[row[7]for row in rows]
        self.assertEqual(enter['elapsed_ms'],2.5)
        self.assertNotIn('duration_ms',enter)
        self.assertEqual(complete['duration_ms'],250)
        self.assertEqual(enter['attempt_number'],1)
        self.assertEqual(complete['attempt_number'],1)
        self.assertEqual(enter['attempt_id'],complete['attempt_id'])
        self.assertEqual(enter['timing_source'],'server_monotonic')
        self.assertEqual(calls,[value])

    def test_attempt_ordinals_are_locked_per_node_and_reset_per_run(self):
        callback,rows=self.capture()
        @observe_progress
        def run(progress_cb=None):
            with ThreadPoolExecutor(max_workers=4)as pool:
                work=[pool.submit(copy_context().run,call_observed_node,'writer',lambda state:state,{})for _ in range(24)]
                for future in work:future.result()
            call_observed_node('planner',lambda state:state,{})
        run(progress_cb=callback)
        first=[r[7]for r in rows]
        enters=[r for r in first if r['node']=='writer'and r['phase']=='enter']
        self.assertEqual(sorted(r['attempt_number']for r in enters),list(range(1,25)))
        self.assertEqual(len({r['attempt_id']for r in enters}),24)
        by_attempt={r['attempt_id']:r['attempt_number']for r in enters}
        for r in first:
            if r['node']=='writer':self.assertEqual(r['attempt_number'],by_attempt[r['attempt_id']])
            else:self.assertEqual(r['attempt_number'],1)
        rows.clear();run(progress_cb=callback)
        self.assertNotEqual(first[0]['run_id'],rows[0][7]['run_id'])
        self.assertEqual(min(r[7]['attempt_number']for r in rows),1)

    def test_new_timing_projection_is_bounded_and_allowlisted(self):
        base={'node':'writer','kind':'node','phase':'enter','confirmed':True}
        valid=public_receipt({**base,'elapsed_ms':0,'attempt_number':3,'timing_source':'server_monotonic'})
        self.assertEqual(valid['elapsed_ms'],0)
        self.assertEqual(valid['attempt_number'],3)
        self.assertEqual(valid['timing_source'],'server_monotonic')
        for invalid in [-1,True,math.inf,math.nan,10**1000]:
            self.assertNotIn('elapsed_ms',public_receipt({**base,'elapsed_ms':invalid}))
        for invalid in [0,-1,True,1.5,2**53]:
            self.assertNotIn('attempt_number',public_receipt({**base,'attempt_number':invalid}))
        self.assertNotIn('timing_source',public_receipt({**base,'timing_source':'private arbitrary content'}))

    def test_unobserved_nodes_do_not_read_timing_clock(self):
        value={}
        with patch('playbook_observation.perf_counter',side_effect=AssertionError('unobserved timing')):
            self.assertIs(call_observed_node('writer',lambda state:state,value),value)

    def test_router_receipts_never_claim_node_attempt_timing(self):
        receipt=public_receipt({'node':'route_after_writer','kind':'route','phase':'selected',
                              'confirmed':True,'target':'run_tool','sequence':7,
                              'duration_ms':0,'elapsed_ms':0,'attempt_number':1,
                              'timing_source':'server_monotonic'})
        self.assertEqual(receipt['sequence'],7)
        self.assertEqual(receipt['target'],'run_tool')
        for key in ('duration_ms','elapsed_ms','attempt_number','timing_source'):
            self.assertNotIn(key,receipt)

    def test_public_projection_is_strict_finite_and_safe(self):
        receipt={'id':'abcd:1','run_id':'abcd','node':'route_after_writer','kind':'route','phase':'selected','target':'run_tool','reason':'password=private','confirmed':True,'duration_ms':math.nan,'state':{'secret':'private'},'output_excerpt':{'total_rows':math.inf,'validation_ok':True,'reason_code':'SAFE'}}
        safe=public_receipt(receipt);self.assertEqual(safe['reason'],'route_after_writer returned run_tool')
        self.assertNotIn('private',json.dumps(safe));self.assertNotIn('duration_ms',safe)
        self.assertEqual(safe['output_excerpt'],{'validation_ok':True,'reason_code':'SAFE'})
        self.assertIsNone(public_receipt({'confirmed':True,'kind':'node','node':'unsafe value'}))
        self.assertIsNone(public_receipt({'confirmed':False}))

if __name__=='__main__':unittest.main()


def test_model_task_attribution_uses_actual_node_not_role_or_endpoint():
    from scripts.inference_tasks import InferenceTaskTracker
    from playbook_observation import current_graph_node
    tracker = InferenceTaskTracker()
    def repair(_):
        task = tracker.begin(role='repair', model='assigned-model', node_id='physical-endpoint')
        assert tracker.snapshot()['active'][0]['metrics']['graph_node'] == 'detect_regex_slots'
        tracker.finish(task, success=True, metrics={'graph_node': 'writer', 'eval_count': 12})
        return {}
    call_observed_node('detect_regex_slots', repair, {})
    row = tracker.snapshot()['recent'][0]
    assert row['role'] == 'repair' and row['node_id'] == 'physical-endpoint'
    assert row['metrics']['graph_node'] == 'detect_regex_slots'
    assert current_graph_node() is None
    task = tracker.begin(role='writer', model='outside-graph', node_id='physical-endpoint')
    tracker.finish(task, success=True)
    assert 'graph_node' not in tracker.snapshot()['recent'][0].get('metrics', {})


def test_nested_graph_node_attribution_restores_context_after_failure():
    from playbook_observation import current_graph_node
    def outer(_):
        assert current_graph_node() == 'writer'
        try:
            call_observed_node('validate_regex', lambda _: (_ for _ in ()).throw(ValueError('fixture')), {})
        except ValueError:
            pass
        assert current_graph_node() == 'writer'
        return {}
    call_observed_node('writer', outer, {})
    assert current_graph_node() is None


def test_writer_receipt_projects_the_selected_path_without_the_spl():
    from playbook_observation import public_receipt
    record = {'confirmed': True, 'kind': 'node', 'node': 'writer', 'phase': 'complete',
              'output_excerpt': {'writer_source': 'analytical_plan_compiler', 'query': 'private SPL'}}
    assert public_receipt(record)['output_excerpt'] == {
        'writer_path': 'deterministic', 'writer_source': 'analytical_plan_compiler'}
    record['output_excerpt']['writer_source'] = 'saved_query_library'
    assert public_receipt(record)['output_excerpt']['writer_path'] == 'reused'
    record['node'] = 'planner'
    assert public_receipt(record)['output_excerpt'] == {}
    record['node'] = 'writer'
    record['output_excerpt']['writer_source'] = 'unrecognized_source'
    assert public_receipt(record)['output_excerpt'] == {}
