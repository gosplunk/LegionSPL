"""Real local socket controls for whole-response deadlines; no external services."""
from __future__ import annotations
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import httpx
from scripts.bounded_http import bounded_http_client
from scripts.investigation_context import CANCEL, InvestigationCancelled
from scripts.runtime_config import InvestigationTimeout


class _Server(ThreadingHTTPServer):
    daemon_threads = True


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def do_POST(self):
        body=self.rfile.read(int(self.headers.get('Content-Length','0')))
        self.server.requests.append((self.path,body))
        if self.path in ('/mcp','/mcp-incomplete'):
            method=json.loads(body).get('method')
            if method == 'initialize':
                raw=b'{"result":{}}';self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw);self.wfile.flush();return
        try:
            if self.path == '/headers':
                for chunk in (b'HTTP/1.1 200 OK\r\n',b'Content-Length: 2\r\n',b'X-Drip: '):
                    self.connection.sendall(chunk);time.sleep(.07)
                for _ in range(30):
                    self.connection.sendall(b'x');time.sleep(.05)
                return
            self.send_response(200);self.send_header('Content-Length','100');self.end_headers()
            if self.path in ('/incomplete','/mcp-incomplete'):
                self.wfile.write(b'{');self.wfile.flush();self.close_connection=True;return
            for _ in range(30):
                self.wfile.write(b' ');self.wfile.flush();time.sleep(.05)
        except (BrokenPipeError,ConnectionResetError,OSError):pass


class BoundedHttpLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=_Server(('127.0.0.1',0),_Handler);cls.server.requests=[]
        cls.thread=threading.Thread(target=cls.server.serve_forever,kwargs={'poll_interval':.02},daemon=True);cls.thread.start()
        cls.url=f'http://127.0.0.1:{cls.server.server_port}'
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join(timeout=1)
    def setUp(self):self.server.requests.clear()

    def test_transport_layout_change_fails_closed(self):
        from scripts.bounded_http import DeadlineHTTPTransport
        with patch.object(httpx.HTTPTransport,'__init__',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'deadline_transport_backend_unavailable'):
                DeadlineHTTPTransport(deadline=time.monotonic()+1)

    def test_proxy_and_no_proxy_routes_preserve_same_deadline_adapter(self):
        import scripts.bounded_http as bounded
        proxies={'all://':'http://proxy.fixture:8080','all://127.0.0.1':None}
        with patch.object(bounded,'get_environment_proxies',return_value=proxies),patch.object(bounded,'DeadlineHTTPTransport') as transport,patch.object(bounded.httpx,'Client') as client:
            bounded.bounded_http_client(timeout=2,connect_timeout=.4,trust_env=True)
        self.assertEqual(transport.call_count,2)
        self.assertEqual(transport.call_args_list[0].kwargs['deadline'],transport.call_args_list[1].kwargs['deadline'])
        self.assertEqual(transport.call_args_list[1].kwargs['proxy'],'http://proxy.fixture:8080')
        self.assertIsNone(client.call_args.kwargs['mounts']['all://127.0.0.1'])
        self.assertEqual(client.call_args.kwargs['timeout'].connect,.4)
        with patch.object(bounded,'get_environment_proxies') as proxy_lookup,patch.object(bounded.httpx,'Client'):
            bounded.bounded_http_client(timeout=1,trust_env=False)
        proxy_lookup.assert_not_called()

    def test_drip_headers_and_body_cannot_extend_total_deadline(self):
        for path in ('/headers','/body'):
            with self.subTest(path=path):
                started=time.monotonic()
                with bounded_http_client(timeout=.24,trust_env=False) as client:
                    with self.assertRaises((InvestigationTimeout,httpx.TimeoutException)):
                        client.post(self.url+path,json={})
                self.assertLess(time.monotonic()-started,.7)
        self.assertEqual(len(self.server.requests),2)

    def test_cancel_interrupts_same_socket_read_without_new_request(self):
        event=threading.Event();token=CANCEL.set(event);timer=threading.Timer(.12,event.set)
        try:
            timer.start();started=time.monotonic()
            with bounded_http_client(timeout=3,trust_env=False) as client:
                with self.assertRaises(InvestigationCancelled):client.post(self.url+'/body',json={})
            self.assertLess(time.monotonic()-started,.7)
            self.assertEqual(len(self.server.requests),1)
        finally:
            timer.cancel();CANCEL.reset(token)

    def test_incomplete_body_is_not_accepted_or_retried(self):
        with bounded_http_client(timeout=1,trust_env=False) as client:
            with self.assertRaises(httpx.RemoteProtocolError):client.post(self.url+'/incomplete',json={})
        self.assertEqual(len(self.server.requests),1)

    def test_actual_mcp_tool_response_timeout_is_ambiguous_and_never_resubmitted(self):
        from scripts import minimal_question_to_answer as minimal
        with patch.object(minimal,'get_splunk_mcp_url',return_value=self.url+'/mcp'),patch.object(minimal,'_mcp_headers',return_value={}):
            started=time.monotonic()
            with self.assertRaises(minimal.MCPRequestTimeout) as raised:
                minimal._run_mcp_tool('splunk_run_query',{'query':'search index=fixture | stats count'},timeout_seconds=.3,max_attempts=3)
        self.assertLess(time.monotonic()-started,.8)
        self.assertTrue(raised.exception.terminal_metadata['execution_may_have_started'])
        self.assertEqual(raised.exception.attempts,1)
        methods=[json.loads(body)['method'] for _,body in self.server.requests]
        self.assertEqual(methods,['initialize','tools/call'])

    def test_actual_mcp_lost_partial_response_records_unknown_outcome_without_retry(self):
        from scripts import minimal_question_to_answer as minimal
        with patch.object(minimal,'get_splunk_mcp_url',return_value=self.url+'/mcp-incomplete'),patch.object(minimal,'_mcp_headers',return_value={}):
            with self.assertRaises(minimal.MCPTransportFailure) as raised:
                minimal._run_mcp_tool('splunk_run_query',{'query':'search index=fixture | stats count'},timeout_seconds=1,max_attempts=3)
        self.assertTrue(raised.exception.terminal_metadata['execution_may_have_started'])
        self.assertEqual(raised.exception.terminal_metadata['outcome'],'unknown')
        methods=[json.loads(body)['method'] for _,body in self.server.requests]
        self.assertEqual(methods,['initialize','tools/call'])

    def test_native_ollama_incomplete_body_retains_failure_record_and_single_dispatch(self):
        from types import SimpleNamespace
        import ollama_client
        from inference_tasks import InferenceTaskTracker
        node=SimpleNamespace(id='fixture',ollama_url=self.url)
        registry=SimpleNamespace(primary=lambda:node,list=lambda **kwargs:[node])
        tracker=InferenceTaskTracker()
        from scripts.tests.inference_capability_fixtures import declared_ollama_capabilities
        capabilities = declared_ollama_capabilities()
        # /api/chat takes the drip-body branch; no real model or inference host.
        with patch.object(ollama_client,'TASK_TRACKER',tracker),patch.object(ollama_client,'NodeRegistry',return_value=registry), patch(
            'scripts.inference_capabilities.resolve_capabilities', return_value=capabilities):
            started=time.monotonic()
            with self.assertRaises((InvestigationTimeout,httpx.TimeoutException)):
                ollama_client.call_ollama_json(model='fixture-only',system_prompt='control',user_payload={},host=self.url,timeout=.25,trust_env=False,call_role='writer')
        self.assertLess(time.monotonic()-started,.8)
        self.assertEqual(len(self.server.requests),1)
        self.assertEqual(self.server.requests[0][0], '/api/chat')
        record=tracker.snapshot()['recent'][0]
        self.assertFalse(record['success'])
        self.assertTrue(record['completed_at'])
        self.assertEqual(record['metrics']['request_timeout_seconds'],.25)
        self.assertNotIn('done',record['metrics'])

if __name__=='__main__':unittest.main()
