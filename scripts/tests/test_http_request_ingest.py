"""Actual local Handler POST ingestion with controlled auth and no inference."""
import json
import os
import socket
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from scripts.investigation_context import DEADLINE, MODELS
import scripts.runtime_config
from scripts.tests.test_web_ui_pivots import wus


class _QuietHandler(wus.Handler):
    def log_message(self, *args): pass


class HttpRequestIngestTests(unittest.TestCase):
    def setUp(self):
        self.server=ThreadingHTTPServer(('127.0.0.1',0),_QuietHandler)
        self.server.daemon_threads=True
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':.02},daemon=True);self.thread.start()
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=1)

    def _request(self, body, *, partial=False, delay=0):
        with socket.create_connection(('127.0.0.1',self.server.server_port),timeout=2) as sock:
            length=len(body)+10 if partial else len(body)
            sock.sendall(f'POST /api/ask HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n'.encode())
            if delay:
                sock.sendall(body[:1]);time.sleep(delay);sock.sendall(body[1:])
            else:sock.sendall(body)
            if partial:sock.shutdown(socket.SHUT_WR)
            raw=b''
            while True:
                chunk=sock.recv(65536)
                if not chunk:break
                raw+=chunk
        header,content=raw.split(b'\r\n\r\n',1)
        return int(header.split()[1]),json.loads(content)

    def test_complete_body_consumes_same_lifetime_before_graph_and_postprocessing(self):
        observed={}
        def execute(parsed,user):
            observed['remaining']=DEADLINE.get()-time.monotonic();observed['models']=dict(MODELS.get())
            return {'result':{'execution_status':'not_executed','supported':False}}
        with patch.dict(os.environ,{'AGTSMITH_INVESTIGATION_TIMEOUT_SEC':'.6'}),patch.object(wus,'_first_run_setup_required',return_value=False),patch.object(_QuietHandler,'_require_auth',return_value=True),patch.object(_QuietHandler,'_authenticated_user',return_value={'username':'fixture','role':'admin'}),patch.object(wus,'_parse_ask_request_data',return_value=({'question':'fixture'},None)),patch.object(wus,'_execute_ask_request',side_effect=execute) as call:
            status,body=self._request(b'{"question":"fixture"}',delay=.12)
        self.assertEqual(status,200);self.assertEqual(call.call_count,1)
        self.assertGreater(observed['remaining'],0);self.assertLess(observed['remaining'],.5)
        self.assertTrue(observed['models'])

    def test_incomplete_body_never_reaches_investigation(self):
        with patch.object(wus,'_first_run_setup_required',return_value=False),patch.object(_QuietHandler,'_require_auth',return_value=True),patch.object(wus,'_execute_ask_request') as call:
            status,body=self._request(b'{',partial=True)
        self.assertEqual(status,400);self.assertEqual(body['code'],'REQUEST_AMBIGUOUS');call.assert_not_called()

    def test_waiting_body_times_out_before_dispatch_and_reports_component(self):
        with patch.dict(os.environ,{'AGTSMITH_INVESTIGATION_TIMEOUT_SEC':'.15'}),patch.object(wus,'_first_run_setup_required',return_value=False),patch.object(_QuietHandler,'_require_auth',return_value=True),patch.object(wus,'_execute_ask_request') as call:
            started=time.monotonic()
            with socket.create_connection(('127.0.0.1',self.server.server_port),timeout=2) as sock:
                sock.sendall(b'POST /api/ask HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{')
                raw=b''
                while True:
                    chunk=sock.recv(65536)
                    if not chunk:break
                    raw+=chunk
            elapsed=time.monotonic()-started
        header,content=raw.split(b'\r\n\r\n',1);body=json.loads(content)
        self.assertIn(b'408',header);self.assertEqual(body['code'],'TIMEOUT')
        self.assertEqual(body['timeout_component'],'request_body');self.assertLess(elapsed,.6);call.assert_not_called()

if __name__=='__main__':unittest.main()
