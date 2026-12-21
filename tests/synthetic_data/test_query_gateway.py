import http.client
import json
import multiprocessing
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from services.synthetic_data.query_gateway import (
    API_VERSION, GatewayRejected, MockQueryGateway, UnixGatewayClient,
    _Handler, _Server, _UnixHTTPConnection, serve_mock, validate_scoped_query,
    verify_effective_search_identity,
)
from services.synthetic_data.admin import realize
from legionlab.composition.compiler import normalize
from legionlab.factory.engine import Definition
from legionlab.factory.semantics import mutations, pipeline

JOB = "sdj_" + "a" * 32
BASE = f'search index=legionbench_dev source="legionlab/{JOB}/ll1_alpha"'


def request(spl=BASE + " | stats count AS n", **changes):
    body = {"api_version": API_VERSION, "job_id": JOB, "index": "legionbench_dev",
            "spl": spl, "timeout_seconds": 30, "app_context": None}
    body.update(changes)
    return body


class QueryBoundaryTests(unittest.TestCase):
    def test_current_factory_reference_and_mutation_queries_fit_owned_contract(self):
        for complexity, count in (("SIMPLE", 2), ("MODERATE", 6), ("ADVERSARIAL", 10)):
            with self.subTest(complexity=complexity):
                environment = realize(Definition(seed=42, complexity=complexity, source_count=count),
                                      1700000000)
                prefix = f'legionlab/{JOB}/{environment["environment_id"]}_*'
                base = f'search index=legionbench_dev source="{prefix}" | ' + normalize(environment["sources"])
                queries = [base + " | " + variant for task in environment["tasks"]
                           for variant in (pipeline(task["operation"]),
                                           *(item["pipeline"] for item in mutations(task["operation"]))) ]
                self.assertGreater(len(queries), 0)
                for query in queries:
                    self.assertEqual(JOB, validate_scoped_query(request(query)).job_id)

    def test_owned_scope_and_existing_qualification_shape(self):
        examples = (
            BASE + " | eval legionlab_epoch=_time | table _raw index source sourcetype host splunk_server",
            BASE + " | stats count AS value by entity | rename entity AS entity | sort 0 entity",
            f'search index=legionbench_dev source="legionlab/{JOB}/*" | stats count AS n',
            f'search index=legionbench_dev source="legionlab/{JOB}/env_*" | rex field=_raw "user=(?<user>[a-z]+)" | stats count by user',
            BASE + " eventtype=profile_auth tag=authentication | stats count AS count",
        )
        for query in examples:
            with self.subTest(query=query):
                self.assertEqual(JOB, validate_scoped_query(request(query)).job_id)

    def test_destructive_out_of_scope_and_parser_bypasses_are_denied(self):
        bad = (
            BASE + " | collect index=main",
            BASE + " | mcollect index=legionbench_dev",
            BASE + " | outputlookup /tmp/answer.csv",
            BASE + " | delete",
            BASE + " | map search=\"index=main\"",
            BASE + " | rest /services/server/info",
            BASE + " | inputlookup passwords.csv",
            BASE + " | sendemail to=x@example.invalid",
            BASE + " | outputcsv answer.csv",
            BASE + " [ search index=main ] | stats count",
            BASE + " | eval x=`dangerous` | stats count",
            BASE + " ; search index=main | stats count",
            BASE + "\n| collect index=main",
            BASE + " | eval x=\"a\\|collect\" | stats count",
            BASE + " | stats count /* hidden */",
            BASE + " | stats count # comment",
            BASE + " ｜ stats count",
            BASE.replace("legionbench_dev", "main") + " | stats count",
            BASE.replace("legionbench_dev", "legionbench_train") + " | stats count",
            BASE.replace(JOB, "sdj_" + "b" * 32) + " | stats count",
            BASE.replace("ll1_alpha", "../other") + " | stats count",
            BASE.replace("legionlab/", "operational/") + " | stats count",
            BASE.replace("ll1_alpha", "*") + " | COLLECT index=main",
        )
        for query in bad:
            with self.subTest(query=query):
                with self.assertRaises(GatewayRejected):
                    validate_scoped_query(request(query))
        for malformed in (
            request(index="main"), request(index="legionbench_train"),
            request(job_id="sdj_" + "b" * 32), request(timeout_seconds=True),
            request(timeout_seconds=61), request(spl=BASE + " | stats count" + " " * 12001),
            request(app_context="search/../admin"), dict(request(), admin_token="never-accepted"),
        ):
            with self.subTest(malformed=malformed.get("index")):
                with self.assertRaises(GatewayRejected):
                    validate_scoped_query(malformed)

    def test_effective_splunk_identity_must_be_intrinsically_restricted(self):
        minimal = {"username": "synthetic_reader", "roles": ["synthetic_reader"],
                   "allowed_indexes": ["legionbench_dev"], "capabilities": ["search"],
                   "imported_roles": []}
        self.assertTrue(verify_effective_search_identity(minimal))
        for change in (
            {"capabilities": ["search", "run_collect"]},
            {"capabilities": ["search", "run_mcollect"]},
            {"capabilities": ["search", "edit_own_objects"]},
            {"allowed_indexes": ["legionbench_dev", "main"]},
            {"roles": ["synthetic_reader", "user"]},
            {"imported_roles": ["user"]},
        ):
            with self.subTest(change=change):
                self.assertFalse(verify_effective_search_identity(dict(minimal, **change)))

    def test_mock_mode_never_returns_native_rows(self):
        gateway = MockQueryGateway()
        self.assertFalse(gateway.native_ready)
        self.assertEqual(JOB, gateway.validate(request()).job_id)
        with self.assertRaisesRegex(GatewayRejected, "NATIVE_EXECUTION_DISABLED"):
            gateway.execute(request())
        with self.assertRaises(GatewayRejected):
            MockQueryGateway("legionbench_train")

    def test_private_unix_http_boundary_rejects_execution_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as root:
            os.chmod(root, 0o700)
            path = str(Path(root) / "query.sock")
            server = _Server(path, _Handler)
            server.gateway = MockQueryGateway()
            os.chmod(path, 0o600)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = UnixGatewayClient(path)
                self.assertFalse(client.native_ready)
                with self.assertRaises(GatewayRejected):
                    client.execute(request())
                conn = _UnixHTTPConnection(path, 5)
                conn.request("POST", "/v1/validate", json.dumps(request()).encode(),
                             {"Content-Type": "application/json"})
                response = conn.getresponse()
                result = json.loads(response.read())
                self.assertEqual(200, response.status)
                self.assertEqual("MOCK", result["mode"])
                self.assertFalse(result["native"])
                self.assertNotIn("rows", result)
                conn.close()

                wire = json.dumps(request())[:-1] + ',"index":"main"}'
                conn = _UnixHTTPConnection(path, 5)
                conn.request("POST", "/v1/validate", wire.encode(),
                             {"Content-Type": "application/json"})
                response = conn.getresponse()
                self.assertEqual(400, response.status)
                self.assertEqual("QUERY_REJECTED", json.loads(response.read())["error"])
                conn.close()

                for bad_query in (BASE + " | collect index=main",
                                  BASE + " [ search index=main ] | stats count"):
                    conn = _UnixHTTPConnection(path, 5)
                    conn.request("POST", "/v1/execute", json.dumps(request(bad_query)).encode(),
                                 {"Content-Type": "application/json"})
                    response = conn.getresponse()
                    self.assertEqual(400, response.status)
                    self.assertEqual("QUERY_REJECTED", json.loads(response.read())["error"])
                    conn.close()

                conn = _UnixHTTPConnection(path, 5)
                conn.request("DELETE", "/v1/execute")
                response = conn.getresponse()
                self.assertEqual(405, response.status)
                response.read()
                conn.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_gateway_recovers_stale_socket_but_refuses_second_listener(self):
        with tempfile.TemporaryDirectory() as root:
            os.chmod(root, 0o700)
            path = str(Path(root) / "query.sock")
            stale = socket.socket(socket.AF_UNIX)
            stale.bind(path)
            stale.close()
            os.chmod(path, 0o600)
            first = multiprocessing.Process(target=serve_mock, args=(path,))
            first.start()
            try:
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    if first.is_alive() and Path(path).exists():
                        try:
                            if UnixGatewayClient(path)._call("/v1/status")["mode"] == "MOCK":
                                break
                        except GatewayRejected:
                            pass
                    time.sleep(0.05)
                else:
                    self.fail("Mock gateway did not recover its stale socket")
                with self.assertRaisesRegex(GatewayRejected, "already active"):
                    serve_mock(path)
            finally:
                first.terminate()
                first.join(timeout=3)
            second = multiprocessing.Process(target=serve_mock, args=(path,))
            second.start()
            try:
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    if second.is_alive():
                        try:
                            if UnixGatewayClient(path)._call("/v1/status")["mode"] == "MOCK":
                                break
                        except GatewayRejected:
                            pass
                    time.sleep(0.05)
                else:
                    self.fail("Mock gateway did not restart after interrupted process")
            finally:
                second.terminate()
                second.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
