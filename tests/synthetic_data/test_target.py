import hashlib
import os
import ssl
import stat
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from services.synthetic_data.target import (
    AmbiguousDelivery, CredentialBundle, CredentialStore, NativeSplunk,
    TargetError, TargetPolicy, _entry_named, preflight, validate_trusted_spl,
)
from services.synthetic_data.query_gateway import GatewayRejected, MockQueryGateway

SEARCH = "https://splunk.example.invalid:8089"
HEC = "https://splunk.example.invalid:8088"
CA = "-----BEGIN CERTIFICATE-----\n" + "A" * 120 + "\n-----END CERTIFICATE-----\n"


def policy(**changes):
    values = dict(connection_id="fixture", search_url=SEARCH, hec_url=HEC,
                  classification="dedicated_lab", approved_indexes=("legionbench_dev",),
                  approved_by="fixture-admin", approved_at=time.time() - 1,
                  hec_input_name="synthetic_dev", retention_ceiling_seconds=604800)
    values.update(changes)
    return TargetPolicy(**values)


def credentials():
    return CredentialBundle("s" * 48, "i" * 48, "h" * 48, CA)


class FakeClient:
    def __init__(self, *, index_present=True, broad_hec=False):
        self.index_present, self.broad_hec = index_present, broad_hec

    def rest(self, path, *, role="inspection", endpoint=None):
        if path.startswith("/services/server/info"):
            content = {"version": "10.0.1", "serverName": "lab", "guid": "id"}
        elif path.startswith("/services/apps/local"):
            return {"entry": [{"name": "Splunk_TA_aws", "content": {"version": "1"}}]}
        elif path.startswith("/services/saved/sourcetypes"):
            return {"entry": [{"name": "aws:cloudtrail"}]}
        elif path.startswith("/services/saved/searches") or path.startswith("/services/datamodel/model"):
            return {"entry": []}
        elif path.startswith("/services/data/indexes/"):
            if not self.index_present:
                raise TargetError("not on search head")
            content = {"frozenTimePeriodInSecs": "604800", "maxTotalDataSizeMB": "1024", "disabled": "0"}
        elif "data/inputs/http/" in path:
            content = {"indexes": ["legionbench_dev", "main"] if self.broad_hec else ["legionbench_dev"],
                       "useACK": "1", "disabled": "0", "token": "h" * 48}
            return {"entry": [{"name": "synthetic_dev", "content": content}]}
        elif path.startswith("/services/authentication/current-context"):
            content = {"username": "synthetic_reader", "roles": ["synthetic_reader"]}
        elif path.startswith("/services/authorization/roles/"):
            content = {"srchIndexesAllowed": ["legionbench_dev"], "capabilities": ["search"]}
        else:
            raise AssertionError(path)
        name = "legionbench_dev" if path.startswith("/services/data/indexes/") else "synthetic_reader" if path.startswith("/services/authorization/roles/") else None
        return {"entry": [{"name": name, "content": content}]}

    def _request(self, endpoint, path, *, role="inspection", **kwargs):
        assert endpoint == HEC and path == "/services/collector/health" and role == "hec"
        return {"code": 17}


class TargetSafetyTests(unittest.TestCase):
    def test_credentials_are_encrypted_private_and_separate(self):
        with tempfile.TemporaryDirectory() as root:
            key = Path(root) / "config" / "key"
            secret = Path(root) / "artifacts" / "credentials.enc"
            store = CredentialStore(key, secret)
            receipt = store.provision(credentials())
            self.assertTrue(receipt["encrypted"])
            self.assertNotIn(b"s" * 48, secret.read_bytes())
            self.assertEqual(0o600, stat.S_IMODE(secret.stat().st_mode))
            self.assertEqual(0o600, stat.S_IMODE(key.stat().st_mode))
            self.assertEqual(credentials(), store.load())
            with self.assertRaises(TargetError):
                store.provision(credentials())

    def test_policy_requires_exact_connection_and_dedicated_indexes(self):
        policy().validate(SEARCH)
        with self.assertRaises(TargetError):
            policy(approved_indexes=("main",)).validate(SEARCH)
        with self.assertRaises(TargetError):
            policy(classification="unknown").validate(SEARCH)
        with self.assertRaises(TargetError):
            policy().validate("https://other.example.invalid:8089")
        policy(hec_input_name="http://legionlab_v1").validate(SEARCH)

    def test_legacy_ca_compatibility_requires_pinned_name(self):
        strict = int(ssl.VERIFY_X509_STRICT)
        ordinary = NativeSplunk(policy(), credentials(), configured_connection_url=SEARCH)
        pinned = NativeSplunk(policy(tls_server_names={SEARCH: "SplunkServerDefaultCert"},
                                     tls_leaf_pins={SEARCH: "a" * 64}),
                              credentials(), configured_connection_url=SEARCH)
        with patch("services.synthetic_data.target.ssl.create_default_context") as factory:
            factory.return_value.verify_flags = strict | int(ssl.VERIFY_X509_TRUSTED_FIRST)
            self.assertTrue(ordinary._tls_context(SEARCH).verify_flags & strict)
            factory.return_value.verify_flags = strict | int(ssl.VERIFY_X509_TRUSTED_FIRST)
            self.assertFalse(pinned._tls_context(SEARCH).verify_flags & strict)
            factory.return_value.verify_flags = strict | int(ssl.VERIFY_X509_TRUSTED_FIRST)
            self.assertTrue(pinned._tls_context(HEC).verify_flags & strict)

    def test_hec_scope_response_must_match_exact_name(self):
        with self.assertRaises(TargetError):
            _entry_named({"entry": [{"name": "other", "content": {"indexes": ["legionbench_dev"]}}]}, "http://legionlab_v1")

    def test_only_owned_read_only_spl_is_accepted(self):
        valid = 'search index=legionbench_dev source="legionlab/run/env_*" | stats count AS value by sourcetype'
        validate_trusted_spl(valid, ("legionbench_dev",))
        validate_trusted_spl('search index=legionbench_dev source="legionlab/run/env_auth" eventtype=profile_auth tag=authentication | stats count AS count',
                             ("legionbench_dev",))
        for query in (
            valid.replace("stats", "collect"),
            valid.replace("stats", "mcollect"),
            valid.replace("stats", "outputlookup"),
            valid.replace("stats", "delete"),
            valid.replace("stats", "map"),
            valid.replace("stats", "outputcsv"),
            valid.replace("legionbench_dev", "main"),
            valid.replace("legionbench_dev", "legionbench_train"),
            valid.replace("legionlab/run/env_*", "operational/*"),
            valid + " | rest /services/server/info",
            valid + " [ search index=main ]",
            valid + " ; search index=main",
            valid.replace(" | stats", " eventtype=profile_auth tag=production | stats"),
        ):
            with self.assertRaises(TargetError):
                validate_trusted_spl(query, ("legionbench_dev",))

    def test_preflight_fails_closed_for_unobserved_peer_policy_or_broad_hec(self):
        missing = preflight(policy(), credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",), local_free_bytes=8 * 1024 ** 3,
                            client=FakeClient(index_present=False))
        self.assertFalse(missing["ready"])
        self.assertIn("EFFECTIVE_INDEX_POLICY_UNVERIFIED:legionbench_dev", missing["blockers"])
        broad = preflight(policy(), credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",), local_free_bytes=8 * 1024 ** 3,
                          client=FakeClient(broad_hec=True))
        self.assertFalse(broad["ready"])
        self.assertIn("HEC_SCOPE_OR_IDENTITY_UNVERIFIED", broad["blockers"])
        self.assertFalse(broad["physical_expiration_verified"])

    def test_ready_receipt_requires_current_evidence_and_disk(self):
        ready = preflight(policy(), credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",), local_free_bytes=8 * 1024 ** 3,
                          client=FakeClient())
        self.assertTrue(ready["ready"])
        self.assertEqual([], ready["blockers"])
        low = preflight(policy(), credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",), local_free_bytes=1024, client=FakeClient())
        self.assertFalse(low["ready"])
        self.assertIn("LOCAL_DISK_PRESSURE", low["blockers"])
        low_override = preflight(policy(), credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",),
                                 minimum_free_bytes=0, local_free_bytes=1024, client=FakeClient())
        self.assertIn("LOCAL_DISK_PRESSURE", low_override["blockers"])

    def test_exact_builtin_auto_kv_can_be_pending_native_extraction(self):
        built_in = preflight(policy(), credentials(), SEARCH,
                             required_sourcetypes=("labforge:auth:kv:v1",),
                             local_free_bytes=8 * 1024 ** 3, client=FakeClient())
        self.assertTrue(built_in["ready"], built_in["blockers"])
        self.assertEqual("builtin_auto_kv_pending_native", built_in["sourcetype_capabilities"]["labforge:auth:kv:v1"])
        unknown = preflight(policy(), credentials(), SEARCH,
                            required_sourcetypes=("labforge:unknown:kv:v1",),
                            local_free_bytes=8 * 1024 ** 3, client=FakeClient())
        self.assertFalse(unknown["ready"])
        self.assertIn("REQUIRED_SOURCETYPE_UNAVAILABLE", unknown["blockers"])

    def test_cluster_peer_count_does_not_prove_peer_identity(self):
        peer_url = "https://peer.example.invalid:8089"
        manager_url = "https://manager.example.invalid:8089"

        class ClusterClient(FakeClient):
            def rest(self, path, *, role="inspection", endpoint=None):
                if path.startswith("/services/server/info") and endpoint == peer_url:
                    return {"entry": [{"content": {"guid": "actual-peer-guid"}}]}
                if path.startswith("/services/cluster/manager/health"):
                    return {"entry": [{"content": {key: "1" for key in (
                        "all_peers_are_up", "replication_factor_met", "search_factor_met",
                        "all_data_is_searchable", "no_fixup_tasks_in_progress")}}]}
                if path.startswith("/services/cluster/manager/peers"):
                    return {"entry": [{"name": "different-peer-guid", "content": {}}]}
                return super().rest(path, role=role, endpoint=endpoint)

        target = policy(indexer_urls=(peer_url,), manager_url=manager_url)
        receipt = preflight(target, credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",),
                            local_free_bytes=8 * 1024 ** 3, client=ClusterClient())
        self.assertFalse(receipt["ready"])
        self.assertIn("CLUSTER_PEER_IDENTITY_UNVERIFIED", receipt["blockers"])

    def test_search_role_inheritance_must_be_verified(self):
        class InheritedRoleClient(FakeClient):
            def rest(self, path, *, role="inspection", endpoint=None):
                if path.startswith("/services/authorization/roles/"):
                    return {"entry": [{"name": "synthetic_reader", "content": {
                        "srchIndexesAllowed": ["legionbench_dev"], "capabilities": ["search"],
                        "imported_roles": ["user"]}}]}
                return super().rest(path, role=role, endpoint=endpoint)

        receipt = preflight(policy(), credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",),
                            local_free_bytes=8 * 1024 ** 3, client=InheritedRoleClient())
        self.assertFalse(receipt["ready"])
        self.assertIn("SEARCH_CREDENTIAL_NOT_SCOPED", receipt["blockers"])

    def test_search_role_extra_effective_capability_is_not_read_only(self):
        class BroadRoleClient(FakeClient):
            def rest(self, path, *, role="inspection", endpoint=None):
                if path.startswith("/services/authorization/roles/"):
                    return {"entry": [{"name": "synthetic_reader", "content": {
                        "srchIndexesAllowed": ["legionbench_dev"],
                        "capabilities": ["search", "run_collect"]}}]}
                return super().rest(path, role=role, endpoint=endpoint)

        receipt = preflight(policy(), credentials(), SEARCH,
                            required_sourcetypes=("aws:cloudtrail",),
                            local_free_bytes=8 * 1024 ** 3, client=BroadRoleClient())
        self.assertFalse(receipt["ready"])
        self.assertIn("SEARCH_CREDENTIAL_NOT_SCOPED", receipt["blockers"])

    def test_scheduled_search_review_is_bound_to_current_inventory(self):
        class RiskClient(FakeClient):
            def __init__(self, name):
                super().__init__()
                self.name = name
            def rest(self, path, *, role="inspection", endpoint=None):
                if path.startswith("/services/saved/searches"):
                    return {"entry": [{"name": self.name, "content": {"is_scheduled": "1", "disabled": "0"}}]}
                return super().rest(path, role=role, endpoint=endpoint)

        observed = preflight(policy(), credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",),
                             local_free_bytes=8 * 1024 ** 3, client=RiskClient("alert-a"))
        self.assertFalse(observed["ready"])
        reviewed = policy(risk_reviewed_by="fixture-admin", risk_reviewed_at=time.time(),
                          risk_inventory_hash=observed["risk_inventory_hash"])
        same = preflight(reviewed, credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",),
                         local_free_bytes=8 * 1024 ** 3, client=RiskClient("alert-a"))
        self.assertTrue(same["ready"], same["blockers"])
        changed = preflight(reviewed, credentials(), SEARCH, required_sourcetypes=("aws:cloudtrail",),
                            local_free_bytes=8 * 1024 ** 3, client=RiskClient("alert-b"))
        self.assertFalse(changed["ready"])
        self.assertIn("SCHEDULED_SEARCH_OR_CIM_RISK_UNREVIEWED", changed["blockers"])

    def test_native_search_cannot_exceed_policy_timeout(self):
        transport = NativeSplunk(policy(max_search_seconds=10), credentials(), configured_connection_url=SEARCH)
        transport._preflight_ready = True
        with self.assertRaises(TargetError):
            transport.search('search index=legionbench_dev source="legionlab/run/env_auth" | stats count', timeout_seconds=30)

    def test_live_transport_requires_same_instance_preflight(self):
        transport = NativeSplunk(policy(), credentials(), configured_connection_url=SEARCH)
        with self.assertRaises(TargetError):
            transport.search('search index=legionbench_dev source="legionlab/run/env_auth" | stats count')
        with self.assertRaises(TargetError):
            transport.hec_batch([], str(uuid.uuid4()))
        transport._preflight_ready = True
        with self.assertRaises(TargetError):
            transport.search('search index=legionbench_dev source="legionlab/run/env_auth" | stats count',
                             app_context="Splunk_TA_aws")

    def test_verified_app_context_is_bound_at_gateway_without_direct_search_rest(self):
        class VerifiedGateway:
            native_ready = True

            def __init__(self):
                self.calls = []

            def execute(self, request):
                self.calls.append(request)
                return {"mode": "NATIVE_VERIFIED", "native": True,
                        "job_id": request["job_id"], "index": request["index"],
                        "query_sha256": hashlib.sha256(request["spl"].encode()).hexdigest(),
                        "rows": [{"count": "1"}]}

        class ReadyNative(NativeSplunk):
            def __init__(self):
                self.gateway = VerifiedGateway()
                super().__init__(policy(), credentials(), configured_connection_url=SEARCH,
                                 query_gateway=self.gateway)
                self.paths = []
                self.bind_query_scope("sdj_" + "a" * 32, "legionbench_dev")

            def rest(self, path, *, role="inspection", endpoint=None):
                return FakeClient().rest(path, role=role, endpoint=endpoint)

            def _request(self, endpoint, path, *, role="inspection", **kwargs):
                self.paths.append(path)
                if path == "/services/collector/health":
                    return {"code": 17}
                raise AssertionError(path)

        transport = ReadyNative()
        receipt = preflight(transport.policy, transport.credentials, SEARCH,
                            required_sourcetypes=("aws:cloudtrail",), required_apps=("Splunk_TA_aws",),
                            local_free_bytes=8 * 1024 ** 3, client=transport)
        self.assertTrue(receipt["ready"], receipt["blockers"])
        rows = transport.search('search index=legionbench_dev source="legionlab/sdj_' + "a" * 32 + '/env_auth" | stats count',
                                app_context="Splunk_TA_aws")
        self.assertEqual([{"count": "1"}], rows)
        self.assertEqual("Splunk_TA_aws", transport.gateway.calls[0]["app_context"])
        self.assertEqual([], [path for path in transport.paths if "search/jobs" in path])

    def test_direct_search_rest_and_admin_dispatch_are_forbidden(self):
        transport = NativeSplunk(policy(), credentials(), configured_connection_url=SEARCH,
                                 query_gateway=MockQueryGateway())
        for role in ("search", "inspection"):
            with self.subTest(role=role):
                with self.assertRaises(TargetError):
                    transport._request(SEARCH, "/services/search/jobs?output_mode=json", role=role,
                                       data=b"search=|delete", method="POST")
        with self.assertRaises(TargetError):
            transport._request(SEARCH, "/services/data/indexes/main", role="inspection")
        with self.assertRaises(TargetError):
            transport._request(SEARCH, "/services/data/indexes/legionbench_train", role="inspection")

    def test_mock_gateway_blocks_native_search_and_preflight(self):
        class MockNative(NativeSplunk):
            def rest(self, path, *, role="inspection", endpoint=None):
                return FakeClient().rest(path, role=role, endpoint=endpoint)

            def _request(self, endpoint, path, *, role="inspection", **kwargs):
                return FakeClient()._request(endpoint, path, role=role, **kwargs)

        transport = MockNative(policy(), credentials(), configured_connection_url=SEARCH,
                               query_gateway=MockQueryGateway())
        receipt = preflight(transport.policy, transport.credentials, SEARCH,
                            required_sourcetypes=("aws:cloudtrail",), local_free_bytes=8 * 1024 ** 3,
                            client=transport)
        self.assertFalse(receipt["ready"])
        self.assertIn("QUERY_GATEWAY_NATIVE_IDENTITY_UNVERIFIED", receipt["blockers"])
        self.assertFalse(transport._preflight_ready)
        with self.assertRaises(TargetError):
            transport.hec_batch([], str(uuid.uuid4()))
        transport.bind_query_scope("sdj_" + "a" * 32, "legionbench_dev")
        transport._preflight_ready = True
        with self.assertRaises(TargetError):
            transport.search('search index=legionbench_dev source="legionlab/sdj_' + "a" * 32 + '/env_auth" | stats count')

    def test_hec_ack_must_be_observed_and_ambiguous_batch_stops(self):
        class FakeNative(NativeSplunk):
            def __init__(self, answers):
                super().__init__(policy(), credentials(), configured_connection_url=SEARCH)
                self.answers = iter(answers)
                self._preflight_ready = True

            def _hec_request(self, path, body, channel):
                return next(self.answers)

        event = {"time": int(time.time()) - 30, "event": "synthetic", "index": "legionbench_dev",
                 "sourcetype": "aws:cloudtrail", "host": "synthetic-host", "source": "legionlab/run/env_auth"}
        good = FakeNative([{"code": 0, "ackId": 4}, {"acks": {"4": True}}])
        self.assertEqual(1, good.hec_batch([event], str(uuid.uuid4()))["events"])
        bad = FakeNative([{"code": 0}])
        with self.assertRaises(AmbiguousDelivery):
            bad.hec_batch([event], str(uuid.uuid4()))
        with self.assertRaises(TargetError):
            good.hec_batch([dict(event, index="main")], str(uuid.uuid4()))

    def test_hec_batch_rate_is_bounded_across_successive_sends(self):
        class FakeNative(NativeSplunk):
            def __init__(self):
                super().__init__(policy(max_events_per_second=10), credentials(), configured_connection_url=SEARCH)
                self._preflight_ready = True
            def _hec_request(self, path, body, channel):
                return {"code": 0, "ackId": 1} if path.endswith("event") else {"acks": {"1": True}}
        event = {"time": int(time.time()) - 30, "event": "synthetic", "index": "legionbench_dev",
                 "sourcetype": "aws:cloudtrail", "host": "synthetic-host", "source": "legionlab/run/env_auth"}
        native = FakeNative()
        with patch("services.synthetic_data.target.time.monotonic", return_value=100.0), patch("services.synthetic_data.target.time.sleep") as sleep:
            native.hec_batch([event], str(uuid.uuid4()))
            native.hec_batch([event], str(uuid.uuid4()))
        sleep.assert_called_once()
        self.assertAlmostEqual(0.1, sleep.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
