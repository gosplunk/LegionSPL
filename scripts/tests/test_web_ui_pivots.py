#!/usr/bin/env python3
"""Regression tests for structured investigation pivots."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import importlib.util
import sys
from pathlib import Path
import unittest
from unittest import mock

SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS_ROOT))


def _load_pivot_ui():
    # Reuse the maintained import-only stubs, but keep their module replacements
    # local to this import so test discovery order cannot change the playbooks.
    with mock.patch.dict(sys.modules):
        layout_spec = importlib.util.spec_from_file_location(
            "_pivot_layout_imports", SCRIPTS_ROOT / "tests" / "test_web_ui_layout.py"
        )
        layout = importlib.util.module_from_spec(layout_spec)
        assert layout_spec.loader is not None
        layout_spec.loader.exec_module(layout)
        layout._install_stub_modules()
        playbook_spec = importlib.util.spec_from_file_location(
            "investigation_playbooks", SCRIPTS_ROOT / "investigation_playbooks.py"
        )
        playbooks = importlib.util.module_from_spec(playbook_spec)
        assert playbook_spec.loader is not None
        playbook_spec.loader.exec_module(playbooks)
        sys.modules["investigation_playbooks"] = playbooks
        ui_spec = importlib.util.spec_from_file_location(
            "_pivot_web_ui_under_test", SCRIPTS_ROOT / "web_ui_server.py"
        )
        ui = importlib.util.module_from_spec(ui_spec)
        assert ui_spec.loader is not None
        sys.modules[ui_spec.name] = ui
        ui_spec.loader.exec_module(ui)
        return ui


wus = _load_pivot_ui()


class WebUiPivotTests(unittest.TestCase):
    def test_http_postprocessing_calls_are_attributed_and_persisted_on_success_and_failure(self):
        TASK_TRACKER = wus.TASK_TRACKER
        DEADLINE = wus.bound_investigation_timeout.__globals__["_INVESTIGATION_DEADLINE"]
        MODELS = wus.investigation_model.__globals__["_INVESTIGATION_MODELS"]
        for malformed in (False, True):
            with self.subTest(malformed=malformed), tempfile.TemporaryDirectory() as tmp:
                investigation_id = f"http-post-{time.monotonic_ns()}"
                artifact = Path(tmp) / "run.json"
                original = {"result": {"investigation_id": investigation_id, "actual_model_calls": []},
                            "meta": {"artifact": str(artifact)}}
                artifact.write_text(json.dumps(original))
                snapshot = {}
                def graph(*args, **kwargs):
                    snapshot["models"] = dict(MODELS.get())
                    snapshot["deadline"] = DEADLINE.get()
                    return original
                def postprocess(result, parsed, user):
                    self.assertEqual(MODELS.get(), snapshot["models"])
                    self.assertEqual(DEADLINE.get(), snapshot["deadline"])
                    task = TASK_TRACKER.begin(role="agentic_continuation_reviewer", model="assigned-foundation", node_id="local")
                    TASK_TRACKER.finish(task, success=not malformed, error="malformed_response" if malformed else "",
                                        metrics={"purpose": "mitre_attack_validation", "done": True})
                    if malformed:
                        raise ValueError("malformed_response")
                    return {"result": dict(result["result"])}
                with mock.patch.object(wus, "_run_parsed_ask_investigation", side_effect=graph), mock.patch.object(
                    wus, "_finalize_ask_response", side_effect=postprocess
                ):
                    if malformed:
                        with self.assertRaises(ValueError) as raised:
                            wus._execute_ask_request({}, {})
                        self.assertEqual(len(raised.exception.actual_model_calls), 1)
                    else:
                        response = wus._execute_ask_request({}, {})
                        self.assertEqual(response["result"]["actual_model_call_count"], 1)
                persisted = json.loads(artifact.read_text())["result"]
                self.assertEqual(persisted["actual_model_call_count"], 1)
                self.assertEqual(persisted["actual_model_calls"][0]["investigation_id"], investigation_id)
                self.assertEqual(persisted["actual_model_calls"][0]["success"], not malformed)
                self.assertEqual(persisted["request_lifecycle_status"], "error" if malformed else "complete")

    def test_http_postprocessing_cannot_start_after_graph_cancellation_or_deadline(self):
        runtime_globals = wus.bound_investigation_timeout.__globals__
        DEADLINE = runtime_globals["_INVESTIGATION_DEADLINE"]
        cancellation_globals = runtime_globals["check_investigation_cancelled"].__globals__
        CANCEL = cancellation_globals["CANCEL"]
        InvestigationCancelled = cancellation_globals["InvestigationCancelled"]
        for cancelled in (False, True):
            event = threading.Event()
            token = CANCEL.set(event)
            def graph(*args, **kwargs):
                if cancelled:
                    event.set()
                else:
                    DEADLINE.set(time.monotonic() - 1)
                return {"result": {"investigation_id": "expired-http"}}
            try:
                with mock.patch.object(wus, "_run_parsed_ask_investigation", side_effect=graph), mock.patch.object(
                    wus, "_finalize_ask_response"
                ) as finalize:
                    with self.assertRaises(InvestigationCancelled if cancelled else TimeoutError):
                        wus._execute_ask_request({}, {})
                    finalize.assert_not_called()
            finally:
                CANCEL.reset(token)

    def test_postprocessing_call_has_explicit_inherited_role_and_purpose(self):
        import ollama_client
        with mock.patch.object(ollama_client, "call_ollama_json", return_value={}) as shared:
            wus._call_ollama_json(model="assigned-foundation", system_prompt="review", user_payload={})
        self.assertEqual(shared.call_args.kwargs["call_role"], "agentic_continuation_reviewer")
        self.assertEqual(shared.call_args.kwargs["context_manifest"]["purpose"], "mitre_attack_validation")

    def test_mitre_never_infers_attacks_from_descriptive_or_incomplete_results(self):
        base = {"question": "Count CloudTrail API operations by region", "intent": "aws_cloudtrail_activity",
                "summary": "15 aggregate rows", "execution_status": "complete", "supported": True,
                "results_complete": True, "rows_returned": 15}
        cases = [base,
                 dict(base, question="Investigate suspicious CloudTrail activity", execution_status="not_executed"),
                 dict(base, question="Investigate suspicious CloudTrail activity", results_complete=False),
                 dict(base, question="Investigate suspicious CloudTrail activity", supported=False),
                 dict(base, question="Investigate suspicious CloudTrail activity", rows_returned=0)]
        with mock.patch.object(wus, "_call_ollama_json") as call:
            for result in cases:
                with self.subTest(result=result):
                    bundle = wus._mitre_attack_bundle(result)
                    self.assertFalse(bundle["techniques"])
                    self.assertEqual(bundle["frame"], "")
                    validation = wus._mitre_attack_validate(result, bundle)
                    self.assertEqual(validation["status"], "skipped")
                    self.assertFalse(validation["validated"])
        call.assert_not_called()

    def test_explicit_security_request_gets_only_unverified_hypotheses_without_model_endorsement(self):
        result = {"question": "Investigate suspicious CloudTrail API enumeration and suggest MITRE ATT&CK pivots",
                  "intent": "aws_cloudtrail_activity", "summary": "2 aggregate rows",
                  "execution_status": "complete", "supported": True, "results_complete": True, "rows_returned": 2}
        with mock.patch.object(wus, "_call_ollama_json") as call:
            bundle = wus._mitre_attack_bundle(result)
            validation = wus._mitre_attack_validate(result, bundle)
        self.assertTrue(bundle["techniques"])
        self.assertTrue(bundle["next_pivots"])
        self.assertEqual(bundle["status"], "unverified_hypotheses")
        self.assertFalse(bundle["validated"])
        self.assertIn("does not establish malicious behavior", bundle["frame"])
        self.assertNotIn("Observed behavior aligns", bundle["frame"])
        self.assertTrue(all(item["confidence"] == "unverified hypothesis" for item in bundle["techniques"]))
        self.assertTrue(all(item["evidence_status"] == "unverified_hypothesis" for item in bundle["possible_progression"]))
        self.assertEqual(validation["reason"], "topic_hypotheses_are_not_observed_attack_evidence")
        call.assert_not_called()

    def test_dns_pivot_context_prefers_evidence_driven_candidates(self) -> None:
        result_body = {
            "intent": "windows_sysmon_dns_activity",
            "question": "Show Windows Sysmon DNS queries.",
            "query_args": {
                "query": "search index=botsv3 sourcetype=XmlWinEventLog Channel=\"Microsoft-Windows-Sysmon/Operational\" (EventID=22 OR QueryName=*) | table _time Computer Image QueryName QueryResults | head 20",
                "earliest_time": "0",
                "latest_time": "now",
            },
            "mitre_attack": {"next_pivots": ["Pivot to index inventory for broader visibility"]},
        }
        rows = [
            {"Computer": "Jupiter", "Image": "chrome.exe", "QueryName": "slackb.com", "QueryResults": "13.107.42.14"},
            {"Computer": "Jupiter", "Image": "chrome.exe", "QueryName": "slackb.com", "QueryResults": "13.107.42.14"},
            {"Computer": "Jupiter", "Image": "svchost.exe", "QueryName": "wpad", "QueryResults": "10.0.0.5"},
        ]
        context = wus._build_structured_pivot_context(result_body, rows)
        candidates = context["pivot_candidates"]
        self.assertGreaterEqual(len(candidates), 3)
        self.assertEqual(candidates[0]["target_type"], "dns_query")
        self.assertEqual(candidates[0]["execution_mode"], "deterministic_query")
        self.assertIn('QueryName="slackb.com"', candidates[0]["query_args"]["query"])
        self.assertEqual(candidates[1]["target_type"], "process_image")
        self.assertIn('match(_pivot_image, "(?i)(^|\\\\\\\\|/)(chrome\\.exe|svchost\\.exe)$")', candidates[1]["query_args"]["query"])

    def test_second_level_dns_pivot_can_build_from_first_pivot_query(self) -> None:
        base_query_args = {
            "query": "search index=botsv3 sourcetype=XmlWinEventLog Channel=\"Microsoft-Windows-Sysmon/Operational\" (EventID=22 OR QueryName=*) | table _time Computer Image QueryName QueryResults | search (QueryName=\"slackb.com\") | head 50",
            "earliest_time": "0",
            "latest_time": "now",
        }
        query_args = wus._build_deterministic_pivot_query_args(
            base_intent="windows_sysmon_dns_activity",
            pivot_kind="process_image_drilldown",
            target_type="process_image",
            target_values=["chrome.exe"],
            entities={"hosts": ["Jupiter"]},
            base_query_args=base_query_args,
        )
        self.assertIsNotNone(query_args)
        query = str(query_args["query"])
        self.assertIn('QueryName="slackb.com"', query)
        self.assertIn('match(_pivot_image, "(?i)(^|\\\\\\\\|/)(chrome\\.exe)$")', query)
        self.assertTrue(query.strip().endswith("| head 50"))

    def test_cloudtrail_pivot_context_prefers_principal_source_ip_and_service(self) -> None:
        result_body = {
            "intent": "aws_cloudtrail_activity",
            "question": "Show AWS CloudTrail API activity by source IP and principal.",
            "query_args": {
                "query": "search index=botsv3 sourcetype=aws:cloudtrail | stats count by eventSource eventName sourceIPAddress principal userAgent error_state | head 20",
                "earliest_time": "0",
                "latest_time": "now",
            },
        }
        rows = [
            {"eventSource": "iam.amazonaws.com", "eventName": "ConsoleLogin", "sourceIPAddress": "203.0.113.10", "principal": "arn:aws:iam::123456789012:user/demo-user", "userAgent": "signin.amazonaws.com", "error_state": "success"},
            {"eventSource": "iam.amazonaws.com", "eventName": "ConsoleLogin", "sourceIPAddress": "203.0.113.10", "principal": "arn:aws:iam::123456789012:user/demo-user", "userAgent": "signin.amazonaws.com", "error_state": "success"},
            {"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "sourceIPAddress": "198.51.100.25", "principal": "arn:aws:iam::123456789012:role/demo-role", "userAgent": "aws-cli/2.0", "error_state": "AccessDenied"},
        ]
        context = wus._build_structured_pivot_context(result_body, rows)
        candidates = context["pivot_candidates"]
        self.assertEqual(candidates[0]["target_type"], "principal")
        self.assertIn('principal="arn:aws:iam::123456789012:user/demo-user"', candidates[0]["query_args"]["query"])
        self.assertEqual(candidates[1]["target_type"], "source_ip")
        self.assertIn('sourceIPAddress="203.0.113.10"', candidates[1]["query_args"]["query"])
        self.assertEqual(candidates[2]["target_type"], "service")
        self.assertIn('eventSource="iam.amazonaws.com"', candidates[2]["query_args"]["query"])

    def test_http_demo_pivot_context_prefers_site_source_ip_and_status(self) -> None:
        result_body = {
            "intent": "stream_http_activity",
            "question": "Show HTTP methods and sites.",
            "query_args": {
                "query": "search index=botsv3 sourcetype=stream:http | stats count by http_method status site src_ip | head 20",
                "earliest_time": "0",
                "latest_time": "now",
            },
        }
        rows = [
            {"http_method": "GET", "status": "200", "site": "cisco.com", "src_ip": "10.1.1.10"},
            {"http_method": "GET", "status": "200", "site": "cisco.com", "src_ip": "10.1.1.10"},
            {"http_method": "POST", "status": "404", "site": "slack.com", "src_ip": "10.1.1.20"},
            {"http_method": "GET", "status": "200", "site": "172.16.0.178", "src_ip": "10.1.1.30"},
        ]
        context = wus._build_structured_pivot_context(result_body, rows)
        candidates = context["pivot_candidates"]
        self.assertEqual(candidates[0]["target_type"], "site")
        self.assertIn('site="cisco.com"', candidates[0]["query_args"]["query"])
        self.assertNotIn("172.16.0.178", candidates[0]["target_values"])
        self.assertEqual(candidates[1]["target_type"], "source_ip")
        self.assertIn('src_ip="10.1.1.10"', candidates[1]["query_args"]["query"])
        self.assertEqual(candidates[2]["target_type"], "status")
        self.assertIn('status="200"', candidates[2]["query_args"]["query"])

    def test_second_level_context_avoids_repeating_parent_pivot_type(self) -> None:
        result_body = {
            "intent": "aws_cloudtrail_activity",
            "question": "Show AWS CloudTrail API activity by source IP and principal.",
            "query_args": {
                "query": "search index=botsv3 sourcetype=aws:cloudtrail | stats count by eventSource eventName sourceIPAddress principal userAgent error_state | head 20",
                "earliest_time": "0",
                "latest_time": "now",
            },
            "pivot_source": {
                "kind": "structured_pivot",
                "candidate": {
                    "target_type": "principal",
                    "target_label": "Principal",
                    "target_values": ["arn:aws:iam::123456789012:user/demo-user"],
                    "query_args": {
                        "query": "search index=botsv3 sourcetype=aws:cloudtrail | stats count by eventSource eventName sourceIPAddress principal userAgent error_state | search (principal=\"arn:aws:iam::123456789012:user/demo-user\") | head 50",
                        "earliest_time": "0",
                        "latest_time": "now",
                    },
                },
            },
        }
        rows = [
            {"eventSource": "iam.amazonaws.com", "eventName": "ConsoleLogin", "sourceIPAddress": "203.0.113.10", "principal": "arn:aws:iam::123456789012:user/demo-user", "userAgent": "signin.amazonaws.com", "error_state": "success"},
            {"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "sourceIPAddress": "198.51.100.25", "principal": "arn:aws:iam::123456789012:user/demo-user", "userAgent": "aws-cli/2.0", "error_state": "AccessDenied"},
        ]
        context = wus._build_structured_pivot_context(result_body, rows)
        candidates = context["pivot_candidates"]
        self.assertGreaterEqual(len(candidates), 2)
        self.assertNotEqual(candidates[0]["target_type"], "principal")
        self.assertEqual(candidates[0]["target_type"], "source_ip")
        self.assertIn('sourceIPAddress="203.0.113.10"', candidates[0]["query_args"]["query"])
        self.assertNotIn("autoscaling.amazonaws.com", candidates[0]["target_values"])

    def test_http_playbook_prefers_new_dimension_after_two_levels(self) -> None:
        result_body = {
            "intent": "stream_http_activity",
            "question": "Pivot on the source IPs that generated this HTTP activity.",
            "query_args": {
                "query": "search index=botsv3 sourcetype=stream:http | stats count by http_method status site src_ip http_user_agent | search (site=\"cisco.com\") | search (src_ip=\"10.1.1.10\") | head 50",
                "earliest_time": "0",
                "latest_time": "now",
            },
            "pivot_source": {
                "kind": "structured_pivot",
                "candidate": {
                    "title": "Pivot on the source IPs that generated this HTTP activity.",
                    "target_type": "source_ip",
                    "target_label": "Source IP",
                    "target_values": ["10.1.1.10"],
                    "pivot_kind": "same_source_ip_followup",
                    "query_args": {
                        "query": "search index=botsv3 sourcetype=stream:http | stats count by http_method status site src_ip http_user_agent | search (site=\"cisco.com\") | search (src_ip=\"10.1.1.10\") | head 50",
                        "earliest_time": "0",
                        "latest_time": "now",
                    },
                },
            },
        }
        rows = [
            {"http_method": "GET", "status": "200", "site": "cisco.com", "src_ip": "10.1.1.10", "http_user_agent": "curl/8.0"},
            {"http_method": "GET", "status": "200", "site": "cisco.com", "src_ip": "10.1.1.10", "http_user_agent": "curl/8.0"},
            {"http_method": "POST", "status": "404", "site": "cisco.com", "src_ip": "10.1.1.10", "http_user_agent": "python-requests/2.31"},
        ]
        context = wus._build_structured_pivot_context(
            result_body,
            rows,
            prior_graph_state={
                "pivot_history": [
                    {
                        "title": "Pivot on the destination sites from this HTTP activity.",
                        "target_type": "site",
                        "target_label": "Site",
                        "target_values": ["cisco.com"],
                        "pivot_kind": "site_followup",
                        "signature": "site|site_followup|cisco.com",
                    }
                ]
            },
        )
        candidates = context["pivot_candidates"]
        self.assertGreaterEqual(len(candidates), 2)
        self.assertEqual(context["playbook"]["id"], "web_traffic_hunt")
        self.assertEqual(candidates[0]["target_type"], "user_agent")
        self.assertGreater(float(candidates[0]["score"]), float(candidates[1]["score"]))
        self.assertNotEqual(candidates[0]["target_type"], "site")
        self.assertNotEqual(candidates[0]["target_type"], "source_ip")

    def test_http_playbook_deduplicates_same_signature_candidates(self) -> None:
        result_body = {
            "intent": "stream_http_activity",
            "question": "Show HTTP methods and sites.",
            "query_args": {
                "query": "search index=botsv3 sourcetype=stream:http | stats count by http_method status site src_ip | head 20",
                "earliest_time": "0",
                "latest_time": "now",
            },
            "mitre_attack": {
                "next_pivots": [
                    "Pivot on the destination sites from this HTTP activity.",
                    "Pivot by destination site, user agent, and URI path to separate routine browsing from repeated suspicious HTTP behavior.",
                ]
            },
        }
        rows = [
            {"http_method": "GET", "status": "200", "site": "cisco.com", "src_ip": "10.1.1.10"},
            {"http_method": "GET", "status": "200", "site": "cisco.com", "src_ip": "10.1.1.10"},
        ]
        context = wus._build_structured_pivot_context(result_body, rows)
        site_candidates = [item for item in context["pivot_candidates"] if item["target_type"] == "site"]
        self.assertEqual(len(site_candidates), 1)


if __name__ == "__main__":
    unittest.main()
