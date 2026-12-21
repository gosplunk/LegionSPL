"""Producer-to-dispatch controls for one reconciled request time contract."""
from __future__ import annotations

from datetime import datetime, timezone
import math
import unittest
from unittest.mock import patch
from typing import Annotated, TypedDict

import minimal_question_to_answer as minimal
from analyst_requirements import build_analyst_requirement_contract
from question_intelligence import (TimeSemanticsProfile, apply_question_time_window,
    infer_time_window_details, spl_time_values_equivalent)
from request_time_contract import capture_request_time_bounds, request_time_bounds

START = "2018-08-20T00:00:00Z"
END = "2018-08-21T00:00:00Z"
START_EPOCH = 1534723200.0
END_EPOCH = 1534809600.0


def epoch(value):
    try:
        return float(value)
    except ValueError:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


class RequestTimeContractTests(unittest.TestCase):
    def test_equivalent_absolute_wording(self):
        for phrase in (
            f"from {START} inclusive to {END} exclusive",
            f"between {START} inclusive and {END} exclusive",
            "from 2018-08-20 00:00:00 UTC inclusive to 2018-08-21 00:00:00 UTC exclusive",
            "from 2018-08-20T04:00:00+04:00 to 2018-08-20T20:00:00-04:00",
        ):
            with self.subTest(phrase=phrase):
                inferred = infer_time_window_details("Count events " + phrase)
                self.assertTrue(inferred.supported, inferred.reason)
                self.assertEqual((inferred.earliest, inferred.latest), (START, END))

    def test_contract_to_actual_mcp_dispatch_preserves_all_endpoint_modes(self):
        events = [math.nextafter(START_EPOCH, -math.inf), START_EPOCH,
                  math.nextafter(START_EPOCH, math.inf),
                  math.nextafter(END_EPOCH, -math.inf), END_EPOCH,
                  math.nextafter(END_EPOCH, math.inf)]
        for lower in ("inclusive", "exclusive"):
            for upper in ("inclusive", "exclusive"):
                with self.subTest(lower=lower, upper=upper):
                    question = f"Count events in index=web from {START} {lower} to {END} {upper}."
                    if lower != "inclusive" or upper != "exclusive":
                        inferred = infer_time_window_details(question)
                        self.assertFalse(inferred.supported)
                        self.assertEqual(inferred.reason, "endpoint_precision_unsupported")
                        self.assertEqual((inferred.earliest, inferred.latest), ("", ""))
                        with patch.object(minimal, "mcp_call") as no_dispatch:
                            with self.assertRaisesRegex(ValueError, "unresolved_request_time"):
                                apply_question_time_window(question, {"query": "search index=web"})
                        no_dispatch.assert_not_called()
                        continue
                    contract = build_analyst_requirement_contract(question)
                    args = {"query": "search index=web | stats count", "row_limit": 20}
                    apply_question_time_window(question, args, requirement_contract=contract.to_dict())
                    dispatched = []
                    def call(_client, _headers, payload):
                        if payload["method"] == "initialize":
                            return 200, {"result": {}}
                        actual = payload["params"]["arguments"]
                        dispatched.append(actual)
                        selected = [value for value in events if epoch(actual["earliest_time"]) <= value < epoch(actual["latest_time"])]
                        return 200, {"result": {"structuredContent": {"results": [{"_time": value} for value in selected]}}}
                    with patch.object(minimal, "_mcp_headers", return_value={}), patch.object(minimal, "mcp_call", side_effect=call):
                        minimal._run_mcp_tool("splunk_run_query", args, max_attempts=1)
                    self.assertEqual(len(dispatched), 1)
                    actual = dispatched[0]
                    selected = [value for value in events if epoch(actual["earliest_time"]) <= value < epoch(actual["latest_time"])]
                    expected = [value for value in events if (value >= START_EPOCH if lower == "inclusive" else value > START_EPOCH)
                                and (value <= END_EPOCH if upper == "inclusive" else value < END_EPOCH)]
                    self.assertEqual(selected, expected)
                    self.assertEqual(actual["earliest_time"], contract.time.earliest)
                    self.assertEqual(actual["latest_time"], contract.time.latest)

    def test_invalid_time_never_supplies_default_dispatch_window(self):
        for phrase in (
            f"from {END} inclusive to {START} exclusive",
            f"from {START} to {START}",
            "from 2018-02-30T00:00:00Z inclusive to 2018-03-02T00:00:00Z exclusive",
            "from 2018-08-20T25:00:00Z to 2018-08-21T00:00:00Z",
            "from 2018-08-20T00:00:00 EST to 2018-08-21T00:00:00 EST",
            "from 2018-08-20T00:00:00Z roughly to 2018-08-21T00:00:00Z",
        ):
            with self.subTest(phrase=phrase):
                inferred = infer_time_window_details("Count events " + phrase)
                self.assertTrue(inferred.explicit)
                self.assertFalse(inferred.supported)
                self.assertEqual((inferred.earliest, inferred.latest), ("", ""))
                with self.assertRaisesRegex(ValueError, "unresolved_request_time"):
                    apply_question_time_window("Count events " + phrase, {"query": "search index=web"})

    def test_fractional_timestamp_precision_and_dst(self):
        inferred = infer_time_window_details("from 2018-08-20T00:00:00.100001Z to 2018-08-20T00:00:01.100001Z")
        self.assertFalse(inferred.supported)
        self.assertEqual(inferred.reason, "subsecond_time_precision_unsupported")
        self.assertEqual(inferred.earliest, "")
        too_precise = infer_time_window_details("from 2018-08-20T00:00:00.1000001Z to 2018-08-20T00:00:01Z")
        self.assertFalse(too_precise.supported)
        local = TimeSemanticsProfile(timezone_name="America/New_York")
        ambiguous = infer_time_window_details("from 2018-11-04T01:30:00 to 2018-11-04T03:00:00", profile=local)
        self.assertFalse(ambiguous.supported)
        self.assertEqual(ambiguous.reason, "local_datetime_ambiguous")

    def test_api_bounds_reconcile_equivalent_reject_conflicting_and_invalid(self):
        question = f"Count events from {START} inclusive to {END} exclusive"
        for bounds, supported, reason in (
            ({"earliest_time": "1534723200", "latest_time": "1534809600"}, True, ""),
            ({"earliest_time": "2018-08-20T04:00:00+04:00"}, True, ""),
            ({"earliest_time": "1534723199"}, False, "conflicting_textual_api_time_bounds"),
            ({"latest_time": "1534809601"}, False, "conflicting_textual_api_time_bounds"),
            ({"earliest_time": "garbage"}, False, "structured_time_bound_invalid"),
        ):
            with self.subTest(bounds=bounds), request_time_bounds(bounds):
                inferred = infer_time_window_details(question)
                self.assertEqual(inferred.supported, supported)
                self.assertEqual(inferred.reason, reason)
                if not supported:
                    self.assertEqual((inferred.earliest, inferred.latest), ("", ""))

    def test_api_only_explicit_bounds_and_context_isolation(self):
        with request_time_bounds({"earliest_time": "1534723200", "latest_time": "1534809600"}):
            inferred = infer_time_window_details("Count events in index=web")
            self.assertTrue(inferred.explicit)
            self.assertEqual((inferred.earliest, inferred.latest), ("1534723200", "1534809600"))
            with request_time_bounds({"earliest_time": "-1h", "latest_time": "now"}):
                self.assertEqual(infer_time_window_details("Count events").earliest, "-1h")
            self.assertEqual(infer_time_window_details("Count events").earliest, "1534723200")
        self.assertEqual(infer_time_window_details("Count events").earliest, "-7d")
        with request_time_bounds({"earliest_time": "1534809600", "latest_time": "1534723200"}):
            self.assertEqual(infer_time_window_details("Count events").reason, "absolute_time_range_invalid")

    def test_time_clarifications_explain_the_actual_conflict_or_precision_limit(self):
        reversed_range = infer_time_window_details(f"from {END} to {START}")
        self.assertIn("reversed or empty", reversed_range.explanation)
        upper_inclusive = infer_time_window_details(f"from {START} inclusive to {END} inclusive")
        self.assertIn("cannot reliably enforce", upper_inclusive.explanation)
        self.assertIn("inclusive start and exclusive end", upper_inclusive.explanation)
        with request_time_bounds({"earliest_time": "1534723200.0001"}):
            api_precision = infer_time_window_details("Count events")
        self.assertIn("subsecond API time bounds", api_precision.explanation)
        with request_time_bounds({"earliest_time": "1534723199"}):
            conflict = infer_time_window_details(f"from {START} to {END}")
        self.assertIn("conflicts", conflict.explanation)

    def test_one_sided_annotations_do_not_silently_reverse_semantics(self):
        self.assertEqual(infer_time_window_details(f"Count since {START} inclusive").earliest, START)
        self.assertEqual(infer_time_window_details(f"Count until {END} exclusive").latest, END)
        for phrase in (f"since {START} exclusive", f"until {END} inclusive", f"before {END} inclusive"):
            inferred = infer_time_window_details("Count " + phrase)
            self.assertFalse(inferred.supported)
            self.assertEqual(inferred.reason, "endpoint_precision_unsupported")
            self.assertEqual((inferred.earliest, inferred.latest), ("", ""))

    def test_api_subseconds_fail_closed_with_and_without_text(self):
        for value in ("1534723200.0000002", "2018-08-20T00:00:00.000001Z", "2018-08-20T04:00:00.001000+04:00"):
            for question in ("Count events", f"Count events from {START} to {END}"):
                with self.subTest(value=value, question=question), request_time_bounds({"earliest_time": value, "latest_time": "1534809600"}):
                    inferred = infer_time_window_details(question)
                    self.assertFalse(inferred.supported)
                    self.assertEqual(inferred.reason, "subsecond_time_precision_unsupported")
                    self.assertEqual((inferred.earliest, inferred.latest), ("", ""))

    def test_api_capture_preserves_presence_and_detects_nested_conflict(self):
        self.assertEqual(capture_request_time_bounds({"question": "count"}), {})
        captured = capture_request_time_bounds({"earliest_time": "1534723200", "time_range": {"earliest": START}})
        self.assertNotIn("conflict", captured)
        conflict = capture_request_time_bounds({"earliest_time": "1534723200", "time_range": {"earliest": "1534723199"}})
        self.assertTrue(conflict["conflict"])
        self.assertEqual(capture_request_time_bounds({"earliest_time": ""}), {"earliest_time": ""})

    def test_api_parse_and_forward_to_native_graph(self):
        import web_ui_server as web
        parsed, error = web._parse_ask_request_data({"question": "Count events", "earliest_time": "1534723200", "latest_time": "1534809600"})
        self.assertIsNone(error)
        with patch.object(web, "_require_grounded_environment_if_configured"), patch.object(web, "run_multi_model_soc", return_value={}) as run:
            web._run_parsed_ask_investigation(parsed)
        self.assertEqual(run.call_args.kwargs["request_time_bounds"], {"earliest_time": "1534723200", "latest_time": "1534809600"})

    def test_real_langgraph_workers_receive_api_context_for_invoke_and_stream(self):
        import threading
        from langgraph.graph import StateGraph, START as GRAPH_START, END as GRAPH_END
        import langgraph_multi_model_soc as graph

        class ProbeState(TypedDict):
            question: str
            output: Annotated[dict, lambda left, right: {**left, **right}]

        def consume(state):
            inferred = infer_time_window_details(state["question"])
            return {"output": {"supported": inferred.supported,
                               "worker_thread": threading.current_thread().name,
                               "time_interpretation": inferred.to_dict()}}

        builder = StateGraph(ProbeState)
        for name in ("time_consumer_a", "time_consumer_b"):
            builder.add_node(name, consume)
            builder.add_edge(GRAPH_START, name)
            builder.add_edge(name, GRAPH_END)
        # Preserve the production persistence contract while substituting only
        # the test's parallel context consumers.
        with patch.object(graph, "build_graph", side_effect=lambda checkpointer=None: builder.compile(checkpointer=checkpointer)):
            for progress in (None, lambda *args: None):
                result = graph.run_multi_model_soc(
                    "Count events", progress_cb=progress,
                    request_time_bounds={"earliest_time": "1534723200", "latest_time": "1534809600"},
                )["result"]
                self.assertTrue(result["supported"])
                self.assertEqual(result["time_interpretation"]["earliest"], "1534723200")
                self.assertEqual(result["time_interpretation"]["latest"], "1534809600")
                self.assertNotEqual(result["worker_thread"], threading.current_thread().name)
                self.assertEqual(result["actual_model_call_count"], 0)
                # Subsequent investigations run under their own authority.
                next_result = graph.run_multi_model_soc("Count events", progress_cb=progress)["result"]
                self.assertEqual(next_result["time_interpretation"]["earliest"], "-7d")

    def test_textual_splunk_literals_share_reconciliation(self):
        for phrase, earliest, latest in (
            ("earliest=-24h latest=now", "-24h", "now"),
            ("earliest=1534723200 latest=1534809600", "1534723200", "1534809600"),
        ):
            inferred = infer_time_window_details("Count events " + phrase)
            self.assertTrue(inferred.supported)
            self.assertTrue(inferred.explicit)
            self.assertEqual((inferred.earliest, inferred.latest), (earliest, latest))
            self.assertEqual(inferred.semantic_kind, "splunk_literal")
        for phrase in ("earliest=garbage latest=now", "earliest=-1h earliest=-2h latest=now",
                       "earliest=1534809600 latest=1534723200"):
            inferred = infer_time_window_details("Count events " + phrase)
            self.assertFalse(inferred.supported)
            self.assertEqual((inferred.earliest, inferred.latest), ("", ""))

    def test_unrecognized_text_cannot_be_overridden_by_valid_api(self):
        with request_time_bounds({"earliest_time": "1534723200", "latest_time": "1534809600"}):
            inferred = infer_time_window_details("Count events from 2018-08-20T25:00:00Z to 2018-08-21T00:00:00Z")
        self.assertFalse(inferred.supported)
        self.assertEqual(inferred.earliest, "")


if __name__ == "__main__":
    unittest.main()
