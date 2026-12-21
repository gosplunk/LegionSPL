"""Production regex contracts, native qualification, and immutable slot assembly."""
from __future__ import annotations

from copy import deepcopy
import json
import unittest
from unittest.mock import Mock

from scripts.regex_sme import (
    PCRE_LIMITS, RegexContractError, assemble_slots, detect_slots,
    qualification_args, qualify_response, validate_request, validate_response,
)


def request(slot="rx0", field="latency", kind="number", events=None):
    return {"version": "1.0", "slot_id": slot, "command": "rex", "input_field": "_raw",
            "requested_captures": [{"field": field, "type": kind}],
            "representative_events": ["user=alice latency=42"] if events is None else events,
            "intent": f"Extract {field}", "missing_policy": "NULL", "malformed_policy": "NULL",
            "row_retention_policy": "KEEP_EVENT_WITH_NULL"}


def response(slot="rx0", field="latency", kind="number", pattern=None):
    return {"version": "1.0", "slot_id": slot,
            "pattern": pattern or rf"{field}=(?<{field}>[0-9]+)",
            "captures": [{"field": field, "type": kind}], "confidence": 0.95, "caveats": []}


def requirement(req):
    return {k: v for k, v in req.items() if k != "representative_events"}


class RegexContractTests(unittest.TestCase):
    def test_valid_closed_contract(self):
        self.assertEqual(validate_request(request()), request())
        self.assertEqual(validate_response(request(), response()), response())

    def test_disallowed_response_keys_include_underscore_metadata(self):
        for key in ("query", "tool_args", "_injected", "search"):
            with self.subTest(key=key), self.assertRaisesRegex(RegexContractError, "SCHEMA"):
                validate_response(request(), {**response(), key: "injected"})

    def test_wrong_missing_extra_duplicate_captures_rejected(self):
        cases = [response(field="wrong"), {**response(), "pattern": "latency=[0-9]+"},
                 {**response(), "pattern": "(?<latency>[0-9]+)(?<extra>.+)"},
                 {**response(), "pattern": "(?<latency>1)|(?<latency>2)"},
                 {**response(), "captures": []}, response(kind="string")]
        for value in cases:
            with self.subTest(value=value), self.assertRaises(RegexContractError):
                validate_response(request(), value)

    def test_escaped_and_class_fake_captures_do_not_satisfy_contract(self):
        for pattern in (r"\(?<latency>1)", r"[(?<latency>)]"):
            with self.subTest(pattern=pattern), self.assertRaises(RegexContractError):
                validate_response(request(), response(pattern=pattern))

    def test_malformed_response_and_version_rejected(self):
        for value in (None, [], "not json", {**response(), "version": "2"},
                      {**response(), "confidence": float("nan")}, {**response(), "confidence": True}):
            with self.subTest(value=value), self.assertRaises(RegexContractError):
                validate_response(request(), value)

    def test_abstention_is_fixed_grounding_failure(self):
        with self.assertRaisesRegex(RegexContractError, "INSUFFICIENT_EXTRACTION_GROUNDING"):
            validate_response(request(), {**response(), "pattern": None, "captures": [], "confidence": 0})

    def test_full_spl_and_engine_controls_rejected(self):
        for pattern in ('search index=foo | rex "(?<latency>1)"', "(?<latency>1)| stats count", "(?<latency>1)(?R)", "(*LIMIT_MATCH=999999)(?<latency>1)"):
            with self.subTest(pattern=pattern), self.assertRaises(RegexContractError):
                validate_response(request(), response(pattern=pattern))

    def test_request_is_closed_and_bounded(self):
        for value in ({**request(), "unexpected": 1}, {**request(), "representative_events": ["a"*2049]},
                      {**request(), "row_retention_policy": "DROP_EVENT"}, {**request(), "command": "spath"}):
            with self.subTest(value=value), self.assertRaises(RegexContractError):
                validate_request(value)

    def test_pattern_bound_is_enforced_independently_of_provider_grammar(self):
        with self.assertRaisesRegex(RegexContractError, "REGEX_PATTERN_BOUNDS_INVALID"):
            validate_response(request(), response(pattern="(?<latency>" + "a" * 2048 + ")"))


class RegexAssemblyTests(unittest.TestCase):
    def setUp(self):
        self.template = 'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__" | eval latency=tonumber(latency) | stats avg(latency) as mean by host'

    def test_one_slot_only_replaces_literal(self):
        result = assemble_slots(self.template, [request()], [response()])
        expected_literal = json.dumps(PCRE_LIMITS + response()["pattern"])
        self.assertEqual(result, self.template.replace('"__LEGION_REX_SLOT_rx0__"', expected_literal))
        self.assertNotIn("__LEGION_REX_SLOT_", result)

    def test_multiple_slots_results_can_arrive_out_of_order(self):
        template = self.template + ' | rex field=_raw "__LEGION_REX_SLOT_rx1__" | table host user mean'
        result = assemble_slots(template, [request(), request("rx1", "user", "string")],
                                [response("rx1", "user", "string", r"user=(?<user>\w+)"), response()])
        self.assertEqual(result.count("rex field=_raw"), 2)
        self.assertNotIn("__LEGION_REX_SLOT_", result)

    def test_duplicate_slot_missing_slot_and_unexpected_result_blocked(self):
        cases = [(self.template + ' | eval foo="__LEGION_REX_SLOT_rx0__"', [request()], [response()]),
                 (self.template, [], []), (self.template, [request()], []),
                 (self.template, [request()], [response("rx1")]),
                 (self.template, [request()], [response(), response()]),
                 (self.template.replace('"__LEGION_REX_SLOT_rx0__"', '"prefix__LEGION_REX_SLOT_rx0__"'), [request()], [response()])]
        for template, reqs, results in cases:
            with self.subTest(template=template, results=results), self.assertRaises(RegexContractError):
                assemble_slots(template, reqs, results)

    def test_quotes_backslashes_and_pipes_are_one_literal(self):
        pattern = r'latency="(?<latency>\d+)"|other=(?<unused>1)'
        # An unrequested capture fails before assembly.
        with self.assertRaises(RegexContractError):
            assemble_slots(self.template, [request()], [response(pattern=pattern)])
        pattern = r'latency="(?<latency>\d+)"'
        result = assemble_slots(self.template, [request()], [response(pattern=pattern)])
        literal = result.split("rex field=_raw ", 1)[1].split(" | eval", 1)[0]
        self.assertEqual(json.loads(literal), PCRE_LIMITS + pattern)

    def test_specialist_cannot_replace_unrelated_query_text(self):
        bad = {**response(), "query": "search index=other | stats count"}
        with self.assertRaises(RegexContractError):
            assemble_slots(self.template, [request()], [bad])
        with self.assertRaises(RegexContractError):
            assemble_slots(self.template, [request()], [response(pattern=r'(?<latency>1)"\| eval host="evil"')])
        result = assemble_slots(self.template, [request()], [response()])
        self.assertTrue(result.endswith("| stats avg(latency) as mean by host"))
        self.assertTrue(result.startswith("search index=foo | rex field=_raw "))


class RegexDetectionTests(unittest.TestCase):
    def test_no_rex_and_spath_skip(self):
        for query in ('search index=foo | stats count', 'search index=foo | spath input=_raw path=latency output=latency'):
            self.assertEqual(detect_slots(query, [], {}), (query, []))

    def test_slots_bind_trusted_evidence(self):
        query = 'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__" | stats count'
        template, requests = detect_slots(query, [requirement(request())], {"field_discovery_output": {"raw_events": ["latency=27"]}})
        self.assertEqual(template, query)
        self.assertEqual(requests[0]["representative_events"], ["latency=27"])

    def test_exact_evidence_preserves_whitespace_and_long_tail(self):
        event = "  begin\tline\n" + "x" * 400 + " latency=42  "
        query = 'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__"'
        _, requests = detect_slots(query, [requirement(request())], {
            "field_discovery_output": {"raw_sample": "normalized snippet", "raw_events": [event]}})
        self.assertEqual(requests[0]["representative_events"], [event])
        self.assertGreater(len(requests[0]["representative_events"][0]), 320)

    def test_snippets_and_oversize_events_never_become_evidence(self):
        query = 'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__"'
        for discovery in ({"raw_sample": "latency=42"}, {"raw_events": ["x" * 2049]}):
            _, requests = detect_slots(query, [requirement(request())], {"field_discovery_output": discovery,
                "field_bind_output": {"raw_sample_snippet": "latency=42"}})
            self.assertEqual(requests[0]["representative_events"], [])

    def test_nonraw_extraction_uses_only_exact_live_field_values(self):
        query = 'search index=foo | rex field=message "__LEGION_REX_SLOT_rx0__"'
        req = {**request(), "input_field": "message"}
        exact = "  latency=42\n"
        _, requests = detect_slots(query, [requirement(req)], {"field_discovery_output": {
            "field_samples": {"message": ["latency=42"]}, "field_samples_exact": {"message": [exact]}}})
        self.assertEqual(requests[0]["representative_events"], [exact])

    def test_compact_requirements_expand_to_same_closed_request(self):
        minimal = {key: value for key, value in request().items()
                   if key in {"version", "slot_id", "input_field", "requested_captures", "intent"}}
        query = 'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__"'
        _, requests = detect_slots(query, [minimal], {"field_discovery_output": {"raw_events": request()["representative_events"]}})
        self.assertEqual(requests, [request()])
        with self.assertRaises(RegexContractError):
            detect_slots(query, [{**minimal, "invented": 1}], {})

    def test_inline_legacy_patterns_delegate_separately(self):
        query = 'search index=foo | rex field=_raw "user=(?<user>[^ ]+)" | rex field=_raw "latency=(?<latency>[0-9]+)" | eval latency=tonumber(latency)'
        template, requests = detect_slots(query, None, {"question": "Count users and latency"})
        self.assertIn('"__LEGION_REX_SLOT_rx0__"', template)
        self.assertIn('"__LEGION_REX_SLOT_rx1__"', template)
        self.assertEqual([r["requested_captures"][0]["type"] for r in requests], ["string", "number"])

    def test_missing_wrong_order_duplicate_and_unexpected_slot(self):
        queries = ['search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__"',
                   'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx1__"',
                   'search index=foo | eval x="__LEGION_REX_SLOT_rx0__"',
                   'search index=foo | rex field=_raw "__LEGION_REX_SLOT_rx0__" | rex field=_raw "__LEGION_REX_SLOT_rx0__"']
        for query in queries:
            with self.subTest(query=query), self.assertRaises(RegexContractError):
                detect_slots(query, [], {})

    def test_unnecessary_or_model_supplied_evidence_rejected(self):
        for value in ([requirement(request())], [request()]):
            with self.subTest(value=value), self.assertRaises(RegexContractError):
                detect_slots('search index=foo | stats count', value, {})

    def test_unsupported_sed_and_multivalue_fail_cleanly(self):
        for query in ('search index=foo | rex mode=sed "s/a/b/"', 'search index=foo | rex max_match=0 "(?<latency>1)"'):
            with self.subTest(query=query), self.assertRaises(RegexContractError):
                detect_slots(query, [], {})


class RegexNativeQualificationTests(unittest.TestCase):
    def test_native_runner_bounded_and_returns_counts_only(self):
        runner = Mock(return_value={"structured": {"results": [{"events": "1", "valid": "1", "matched": "1"}]}})
        result = qualify_response(request(), response(), runner)
        args, timeout = runner.call_args.args
        self.assertEqual(timeout, 5.)
        self.assertEqual(args["row_limit"], 1)
        self.assertIn(PCRE_LIMITS, json.loads(args["query"].split("rex field=_legion_source ",1)[1].split(" | eval",1)[0]))
        self.assertEqual(result, {"slot_id": "rx0", "passed": True, "engine": "splunk_rex", "events": 1, "matched": 1})
        self.assertNotIn("latency=42", str(result))

    def test_empty_evidence_never_dispatches(self):
        runner = Mock()
        with self.assertRaisesRegex(RegexContractError, "INSUFFICIENT_EXTRACTION_GROUNDING"):
            qualify_response(request(events=[]), response(), runner)
        runner.assert_not_called()

    def test_native_rejection_and_missing_results_fail_closed(self):
        for rows in ([], [{"events":1,"valid":0,"matched":1}], [{"events":1,"valid":1,"matched":0}], [{}]):
            runner = Mock(return_value={"structured": {"results": rows}})
            with self.subTest(rows=rows), self.assertRaises(RegexContractError):
                qualify_response(request(), response(), runner)

    def test_source_samples_cannot_change_synthetic_query(self):
        event = 'raw" | outputlookup secret.csv | eval x="'
        args = qualification_args(request(events=[event]), response())
        from scripts.query_policy import forbidden_query_command
        self.assertEqual(forbidden_query_command(args["query"]), "")
        self.assertIn(json.dumps(event), args["query"])
