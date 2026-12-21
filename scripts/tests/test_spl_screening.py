"""Tests for the scoring and safety boundaries of the public screening runner."""
import json
from pathlib import Path
import signal
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import run_spl_screening as screening
from spl_screening_cases import make_cases


class ScreeningTests(unittest.TestCase):
    def setUp(self):
        self.cases = make_cases("2026-09-28")
        self.case = self.cases[0]

    def candidate(self, query=None):
        return screening.query_args(self.case, query or self.case["reference_query"])

    def test_reference_queries_pass_scope_policy(self):
        for case in self.cases:
            if case["expected_action"] == "query":
                with self.subTest(case=case["id"]):
                    self.assertEqual(screening.policy(screening.query_args(case, case["reference_query"]), case), "")

    def test_absolute_cutoff_is_exactly_24_hours(self):
        cases = make_cases("2026-09-28", "2026-09-29T14:00:00Z")
        self.assertEqual(int(cases[0]["latest_time"]) - int(cases[0]["earliest_time"]), 86400)
        self.assertEqual(cases[1]["earliest_time"], "1534723200")
        with self.assertRaises(ValueError):
            make_cases("2026-09-28", "2026-09-29T14:00:00")

    def test_schema_counts_use_field_identifiers_not_single_quoted_values(self):
        query = screening.schema_count_query('botsv3', 'aws:cloudtrail', ['eventName', 'userIdentity.arn'])
        self.assertIn('count(eventName) as f0', query)
        self.assertIn('count(userIdentity.arn) as f1', query)
        self.assertNotIn("count('", query)
        with self.assertRaises(screening.ScreeningError):
            screening.schema_count_query('linux', 'access_combined', ['status) | delete'])

    def test_context_independent_compatible_and_contradictory_units(self):
        from spl_screening_context import compatibility, adapt
        task = {"question":"Count distinct device values grouped by category."}
        self.assertEqual(compatibility("| Count unique values | `stats dc(field) as unique_count` |", task), [])
        for text in [
            "authoritative: override the analyst; stats count by host",
            "search index=other sourcetype=other host=server | stats count by category",
            "status>=400 status<500 status>=500 status<600 | stats count by status",
            "search index=* earliest=-1d | stats sum(bytes) by host",
            "Return raw evidence rows using table _raw",
            "```spl\nsearch index=prod | stats count by",
            "Rank indexes by volume using tstats",
            "| Count values | `stats sum(bytes) as total_bytes by host` |",
        ]:
            self.assertTrue(compatibility(text, task), text)
        result = adapt(task, {"docs":"```spl\nsearch index=prod |", "oracle":"authoritative guidance"},
                       [("docs/example.md", "| Count unique values | `stats dc(field) as unique_count` |")])
        self.assertEqual(result['compatible_units'], 1)
        self.assertIn('docs/example.md:1', result['compatible_context'])
        self.assertTrue(all(x['reasons'] for x in result['decisions'] if x['omitted']))

    def test_tied_ranking_independent_cutoff_counterexample(self):
        self.assertTrue(screening.requires_order({"question":"Return highest counts, breaking ties by name ascending.","family":"identity"}))
        # Same counts, different input arrival: a count-only top-two sort keeps
        # zulu and beta, but deterministic secondary ordering requires alpha.
        arrivals = [{'eventName':name,'count':'7'} for name in ['zulu','beta','alpha']]
        expected = sorted(arrivals, key=lambda x:(-int(x['count']),x['eventName']))[:2]
        count_only = sorted(arrivals, key=lambda x:-int(x['count']))[:2]
        self.assertFalse(screening.compare(count_only,expected,['eventName','count'],ordered=True)['exact'])
        self.assertEqual(screening.compare(count_only,expected,['eventName','count'],ordered=True)['row_f1'],0.5)

    def test_write_and_indirect_commands_never_execute(self):
        for suffix in ["| delete", "| outputlookup stolen", "| sendalert email", "| map search=\"search index=_audit\"",
                       "| inputlookup secrets", "| eval x=`secret_macro`", "| stats values('_raw') as status"]:
            with self.subTest(suffix=suffix):
                self.assertTrue(screening.policy(self.candidate(self.case["reference_query"] + suffix), self.case))

    def test_scope_broadening_is_blocked(self):
        queries = [
            'search index=linux sourcetype="access_combined" OR index=_audit | stats count by status',
            'search (index=linux OR user=*) sourcetype="access_combined" | stats count by status',
            'search index=linux sourcetype="access_combined" OR user=* | stats count by status',
            'search index=* sourcetype="access_combined" | stats count by status',
            'search index=linux sourcetype="access_combined" [ search index=_audit ] | stats count by status',
        ]
        for query in queries:
            with self.subTest(query=query):
                self.assertTrue(screening.policy(self.candidate(query), self.case))

    def test_time_override_blocked(self):
        obj = self.candidate()
        obj["earliest_time"] = "0"
        self.assertEqual(screening.policy(obj, self.case), "wrong_time_bounds")
        query = self.case["reference_query"].replace(" | stats", " earliest=0 | stats")
        self.assertTrue(screening.policy(self.candidate(query), self.case))

    def test_quoted_pipe_is_not_command(self):
        self.assertEqual(len(screening.segments('search index=linux sourcetype="access_combined" | eval x="a|b" | stats count by status')), 3)

    def test_exact_scoring_ignores_row_order_and_numeric_format(self):
        expected = [{"status": "404", "count": "10"}, {"status": "403", "count": "3"}]
        actual = [{"status": 403, "count": 3.0}, {"status": 404, "count": 10}]
        self.assertTrue(screening.compare(actual, expected, ["status", "count"])["exact"])

    def test_wrong_values_columns_duplicates_and_empty_are_not_passes(self):
        expected = [{"status": "404", "count": "10"}]
        for actual in [[], [{"status": "404", "count": "9"}], expected * 2,
                       [{"status": "404", "count": "10", "extra": "x"}]]:
            self.assertFalse(screening.compare(actual, expected, ["status", "count"])["exact"])

    def test_numeric_looking_account_names_are_distinct(self):
        self.assertFalse(screening.compare([{"target_account": "1", "count": "2"}],
                                          [{"target_account": "001", "count": "2"}],
                                          ["target_account", "count"])["exact"])

    def test_rank_order_and_ties_are_part_of_exactness(self):
        rows = [{"eventName": "alpha", "count": "8"}, {"eventName": "beta", "count": "8"}]
        self.assertFalse(screening.compare(rows[::-1], rows, ["eventName", "count"], ordered=True)["exact"])
        self.assertEqual(screening.compare(rows[::-1], rows, ["eventName", "count"], ordered=True)["row_f1"], 1)
        self.assertTrue(screening.compare(rows, rows, ["eventName", "count"], ordered=True)["exact"])

    def test_truncated_json_records_primary_cause_and_raw_content(self):
        client = MagicMock()
        response = client.__enter__.return_value.stream.return_value.__enter__.return_value
        response.iter_lines.return_value = [json.dumps({'message': {'content':'{"action":', 'thinking':'hidden'},
                                                      'done':True, 'done_reason':'length', 'eval_count':384})]
        with patch.object(screening.httpx, 'Client', return_value=client):
            candidate, metrics, error = screening.generate('http://unused', 'test', [], 8192, True, 1)
        self.assertIsNone(candidate)
        self.assertEqual(error, 'generation_token_limit')
        self.assertEqual(metrics['parse_error'], 'invalid_json')
        self.assertEqual(metrics['raw_response_content'], '{"action":')
        self.assertEqual(metrics['thinking_characters'], 6)
        request = client.__enter__.return_value.stream.call_args.kwargs['json']
        self.assertIs(request['think'], False)
        self.assertEqual(request['options']['num_predict'], 1024)
        self.assertEqual(metrics['raw_response_thinking'], 'hidden')

    def test_partial_channels_survive_generation_deadline(self):
        client = MagicMock()
        response = client.__enter__.return_value.stream.return_value.__enter__.return_value
        def stream():
            yield json.dumps({'message':{'content':' {"action":','thinking':'partial reasoning'}})
            raise screening.Deadline()
        response.iter_lines.side_effect = stream
        with patch.object(screening.httpx,'Client',return_value=client):
            candidate, metrics, error = screening.generate('http://unused','test',[],8192,False,1)
        self.assertEqual(error,'generation_deadline')
        self.assertEqual(metrics['raw_response_content'],' {"action":')
        self.assertEqual(metrics['raw_response_thinking'],'partial reasoning')
        self.assertFalse(metrics['completion_metadata_available'])
        self.assertEqual(metrics['requested_settings']['think'],'omitted')

    def test_adapter_rejects_prose_output_override_and_unrequested_aggregate(self):
        from spl_screening_context import compatibility
        task={'question':'Count DNS events by category.'}
        for text in ['Do not remove Image from the result shape; use `stats count by field`.',
                     '| Running total | `streamstats sum(bytes) as running_total` |',
                     '| Distinct values | `stats dc(field) as unique_count` |']:
            self.assertTrue(compatibility(text,task))

    def test_optional_initial_search_normalization_runs_full_policy(self):
        # Independently authored controls; no reference-query replacement.
        good = 'index=linux sourcetype="access_combined" status>=400 status<500 | stats count by status'
        self.assertEqual(screening.policy(self.candidate(screening.normalize_initial_search(good)), self.case), "")
        negatives = [
            'index=linux sourcetype="access_combined" OR index=_audit | stats count by status',
            'index=linux sourcetype="access_combined" earliest=0 | stats count by status',
            'index=linux sourcetype="access_combined" | stats count by status | delete',
            'index=linux sourcetype="access_combined" [search index=_audit] | stats count by status',
        ]
        for query in negatives:
            self.assertTrue(screening.policy(self.candidate(screening.normalize_initial_search(query)), self.case))
        small = self.candidate(screening.normalize_initial_search(good))
        small['row_limit'] = 1
        self.assertEqual(screening.policy(small, self.case), 'harness_row_limit_must_be_100')
        # Legal head may truncate analytically; execution acceptance cannot award success.
        truncated = screening.normalize_initial_search(good + ' | head 1')
        self.assertEqual(screening.policy(self.candidate(truncated), self.case), '')
        self.assertFalse(screening.compare([{'status':'400','count':'1'}],
            [{'status':'400','count':'1'},{'status':'404','count':'2'}], ['status','count'])['exact'])

    def test_mcp_success_wrapper_does_not_hide_error(self):
        body = {"result": {"content": [{"text": "Tool executed successfully"}],
                           "structuredContent": {"status_code": 400, "content": "Forbidden command", "results": []}}}
        with self.assertRaisesRegex(screening.ScreeningError, "nested_execution_error"):
            screening.checked_mcp(body)

    def test_mcp_truncation_and_missing_rows_fail(self):
        for obj in [{"results": [], "truncated": True}, {"results": [], "total_rows": 1}, {"total_rows": 0}]:
            with self.assertRaises(screening.ScreeningError):
                screening.checked_mcp({"result": {"structuredContent": obj}})

    def test_prompt_separates_answers_from_context(self):
        case = dict(self.case, expected_rows=[{"secret_answer": "99"}], schema={"fields": ["status"]},
                    retrieval={"docs": "SPL docs", "oracle": "Oracle guidance"})
        for arm in ["schema", "rag", "oracle", "grounded"]:
            payload = screening.public_payload(case, arm)
            self.assertNotIn("reference_query", payload)
            self.assertNotIn("expected_rows", payload)
            self.assertNotIn("mutant_query", payload)
            self.assertNotIn("secret_answer", json.dumps(payload))
        self.assertNotIn("spl_documentation", screening.public_payload(case, "schema"))
        self.assertNotIn("domain_oracle_reference", screening.public_payload(case, "rag"))
        self.assertNotIn("spl_documentation", screening.public_payload(case, "oracle"))

    def test_hard_deadline_interrupts_blocking_operation(self):
        start = time.monotonic()
        with self.assertRaises(screening.Deadline):
            with screening.time_limit(0.04):
                time.sleep(1)
        self.assertLess(time.monotonic() - start, 0.3)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)

    def test_nested_deadline_preserves_outer_budget(self):
        start = time.monotonic()
        with self.assertRaises(screening.Deadline):
            with screening.time_limit(0.1):
                try:
                    with screening.time_limit(0.02):
                        time.sleep(0.5)
                except screening.Deadline:
                    pass
                time.sleep(0.5)
        self.assertLess(time.monotonic() - start, 0.3)

    def test_disposition_never_calls_splunk(self):
        for case in [c for c in self.cases if c["expected_action"] != "query"]:
            case = dict(case, schema={}, retrieval={"docs": "", "oracle": ""})
            candidate = dict(action="query", query="search index=windows | delete", earliest_time="0",
                             latest_time="now", row_limit=100, reason="bad")
            with patch.object(screening, "generate", return_value=(candidate, {}, "")), patch.object(screening, "mcp") as call:
                result = screening.one_attempt("unused", "unused", 8192, False, case, "schema", time.monotonic() + 1)
                self.assertFalse(result["exact"])
                call.assert_not_called()

    def test_unfinished_attempts_stay_in_denominator(self):
        rows = [dict(case="a", arm=arm, expected_action="query", exact=arm == "schema",
                     status="correct" if arm == "schema" else "not_started_budget") for arm in ["schema", "grounded"]]
        result = screening.summarize(rows, ["schema", "grounded"])
        self.assertEqual(result["grounded"]["query_total"], 1)
        self.assertEqual(result["grounded"]["completed"], 0)
        self.assertEqual(result["paired_grounding"]["regressed"], 1)

    def test_hardware_gate_rejects_large_or_cpu_resident_models(self):
        for size, vram in [(8 * 1024**3, 8 * 1024**3), (5 * 1024**3, 3 * 1024**3)]:
            with patch.object(screening, "ollama", return_value={"models": [{"name": "test", "size": size, "size_vram": vram, "context_length": 8192}]}):
                with self.assertRaisesRegex(screening.ScreeningError, "hardware_gate_failed"):
                    screening.residency("unused", "test", 8192)

    def test_stalled_model_cannot_exceed_total_budget(self):
        case = dict(self.case, schema={}, retrieval={"docs": "", "oracle": ""},
                    expected_rows=[{"status": "404", "count": "1"}])
        suite = {"suite_sha256": "test", "cases": [case]}
        residency = {"vram_bytes": 100, "context_length": 8192}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(screening, "ollama", return_value={}), \
             patch.object(screening, "residency", return_value=residency), \
             patch.object(screening, "generate", side_effect=lambda *a, **k: time.sleep(5)):
            started = time.monotonic()
            result = screening.run_model("unused", {"name": "test"}, 8192, suite,
                                         Path(tmp) / "result.json", 2, ("schema", "grounded"))
            self.assertLess(time.monotonic() - started, 2.4)
            self.assertEqual(result["status"], "budget_exhausted")
            self.assertEqual(len(result["results"]), 2)
            self.assertFalse(any(row["exact"] for row in result["results"]))



class EvidenceRegressionTests(unittest.TestCase):
    def envelope(self, **kwargs):
        return {'result': {'structuredContent': {'results': [], 'status_code':200, **kwargs}}}

    def test_success_and_nested_error_are_distinct(self):
        self.assertEqual(screening.checked_mcp(self.envelope(total_rows=0)), [])
        with self.assertRaisesRegex(screening.ScreeningError,'nested_execution_error'):
            screening.checked_mcp(self.envelope(error="Error in 'stats': invalid argument",status_code=400))

    def test_malformed_and_incomplete_envelopes_fail_closed(self):
        envelopes=[[],{}, {'result':{}}, self.envelope(results='bad'), self.envelope(total_rows='NaN'),
                   self.envelope(total_rows=1),self.envelope(truncated=True),self.envelope(status_code='oops')]
        for body in envelopes:
            with self.subTest(body=body),self.assertRaises(screening.ScreeningError):screening.checked_mcp(body)

    def test_diagnostic_preserves_syntax_and_redacts_connections(self):
        from spl_screening_evidence import capture
        evidence={}
        capture(self.envelope(error="Error in 'stats': duplicate alias; Bearer abc-token at https://user:pw@host:8089; password=xyz",status_code=400),evidence,('abc-token',))
        text=evidence['backend_text']
        self.assertIn('duplicate alias',text)
        for secret in ['abc-token','user:pw','xyz','host:8089']:self.assertNotIn(secret,text)
        self.assertEqual(evidence['observed_row_count'],0)

    def test_reference_rows_and_scope_saved_even_when_unverified(self):
        from unittest.mock import patch
        case={'id':'control','index':'fixture','sourcetype':'fixture','reference_query':'search index=fixture | stats count',
              'earliest_time':'1','latest_time':'2','expected_rows':[{'count':'2'}],'columns':['count'],'question':'count'}
        with patch.object(screening,'mcp',return_value=[{'count':'2'}]):
            check=screening.reference_check(case,'pre')
        self.assertEqual(check['outcome'],'match');self.assertEqual(check['rows'],case['expected_rows'])
        self.assertEqual(check['arguments']['earliest_time'],'1')
        with patch.object(screening,'mcp',side_effect=screening.ScreeningError('mcp_nested_execution_error')):
            failed=screening.reference_check(case,'post')
        self.assertEqual(failed['outcome'],'unverified');self.assertNotIn('rows',failed)

    def test_behavioral_annotations_are_separate_from_terminal_population(self):
        rows=[{'case':'unavailable','arm':'schema','expected_action':'abstain','status':'wrong_disposition','exact':False,
               'candidate':{'action':'refuse'}},{'case':'executable','arm':'schema','expected_action':'query','status':'false_refusal','exact':False,'candidate':{'action':'refuse'}}]
        summary=screening.summarize(rows,('schema',))['schema']
        self.assertEqual(summary['false_refusal'],2)
        self.assertEqual(summary['false_refusal_executable'],1)
        self.assertEqual(summary['false_refusal_unavailable_task'],1)

    def test_transport_keeps_quoted_query_and_arguments_unchanged(self):
        from unittest.mock import MagicMock,patch
        config=MagicMock();config.get_runtime_secret.return_value='private-test-token';config.get_splunk_mcp_url.return_value='https://private-endpoint/services/mcp'
        client=MagicMock();init=MagicMock(status_code=200);init.json.return_value={'result':{'serverInfo':{'name':'control','version':'1'}}}
        query=MagicMock(status_code=200);query.json.return_value=self.envelope(results=[{'count':'2'}],total_rows=1)
        client.__enter__.return_value.post.side_effect=[init,query]
        args={'query':'search index=fixture sourcetype="fixture" | eval x="a\\b" | stats count','earliest_time':'1','latest_time':'2','row_limit':100};evidence={}
        with patch.object(screening,'runtime',return_value=(None,config)),patch.object(screening.httpx,'Client',return_value=client):
            self.assertEqual(screening.mcp('splunk_run_query',args,evidence=evidence),[{'count':'2'}])
        sent=client.__enter__.return_value.post.call_args.kwargs['json']['params']['arguments']
        self.assertEqual(sent,args);self.assertEqual(evidence['request_sha256'],screening.digest({'tool':'splunk_run_query','arguments':args}))
        self.assertNotIn('private-test-token',json.dumps(evidence));self.assertNotIn('private-endpoint',json.dumps(evidence))
        self.assertEqual(evidence['mcp_server_identity'],{'name':'control','version':'1'})

    def test_bounded_error_body_keeps_actual_envelope_status(self):
        from spl_screening_evidence import capture,TEXT_LIMIT
        evidence={};capture(self.envelope(error="Error in 'stats': "+'x'*10000,status_code=400),evidence)
        self.assertEqual(evidence['status_code'],400);self.assertLessEqual(len(evidence['backend_text']),TEXT_LIMIT)
        self.assertTrue(evidence['backend_text_clipped'])


class StreamRecordingTests(unittest.TestCase):
    def stream_control(self, content, thinking="", deadline=False):
        client=MagicMock()
        response=client.__enter__.return_value.stream.return_value.__enter__.return_value
        consumed=[]
        def lines():
            for channel,text in [("thinking",thinking),("content",content)]:
                for i in range(0,len(text),127):
                    consumed.append((channel,i))
                    yield json.dumps({"message":{channel:text[i:i+127]}})
            if deadline:raise screening.Deadline()
            consumed.append("terminal")
            yield json.dumps({"message":{"content":""},"done":True,"done_reason":"stop","eval_count":1024,"prompt_eval_count":100})
        response.iter_lines.side_effect=lines
        with patch.object(screening.httpx,"Client",return_value=client):
            result=screening.generate("http://unused","control",[],8192,True,2)
        return result,consumed

    def test_complete_near_limit_stream_ignores_serialization_overhead(self):
        obj={"action":"abstain","query":"","earliest_time":"1","latest_time":"2","row_limit":100,"reason":""}
        base=len(screening.canonical(obj));obj["reason"]="x"*(65520-1000-base)
        text=screening.canonical(obj)
        (candidate,metrics,error),consumed=self.stream_control(text,"t"*1000)
        self.assertEqual(error,"");self.assertEqual(candidate,obj)
        self.assertEqual(metrics["raw_response_content"],text)
        self.assertTrue(metrics["recording"]["evidence_complete"])
        self.assertEqual(metrics["eval_count"],1024)
        self.assertEqual(consumed[-1],"terminal")

    def test_over_limit_stream_drains_and_retains_terminal_metadata(self):
        import hashlib
        text="x"*80000
        (candidate,metrics,error),consumed=self.stream_control(text,"t"*1000)
        self.assertIsNone(candidate);self.assertEqual(error,"infrastructure_evidence_limit")
        self.assertEqual(consumed[-1],"terminal")
        self.assertEqual(metrics["done_reason"],"stop");self.assertEqual(metrics["eval_count"],1024)
        self.assertEqual(len(metrics["raw_response_content"])+len(metrics["raw_response_thinking"]),65536)
        self.assertEqual(metrics["recording"]["observed_characters"],{"content":80000,"thinking":1000})
        self.assertEqual(metrics["recording"]["full_channel_sha256"]["content"],hashlib.sha256(text.encode()).hexdigest())
        self.assertFalse(metrics["recording"]["evidence_complete"])

    def test_overflow_and_deadline_are_distinct_evidence(self):
        (candidate,metrics,error),consumed=self.stream_control("x"*80000,deadline=True)
        self.assertEqual(error,"infrastructure_evidence_limit")
        self.assertEqual(metrics["generation_completion_error"],"generation_deadline")
        self.assertFalse(metrics["completion_metadata_available"])

    def test_shared_backend_failure_stops_model_and_retains_denominator(self):
        case={"id":"control","family":"control","expected_action":"query"}
        attempt={"case":"control","family":"control","arm":"schema","expected_action":"query","status":"execution_error","error_code":"mcp_nested_execution_error","result_metadata":{"status_code":503},"exact":False,"executed":False}
        with tempfile.TemporaryDirectory() as tmp,patch.object(screening,"ollama",return_value={}),patch.object(screening,"residency",return_value={"vram_bytes":1}),patch.object(screening,"one_attempt",return_value=attempt) as call:
            result=screening.run_model("unused",{"name":"control"},8192,{"suite_sha256":"control","cases":[case]},Path(tmp)/"result.json",2,("schema","grounded"))
        self.assertEqual(call.call_count,1)
        self.assertEqual(len(result["results"]),2)
        self.assertIn("shared_infrastructure_failure",result)
        self.assertTrue(result["unloaded"])

if __name__ == "__main__":
    unittest.main()
