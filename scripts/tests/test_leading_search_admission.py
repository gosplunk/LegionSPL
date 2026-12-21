"""A single initial search separator follows the ordinary policy boundaries."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from query_policy import initial_query_command, validate_query_args
from spl_field_strategy import apply_field_policy_to_plan
from spl_structure_validate import validate_structure


def args(query):
    return {"query": query, "earliest_time": "1534723200", "latest_time": "1534809600", "row_limit": 7}


class LeadingSearchAdmissionTests(unittest.TestCase):
    def test_equivalent_initial_searches_keep_all_arguments(self):
        terms = 'index=events sourcetype="Case.Type" message="a|b \\"c\\"" | stats count as Events by USER | sort 0 -num(Events) str(USER) | head 7'
        for prefix in ("search ", "| search ", "  |\tSEARCH\n"):
            with self.subTest(prefix=prefix):
                candidate = args(prefix + terms)
                original = dict(candidate)
                self.assertEqual(validate_query_args(candidate), (True, "query_policy_ok"))
                self.assertEqual(candidate, original)
                self.assertEqual(validate_structure(candidate['query'], profile={'sourcetype_to_indexes': {'Case.Type': ['events']}}), (True, 'structure_ok'))

    def test_pipeline_canonicalization_is_recorded_and_preserves_literals(self):
        query = '| search index=events sourcetype="Case.Type" message="literal | collect and USER" | stats count as Events by USER | sort 0 -num(Events) str(USER) | head 7'
        original = {"selected_tool": "splunk_run_query", "tool_args": args(query)}
        rewritten, report = apply_field_policy_to_plan(original, {})
        self.assertEqual(rewritten["tool_args"]["query"], query[2:])
        self.assertIn("canonicalized_leading_search_separator", report["actions"])
        self.assertEqual(report["original_query"], query)
        self.assertEqual(original["tool_args"]["query"], query)
        for key in ("earliest_time", "latest_time", "row_limit"):
            self.assertEqual(rewritten["tool_args"][key], original["tool_args"][key])
        self.assertTrue(validate_query_args(rewritten["tool_args"])[0])

    def test_no_blank_stage_or_generating_command_exemption(self):
        for query in ('|| search index=events', '| | search index=events', '| makeresults', '| search', 'search| stats count', '"search index=events"', '| searchish index=events'):
            with self.subTest(query=query):
                self.assertEqual(validate_query_args(args(query)), (False, "query_must_start_with_search"))
                self.assertEqual(validate_structure(query), (False, "must_start_with_search"))
        self.assertEqual(initial_query_command('| search index=events'), ("search", True))
        self.assertTrue(validate_query_args(args('|\ttstats count where index=events'))[0])

    def test_side_effects_are_blocked_with_or_without_separator(self):
        for command in ('collect', 'sendemail', 'delete', 'outputlookup', 'map'):
            for query in (f'{command} index=events', f'| {command} index=events', f'| search index=events | {command} destination', f'| search index=events [ search index=events | {command} destination ]'):
                with self.subTest(query=query):
                    self.assertEqual(validate_query_args(args(query)), (False, f"forbidden_query_term:| {command}"))
                    self.assertEqual(validate_structure(query), (False, "blocked_command"))

    def test_shared_prefix_normalization_is_narrow_and_preserves_quoted_content(self):
        from spl_query_normalize import normalize_search_prefix
        body = 'index=events message="literal | search quoted \"VALUE\"" | stats count as EVENTS by USER | sort 0 -num(EVENTS) str(USER) | head 7'
        for prefix in ('| search ', '  |\tSEARCH\n', 'search\t', ''):
            self.assertEqual(normalize_search_prefix(prefix+body), 'search '+body)
        for query in ('|| search index=events', '| | search index=events', '| tstats count where index=events', '| makeresults', '| "search index=events"'):
            self.assertEqual(normalize_search_prefix(query), query)
        for command in ('collect', 'delete', 'sendemail', 'outputlookup', 'map'):
            for query in (command+' index=events', '| '+command+' index=events', '| search index=events | '+command+' target'):
                normalized = normalize_search_prefix(query)
                self.assertFalse(validate_query_args(args(normalized))[0])

    def test_native_envelope_records_only_actual_prefix_normalization(self):
        import langgraph_multi_model_soc as graph
        original = {'selected_tool':'splunk_run_query','tool_args':args('| search index=events message="literal | collect" | stats count as EVENTS')}
        output=graph._normalize_candidate(original,'In index=events count events.',fallback_reason='unused')
        history=output['query_normalizations']
        self.assertEqual(history[0]['before'],original['tool_args']['query'])
        self.assertEqual(history[0]['reason'],'canonicalized_leading_search_separator')
        self.assertEqual(history[0]['after'],output['tool_args']['query'])
        repeated=graph._normalize_candidate(output,'In index=events count events.',fallback_reason='unused')
        self.assertEqual(repeated['query_normalizations'],history)
        self.assertTrue(original['tool_args']['query'].startswith('| search '))

    def test_same_dataset_time_and_resource_checks_apply(self):
        question = 'In index=events, sourcetype="Case.Type", count events.'
        valid = args('| search index=events sourcetype="Case.Type" | stats count')
        self.assertTrue(validate_query_args(valid, question=question)[0])
        wrong = dict(valid, query=valid['query'].replace('index=events', 'index=other'))
        self.assertFalse(validate_query_args(wrong, question=question)[0])
        for mutation in ({'latest_time': ''}, {'row_limit': 201}, {'query': '| search index=_internal | stats count'}):
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_query_args(dict(valid, **mutation), question=question)[0])


if __name__ == '__main__':
    unittest.main()
