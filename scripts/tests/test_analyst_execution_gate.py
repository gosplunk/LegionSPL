"""Final-answer route guards with synthetic questions and mocked transport."""
from __future__ import annotations

from copy import deepcopy
import unittest
from unittest.mock import patch

from analyst_execution_gate import require_analyst_query_authorized
from analyst_requirements import build_analyst_requirement_contract
from semantic_disposition import classify_semantic_disposition


QUESTION = 'Count events in index=fixture over the last hour'


def query_args(query='search index=fixture | stats count'):
    contract = build_analyst_requirement_contract(QUESTION)
    return {'query': query, 'earliest_time': contract.time.earliest,
            'latest_time': contract.time.latest, 'row_limit': 10}


class AnalystExecutionGateTests(unittest.TestCase):
    def test_unproven_population_is_blocked_after_policy_and_contract_checks(self):
        warning_report = {
            'passed': False,
            'failures': ['INTENT_SCOPE_UNPROVEN:tstats'],
            'semantic_disposition': classify_semantic_disposition(['INTENT_SCOPE_UNPROVEN:tstats']),
        }
        with patch('intent_scope.evaluate_candidate_intent', return_value=warning_report):
            with self.assertRaisesRegex(PermissionError, 'blocked:intent'):
                require_analyst_query_authorized(QUESTION, query_args())
        self.assertTrue(warning_report['semantic_disposition']['can_probe'])
        self.assertNotIn('execution_query_sha256', warning_report)

    def test_authority_block_wins_even_when_unproven_warning_is_present(self):
        blocked_report = {
            'passed': False,
            'failures': [
                'INTENT_SCOPE_UNPROVEN:tstats',
                'EXPLICIT_INDEX_LOCK_VIOLATED',
            ],
            'semantic_disposition': {
                'guardrail_disposition': 'authority_block',
                'candidate_execution_allowed': False,
            },
        }
        with patch('intent_scope.evaluate_candidate_intent', return_value=blocked_report):
            with self.assertRaisesRegex(PermissionError, 'blocked:intent'):
                require_analyst_query_authorized(QUESTION, query_args())

    def test_authorized_query_preserves_exact_args(self):
        args = query_args()
        before = deepcopy(args)
        report = require_analyst_query_authorized(QUESTION, args)
        self.assertTrue(report['passed'])
        self.assertEqual(args, before)
        self.assertEqual(len(report['execution_query_sha256']), 64)

    def test_serialized_ingest_contract_is_accepted(self):
        contract = build_analyst_requirement_contract(QUESTION).to_dict()
        report = require_analyst_query_authorized(QUESTION, query_args(), requirement_contract=contract)
        self.assertTrue(report['passed'])

    def test_write_command_is_blocked_by_policy(self):
        with self.assertRaisesRegex(PermissionError, 'blocked:policy'):
            require_analyst_query_authorized(QUESTION, query_args('search index=fixture | outputlookup synthetic.csv'))

    def test_unrequested_restriction_is_blocked(self):
        with self.assertRaisesRegex(PermissionError, 'blocked:intent'):
            require_analyst_query_authorized(QUESTION, query_args('search index=fixture host=alpha | stats count'))

    def test_contract_for_different_question_is_rejected(self):
        contract = build_analyst_requirement_contract(QUESTION + ' host=alpha')
        with self.assertRaisesRegex(PermissionError, 'contract_question_mismatch'):
            require_analyst_query_authorized(QUESTION, query_args(), requirement_contract=contract)

    def test_forged_population_cannot_reuse_question_hash(self):
        contract = build_analyst_requirement_contract(QUESTION).to_dict()
        contract['population_authority']['predicates'] = [*contract['population_authority']['predicates'], {'field': 'host', 'operator': '=', 'value': 'alpha', 'authority': 'USER_EXPLICIT'}]
        with self.assertRaisesRegex(PermissionError, 'contract_authority_mismatch'):
            require_analyst_query_authorized(QUESTION, query_args(), requirement_contract=contract)

    def test_forged_required_predicate_cannot_mint_authority(self):
        contract = build_analyst_requirement_contract(QUESTION).to_dict()
        contract['predicates'].append({'semantic_role': 'host', 'operator': 'eq', 'value': 'alpha', 'source': 'analyst_text', 'required': True})
        with self.assertRaisesRegex(PermissionError, 'contract_authority_mismatch'):
            require_analyst_query_authorized(QUESTION, query_args(), requirement_contract=contract)

    def test_minimal_route_blocks_before_transport(self):
        import minimal_question_to_answer as minimal
        with patch.object(minimal, 'template_to_query_args', return_value=query_args('search index=fixture host=alpha | stats count')), patch.object(minimal, 'run_splunk_query_args') as transport:
            with self.assertRaises(PermissionError):
                minimal.run_splunk_query(QUESTION, prefer_profile_inventory=False)
            transport.assert_not_called()

    def test_minimal_route_transports_authorized_args(self):
        import minimal_question_to_answer as minimal
        args = query_args()
        with patch.object(minimal, 'template_to_query_args', return_value=args), patch.object(minimal, 'run_splunk_query_args', return_value={'structured': {'results': []}}) as transport:
            minimal.run_splunk_query(QUESTION, prefer_profile_inventory=False)
            self.assertEqual(transport.call_args.args[0], args)

    def test_agentic_route_blocks_before_transport(self):
        import langgraph_agentic_soc as agentic
        with patch.object(agentic, 'run_splunk_query_args') as transport:
            with self.assertRaises(PermissionError):
                agentic.execute_tool_action('splunk_run_query', query_args('search index=fixture host=alpha | stats count'), QUESTION)
            transport.assert_not_called()

    def test_agentic_route_transports_authorized_args(self):
        import langgraph_agentic_soc as agentic
        args = query_args()
        with patch.object(agentic, 'run_splunk_query_args', return_value={'structured': {'results': []}}) as transport:
            agentic.execute_tool_action('splunk_run_query', args, QUESTION)
            self.assertEqual(transport.call_args.args[0], args)

    def test_raw_diagnostic_transport_does_not_require_answer_contract(self):
        import minimal_question_to_answer as minimal
        with patch.object(minimal, '_run_mcp_tool', return_value=({}, {'results': []})) as transport:
            minimal.run_splunk_query_args(query_args('search index=fixture host=alpha | head 1'), intent='semantic_candidate_probe')
            transport.assert_called_once()
