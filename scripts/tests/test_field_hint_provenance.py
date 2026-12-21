"""Native prompt projection preserves provenance without inventing verification."""
import unittest
from unittest.mock import patch
from spl_field_binding import bind_fields_for_plan
from spl_writer_prompt import build_writer_user_payload


class FieldHintProvenanceTests(unittest.TestCase):
    def test_profile_producer_hints_remain_advisory_beside_observed_literal_fields(self):
        question = 'Using index=windows_sysmon sourcetype="XmlWinEventLog", count distinct SourceIp by DestinationPort.'
        profile = {'sourcetype_to_indexes': {'XmlWinEventLog': ['windows_sysmon']},
                   'sourcetype_field_inventory': {'XmlWinEventLog': [{'field': 'ProfileOnlyHint'}]}}
        with patch('spl_field_binding.cards_for_question', return_value=[]):
            bound = bind_fields_for_plan(question, {}, profile=profile, allow_mcp_fallback=False)
        self.assertEqual(bound['source'], 'profile')
        self.assertIn('ProfileOnlyHint', bound['field_hints'])
        strategy = {'trusted_fields': ['SourceIp', 'DestinationPort'],
                    'literal_source_evidence': {'observed_fields': ['SourceIp', 'DestinationPort'],
                       'unverified_fields': [], 'meaning': 'exact existence only'}}
        for compact in (True, False):
            payload = build_writer_user_payload(question=question, planner_output={},
                      field_bind_output=bound, field_strategy_output=strategy, compact=compact)
            self.assertNotIn('verified_field_bindings', payload)
            context = payload['field_binding_context']
            self.assertEqual(context['source'], 'profile')
            self.assertEqual(context['restriction_provenance'], bound['restriction_provenance'])
            self.assertEqual(context['hint_authority']['status'], 'advisory_candidates')
            self.assertIn('ProfileOnlyHint', context['field_hints'])
            self.assertEqual(payload['field_strategy']['literal_source_evidence'], strategy['literal_source_evidence'])
            self.assertEqual(payload['field_strategy']['trusted_native_fields'], ['SourceIp', 'DestinationPort'])
            self.assertNotIn('ProfileOnlyHint', payload['field_strategy']['trusted_native_fields'])

    def test_unknown_or_mixed_hint_provenance_cannot_create_observed_fields(self):
        bound = {'field_hints': ['Candidate'], 'role_mappings': {'source_ip': ['Candidate']},
                 'coalesce_hints': {'source_ip': 'coalesce(Candidate,Other)'},
                 'field_discovery': {'source': 'profile', 'inventory_complete': False, 'probe_error': 'probe_failed'}}
        payload = build_writer_user_payload(question='Count by source IP.', planner_output={},
                  field_bind_output=bound, compact=True)
        context = payload['field_binding_context']
        self.assertNotIn('verified_field_bindings', payload)
        self.assertNotIn('field_strategy', payload)
        self.assertNotIn('source', context)
        self.assertEqual(context['field_discovery'], bound['field_discovery'])
        self.assertCountEqual(context['hint_authority']['fields'], ['field_hints', 'role_mappings', 'coalesce_hints'])
        self.assertIn('Non-observation does not prove absence', context['hint_authority']['meaning'])
        self.assertEqual(context['role_mappings'], bound['role_mappings'])
        context['role_mappings']['source_ip'].append('mutation')
        self.assertEqual(bound['role_mappings']['source_ip'], ['Candidate'])
