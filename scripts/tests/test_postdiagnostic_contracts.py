"""Offline regressions for production defects exposed by the single corrected pilot."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from environment_profile import normalize_query_sourcetype_identities, validate_query_against_environment
from analyst_requirements import build_analyst_requirement_contract, evaluate_candidate_requirements, validate_plan_requirements
from semantic_candidate_select import select_semantic_candidate, new_query_budget
from test_semantic_candidate_select import _candidate
from test_analytical_plan_authority import _plan
import langgraph_multi_model_soc as mm

class ScopedSourceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.profile = {'indexes': [{'index': 'windows', 'sourcetypes': ['XmlWinEventLog']},
                                    {'index': 'bots', 'sourcetypes': ['xmlwineventlog']}],
                        'sourcetype_to_indexes': {'XmlWinEventLog': ['windows'], 'xmlwineventlog': ['bots']}}
    def test_same_folded_name_is_resolved_in_locked_index_only(self):
        for index, expected in [('windows','XmlWinEventLog'),('bots','xmlwineventlog')]:
            for variant in ['xmlwineventlog','XmlWinEventLog','XMLWINEVENTLOG']:
                query=f'search index={index} sourcetype="{variant}" EventCode=22 | stats count by EventCode'
                normalized=normalize_query_sourcetype_identities(query,self.profile)
                self.assertIn(f'sourcetype="{expected}"',normalized)
                self.assertIn(f'index={index}',normalized)
                self.assertIn('EventCode=22',normalized)
                with patch('environment_profile.load_environment_profile',return_value=self.profile):
                    self.assertTrue(validate_query_against_environment({'query':normalized})[0])
    def test_ambiguous_union_unscoped_and_unknown_index_are_not_resolved(self):
        for query in ['search (index=windows OR index=bots) sourcetype="XMLWINEVENTLOG"',
                      'search sourcetype="XMLWINEVENTLOG"','search index=unknown sourcetype="XMLWINEVENTLOG"',
                      'search (index=* OR index=windows) sourcetype="XMLWINEVENTLOG"']:
            self.assertEqual(normalize_query_sourcetype_identities(query,self.profile),query)
        collision={'indexes':[{'index':'windows','sourcetypes':['XmlWinEventLog','xmlwineventlog']}]}
        query='search index=windows sourcetype="XMLWINEVENTLOG"'
        self.assertEqual(normalize_query_sourcetype_identities(query,collision),query)
    def test_candidate_rechecks_identity_after_prior_normalization(self):
        args={'selected_tool':'splunk_run_query','intent':'search','tool_args':{'query':'search index=windows sourcetype="xmlwineventlog" | stats count','_env_constraints_applied':True}}
        with patch.object(mm,'load_environment_profile',return_value=self.profile):
            result=mm._normalize_candidate(args,'Count events in index=windows sourcetype="XmlWinEventLog".',fallback_reason='test')
        self.assertIn('sourcetype="XmlWinEventLog"',result['tool_args']['query'])

class BoundedCompletenessProbeTests(unittest.TestCase):
    def candidate(self,cap=100):
        candidate=_candidate('writer_model',1.0)
        candidate['tool_args']['row_limit']=cap
        return candidate
    def response(self,args,total):
        size=min(total,args['row_limit'])
        return {'structured':{'results':[{'src_ip':f'192.0.2.{i+1}','events':'1'} for i in range(size)],
                              'total_rows':total,'truncated':size<total}}
    def test_fifteen_rows_get_one_complete_probe_within_authorized_cap(self):
        calls=[]
        def run(args,timeout):
            calls.append((dict(args),timeout));return self.response(args,15)
        candidate=self.candidate()
        result=select_semantic_candidate(candidates=[candidate],mode='prefer',probe_runner=run)
        self.assertEqual([a['row_limit'] for a,_ in calls],[5,100])
        self.assertTrue(all(a['query']==candidate['tool_args']['query'] for a,_ in calls))
        self.assertTrue(all(t<=15 for _,t in calls))
        self.assertEqual(result['probes_used'],2)
        self.assertEqual(result['query_budget']['used'],2)
        self.assertFalse(result['blocked'])
    def test_still_truncated_or_unavailable_never_accepted(self):
        for second_error in [False,True]:
            calls=[]
            def run(args,timeout):
                calls.append(args['row_limit'])
                if second_error and len(calls)==2:raise TimeoutError('unavailable')
                return self.response(args,101)
            result=select_semantic_candidate(candidates=[self.candidate()],mode='prefer',probe_runner=run)
            self.assertEqual(calls,[5,100]);self.assertTrue(result['blocked'])
            self.assertEqual(result['probes_used'],2)
    def test_max_probes_query_budget_and_time_bound_prevent_extra_call(self):
        for env,budget in [({'AGTSMITH_MAX_SEMANTIC_PROBES':'1'},None),({}, {'version':'1.0','limit':1,'used':0,'events':[]})]:
            calls=[]
            def run(args,timeout):calls.append(args['row_limit']);return self.response(args,15)
            with patch.dict(os.environ,env):
                result=select_semantic_candidate(candidates=[self.candidate()],mode='prefer',probe_runner=run,query_budget=budget)
            self.assertEqual(calls,[5]);self.assertTrue(result['blocked'])
        calls=[]
        def expired(args,timeout):calls.append(args['row_limit']);return self.response(args,15)
        # Clock crosses the whole45-second probe budget during the first call.
        with patch('semantic_candidate_select.time.monotonic',side_effect=[0,0,0,46,46,46,46,46,46,46,46,46]):
            result=select_semantic_candidate(candidates=[self.candidate()],mode='prefer',probe_runner=expired)
        self.assertEqual(calls,[5]);self.assertTrue(result['blocked'])
    def test_invalid_row_caps_fail_without_backend_calls(self):
        for cap in [0, -1, True, None, '100']:
            calls=[]
            result=select_semantic_candidate(candidates=[self.candidate(cap)],mode='prefer',
                probe_runner=lambda args,timeout:calls.append(args))
            self.assertEqual(calls,[])
            self.assertTrue(result['blocked'])

    def test_explicit_runtime_truncation_error_can_escalate_once(self):
        calls=[]
        def run(args,timeout):
            calls.append(args['row_limit'])
            if len(calls)==1:raise RuntimeError('mcp_truncated')
            return self.response(args,15)
        result=select_semantic_candidate(candidates=[self.candidate()],mode='prefer',probe_runner=run)
        self.assertEqual(calls,[5,100])
        self.assertFalse(result['blocked'])
        errors=[]
        def other(args,timeout):errors.append(args);raise RuntimeError('unrelated backend error')
        rejected=select_semantic_candidate(candidates=[self.candidate()],mode='prefer',probe_runner=other)
        self.assertEqual(len(errors),1);self.assertTrue(rejected['blocked'])

    def test_top_limit_in_spl_remains_unchanged(self):
        candidate=self.candidate();candidate['tool_args']['query']+=' | head 5'
        calls=[]
        def run(args,timeout):calls.append(dict(args));return self.response(args,5)
        result=select_semantic_candidate(candidates=[candidate],mode='prefer',probe_runner=run)
        self.assertEqual(len(calls),1);self.assertEqual(calls[0]['row_limit'],5)
        self.assertEqual(calls[0]['query'],candidate['tool_args']['query']);self.assertFalse(result['blocked'])

class RankingTieContractTests(unittest.TestCase):
    def setUp(self):
        self.question='Count events by host. Rank by count descending, breaking ties by host ascending. Return exactly these columns: host count.'
        self.contract=build_analyst_requirement_contract(self.question)
    def test_equivalent_compound_sort_forms(self):
        for sort in ['sort -count +host','sort 0 -count,+host','sort - count host']:
            report=evaluate_candidate_requirements(self.contract,{'query':'search index=web | stats count by host | '+sort})
            self.assertNotIn('REQUIRED_SORT_PRECEDENCE_MISSING',report['failures'],report)
    def test_missing_wrong_direction_or_overridden_primary_sort_rejected(self):
        for sort in ['sort -count','sort -count -host','sort host -count','sort -count | sort host','sort -count +host | reverse','head 5 | sort -count +host']:
            report=evaluate_candidate_requirements(self.contract,{'query':'search index=web | stats count by host | '+sort})
            self.assertIn('REQUIRED_SORT_PRECEDENCE_MISSING',report['failures'])
    def test_typed_ranking_uses_ordered_primary_and_tie(self):
        plan=_plan(dimensions=('host',),measures=[{'name':'count','function':'count'}],output_fields=('host','count'),ranking=[{'field':'count','direction':'desc'},{'field':'host','direction':'asc'}])
        plan['datasets'][0]['filters']=[]
        good=validate_plan_requirements(self.contract,plan)
        self.assertNotIn('REQUIRED_SORT_PRECEDENCE_MISSING',good['failures'])
        plan['analysis']['ranking'].reverse()
        bad=validate_plan_requirements(self.contract,plan)
        self.assertIn('REQUIRED_SORT_PRECEDENCE_MISSING',bad['failures'])

if __name__=='__main__':unittest.main()
