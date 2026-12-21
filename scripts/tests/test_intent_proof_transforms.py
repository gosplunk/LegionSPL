"""Paired proofs: indexed count, schema renames, and requested top-N limits."""
import unittest
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
from analyst_execution_gate import require_analyst_query_authorized

class ProofTransformTests(unittest.TestCase):
    def report(self,question,query,row_limit=20):
        c=build_analyst_requirement_contract(question)
        return evaluate_candidate_intent(c,{'query':query,'earliest_time':c.time.earliest,'latest_time':c.time.latest,'row_limit':row_limit})
    def test_tstats_whole_index_and_explicit_subset(self):
        for suffix in ('',' sourcetype=sample'):
            question='Count events in index=fixture'+suffix+' over the last hour.'
            report=self.report(question,'| tstats count as events where index=fixture'+suffix)
            self.assertTrue(report['passed'],report['failures'])
    def test_tstats_same_subset_is_unauthorized_without_request(self):
        q='Count events in index=fixture over the last hour.'
        for predicate in ('host=alpha','source=one','sourcetype=sample'):
            r=self.report(q,'| tstats count as events where index=fixture '+predicate)
            self.assertFalse(r['passed'])
    def test_tstats_options_datamodel_and_unindexed_fields_remain_unknown(self):
        q='Count events in index=fixture.'
        for spl in ('tstats summariesonly=true count where index=fixture','tstats count from datamodel=Authentication where index=fixture','tstats prestats=true count where index=fixture','tstats count where index=fixture user=alpha','tstats count where index=fixture by user','tstats count where index=fixture | append [search index=other]'):
            self.assertFalse(self.report(q,'| '+spl)['passed'],spl)
    def test_tstats_each_boolean_branch_preserves_index(self):
        q='Count events in index=fixture.'
        self.assertFalse(self.report(q,'| tstats count where index=fixture OR host=alpha')['passed'])
        self.assertTrue(self.report(q,'| tstats count as events where (index=fixture OR index=fixture)')['passed'])
    def test_inventory_authority_comes_from_whole_question(self):
        q='Which indexes have data in the last hour?'
        c=build_analyst_requirement_contract(q)
        args={'query':'| tstats count where index=* by index | sort - count','earliest_time':c.time.earliest,'latest_time':c.time.latest,'row_limit':20}
        # Proof deliberately accepts the canonical selector only; ordinary
        # policy continues to require its explicit exclusion spelling.
        self.assertFalse(self.report(q,args['query'])['passed'])
        # Scope equivalence does not bypass the independent internal-index policy.
        with self.assertRaises(PermissionError):require_analyst_query_authorized(q,args)
        for predicate in ('sourcetype=sample','host=alpha'):
            bad=dict(args,query='| tstats count where index=* '+predicate+' by index')
            with self.assertRaises(PermissionError):require_analyst_query_authorized(q,bad)
        policy_compliant=dict(
            args,
            query='| tstats count where index=* NOT index=_* by index | sort - count',
        )
        # index=* already selects public indexes in Splunk. The canonical
        # exclusion preserves that population and satisfies independent policy.
        self.assertIn('execution_query_sha256',
            require_analyst_query_authorized(q,policy_compliant))
        self.assertIn(
            'execution_query_sha256',
            require_analyst_query_authorized(
                'Show event counts by index for all non-internal indexes in the last hour?',
                policy_compliant,
            ),
        )
        badq='Which indexes have data from malicious users in the last hour?'
        self.assertFalse(self.report(badq,args['query'])['passed'])
    def test_non_internal_tstats_inventory_preserves_population_and_limit(self):
        q='Show the top 7 non-internal indexes by event count over the last hour.'
        report=self.report(q,'| tstats count where index=* NOT index=_* by index | sort - count | head 7')
        self.assertTrue(report['passed'],report['failures'])
        self.assertTrue(any(
            item.get('effect') == 'non_internal_population_preserving'
            for item in report['intent_scope']['transformations']
        ))
    def test_non_internal_scalar_requires_canonical_exclusion(self):
        q='How many events are in all non-internal indexes over the last hour?'
        good=self.report(q,'search index=* NOT index=_* | stats count as events')
        self.assertTrue(good['passed'],good['failures'])
        self.assertFalse(self.report(q,'search index=* | stats count as events')['passed'])
    def test_parenthesized_compiler_non_internal_selector_preserves_population(self):
        q='Show the top 7 non-internal indexes by event count over the last hour.'
        query='search (index=* NOT index=_*) | stats count as events by index | sort - events | head 7'
        report=self.report(q,query,row_limit=7)
        self.assertTrue(report['passed'],report['failures'])
        self.assertTrue(any(
            item.get('effect') == 'non_internal_population_preserving'
            for item in report['intent_scope']['transformations']
        ))
    def test_schema_rename_preserves_measure_value(self):
        q='Count events in index=fixture.'
        r=self.report(q,'search index=fixture | stats count as events | rename events as total | fields total')
        self.assertTrue(r['passed'],r['failures'])
        self.assertTrue(any(t['effect']=='schema_only' for t in r['intent_scope']['transformations']))
    def test_rename_cannot_hide_restricted_or_removed_measure(self):
        q='Count events in index=fixture.'
        for tail in ('stats count(eval(user="alpha")) as events | rename events as total','stats count as events | rename events as total | fields events','stats count as events | rename user as events','rename user as host | stats count as events','stats count as events, count as other | rename events as other','stats count as events | rename events as total | eval total=1'):
            self.assertFalse(self.report(q,'search index=fixture | '+tail)['passed'],tail)
    def test_requested_head_limit_is_not_arbitrary_truncation(self):
        q='Show top 10 host values by event count in index=fixture.'
        base='search index=fixture | stats count as events by host | sort - events | head '
        good=self.report(q,base+'10')
        self.assertTrue(good['passed'],good['failures'])
        self.assertFalse(self.report(q,base+'3')['passed'])
        self.assertFalse(self.report(q,base+'0')['passed'])
        self.assertFalse(self.report(q,'search index=fixture | head 10 | stats count as events by host')['passed'])

if __name__=='__main__':unittest.main()
