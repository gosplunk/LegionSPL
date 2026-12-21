"""Typed original-request derivations, with nearby wrong candidates rejected."""
import copy
import os
import unittest
from unittest.mock import patch
from analyst_derivations import capture_derivations, proves_derivation
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent
import langgraph_multi_model_soc as graph


class RequestedDerivationContractTests(unittest.TestCase):
    def test_json_array_paths_have_exact_paired_alias_authority(self):
        text = 'Extract the JSON array paths payload.Type{}, payload.Code{}, and payload.Name{} from _raw into kinds, codes, and names.'
        derivations = capture_derivations(text, '', [])
        self.assertEqual([(d.source, d.output) for d in derivations], [('payload.Type{}','kinds'), ('payload.Code{}','codes'), ('payload.Name{}','names')])
        for item in derivations:
            good = f'spath input=_raw path={item.source} output={item.output}'
            self.assertTrue(proves_derivation(good, item))
            for bad in (good.replace(item.source, 'Other{}'), good.replace('input=_raw','input=Other'), good.replace(item.output,item.output.upper())):
                self.assertFalse(proves_derivation(bad,item),bad)
        self.assertFalse(capture_derivations(text.replace(', and names',''),'',[]))

    def test_declared_derivations_reach_native_validation_without_generation(self):
        fixtures = [
            ('In index=fixture keep category=Regular and Amount values that are numeric. Return maximum numeric Amount as largest by Owner.',
             'search index=fixture category=Regular | where isnum(Amount) | stats max(eval(tonumber(Amount))) as largest by Owner',
             [('isnum(Amount)', 'isnum(Other)'), ('tonumber(Amount)', 'tonumber(Other)')]),
            ('In index=fixture keep events where codes has the exact value Failed. Extract JSON array path item.kind{} from _raw into kind. Count records by distinct kind.',
             'search index=fixture codes=Failed | spath path=item.kind{} output=kind | eval kind=mvdedup(kind) | stats count by kind',
             [('codes=Failed', 'codes=Other'), ('mvdedup(kind)', 'mvindex(kind,0)')]),
            ('Extract the top-level JSON path payload.Type from _raw into kind. Count events by kind in index=fixture.',
             'search index=fixture | spath input=_raw path=payload.Type output=kind | stats count by kind',
             [('payload.Type','payload.Other'), ('input=_raw','input=Other'), ('output=kind','output=Kind')]),
            ('Extract the JSON array path payload{} from _raw into items. For each event calculate item_count as the number of extracted items, using zero if the array is absent. Count events for each item_count as events in index=fixture.',
             'search index=fixture | spath input=_raw path=payload{} output=items | eval item_count=coalesce(mvcount(items),0) | stats count as events by item_count',
             [('payload{}','Other{}'), ('mvcount(items)','mvcount(Other)'), (',0)',',1)'), ('mvcount(items)','len(items)')]),
            ('Derive family as the first backslash-separated component of object_path. Count events by family in index=fixture.',
             'search index=fixture | eval family=mvindex(split(object_path,"\\\\"),0) | stats count by family',
             [('object_path,','Other,'), (',0)',',1)'), ('"\\\\"','"/"')]),
            ('Extract the top-level JSON path byte_count from _raw into raw_amount. For each RequestKind, sum raw_amount and divide that sum by 1024, naming the result units. Return only RequestKind and units in index=fixture.',
             'search index=fixture | spath input=_raw path=byte_count output=raw_amount | stats sum(raw_amount) as total_amount by RequestKind | eval units=total_amount/1024 | table RequestKind units',
             [('byte_count','Other'), ('sum(raw_amount)','sum(Other)'), ('/1024','/1000'), ('total_amount/1024','round(total_amount/1024)')]),
        ]
        profile={'indexes':[{'index':'fixture','sourcetypes':[]}]}
        for question,query,mutations in fixtures:
            contract=build_analyst_requirement_contract(question)
            args={'query':query,'earliest_time':'-7d','latest_time':'now','row_limit':100}
            good=evaluate_candidate_intent(contract,args,field_strategy={})
            self.assertTrue(good['passed'],good['failures'])
            for candidate,expected in [(query,True)]+[(query.replace(a,b),False) for a,b in mutations]:
                with self.subTest(question=question,candidate=candidate), patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), patch.object(graph,'load_environment_profile',return_value=profile), patch('spl_structure_validate.load_environment_profile',return_value=profile), patch.object(graph,'_apply_learning_assets',side_effect=lambda q,p:p), patch.object(graph,'_call_ollama_json',side_effect=AssertionError('no model generation')):
                    state=graph.ingest_question({'question':question})
                    plan={'selected_tool':'splunk_run_query','tool_args':{**args,'query':candidate},'intent':'custom_query','source':'injected_control'}
                    state.update(supported=True,writer_output=copy.deepcopy(plan),final_plan=copy.deepcopy(plan),field_strategy_output={})
                    result=graph.validate_final_plan_node(state)
                    self.assertEqual(result['validation_ok'],expected,result.get('validation_reason'))
                    if expected:self.assertEqual(result['final_plan']['tool_args']['query'],candidate)

    def test_literal_json_output_remains_a_measure_operand(self):
        question = ('In index=fixture extract JSON paths Category and Size from _raw into Kind and Amount. '
                    'Sum Amount as Total by Kind. Return Kind, Total.')
        contract = build_analyst_requirement_contract(question)
        query = ('search index=fixture | spath input=_raw path=Category output=Kind '
                 '| spath input=_raw path=Size output=Amount '
                 '| stats sum(Amount) as Total by Kind | table Kind Total')
        args = {'query': query, 'earliest_time': '-7d', 'latest_time': 'now', 'row_limit': 100}
        good = evaluate_candidate_intent(contract, args, field_strategy={})
        self.assertTrue(good['passed'], good['failures'])
        for old, new in [('path=Size', 'path=Other'), ('input=_raw path=Size', 'input=Other path=Size'),
                         ('output=Amount', 'output=amount'), ('sum(Amount)', 'sum(Other)'),
                         ('sum(Amount)', 'count(Amount)'), ('Amount | stats', 'Amount | eval Amount=Other | stats')]:
            bad = evaluate_candidate_intent(contract, {**args, 'query': query.replace(old, new)}, field_strategy={})
            self.assertFalse(bad['passed'], (old, new, bad))

    def test_numeric_population_and_converted_aggregate_are_both_required(self):
        q = 'Keep category=Regular and Amount values that are numeric in index=fixture. Return maximum numeric Amount as largest by Owner.'
        c = build_analyst_requirement_contract(q)
        query = 'search index=fixture category=Regular | where isnum(Amount) | stats max(eval(tonumber(Amount))) as largest by Owner'
        args = {'query':query,'earliest_time':'-7d','latest_time':'now','row_limit':100}
        report = evaluate_candidate_intent(c,args,field_strategy={})
        self.assertTrue(report['passed'],report['failures'])
        for old,new in [('| where isnum(Amount)',''), ('isnum(Amount)','isnum(Other)'), ('tonumber(Amount)','tonumber(Other)'), ('isnum(Amount)','isnotnull(Amount)'), ('max(eval','min(eval'), ('category=Regular','category=Other')]:
            bad = query.replace(old,new)
            self.assertFalse(evaluate_candidate_intent(c,{**args,'query':bad},field_strategy={})['passed'],bad)
        ranked = build_analyst_requirement_contract(q + ' Return top 5 results ordered by largest descending.')
        self.assertEqual(dict(ranked.ranking).get('limit'),5)
        ranked_query = query + ' | sort 0 -num(largest) str(Owner) | head 5'
        ranked_report = evaluate_candidate_intent(ranked, {**args,'query':ranked_query}, field_strategy={})
        self.assertTrue(ranked_report['passed'],ranked_report['failures'])
        self.assertFalse(evaluate_candidate_intent(ranked,{**args,'query':ranked_query.replace('tonumber(Amount)','tonumber(Other)')},field_strategy={})['passed'])
        from selection_ast import parse_selection
        self.assertEqual(parse_selection('isnum(Amount)',where=True).spl(),'isnum(Amount)')

    def test_multivalue_membership_and_per_event_distinct_contributions(self):
        q = 'In index=fixture keep events where result_codes has the exact value Failed (including multivalue membership). Extract JSON array path item.kind{} from _raw into kind. Count records by distinct kind.'
        c = build_analyst_requirement_contract(q)
        query = 'search index=fixture result_codes=Failed | spath path=item.kind{} output=kind | eval kind=mvdedup(kind) | stats count by kind'
        args = {'query':query,'earliest_time':'-7d','latest_time':'now','row_limit':100}
        report = evaluate_candidate_intent(c,args,field_strategy={})
        self.assertTrue(report['passed'],report['failures'])
        for old,new in [('result_codes=Failed','result_codes=Other'), ('result_codes=Failed','other=Failed'), ('result_codes=Failed',''), ('mvdedup(kind)','mvdedup(Other)'), ('| eval kind=mvdedup(kind)',''), ('item.kind{}','item.other{}'), ('mvdedup(kind)','mvindex(kind,0)')]:
            bad = query.replace(old,new)
            self.assertFalse(evaluate_candidate_intent(c,{**args,'query':bad},field_strategy={})['passed'],bad)
        self.assertIn(('result_codes','=','Failed'),{(p.field,p.operator,p.value) for p in c.population_authority.predicates})
        for wording in ('Count records by distinct tags.', 'Count events as total for each distinct extracted Label.', 'Count events for each distinct Category.'):
            items = capture_derivations(wording, '', [])
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0].kind, 'multivalue_distinct')
        self.assertFalse(capture_derivations('Count distinct tags as total.', '', []))

    def test_presence_does_not_invent_a_user_identity(self):
        c = build_analyst_requirement_contract('In index=fixture keep User present. By literal User count events.')
        self.assertFalse(c.predicates, c.predicates)
        args={'query':'search index=fixture User=* | stats count by User','earliest_time':'-7d','latest_time':'now','row_limit':100}
        report=evaluate_candidate_intent(c,args,field_strategy={})
        self.assertTrue(report['passed'],report['failures'])
        named=build_analyst_requirement_contract('In index=fixture count events for user="present".')
        self.assertTrue(any(p.semantic_role=='user' and p.value=='present' for p in named.predicates))

    def test_explicit_native_predicates_do_not_invent_semantic_aliases(self):
        for text,query in [('Keep http_method=POST and status=200 in index=fixture. Count events.', 'search index=fixture http_method=POST status=200 | stats count'), ('For VPC flows keep vpcflow_action=REJECT in index=fixture. Count events.', 'search index=fixture vpcflow_action=REJECT | stats count')]:
            contract=build_analyst_requirement_contract(text)
            self.assertFalse(contract.predicates,contract.predicates)
            report=evaluate_candidate_intent(contract,{'query':query,'earliest_time':'-7d','latest_time':'now','row_limit':100},field_strategy={})
            self.assertTrue(report['passed'],report['failures'])
            self.assertFalse(evaluate_candidate_intent(contract,{'query':query.replace('=POST','=GET').replace('=REJECT','=ACCEPT').replace('=200','=201'),'earliest_time':'-7d','latest_time':'now','row_limit':100},field_strategy={})['passed'])
        separately_requested=build_analyst_requirement_contract('Count HTTP POST requests where custom_flag=1 in index=fixture.')
        self.assertTrue(any(p.semantic_role=='http_method' for p in separately_requested.predicates))


if __name__=='__main__':unittest.main()
