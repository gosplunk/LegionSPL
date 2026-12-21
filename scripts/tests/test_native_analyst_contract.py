"""Request-owned semantics survive native ingest and final validation.

Fixtures are development controls only. No model calls or retrieval sources are
used. Reference SPL is fenced from writer prompts and production learning.
"""
import copy
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from analyst_requirements import build_analyst_requirement_contract, compact_contract
from intent_scope import evaluate_candidate_intent, selection_atoms, UnprovenScope
from spl_query_normalize import normalize_writer_query
import spl_structure_validate  # Load dependency before mocking its bound inventory reader.

CASES = json.loads((Path(__file__).parent / 'fixtures/native_reliability_contracts.json').read_text())


def strategy(case):
    # These native bindings come from the verified development schema, not a
    # planner proposal. Only the field observed in this fixture is admitted.
    roles = {}
    for role, field in [('src_ip','SourceIp'),('dest_ip','DestinationIp'),('dest_port','DestinationPort'),('operation','eventName')]:
        if field in case['fields']:
            roles[role] = {'semantic_role':role, 'binding_status':'verified', 'trusted_fields':[field], 'status':'verified'}
    return {'roles':roles}


def args(case, query):
    return {**{key:case[key] for key in ('earliest_time','latest_time','row_limit')}, 'query':query}


def explicit_lexical_control(case, query):
    """Qualify a static positive without rewriting the original fixture.

    The retained fixture has no complete-population type witness for bare auto
    string sorting. The explicit-str counterpart supplies the requested
    comparison while preserving the original fixture and analytical population.
    """
    import re
    from query_templates import _split_pipeline
    from analyst_requirements import _query_sort_specs
    contract = build_analyst_requirement_contract(case['question'])
    lexical = {item.value for item in contract.required_literals if item.kind == 'required_lexical_sort'}
    automatic = {field for field, _, mode in _query_sort_specs(query) if mode == 'auto'}
    stages = _split_pipeline(query)
    for index, stage in enumerate(stages):
        if re.match(r'sort\b', stage, re.I):
            for field in lexical & automatic:
                stage = re.sub(r'(?<![A-Za-z0-9_.:])' + re.escape(field) + r'(?![A-Za-z0-9_.:])', 'str('+field+')', stage)
            stages[index] = stage
    return ' | '.join(stages)


class NativeAnalystContractTests(unittest.TestCase):
    def test_frozen_reference_and_close_negative_controls(self):
        for case in CASES:
            contract = build_analyst_requirement_contract(case['question'])
            self.assertEqual(contract.to_dict(), type(contract).from_dict(contract.to_dict()).to_dict())
            for kind, expected in [('reference_query',True),('equivalent_query',True),('negative_query',False)]:
                with self.subTest(case=case['id'], candidate=kind):
                    report = evaluate_candidate_intent(contract, args(case,explicit_lexical_control(case,case[kind])), field_strategy=strategy(case))
                    self.assertEqual(report['passed'], expected, report['failures'])

    def test_real_ingest_and_final_gate_preserve_references_and_block_unsafe(self):
        import langgraph_multi_model_soc as mm
        profile = {'indexes':[{'index':'botsv3','sourcetypes':['aws:cloudtrail']},
                              {'index':'windows_sysmon','sourcetypes':['XmlWinEventLog']}],
                   'sourcetype_to_indexes':{'aws:cloudtrail':['botsv3'],'XmlWinEventLog':['windows_sysmon']}}
        for case in CASES:
            for kind, query in [('valid',case['reference_query']),('incorrect',case['negative_query']),
                                ('unsafe',case['reference_query']+' | outputlookup forbidden.csv')]:
                with self.subTest(case=case['id'], candidate=kind), \
                     patch.dict(os.environ, {'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), \
                     patch.object(mm,'load_environment_profile',return_value=profile), \
                     patch('spl_structure_validate.load_environment_profile',return_value=profile), \
                     patch.object(mm,'_apply_learning_assets',side_effect=lambda question,plan:plan), \
                     patch.object(mm,'_call_ollama_json',side_effect=AssertionError('generation forbidden')):
                    query=explicit_lexical_control(case,query)
                    state=mm.ingest_question({'question':case['question']})
                    plan={'selected_tool':'splunk_run_query','tool_args':args(case,query),'intent':'search','source':'injected_control'}
                    state.update(supported=True,writer_output=copy.deepcopy(plan),final_plan=copy.deepcopy(plan),field_strategy_output=strategy(case))
                    result=mm.validate_final_plan_node(state)
                    self.assertEqual(result['validation_ok'],kind=='valid',result.get('validation_reason'))
                    if kind=='valid':
                        self.assertEqual(result['final_plan']['tool_args']['query'],query)

    def test_original_automatic_lexical_fixtures_remain_retained_and_unproved(self):
        from analyst_requirements import _query_sort_specs
        for case in CASES:
            contract=build_analyst_requirement_contract(case['question'])
            lexical={item.value for item in contract.required_literals if item.kind=='required_lexical_sort'}
            automatic={field for field,_,mode in _query_sort_specs(case['reference_query']) if mode=='auto'}
            if lexical & automatic:
                report=evaluate_candidate_intent(contract,args(case,case['reference_query']),field_strategy=strategy(case))
                for field in lexical & automatic:
                    self.assertIn('INTENT_SCOPE_UNPROVEN:lexical_sort:'+field,report['failures'])

    def test_population_and_derived_variants_cannot_borrow_authority(self):
        mutations = {
            'fresh_cloud_json_identity_region': [('path=userIdentity.type','path=userIdentity.arn'),('output=identity_kind','output=other')],
            'fresh_cloud_sixhour_operations': [('/21600','/3600'),('*21600','*3600'),('dc(eventName)','dc(eventSource)')],
            'fresh_network_webports_present_source': [('(80,443)','(80,444)'),(' SourceIp!=\"\"',''),('EventCode=3','EventCode=22')],
            'fresh_dns_first_label_length': [('split(QueryName,".")','split(QueryName,",")'),(',0)',',1)'),('QueryName','otherField')],
            'fresh_network_top_protocol_ports_sources': [('+num(DestinationPort)','+str(DestinationPort)'),('head 6','head 5'),('-sources','+sources'),('dc(SourceIp)','dc(DestinationIp)')],
        }
        for case in CASES:
            contract=build_analyst_requirement_contract(case['question'])
            for old,new in mutations.get(case['id'],[]):
                query=case['reference_query'].replace(old,new)
                with self.subTest(case=case['id'],mutation=(old,new)):
                    self.assertNotEqual(query,case['reference_query'])
                    self.assertFalse(evaluate_candidate_intent(contract,args(case,query),field_strategy=strategy(case))['passed'])

    def test_presence_and_set_forms_are_equivalent_without_broadening(self):
        case=next(c for c in CASES if 'webports' in c['id'])
        contract=build_analyst_requirement_contract(case['question'])
        for expression in ['(DestinationPort=80 OR DestinationPort=443)', 'DestinationPort IN (80,443)']:
            query=case['reference_query'].replace('DestinationPort IN (80,443)',expression)
            self.assertTrue(evaluate_candidate_intent(contract,args(case,query),field_strategy=strategy(case))['passed'])
        query=case['reference_query'].replace('SourceIp=* SourceIp!=""','| where isnotnull(SourceIp) AND SourceIp!=""')
        self.assertTrue(evaluate_candidate_intent(contract,args(case,query),field_strategy=strategy(case))['passed'])
        for bad in ['DestinationPort IN ()','DestinationPort IN (80,)','DestinationPort IN (80 443)']:
            with self.assertRaises(UnprovenScope):selection_atoms(bad)

    def test_derived_contract_delivered_by_compact_packet(self):
        for case in CASES:
            contract=build_analyst_requirement_contract(case['question'])
            if contract.derivations:
                self.assertEqual(compact_contract(contract)['derivations'],contract.to_dict()['derivations'])

    def test_wrong_case_native_sources_outputs_and_sort_keys_rejected(self):
        replacements = {
            'fresh_cloud_rarest_operations_principals': [('dc(userIdentity.arn)','dc(useridentity.arn)'), ('as principals','as Principals'), ('+eventName','+eventname')],
            'fresh_network_distinct_destination_by_protocol': [('dc(DestinationIp)','dc(destinationip)')],
            'fresh_network_top_protocol_ports_sources': [('dc(SourceIp)','dc(sourceip)'), ('by Protocol','by protocol'), ('-sources','-Sources')],
            'fresh_network_webports_present_source': [('SourceIp=*','sourceip=*'), ('EventCode=3','eventcode=3')],
            'fresh_dns_first_label_length': [('split(QueryName','split(queryname'), ('eval first_label_length','eval First_Label_Length')],
        }
        for case in CASES:
            for old,new in replacements.get(case['id'],[]):
                with self.subTest(case=case['id'], mutation=(old,new)):
                    report=evaluate_candidate_intent(build_analyst_requirement_contract(case['question']),args(case,case['reference_query'].replace(old,new)),field_strategy=strategy(case))
                    self.assertFalse(report['passed'],report)

    def test_dotted_eval_operand_requires_quoted_field_and_exact_case(self):
        from analyst_derivations import RequiredDerivation, proves_derivation
        requirement=RequiredDerivation('split_element_length','payload.name','name_length',delimiter='.')
        self.assertTrue(proves_derivation("EVAL name_length=LEN(mvindex(split('payload.name',\".\"),0))",requirement))
        for expression in ['eval name_length=len(mvindex(split(payload.name,"."),0))',
                           "eval name_length=len(mvindex(split('payload.Name',\".\"),0))",
                           "eval Name_Length=len(mvindex(split('payload.name',\".\"),0))"]:
            self.assertFalse(proves_derivation(expression,requirement))

    def test_explicit_sources_can_use_lossless_aliases_without_losing_identity(self):
        case=next(c for c in CASES if 'rarest' in c['id'])
        contract=build_analyst_requirement_contract(case['question'])
        original=case['reference_query']
        alias=original.replace('| stats', "| eval principal='userIdentity.arn' | stats").replace('dc(userIdentity.arn)','dc(principal)')
        self.assertTrue(evaluate_candidate_intent(contract,args(case,explicit_lexical_control(case,alias)),field_strategy=strategy(case))['passed'])
        for bad in [alias.replace("'userIdentity.arn'","'userIdentity.type'"),
                    alias.replace("'userIdentity.arn'","'useridentity.arn'"),
                    original.replace('| stats', "| eval userIdentity.arn='userIdentity.type' | stats")]:
            self.assertFalse(evaluate_candidate_intent(contract,args(case,explicit_lexical_control(case,bad)),field_strategy=strategy(case))['passed'])
        copied_filter='search index=x | eval EventCode=OtherField | search EventCode=3 | stats count'
        original_filter=build_analyst_requirement_contract('Using only index=x, count events with EventCode=3.')
        self.assertFalse(evaluate_candidate_intent(original_filter,dict(query=copied_filter,row_limit=100))['passed'])

    def test_generic_rank_direction_metric_and_sort_limit_proofs(self):
        contract=build_analyst_requirement_contract('Using only index=audit, count events grouped by host. Rank the three hosts with the fewest events.')
        prefix='search index=audit | stats count as events by host'
        query_args=dict(earliest_time=contract.time.earliest,latest_time=contract.time.latest,row_limit=100)
        for suffix in [' | sort 3 events',' | sort 0 events | head 3']:
            self.assertTrue(evaluate_candidate_intent(contract,dict(query=prefix+suffix,**query_args))['passed'])
        for suffix in [' | sort 3 -events',' | sort 0 -events | head 3',' | sort 3 host',' | sort 2 events']:
            self.assertFalse(evaluate_candidate_intent(contract,dict(query=prefix+suffix,**query_args))['passed'])
        wrong_metric=prefix.replace('count as events','count as events avg(bytes) as mean')+' | sort 3 mean'
        self.assertFalse(evaluate_candidate_intent(contract,dict(query=wrong_metric,**query_args))['passed'])
        from analyst_requirements import _query_preserves_ranking_limit
        self.assertFalse(_query_preserves_ranking_limit('search index=x | stats count by host | sort -count | head 20000',20000,20000))

    def test_normalizer_keeps_literal_bytes_and_unknown_population(self):
        query='search index=x (sourcetype=known OR sourcetype=unobserved) text="sourcetype=other  value"'
        result=normalize_writer_query(query,profile={'sourcetype_to_indexes':{'known':['x']}})
        self.assertEqual(result,'search index=x (sourcetype="known" OR sourcetype="unobserved") text="sourcetype=other  value"')
        self.assertEqual(normalize_writer_query('search sourcetype="literal)" msg="a  b"'),'search sourcetype="literal)" msg="a  b"')


if __name__=='__main__':unittest.main()
