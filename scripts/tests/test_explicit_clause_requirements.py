"""Shared request clauses preserve polarity, literal sets, ranking and time spans.

Synthetic controls use arbitrary fields/datasets rather than evaluator answers.
"""
import copy
import os
import unittest
from unittest.mock import patch
from analyst_requirements import build_analyst_requirement_contract
from intent_scope import evaluate_candidate_intent, explicit_population_predicates

PREFIX='Using only index=alpha, sourcetype="CaseType", '
WINDOW=' Use the absolute time window from 2026-09-28 14:00:00 UTC to 2026-09-29 14:00:00 UTC.'
SEARCH='search index=alpha sourcetype="CaseType" '
CASES=[
 (PREFIX+'exclude events whose payload.Kind is Machine and require payload.Kind to be present. Count distinct actor.Id values grouped by Zone. Return exactly these columns: Zone actors.'+WINDOW,
  SEARCH+'payload.Kind!="Machine" | stats dc(actor.Id) as actors by Zone'),
 (PREFIX+'find the three ServiceName values with the fewest events. Sort by event count ascending, then ServiceName alphabetically ascending to break ties. Return exactly these columns: ServiceName events.'+WINDOW,
  SEARCH+'| stats count as events by ServiceName | sort 0 +events +str(ServiceName) | head 3'),
 (PREFIX+'EventCode=42, require RecordName to be present and non-empty. Count distinct RecordName values grouped by ProcessImage. Return exactly these columns: ProcessImage names.'+WINDOW,
  SEARCH+'EventCode=42 RecordName=* RecordName!="" | stats dc(RecordName) as names by ProcessImage'),
 (PREFIX+'EventCode=7, keep ChannelCode 17 or 29 and require ClientAddress to be present and non-empty. Count distinct ClientAddress values grouped by ChannelCode. Return exactly these columns: ChannelCode sources.'+WINDOW,
  SEARCH+'EventCode=7 ChannelCode IN (17,29) ClientAddress=* ClientAddress!="" | stats dc(ClientAddress) as sources by ChannelCode'),
 (PREFIX+'EventCode=7, count distinct RemoteAddress values in each occupied two-hour UTC bucket, grouped by Transport. Use slice_epoch as the numeric Unix epoch at the start of each bucket. Return exactly these columns: slice_epoch Transport destinations.'+WINDOW,
  SEARCH+'EventCode=7 | eval slice_epoch=floor(_time/7200)*7200 | stats dc(RemoteAddress) as destinations by slice_epoch Transport'),
]
def args(query):
 return {'query':query,'earliest_time':'1790604000','latest_time':'1790690400','row_limit':100}
def report(question,query):
 return evaluate_candidate_intent(build_analyst_requirement_contract(question),args(query))

class ExplicitClauseRequirementTests(unittest.TestCase):
 def test_synthetic_complete_clauses_reach_semantic_consumer(self):
  for question,query in CASES:
   with self.subTest(question=question):
    if 'exclude events' in question:query=query.replace('payload.Kind!="Machine"','payload.Kind=* NOT payload.Kind="Machine"')
    result=report(question,query)
    self.assertTrue(result['passed'],result['failures'])

 def test_exclusion_and_presence_preserve_polarity_value_and_field(self):
  question,query=CASES[0]
  authority=build_analyst_requirement_contract(question).population_authority
  self.assertIn(('payload.Kind','not_eq','Machine'),[(p.field,p.operator,p.value) for p in authority.predicates])
  for bad in [query.replace('!="Machine"','="Machine"'),query.replace('payload.Kind!="Machine"',''),
              query.replace('Machine','Other'),query.replace('payload.Kind','payload.Other'),query.replace('payload.Kind','payload.kind'),
              query.replace('payload.Kind!="Machine"','NOT payload.Kind="Machine"'),
              query.replace('payload.Kind!="Machine"','(payload.Kind!="Machine" OR Zone=west)')]:
   self.assertFalse(report(question,bad)['passed'],bad)
  # Missing values cannot silently disappear when presence was not requested.
  self.assertFalse(report(question.replace(' and require payload.Kind to be present',''),query)['passed'])
  for q in [question.replace(' is Machine',' is not Machine'),question.replace('exclude events','do not exclude events'),
            question.replace('require payload.Kind','do not require payload.Kind'),
            question.replace(' is Machine',' is Machine or Bot')]:
   result=report(q,query)
   self.assertFalse(result['passed'])
   self.assertTrue(build_analyst_requirement_contract(q).population_authority.unresolved_population_terms)

 def test_presence_spelling_and_source_spans(self):
  for phrase in ['RecordName is present and nonempty','RecordName to be present and non-empty',
                 'RecordName to be present and non empty','RecordName to be non-empty',
                 'RecordName is non-empty','RecordName is non empty']:
   text='Please require '+phrase+'.'
   predicates,spans=explicit_population_predicates(text)
   self.assertEqual({(p.field,p.operator,p.value) for p in predicates},
                    {('RecordName','=','*'),('RecordName','!=','')})
   self.assertTrue(any(text[start:end]==phrase for start,end in spans))
  question,query=CASES[2]
  for bad in [query.replace('RecordName=* RecordName!=""','RecordName=present'),
              query.replace(' RecordName!=""',''),query.replace('EventCode=42','EventCode=7'),
              query.replace('dc(RecordName)','count(RecordName)')]:
   self.assertFalse(report(question,bad)['passed'],bad)

 def test_scalar_alternatives_are_same_field_or_sets(self):
  question,query=CASES[3]
  self.assertTrue(report(question,query.replace('ChannelCode IN (17,29)','(ChannelCode=17 OR ChannelCode=29)'))['passed'])
  for bad in [query.replace('(17,29)','(17,30)'),query.replace('ChannelCode IN (17,29)','ChannelCode=17'),
              query.replace('ChannelCode IN (17,29)','ChannelCode=17 ChannelCode=29'),
              query.replace('ChannelCode IN (17,29)','(ChannelCode=17 OR OtherCode=29)'),
              query.replace('ChannelCode IN (17,29)',''),query.replace('ClientAddress=*','ClientAddress=present')]:
   self.assertFalse(report(question,bad)['passed'],bad)
  for wording in ['do not keep ChannelCode 17 or 29','keep ChannelCode 17 and 29',
                  'keep ChannelCode 17 or OtherCode=29']:
   q=question.replace('keep ChannelCode 17 or 29',wording)
   self.assertFalse(report(q,query)['passed'],wording)
  rows,_=explicit_population_predicates('keep Outcome "ok" or "retry"')
  self.assertEqual([(p.field,p.operator,p.value) for p in rows],[('Outcome','=','ok'),('Outcome','=','retry')])

 def test_ranked_literal_dimension_limit_direction_and_ties(self):
  question,query=CASES[1]
  for bad in [query.replace('head 3','head 4'),query.replace('+events','-events'),
              query.replace('+str(ServiceName)','-str(ServiceName)'),query.replace(' +str(ServiceName)',''),
              query.replace(' by ServiceName',' by OtherName'),query.replace('count as','dc(ServiceName) as')]:
   self.assertFalse(report(question,bad)['passed'],bad)
  self.assertFalse(report(question.replace('count ascending','count descending'),query)['passed'])
  for phrase in ['show the three','rank three','find 3']:
   self.assertTrue(report(question.replace('find the three',phrase),query)['passed'])
  self.assertTrue(report(question.replace('fewest','most').replace('count ascending','count descending'),query.replace('+events','-events'))['passed'])

 def test_named_utc_epoch_bucket_and_nearby_wrong_derivations(self):
  question,query=CASES[4]
  contract=build_analyst_requirement_contract(question)
  self.assertEqual(contract.time.time_bin,'2h')
  self.assertEqual([(d.output,d.seconds) for d in contract.derivations],[('slice_epoch',7200)])
  for bad in [query.replace('7200','3600'),query.replace('floor(_time/7200)*7200','floor((_time-60)/7200)*7200+60'),
              query.replace('floor(_time/7200)*7200','floor(OtherTime/7200)*7200'),
              query.replace('slice_epoch','other_epoch'),query.replace('dc(RemoteAddress)','count')]:
   self.assertFalse(report(question,bad)['passed'],bad)
  for q in [question.replace('UTC bucket','local bucket'),question.replace('two-hour','three-hour'),
            question.replace('numeric Unix epoch','formatted local timestamp')]:
   self.assertFalse(report(q,query)['passed'],q)
  self.assertTrue(report(question.replace('two-hour','2-hour'),query)['passed'])

 def test_real_ingest_to_final_gate_with_population_and_safety_controls(self):
  import langgraph_multi_model_soc as mm
  profile={'indexes':[{'index':'alpha','sourcetypes':['CaseType']}], 'sourcetype_to_indexes':{'CaseType':['alpha']}}
  for question,query in CASES:
   if 'exclude events' in question:query=query.replace('payload.Kind!="Machine"','payload.Kind=* NOT payload.Kind="Machine"')
   for candidate,expected in [(query,True),(query.replace('index=alpha','index=other'),False),(query+' | outputlookup blocked.csv',False)]:
    with self.subTest(query=candidate),patch.dict(os.environ,{'LANGGRAPH_ENABLE_QUERY_REPAIR':'0','AGTSMITH_TEMPLATE_OVERRIDE':'never'}), \
     patch.object(mm,'load_environment_profile',return_value=profile),patch('spl_structure_validate.load_environment_profile',return_value=profile), \
     patch.object(mm,'_apply_learning_assets',side_effect=lambda question,plan:plan),patch.object(mm,'_call_ollama_json',side_effect=AssertionError('no models')):
     state=mm.ingest_question({'question':question})
     plan={'selected_tool':'splunk_run_query','tool_args':args(candidate),'intent':'search','source':'injected_control'}
     state.update(supported=True,writer_output=copy.deepcopy(plan),final_plan=copy.deepcopy(plan),field_strategy_output={'roles':{}})
     result=mm.validate_final_plan_node(state)
     self.assertEqual(result['validation_ok'],expected,result.get('validation_reason'))
     if expected:self.assertEqual(result['final_plan']['tool_args']['query'],candidate)

if __name__=='__main__':unittest.main()
