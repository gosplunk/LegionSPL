#!/usr/bin/env python3
"""Replay synthetic candidate boundaries for the original internal-count phrase.

This does not call a model or Splunk. It demonstrates gate behavior for a
specified candidate; it does not claim the live graph generated or executed it.
"""
import argparse,json
from pathlib import Path
from analyst_requirements import build_analyst_requirement_contract,evaluate_candidate_requirements
from query_policy import validate_query_args
from spl_semantic_coverage import evaluate_semantic_coverage

QUESTION='Count Splunk internal events in the last 15 minutes.'

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);args=p.parse_args()
 try:
  from intent_scope import evaluate_intent_scope
 except ImportError:evaluate_intent_scope=None
 rows=[]
 for field,value in (('',''),('sourcetype','splunkd'),('host','host_a'),('source','collector_a')):
  contract=build_analyst_requirement_contract(QUESTION)
  dataset={'index':'_internal','sourcetype':value if field=='sourcetype' else ''}
  if field and field!='sourcetype':dataset['filters']=[{'field':field,'operator':'eq','value':value}]
  plan={'version':'1.0','datasets':[dataset],'analysis':{'measures':[{'function':'count','name':'events'}],'output_fields':['events']},'execution':{'earliest':'-15m','latest':'now','row_limit':20,'materialization':'bounded'}}
  query='search index=_internal'+(f' {field}="{value}"' if field else '')+' | stats count as events'
  query_args={'query':query,'earliest_time':'-15m','latest_time':'now','row_limit':20}
  policy,reason=validate_query_args(query_args,question=QUESTION)
  required=evaluate_candidate_requirements(contract,query_args,analytical_plan=plan,field_strategy={})
  semantic=evaluate_semantic_coverage(question=QUESTION,analytical_plan=plan,query_args=query_args,requirement_contract=contract,field_strategy={})
  scope=evaluate_intent_scope(contract,query_args,analytical_plan=plan,field_strategy={}) if evaluate_intent_scope else {'passed':True,'available':False}
  accepted=policy and required.get('passed',False) and semantic.get('passed',False) and scope.get('passed',False)
  rows.append({'id':field or 'whole_population_control','question':QUESTION,'synthetic_seeded_candidate':True,'model_calls':0,'splunk_calls':0,'immutable_contract':contract.to_dict(),'seeded_plan':plan,'query_args':query_args,'policy_passed':policy,'policy_reason':reason,'requirement_passed':required.get('passed'),'requirement_failures':required.get('failures',[]),'semantic_passed':semantic.get('passed'),'semantic_hard_failures':semantic.get('hard_failures',[]),'scope':scope,'accepted':bool(accepted),'expected_acceptance':not bool(field),'passed':bool(accepted)==(not bool(field))})
 report={'case_count':len(rows),'passed':sum(r['passed'] for r in rows),'model_calls':0,'splunk_calls':0,'results':rows}
 args.out.parent.mkdir(exist_ok=True,parents=True);args.out.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='results'}));return 0 if report['passed']==len(rows) else 1
if __name__=='__main__':raise SystemExit(main())
