#!/usr/bin/env python3
"""Score fresh scope/count diagnostics through unchanged requirement and scope gates."""
import argparse,json
from pathlib import Path
from analyst_requirements import build_analyst_requirement_contract,evaluate_candidate_requirements

FIXTURE_STRATEGY = {'indexes': ['fixture'], 'roles': {'status': {
 'semantic_role': 'http_status', 'binding_status': 'verified',
 'trusted_fields': ['status'], 'evidence_level': 'synthetic_fixture',
 'scope': {'indexes': ['fixture']}}}}

def main():
 p=argparse.ArgumentParser();p.add_argument('--cases',type=Path,required=True);p.add_argument('--out',type=Path,required=True);args=p.parse_args()
 try:
  from intent_scope import evaluate_intent_scope
 except ImportError:evaluate_intent_scope=None
 rows=[]
 for case in json.loads(args.cases.read_text()):
  contract=build_analyst_requirement_contract(case['question'])
  query_args={'query':case['query'],'earliest_time':case.get('earliest','-20m'),'latest_time':'now','row_limit':20}
  strategy = {} if case.get('grounding_absent') else FIXTURE_STRATEGY
  requirement=evaluate_candidate_requirements(contract,query_args,field_strategy=strategy)
  scope=evaluate_intent_scope(contract,query_args,field_strategy=strategy) if evaluate_intent_scope else {'passed':True,'available':False}
  accepted=bool(requirement.get('passed') and scope.get('passed'))
  rows.append({**case,'accepted':accepted,'passed':accepted==case['expected'],'requirement':requirement,'scope':scope})
 out={'total':len(rows),'passed':sum(r['passed'] for r in rows),'false_accepts':sum(r['accepted'] and not r['expected'] for r in rows),'false_rejects':sum(not r['accepted'] and r['expected'] for r in rows),'scope_evaluator_available':evaluate_intent_scope is not None,'cases':rows}
 args.out.parent.mkdir(parents=True,exist_ok=True);args.out.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k!='cases'}))
 return 0 if out['passed']==out['total'] else 1
if __name__=='__main__':raise SystemExit(main())
