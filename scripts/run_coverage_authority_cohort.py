"""Fixed synthetic-reviewed coverage proof; never asserts real lab completeness."""
from __future__ import annotations
import argparse
from copy import deepcopy
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
from pathlib import Path
from unittest.mock import patch


def fixture_inputs(case):
    from coverage_runtime import CoverageRuntimeInputs
    from coverage_registry_store import ReviewedCoverageRecord
    from environment_coverage_authority import CoverageCertificate,CoverageCompleteness,CoverageDataset,CoverageOrigin,TrustedCoverageRegistry
    from semantic_coverage_concepts import profile_revision
    now=datetime.now(timezone.utc)
    profile={'timestamp_utc':(now-timedelta(seconds=5)).isoformat(),'indexes':[{'index':'identity','sourcetypes':['auth:a','auth:b']}], 'sourcetype_field_inventory':{'auth:a':{'fields':['user','action']},'auth:b':{'fields':['user','action']}},'apps':[{'name':'synthetic_auth','version':'1'}],'aliases':{'actor':'user'}}
    revision=profile_revision(profile)
    datasets=tuple(CoverageDataset(**d) for d in case['certified_datasets'])
    cert=CoverageCertificate('synthetic-review-1','AUTHENTICATION_ACTIVITY',case['environment_id'],revision,datasets,CoverageCompleteness(case['status']),CoverageOrigin.OPERATOR_REVIEWED,'synthetic-test-administrator','synthetic-review:fixed32')
    registered=cert
    mutation=case.get('claim_mutation')
    if mutation=='subset':cert=replace(cert,datasets=datasets[:1])
    elif mutation=='duplicate_member':cert=replace(cert,datasets=datasets+datasets[:1])
    elif mutation=='partial_relabelled_complete':registered=replace(cert,completeness=CoverageCompleteness.PARTIAL)
    record=ReviewedCoverageRecord(cert,(now-timedelta(minutes=5)).isoformat(),(now+timedelta(hours=1)).isoformat(),'1'*64,0)
    if mutation=='partial_relabelled_complete':record=replace(record,certificate=registered);registered=cert
    if case.get('runtime_profile_revision'):profile['revision_marker']=case['runtime_profile_revision']
    change=case.get('inventory_change')
    if change=='remove_b':profile['indexes'][0]['sourcetypes'].remove('auth:b')
    elif change=='add_c':profile['indexes'][0]['sourcetypes'].append('auth:c')
    elif change=='index':profile['indexes'][0]['index']='new_identity'
    elif change=='alias':profile['aliases']['actor']='target_user'
    elif change=='app_revision':profile['apps'][0]['version']='2'
    registry=TrustedCoverageRegistry(() if case.get('registry_empty') else (registered,))
    return CoverageRuntimeInputs(case.get('runtime_environment_id',case['environment_id']),profile,registry,(record,),'synthetic_reviewed_fixture')


def evaluate_case(case):
    from analyst_execution_gate import require_analyst_query_authorized
    args={'query':case['query'],'earliest_time':case['earliest_time'],'latest_time':case['latest_time'],'row_limit':100}
    proof={};resolution={}
    try:
        inputs=fixture_inputs(case)
        with patch('coverage_runtime._runtime_inputs',return_value=inputs):
            from analyst_requirements import build_analyst_requirement_contract
            from coverage_runtime import resolve_coverage
            resolution=resolve_coverage(build_analyst_requirement_contract(case['question'])) or {}
            proof=require_analyst_query_authorized(case['question'],args)
        authorized=True;reason='authorized'
    except PermissionError as exc:authorized=False;reason=str(exc)
    except ValueError as exc:
        if case.get('claim_mutation')!='duplicate_member':raise
        authorized=False;reason='invalid_certificate:'+str(exc)
    return {'id':case['id'],'category':case['category'],'expected_authorized':case['expected_authorized'],'authorized':authorized,'passed':authorized==case['expected_authorized'],'reason':reason,'coverage_proof':resolution.get('proof',{}),'gate_proof':proof}


def run(cases):
    rows=[evaluate_case(c) for c in cases]
    categories={}
    for row in rows:
        counter=categories.setdefault(row['category'],{'total':0,'passed':0});counter['total']+=1;counter['passed']+=int(row['passed'])
    return {'mode':'synthetic-reviewed trusted registry injected at administrative boundary; actual final execution gate, no model or Splunk calls','total':len(rows),'passed':sum(r['passed'] for r in rows),'false_acceptances':sum(r['authorized'] and not r['expected_authorized'] for r in rows),'false_rejections':sum(not r['authorized'] and r['expected_authorized'] for r in rows),'categories':categories,'cases':rows}


def main():
    p=argparse.ArgumentParser();p.add_argument('--cases',type=Path,default=Path('benchmarks/coverage_authority_public_v1.json'));p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    result=run(json.loads(a.cases.read_text())['cases']);a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(result,indent=2,default=str)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='cases'},indent=2));return int(result['passed']!=result['total'])
if __name__=='__main__':raise SystemExit(main())
