#!/usr/bin/env python3
"""Bounded metadata-only lab evidence. Never installs or invents COMPLETE coverage."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

class BudgetExceeded(BaseException):pass

def container_run():
    sys.path[:0]=['/app','/app/scripts']
    os.environ['AGTSMITH_MCP_REQUEST_TIMEOUT_SEC']='10'
    from coverage_runtime import _runtime_inputs
    from semantic_coverage_concepts import discover_concept_candidates,profile_revision
    from analyst_requirements import build_analyst_requirement_contract
    from coverage_runtime import resolve_coverage
    import minimal_question_to_answer as engine
    original=engine._run_mcp_tool;calls=0
    def bounded(*args,**kwargs):
        nonlocal calls
        if calls>=2:raise BudgetExceeded('metadata_budget_exhausted')
        calls+=1;kwargs.update(timeout_seconds=10,max_attempts=1)
        return original(*args,**kwargs)
    engine._run_mcp_tool=bounded
    signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(BudgetExceeded('wall_budget_exhausted')))
    signal.alarm(40);start=time.monotonic()
    report={'mode':'real_lab_metadata_and_profile_discovery_only','complete_coverage_claimed':False,'certificate_installed':False,'model_calls':0,'limits':{'mcp_calls':2,'request_seconds':10,'wall_seconds':40,'retained_metadata_rows':64}}
    try:
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            inputs=_runtime_inputs()
            report.update(environment_id=inputs.environment_id,profile_revision=profile_revision(inputs.profile),profile_timestamp_utc=inputs.profile.get('timestamp_utc'),registry_status=inputs.registry_status)
            report['proposals']=[discover_concept_candidates(inputs.profile,c) for c in ('AUTHENTICATION_ACTIVITY','HTTP_ACTIVITY')]
            result=engine.run_splunk_get_metadata({'type':'sourcetypes','earliest_time':'-20m','latest_time':'now','count':64})
            structured=result.get('structured',{})
            report['metadata']={'total_rows':structured.get('total_rows'),'rows':[{'sourcetype':r.get('sourcetype',r.get('name',r.get('type',''))),'count':r.get('count',r.get('totalCount'))} for r in structured.get('results',[])[:64] if isinstance(r,dict)]}
            report['runtime_disposition']=resolve_coverage(build_analyst_requirement_contract('Count all authentication events in the last 20 minutes.'))['proof']
    except (Exception,BudgetExceeded) as exc:report['error_type']=type(exc).__name__
    finally:signal.alarm(0)
    report.update(mcp_calls=calls,elapsed_seconds=round(time.monotonic()-start,3))
    print(json.dumps(report,indent=2))

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out',type=Path);parser.add_argument('--container',action='store_true');args=parser.parse_args()
    if args.container:container_run();return
    if args.out is None:parser.error('--out required')
    result=subprocess.run(['docker','exec','-i','agtsmith-ui-deploy','python','-','--container'],input=Path(__file__).read_text(),capture_output=True,text=True,timeout=50)
    args.out.parent.mkdir(parents=True,exist_ok=True);args.out.write_text(result.stdout)
    print(json.dumps({'exit_code':result.returncode,'stderr_chars':len(result.stderr),'artifact':str(args.out)}))
if __name__=='__main__':main()
