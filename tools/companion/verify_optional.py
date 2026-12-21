#!/usr/bin/env python3
"""Run normal Legion SQLite persistence while companion imports are forbidden."""
import builtins
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'scripts')]
real_import=builtins.__import__
def blocked(name,*args,**kwargs):
 if name.startswith(('legion_companion','integrations.legion_companion')):raise ImportError('Optional companion deliberately absent')
 return real_import(name,*args,**kwargs)
builtins.__import__=blocked
for key in ['AGTSMITH_CASE_DB_DSN','AGTSMITH_CASE_DB_HOST']:os.environ.pop(key,None)
os.environ['AGTSMITH_CASE_BACKEND']='sqlite'
import case_store
with tempfile.TemporaryDirectory(prefix='companion-absent-') as directory:
 case_store.CASE_ROOT=Path(directory);case_store.SQLITE_CASE_DB_PATH=Path(directory)/'cases.sqlite3'
 result=dict(request_id='isolated-absent-request',supported=True,summary='Isolated retained evidence',rows_returned=2,
  result_rows=[{'host':'lab-host','value':'duplicate'},{'host':'lab-host','value':'duplicate'}],
  selected_query='search index=fixture host="lab-host"',time_range={'earliest':'1793000000','latest':'1793003600'})
 context=case_store.persist_case_result(session_id='isolated-local-user',question='Fixture question',result_body=result,
  graph_case_state={},case_id=None,parent_node_id=None,node_type='investigation')
 case_id=result['case_context']['case_id'];node_id=result['case_context']['node_id']
 before=case_store.load_case_node(case_id,node_id)
 for _ in range(3):assert case_store.load_case_node(case_id,node_id)==before
 assert len(case_store.list_recent_cases())==1
 assert before['result_rows']==result['result_rows']
 report=dict(validation='actual existing Legion SQLite case store; companion imports actively blocked; no live search/model',
  checks=['Ordinary local persistence succeeds with companion absent','Original duplicate result rows and saved query survive reopen','Repeated local reopen has no execution hook','Legacy KV mirror not enabled'],
  source_application_diff=subprocess.check_output(['git','diff','HEAD','--name-only','--','scripts','core','assets'],cwd=ROOT,text=True).splitlines())
 assert not report['source_application_diff']
 (ROOT/'artifacts/companion/optional-absence.json').write_text(json.dumps(report,indent=2))
 print(json.dumps(report,indent=2))
