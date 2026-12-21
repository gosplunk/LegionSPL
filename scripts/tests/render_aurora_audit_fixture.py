#!/usr/bin/env python3
"""Export real Legion templates for an offline Aurora audit, never production data."""
from __future__ import annotations
import argparse, ast, hashlib, io, json, shutil, sys
from unittest import mock
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT)]
from scripts.tests.test_web_ui_layout import wus, _install_stub_modules, _data_domain_profile_fixture, _data_domain_refresh_fixture

def main():
 p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--source',type=Path);a=p.parse_args();out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
 source=a.source or ROOT;server=source/'scripts/web_ui_server.py'
 if source!=ROOT:
  with mock.patch.dict(sys.modules):
   _install_stub_modules();exec(compile(server.read_text(),str(ROOT/'scripts/web_ui_server.py'),'exec'),wus.__dict__)
 wus._load_environment_profile_payload=lambda:_data_domain_profile_fixture()
 wus._environment_profile_refresh_status=lambda:_data_domain_refresh_fixture()
 wus._splunk_search_url_base=lambda:'https://synthetic-splunk.invalid/en-US/app/search/search'
 # Confine optional repository listings to an empty fixture artifact directory.
 empty=ROOT/'output/playwright/aurora-empty-artifacts';empty.mkdir(exist_ok=True);wus.ARTIFACTS_ROOT=empty
 user={'username':'synthetic-review','role':'admin','onboarding_seen':True}
 def handler(auth=user):
  h=object.__new__(wus.Handler);h.wfile=io.BytesIO();h._authenticated_user=lambda:auth;h.send_response=lambda *_:None;h.send_header=lambda *_:None;h.end_headers=lambda:None;return h
 h=handler()
 routes={
 '/configure':(wus._configure_page_body_rendered,'settings'),'/mcp':(wus._mcp_page_body,'mcp'),'/langgraph-graph':(wus._langgraph_graph_page_body,'control'),'/architecture':(wus._architecture_page_body,'control'),'/environment':(wus._environment_explorer_page_body,'environment'),'/cases':(h._cases_workspace_page_body,'control'),'/admin/ollama-ops':(wus._inference_nodes_ops_page_body,'control'),'/learning':(wus._learning_page_body,'control'),'/spl-assets':(wus._spl_asset_repository_page_body,'control'),'/users':(wus._users_page_body,'settings'),'/artifacts':(wus._artifacts_page_body,'artifacts'),'/docs/index':(wus._docs_index_body,'control'),'/docs/view':(lambda:wus._docs_view_body('README.md'),'control'),'/favicon-preview':(wus._favicon_preview_body,'control')}
 files={};errors={}
 for route,(body,nav) in routes.items():
  try:
   hh=handler();hh._html(200,body(),title='LegionSPL · Isolated Aurora audit',nav_active=nav,nav_active_href=route);name=route.strip('/').replace('/','-')+'.html';(out/name).write_bytes(hh.wfile.getvalue());files[route]=name
  except Exception as exc:errors[route]=str(exc)
 for route,fn,error in [('/login','_login_page_body',''),('/login-error','_login_page_body','Synthetic authentication failure. Try again.'),('/setup/first-run','_first_run_page_body','')]:
  hh=handler(None);hh._html(200,getattr(hh,fn)(error),title='LegionSPL authentication',show_nav=False);name=route.strip('/').replace('/','-')+'.html';(out/name).write_bytes(hh.wfile.getvalue());files[route]=name
 (out/'investigation.html').write_text(wus._investigation_page_html(user));files['/investigation']='investigation.html'
 shutil.copytree(source/'assets/legion',out/'brand',dirs_exist_ok=True)
 tree=ast.parse(server.read_text());catalog=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.AnnAssign) and isinstance(n.target,ast.Name) and n.target.id=='USER_ERROR_MESSAGES')
 (out/'backend-error-catalog.json').write_text(json.dumps({'messages':catalog},indent=2)+'\n')
 (out/'environment-fixture.json').write_text(json.dumps({'profile':_data_domain_profile_fixture(),'refresh':_data_domain_refresh_fixture()},indent=2)+'\n')
 metadata={'scope':'Real templates, synthetic authenticated identity; all browser requests must be intercepted. No models, Splunk, credentials or production content.','routes':files,'render_errors':errors,'legion_public_assets':wus.LEGION_PUBLIC_ASSETS,'model_role_families':wus.MODEL_ROLE_FAMILIES,'recommended_model_assignments':dict(wus.DEFAULT_MODEL_ASSIGNMENTS),'source_sha256':{str(x.relative_to(source)):hashlib.sha256(x.read_bytes()).hexdigest() for x in [server,*sorted((source/'assets/legion').rglob('*'))] if x.is_file()}}
 (out/'render-metadata.json').write_text(json.dumps(metadata,indent=2)+'\n');print(json.dumps({'routes':len(files),'errors':errors,'root':str(out)}))
if __name__=='__main__':main()
