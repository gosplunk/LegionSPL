#!/usr/bin/env python3
"""Private authenticated review runtime. Existing volumes are mounted read-only.

Launch via launch_review_worker.py; no model substitutions or generated answers.
"""
import argparse,json,os,pathlib,shutil,sys,tempfile

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--writer',required=True);ap.add_argument('--port',type=int,default=19879);a=ap.parse_args()
 source=pathlib.Path('/app');root=pathlib.Path(tempfile.mkdtemp(prefix='smith-review-',dir='/tmp'))/'app'
 shutil.copytree(source,root,ignore=shutil.ignore_patterns('artifacts','config','.git','.venv','__pycache__','.pytest_cache','node_modules','holdout_eval21_cases.json','natural_language_semantic_holdout_v1.json','holdout.json'))
 shutil.copytree(source/'config',root/'config')
 for folder in ['knowledge','environment','spl_rag']:
  old=source/'artifacts'/folder
  if old.exists():shutil.copytree(old,root/'artifacts'/folder)
 for f in(root/'config').rglob('*'):
  if f.is_file():
   f.chmod(0o600)
   if f.name=='ui.env':f.write_text(f.read_text().replace('/app/artifacts',str(root/'artifacts')))
 os.chdir(root);sys.path[:0]=[str(root/'scripts'),str(root)]
 from runtime_config import get_model_assignment,MODEL_ASSIGNMENT_KEYS,resolve_effective_model_assignments
 from dotenv import set_key,unset_key
 assignments=resolve_effective_model_assignments({k:get_model_assignment(k)for k in MODEL_ASSIGNMENT_KEYS})
 assignments.update(OLLAMA_MODEL_QUERY_WRITER=a.writer,OLLAMA_MODEL_QUERY_REPAIR=a.writer)
 cfg=root/'config/ui.env';unset_key(cfg,'AGTSMITH_MODEL_PROFILE')
 for k,v in assignments.items():set_key(cfg,k,v,quote_mode='never')
 env=dict(os.environ,AGTSMITH_CASE_BACKEND='sqlite',AGTSMITH_CASE_DB_DSN='',AGTSMITH_CASE_DB_HOST='',OLLAMA_KEEP_ALIVE='0',AGTSMITH_PROTECTED_EVAL_ACCESS='0',AGTSMITH_QUERY_REPAIR_LIMIT='1',AGTSMITH_VERIFY_INSTALLED_MODELS='1')
 for k,v in list(env.items()):
  if '/app/artifacts'in v:env[k]=v.replace('/app/artifacts',str(root/'artifacts'))
 for k in('AGTSMITH_MODEL_PROFILE',*assignments):env.pop(k,None)
 capture=pathlib.Path('/review');capture.mkdir(exist_ok=True)
 record={'source':env['AGTSMITH_SOURCE_REVISION'],'private_application_root':str(root),'writer_and_repair':a.writer,'assignments':assignments,'port':a.port,'native_repair_limit':1,'installed_tag_validation':'native before chat','external_campaign_HTTP_cap':int(env.get('SMITH_REVIEW_EXTERNAL_HTTP_CAP','200')),'model_callbacks':'none'}
 (capture/'worker_identity.json').write_text(json.dumps(record,indent=2)+'\n')
 os.execvpe(sys.executable,[sys.executable,str(root/'scripts/review_observer.py'),'--capture-dir','/review/packet_receipts','--source-revision',env['AGTSMITH_SOURCE_REVISION'],'--app-root',str(root),'--','--host','127.0.0.1','--port',str(a.port)],env)
if __name__=='__main__':main()
