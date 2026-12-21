"""Pinned read-only evidence import through the existing operation receipt ledger."""
import json
from . import transport
READ = r'''
import json,hashlib
from pathlib import Path
base=Path('/srv/ai-storage/data/legionspl/curriculum');root=base/'releases/curriculum-0.3.2-20261026'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(root/'release.json')=='60c64edb215ab8f1de5db5b011656800dc2a3826f6557ed6d210c119e8b6d47c'
m=json.loads((root/'release.json').read_text())
def member(n):
 p=root/n;assert sha(p)==m['files'][n];return p.read_text()
rows=[json.loads(x) for x in member('records/catalog.jsonl').splitlines() if x]
validation=json.loads(member('evidence/validation.json'))
coverage=json.loads(member('evidence/full-coverage-report.json'))
ids=[x['id'] for x in rows];assert len(ids)==len(set(ids))
ready={x['id'] for x in validation['records'] if x['status']=='READY'}
assert ready==set(ids)
counts={'unique_examples':len(ids),'admitted_train':sum(x['split']=='train' and x['id'] in ready for x in rows),'diagnostic_development':sum(x['split']=='development' for x in rows),'release_assets':len(m['files']),'required_objectives':sum(v['total'] for v in coverage['counts'].values()),'covered_objectives':sum(v['ready'] for v in coverage['counts'].values()),'release':m['id'],'release_sha256':sha(root/'release.json'),'catalog_sha256':m['files']['records/catalog.jsonl'],'validation_sha256':m['files']['evidence/validation.json'],'count_method':'Unique catalog IDs joined to READY validation IDs; splits from catalog. Assets are release.json files keys, excluding release.json and SHA256SUMS.'}
b=base/'reports/legion-orchestrator-20261027/training-control-20261028/jupiter-readiness-20261029'
p=b/'incoming/jupiter-inspection-8434e273847e4795a7932d41a37b301c.json';assert sha(p)=='61dd5eb78acf4a5b5b9c9b4d8d1f8391a9589fe1ee3c18b03294b52640c85357'
r=json.loads(p.read_text());a=b/'authoritative-files.json';assert sha(a)=='1049dafabdb1544aeebc4298e5d3d2bb0e9fdf7612d3b28ea2a9bed38c3f376d'
authority=json.loads(a.read_text());targets={x['rfilename']:x for x in authority['files']}
assert r['authoritative_revision']==authority['revision'] and r['errors']==[] and r['training_started'] is False
assert len(r['files'])==16 and len({x['name'] for x in r['files']})==16
comparisons=[]
for f in r['files']:
 t=targets[f['name']];expected=t['lfs']['sha256'] if 'lfs' in t else t['blobId'];actual=f['sha256'] if 'lfs' in t else f['git_blob_sha1']
 assert f['bytes']==t['size'] and actual==expected
 comparisons.append({'name':f['name'],'bytes':f['bytes'],'digest':actual,'algorithm':'sha256' if 'lfs' in t else 'git-blob-sha1'})
owner=b/'readiness-result.json';assert sha(owner)=='086a4e1021d63a1226307a0e6f72c9aaad914d4fe5386d2efb938419420d31a9'
o=json.loads(owner.read_text());cpu=b/o['cpu_loader_qualification']['native_result']
assert sha(cpu)=='5234bed1f8443f50eaa5ef31b5b69a108b37098edbb45877c9140f7ff5b6917a'
cr=json.loads(cpu.read_text())
assert cr['completed'] is True and cr['status']=='PASS_CPU_DATA_PATH_ONLY' and cr['errors']==[]
assert cr['training_started'] is False and cr['model_loaded'] is False
assert all(x['exit_code']==0 for x in cr['children'].values())
assert o['cpu_loader_qualification']['native_report_sha256']==sha(cpu)
assert o['cpu_loader_qualification']['status']=='PASS_CPU_DATA_PATH_ONLY'
cpu_evidence={**o['cpu_loader_qualification'],'observed_at':cr['finished_utc'],'report_path':str(cpu),'profile':o['data']['selected_profile']}
print(json.dumps({'counts':counts,'catalog_metadata':[{'id':x['id'],'split':x['split'],'objective':x['objective'],'subject':x['pack']} for x in rows if x['split']=='train'],'jupiter':{'integrity':'verified','observed_at':r['finished_at'],'report_sha256':sha(p),'report_path':str(p),'model_path':r['root']+'\\model','revision':authority['revision'],'files':comparisons,'historical_cpu_tokenizer_exit':r['cpu_tokenizer']['exit_code'],'cpu_data_path':cpu_evidence,'owner_report':json.loads(owner.read_text()),'owner_report_sha256':sha(owner)},'training_started':False}))
'''

def collect():
    return {'outcome':'completed',**transport.python('curriculum',READ,timeout=35)}

def latest(c):
    with c.ledger._connect() as db:
        row=db.execute("SELECT body FROM receipts WHERE json_extract(body,'$.operation')='studio_evidence' AND json_extract(body,'$.outcome')='completed' ORDER BY created DESC LIMIT 1").fetchone()
    if not row:return {}
    receipt=json.loads(row[0]);return {**receipt['result'],'receipt_id':receipt['job_id'],'imported_at':receipt['finished_at']}
