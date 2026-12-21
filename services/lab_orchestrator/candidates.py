"""SPLJudge candidate intake through the canonical .49 curriculum process."""
import json
from . import transport, judge
from .adapters import blocked
from .curriculum_intake import PINS, REVIEW

SOURCE='/home/operator/src/LegionSPL-curriculum-orchestrator'
REVIEW_METADATA = r'''
from pathlib import Path
import json,hashlib
p=json.load(__import__('sys').stdin);root=Path('/srv/ai-storage/data/spljudge/reports/q2-astra-rereview-20261027')
for name,pin in p['pins'].items():
 f=root/name;assert not f.is_symlink() and hashlib.sha256(f.read_bytes()).hexdigest()==pin,'review pin differs'
rows=json.loads((root/'LIVE_RECORDS.json').read_text())
print(json.dumps({'positive_pins':[{'id':r['artifact']['record_id'],'sha256':r['sha256']} for r in rows if r['kind']=='search']}))
'''


def intake(controller,task,args):
    health=judge.health()
    metadata=transport.python('curriculum',REVIEW_METADATA,payload={'pins':PINS})
    live={}
    for row in metadata['positive_pins']:
        judge.search_record(row['id'],row['sha256']);live[row['id']]=row['sha256']
    raw=transport.execute('curriculum',['env','PYTHONPATH='+SOURCE,'timeout','90',SOURCE+'/.venv-curriculum/bin/python','-B','-m','curriculum.candidate_intake'],
                          input_data=json.dumps({'job_id':task['run_id'],'live_hashes':live}).encode(),timeout=95)
    report=json.loads(raw)
    return {'outcome':'completed','engine_and_repository':health,'candidate_intake':report,
            'scope':'candidate intake completed; zero admissions because existing curriculum gates and source-use boundaries are unsatisfied'}
