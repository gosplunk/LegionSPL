#!/usr/bin/env python3
"""Report additive-schema compatibility without changing evaluation verdicts."""
import argparse
import hashlib
import json
from pathlib import Path
from analyst_requirements import build_analyst_requirement_contract


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args=parser.parse_args()
    reports={}
    for split in ('train','dev'):
        path=Path('benchmarks/scenario_splits/generated')/(split+'.json')
        payload=json.loads(path.read_text())
        rows=payload['scenarios']
        summary={'total':len(rows),'strict_snapshot_equal':0,
                 'legacy_fields_equal':0,'authority_question_hash_valid':0,'changed_legacy_fields':{}}
        for row in rows:
            expected=row.get('analyst_requirement_contract',{})
            actual=build_analyst_requirement_contract(row['question']).to_dict()
            summary['strict_snapshot_equal']+=expected==actual
            extension=actual.get('population_authority',{})
            summary['authority_question_hash_valid']+=extension.get('question_sha256')==hashlib.sha256(row['question'].encode()).hexdigest()
            # This is a diagnostic projection only. It never changes the strict
            # benchmark verdict or discards any field present in its oracle.
            legacy={k:v for k,v in actual.items() if k!='population_authority' or k in expected}
            summary['legacy_fields_equal']+=legacy==expected
            for key in expected.keys() | legacy.keys():
                if expected.get(key)!=legacy.get(key):
                    summary['changed_legacy_fields'][key]=summary['changed_legacy_fields'].get(key,0)+1
        summary['dataset_sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
        reports[split]=summary
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps({'changes_scoring':False,'splunk_calls':0,'model_calls':0,'splits':reports},indent=2)+'\n')
    print(json.dumps(reports))
if __name__=='__main__':main()
