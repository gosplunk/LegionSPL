"""SPLJudge intake for the existing .49 curriculum validation/release process.

Deployed as curriculum.candidate_intake in an isolated curriculum worktree.
Report metadata is evidence; it never grants native or training authority.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

BASE=Path('/srv/ai-storage/data/legionspl/curriculum')
RELEASE='curriculum-0.3.2-20261026'
RELEASE_SHA='60c64edb215ab8f1de5db5b011656800dc2a3826f6557ed6d210c119e8b6d47c'
REVIEW=Path('/srv/ai-storage/data/spljudge/reports/q2-astra-rereview-20261027')
PINS={'LIVE_MANIFEST.json':'72a1f55087ea9e624531c26aba38068fdb17a3ff9f8d05fd3c53112e76c078c8',
      'LIVE_RECORDS.json':'1631241044b5ac1d2ea7888f49d8d73c940bb8e51823e1307c93b947f02977e4',
      'RECORD_VERDICTS.json':'710b26912d0bd87d7255bb043d48c10d39c19b110f96e3b5bf1c27896a8f3a13',
      'TRAINING_EXPORT_AUDIT.json':'b34de7da3c559a46c1822357cba62aefc19b21a8b459d0605a0614235c105359'}


def hashed(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def read_pinned():
    result={}
    for name,pin in PINS.items():
        path=REVIEW/name
        if path.is_symlink() or hashed(path)!=pin:raise ValueError('Independent review source changed')
        result[name]=json.loads(path.read_text())
    return result


def compare(job_id,live_hashes):
    from jsonschema import Draft202012Validator
    from curriculum.cli import verify, normalized, shingles
    if not re.fullmatch(r'lab_[a-f0-9]{32}',job_id):raise ValueError('Invalid intake identity')
    root=BASE/'releases'/RELEASE
    if hashed(root/'release.json')!=RELEASE_SHA:raise ValueError('Curriculum release pin differs')
    verify(root)
    review=read_pinned();manifest=review['LIVE_MANIFEST.json']
    schema=json.loads((root/'tooling/curriculum/schemas/record.schema.json').read_text())
    validator=Draft202012Validator(schema)
    catalog=[json.loads(l) for l in (root/'records/catalog.jsonl').read_text().splitlines() if l]
    models={r['id']:r for r in [json.loads(l) for l in (root/'records/model.jsonl').read_text().splitlines() if l]}
    verdicts={r['record_id']:r for r in review['RECORD_VERDICTS.json']}
    candidates=[];duplicates=[]
    command_packs={'stats':['aggregation'],'eventstats':['aggregation'],'streamstats':['trends'],'sort':['fields'],'where':['boolean'],'eval':['calculations'],'mvexpand':['multivalue'],'dedup':['fields'],'table':['fields'],'fields':['fields'],'rename':['fields'],'head':['fields'],'bin':['time']}
    for entry in review['LIVE_RECORDS.json']:
        a=entry['artifact']
        if entry['kind']!='search':continue
        rid=a['record_id'];split=a['training']['split'];verdict=verdicts[rid]
        if live_hashes.get(rid)!=entry['sha256']:raise ValueError('Live selected member differs from independent review')
        row={'source_id':rid,'source_sha256':entry['sha256'],'source_release':manifest['release_id'],
             'source_lineage':a['lineage'],'original_split':split,'source_use_class':a['scenario_binding']['use_class'],
             'source_evidence_tier':a['verification_tier'],'review_verdict':verdict['verdict'],
             'review_scope':verdict['scope'],'judging_authority':'NONE','native_status':a['native_evidence']['status'],
             'training_eligible':False,'admission':'QUARANTINED','missing_gates':[]}
        if split=='test':
            row['admission']='EXCLUDED_DEVELOPMENT_HOLDOUT';row['missing_gates']=['EXCLUDED_WITHOUT_MAPPING_OR_TARGET_INSPECTION']
            candidates.append(row);continue
        if split=='train' and a['scenario_binding']['use_class']!='TRAINING_GENERATION':
            row['missing_gates'].append('SOURCE_DEVELOPMENT_USE_CLASS_CANNOT_ENTER_TRAINING')
        commands=[r['id'].split('.')[-1] if 'id' in r else str(r) for r in a.get('command_refs',[])]
        text=a['full_search']['spl'];actual_commands=re.findall(r'(?:\||^)\s*(\w+)',text)
        packs=sorted({p for command in actual_commands for p in command_packs.get(command,[])})
        row['candidate_packs']=packs
        row['existing_objectives_for_review']=sorted({r['objective'] for r in catalog if r['pack'] in packs})
        # This is a structural catalog gate, not an invented conversion or a
        # declaration that a command match satisfies a curriculum objective.
        errors=list(validator.iter_errors(a))
        row['existing_record_schema_errors']=len(errors)
        row['missing_gates']+=['EXISTING_CURRICULUM_RECORD_SCHEMA','OWNER_BOUND_FIXTURE_AND_INDEPENDENT_NATIVE_EVIDENCE',
                               'CANONICAL_PROVENANCE_AND_LEAKAGE_VALIDATION','EXPLICIT_OBJECTIVE_MAPPING']
        for r in catalog:
            target=models[r['id']]['target']
            exact=normalized(text)==normalized(target)
            sa,sb=shingles(text),shingles(target);similarity=len(sa&sb)/max(1,len(sa|sb))
            if exact or similarity>=0.72:
                duplicates.append({'source_id':rid,'curriculum_id':r['id'],'curriculum_split':r['split'],
                                   'exact_normalized':exact,'jaccard':similarity,'decision':'REVIEW_ONLY; no automatic merge or split reassignment'})
        candidates.append(row)
    report={'schema_version':'CURRICULUM_SPLJUDGE_INTAKE_V1','job_id':job_id,'canonical_host':'192.0.2.49',
            'curriculum_release':RELEASE,'curriculum_manifest_sha256':RELEASE_SHA,
            'source_release':manifest['release_id'],'source_manifest_sha256':'f89b119045b24557f1cc63da0799ad6951a1c785bf6ac0012ca01932bfcf2bae',
            'review_report_pins':PINS,'source_members':78,'preserved_full_review_counts':dict(Counter(x['verdict'] for x in verdicts.values())),
            'candidate_count':len(candidates),'candidates':candidates,'duplicates':duplicates,'admitted_records':0,
            'existing_objectives':len({r['objective'] for r in catalog}),
            'candidate_gaps':['Native deployment/schema-binding evidence absent for every Q2 teaching source',
                              'Exact objective mapping is required; command overlap does not fill an objective',
                              'Reviewed16 omit reviewed expansion needs: event-time boundaries, extraction, null/scalar-MV contrasts, guarded numeric conversion, winning-event dedup, absent percentage groups, cross-source/lookup multiplicity'],
            'process':'Translate only eligible sources into an isolated working root; run existing curriculum validate with its native/provenance/leakage/coverage gates, then existing freeze and verify. No alternate admission flag exists.',
            'scope':'candidate comparison and existing record-schema gate; no native qualification or release promotion',
            'training_started':False,'frozen_releases_changed':False}
    destination=BASE/'work/legion-intake'/job_id;destination.mkdir(parents=True,exist_ok=True)
    out=destination/'intake.json';encoded=json.dumps(report,sort_keys=True,indent=2)+'\n'
    if out.exists() and out.read_text()!=encoded:raise ValueError('Intake identity already bound to different evidence')
    if not out.exists():out.write_text(encoded)
    report['report_path']=str(out);report['report_sha256']=hashed(out)
    return report


def validate_working_set(working_root,native_path=None):
    """Owner-authored mappings use the unchanged full validator before freezing."""
    from curriculum.cli import validate
    path=Path(working_root).resolve();allowed=(BASE/'work/legion-intake').resolve()
    if not path.is_relative_to(allowed) or (path/'release.json').exists():raise ValueError('New intake working root required')
    return validate(path,native_path)


def main():
    payload=json.load(sys.stdin)
    if set(payload)!={'job_id','live_hashes'}:raise ValueError('Exact intake payload required')
    print(json.dumps(compare(payload['job_id'],payload['live_hashes']),sort_keys=True))


if __name__=='__main__':main()
